import Foundation
import Network
import NetworkExtension

/// Manages the NETunnelProviderManager VPN configuration for Usque and
/// the stored WARP account (registration, license, Zero Trust, import /
/// export all run in this process through the Rust engine; the extension
/// only receives the finished config at tunnel start).
///
/// The actual tunnel runs in the PacketTunnel app extension
/// (bundle ID `com.dylan.usqueios.PacketTunnel`).
@MainActor
final class VPNManager: ObservableObject {
    static let shared = VPNManager()

    /// Must match the extension bundle ID in xtool.yml.
    static let providerBundleIdentifier = "com.dylan.usqueios.PacketTunnel"

    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var lastError: String?
    @Published private(set) var infoMessage: String?
    /// Non-nil while a registration/account operation is in flight.
    @Published private(set) var busyText: String?
    @Published private(set) var accountInfo: AccountInfo?
    @Published private(set) var hasConfig = WarpRegistration.hasConfig
    @Published private(set) var snapshot: EngineSnapshot?
    @Published private(set) var txRate: Double = 0
    @Published private(set) var rxRate: Double = 0
    /// True when connected but the extension has not answered snapshot
    /// polls for a while, so the UI can say so instead of showing
    /// silently frozen zeros.
    @Published private(set) var snapshotUnavailable = false
    /// Most recent snapshot-poll failure reason (send error, timeout,
    /// empty reply, decode failure, missing session, ...), shown in
    /// the snapshotUnavailable banner so "extension not responding"
    /// is diagnosable instead of a dead end. Cleared on the next
    /// successful poll.
    @Published private(set) var snapshotError: String?
    /// When the tunnel entered .connected (persisted so relaunching
    /// the app mid-session keeps counting). Duration must not depend
    /// on the extension snapshot channel, which has proven
    /// unreliable under enterprise re-signing.
    @Published private(set) var connectedSince: Date?
    /// 1-second UI tick while connected, drives the duration card
    /// even when snapshot polls fail.
    @Published private(set) var tick = Date()

    var connectedDurationSeconds: UInt64 {
        guard let connectedSince else { return 0 }
        return UInt64(max(0, tick.timeIntervalSince(connectedSince)))
    }
    /// Chain-proxy settings as last loaded/saved (chain.json). The
    /// account tab edits a draft and saves through
    /// `saveChainSettings(_:)`; connect() re-reads the file so the
    /// merged envelope always matches what is on disk.
    @Published private(set) var chainSettings = ChainSettingsStore.load()

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollingTask: Task<Void, Never>?
    private var previousSnapshot: (snapshot: EngineSnapshot, at: Date)?
    private var consecutivePollFailures = 0
    /// The saved profile is missing `providerConfiguration` (created
    /// by an older build) but the tunnel is up, so repairing it now
    /// (saveToPreferences) could tear the tunnel down. Deferred to
    /// the next connect(), before startVPNTunnel.
    private var needsProviderConfigurationRepair = false
    private var isRefreshingManager = false

    private init() {}

    var statusText: String {
        switch status {
        case .invalid: return "未配置"
        case .disconnected: return "已断开"
        case .connecting: return "连接中…"
        case .connected: return "已连接"
        case .reasserting: return "重连中…"
        case .disconnecting: return "断开中…"
        @unknown default: return "未知"
        }
    }

    var isConnectedOrConnecting: Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    var isBusy: Bool { busyText != nil }

    /// Load the existing VPN profile (if any), start observing status,
    /// and read the stored account summary.
    func load() async {
        chainSettings = ChainSettingsStore.load()
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = Self.pickManager(from: managers)
            status = manager?.connection.status ?? .invalid
            observeStatus()
            updatePolling()
            // Profiles created by older builds have no
            // providerConfiguration, which can break app-message
            // routing to the extension (snapshot polls never arrive).
            // Repair now while disconnected; while connected, saving
            // the profile could drop the tunnel, so only remember to
            // repair before the next start (see connect()).
            if let manager, Self.providerConfigurationNeedsRepair(manager) {
                if status == .disconnected || status == .invalid {
                    do {
                        try await repairProviderConfiguration(manager)
                    } catch {
                        needsProviderConfigurationRepair = true
                        lastError = "修复 VPN 配置失败：\(error.localizedDescription)"
                    }
                } else {
                    needsProviderConfigurationRepair = true
                }
            }
        } catch {
            lastError = "加载 VPN 配置失败：\(error.localizedDescription)"
        }
        await refreshAccountInfo()
    }

    /// Pick our profile from loadAllFromPreferences results.
    /// providerBundleIdentifier is the reliable key (the user can
    /// rename the profile in Settings); localizedDescription is only
    /// a fallback for profiles whose protocol is unreadable.
    private static func pickManager(
        from managers: [NETunnelProviderManager]
    ) -> NETunnelProviderManager? {
        managers.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                .providerBundleIdentifier == providerBundleIdentifier
        } ?? managers.first { $0.localizedDescription == "usque" || $0.localizedDescription == "Usque" }
    }

    // MARK: - Connect / disconnect / reconnect

    func toggle() async {
        if isConnectedOrConnecting {
            disconnect()
        } else {
            await connect()
        }
    }

    func connect() async {
        lastError = nil
        infoMessage = nil
        do {
            // First run: register a free WARP account in this process.
            if !WarpRegistration.hasConfig {
                busyText = "正在注册 WARP 账号…"
                defer { busyText = nil }
                try await WarpRegistration.ensureRegistered()
                hasConfig = true
                await refreshAccountInfo()
            }
            let existingManager = try await ensureManager()
            // Refresh the manager from preferences (a stale manager /
            // session is a prime suspect when snapshot polls go
            // unanswered) and repair a missing providerConfiguration
            // before starting; both need the tunnel down, which it
            // is here. Returns a recreated manager if the saved
            // profile turned out to be gone.
            let manager = try await prepareManagerForConnection(existingManager)
            // Hand the config to the extension directly; no App Group.
            let storedConfigJSON = try WarpRegistration.loadConfigJSON()
            chainSettings = ChainSettingsStore.load()
            let configJSON = try configJSONWithChain(storedConfigJSON)
            // Persist the same config into the VPN profile and enable
            // on-demand reconnect before starting. Start options only
            // exist for app-initiated starts: if iOS relaunches the
            // extension itself (jetsam kill under the ~50 MB limit,
            // crash, reboot), the extension reads the config back
            // from providerConfiguration, and the on-demand rule is
            // what brings the tunnel back at all instead of staying
            // disconnected until the user reopens the app. Manual
            // disconnect turns on-demand off again (see disconnect()).
            try await persistConfigAndEnableOnDemand(
                manager, configJSON: configJSON)
            try manager.connection.startVPNTunnel(options: [
                "configJSON": configJSON as NSString,
            ])
        } catch {
            lastError = "启动 VPN 失败：\(error.localizedDescription)"
        }
    }

    func disconnect() {
        guard let manager else { return }
        // Turn on-demand off first, otherwise the always-connect rule
        // would immediately restart the tunnel the user just stopped.
        // Save is async; stop after it lands (falling back to stopping
        // anyway if the save fails).
        Task {
            if manager.isOnDemandEnabled {
                manager.isOnDemandEnabled = false
                try? await manager.saveToPreferences()
                try? await manager.loadFromPreferences()
                observeStatus()
            }
            manager.connection.stopVPNTunnel()
        }
    }

    /// Write the connect-time config into the profile's
    /// providerConfiguration and arm the always-connect on-demand
    /// rule, then save + reload so the extension and the system see
    /// both. Called while the tunnel is down, before startVPNTunnel.
    private func persistConfigAndEnableOnDemand(
        _ manager: NETunnelProviderManager, configJSON: String
    ) async throws {
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol)
            ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.providerBundleIdentifier
        if proto.serverAddress?.isEmpty ?? true {
            proto.serverAddress = "WARP"
        }
        var configuration = proto.providerConfiguration ?? [:]
        configuration["providerBundleIdentifier"] = Self.providerBundleIdentifier
        configuration["configJSON"] = configJSON
        proto.providerConfiguration = configuration
        manager.protocolConfiguration = proto
        manager.onDemandRules = [NEOnDemandRuleConnect()]
        manager.isOnDemandEnabled = true
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        status = manager.connection.status
        observeStatus()
    }

    /// Disconnect (waiting for the tunnel to actually go down) and then
    /// connect again with the stored config.
    func reconnect() async {
        lastError = nil
        if isConnectedOrConnecting {
            infoMessage = "正在重连…"
            disconnect()
            // Wait for the system to finish tearing the tunnel down;
            // starting again mid-disconnect is rejected by iOS.
            for _ in 0..<100 {
                if status == .disconnected || status == .invalid { break }
                try? await Task.sleep(for: .milliseconds(200))
            }
            if isConnectedOrConnecting {
                lastError = "断开超时，请稍后再点连接"
                infoMessage = nil
                return
            }
        }
        infoMessage = nil
        await connect()
    }

    // MARK: - Account operations
    //
    // All of these replace or mutate the stored config, so they refuse to
    // run while the tunnel is up (the extension holds its own copy).

    private func requireDisconnected() -> Bool {
        if isConnectedOrConnecting {
            lastError = "请先断开连接再更换或修改账号"
            return false
        }
        return true
    }

    private func perform(_ busy: String, _ operation: () async throws -> String) async {
        guard !isBusy else { return }
        lastError = nil
        infoMessage = nil
        busyText = busy
        defer { busyText = nil }
        do {
            infoMessage = try await operation()
            hasConfig = WarpRegistration.hasConfig
            await refreshAccountInfo()
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func storeNewConfig(_ configJSON: String, message: String) throws -> String {
        try WarpRegistration.saveConfigJSON(configJSON)
        return message
    }

    func registerFreeAccount() async {
        guard requireDisconnected() else { return }
        await perform("正在注册免费账号…") {
            try storeNewConfig(await UsqueFFI.registerConsumer(), message: "已注册新的免费账号")
        }
    }

    func registerWithLicense(_ license: String) async {
        guard requireDisconnected() else { return }
        let license = license.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !license.isEmpty else {
            lastError = "先填写 WARP+ license"
            return
        }
        await perform("正在用 license 注册…") {
            try storeNewConfig(
                await UsqueFFI.registerConsumerWithLicense(license),
                message: "已用 license 注册 WARP+ 账号")
        }
    }

    func bindLicense(_ license: String) async {
        guard requireDisconnected() else { return }
        let license = license.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !license.isEmpty else {
            lastError = "先填写 WARP+ license"
            return
        }
        await perform("正在绑定 license…") {
            let config = try WarpRegistration.loadConfigJSON()
            return try storeNewConfig(
                await UsqueFFI.bindLicense(configJSON: config, license: license),
                message: "license 已绑定，连接后即为 WARP+")
        }
    }

    func unbindLicense() async {
        guard requireDisconnected() else { return }
        await perform("正在解绑 license…") {
            let config = try WarpRegistration.loadConfigJSON()
            return try storeNewConfig(
                await UsqueFFI.unbindLicense(configJSON: config),
                message: "license 已解绑")
        }
    }

    func zeroTrustLoginURL(team: String) async -> URL? {
        lastError = nil
        do {
            let urlString = try await UsqueFFI.zeroTrustLoginURL(
                team: team.trimmingCharacters(in: .whitespacesAndNewlines))
            guard let url = URL(string: urlString) else {
                lastError = "登录链接生成失败"
                return nil
            }
            return url
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    func registerZeroTrust(team: String, callbackURI: String) async {
        guard requireDisconnected() else { return }
        let team = team.trimmingCharacters(in: .whitespacesAndNewlines)
        let callbackURI = callbackURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !team.isEmpty, !callbackURI.isEmpty else {
            lastError = "填写团队名并粘贴回调链接"
            return
        }
        await perform("正在完成 Zero Trust 登录…") {
            try storeNewConfig(
                await UsqueFFI.registerZeroTrust(team: team, callbackURI: callbackURI),
                message: "Zero Trust 登录完成，可以连接了")
        }
    }

    func importConfig(fileText: String, requestedTeam: String?) async {
        guard requireDisconnected() else { return }
        await perform("正在导入配置…") {
            try storeNewConfig(
                await UsqueFFI.importUpstreamConfig(fileText: fileText, requestedTeam: requestedTeam),
                message: "配置已导入")
        }
    }

    /// Upstream config.json text for sharing. Contains the account
    /// secret; the UI warns before presenting the exporter.
    func exportConfig() async -> String? {
        lastError = nil
        do {
            let config = try WarpRegistration.loadConfigJSON()
            return try await UsqueFFI.exportUpstreamConfig(configJSON: config)
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    func refreshAccountStatus() async {
        await perform("正在查询账号状态…") {
            let config = try WarpRegistration.loadConfigJSON()
            let (accountType, entitlement, updatedConfig) =
                try await UsqueFFI.accountStatus(configJSON: config)
            if let updatedConfig {
                try WarpRegistration.saveConfigJSON(updatedConfig)
            }
            let tier = entitlement == "warp_plus" ? "WARP+" : (entitlement == "free" ? "免费" : "未知")
            return "账号状态：\(accountType)（\(tier)）"
        }
    }

    func deleteAccount() async {
        guard requireDisconnected() else { return }
        WarpRegistration.deleteConfig()
        hasConfig = false
        accountInfo = nil
        infoMessage = "账号配置已删除，下次连接会重新注册免费账号"
        lastError = nil
    }

    // MARK: - Chain proxy

    /// Persist chain-proxy settings from the account tab. Editing is
    /// refused while connected (the UI disables it too): the running
    /// extension holds the envelope it was started with, so a change
    /// only takes effect on the next connect anyway.
    func saveChainSettings(_ settings: ChainSettings) {
        let normalized = settings.normalized
        if normalized.enabled, !normalized.isValid {
            lastError = "链式代理已启用，但主机为空或端口不在 1–65535"
            return
        }
        do {
            try ChainSettingsStore.save(normalized)
            chainSettings = normalized
            lastError = nil
            infoMessage = normalized.enabled
                ? "链式代理已保存，下次连接生效"
                : "链式代理已关闭，下次连接生效"
        } catch {
            lastError = "保存链式代理设置失败：\(error.localizedDescription)"
        }
    }

    /// Merge the chain settings into the config envelope's "chain"
    /// field. Disabled chain: envelope untouched. If the envelope
    /// cannot be parsed/merged (or the enabled settings are
    /// incomplete, e.g. chain.json edited by hand), fall back to the
    /// original envelope and say so loudly instead of silently
    /// connecting without the proxy the user asked for.
    /// Fail-closed: an enabled chain that cannot be merged aborts the
    /// connection instead of silently falling back to bare WARP.
    private func configJSONWithChain(_ configJSON: String) throws -> String {
        let chain = chainSettings.normalized
        guard chain.enabled else { return configJSON }
        guard chain.isValid else {
            throw UsqueError(message: "链式代理设置不完整（主机/端口），已取消连接")
        }
        guard let data = configJSON.data(using: .utf8),
              var envelope = (try? JSONSerialization.jsonObject(with: data))
                  as? [String: Any]
        else {
            throw UsqueError(message: "链式代理合并失败（配置解析错误），已取消连接")
        }
        envelope["chain"] = chain.jsonObject
        guard JSONSerialization.isValidJSONObject(envelope),
              let mergedData = try? JSONSerialization.data(withJSONObject: envelope),
              let merged = String(data: mergedData, encoding: .utf8)
        else {
            throw UsqueError(message: "链式代理合并失败（配置序列化错误），已取消连接")
        }
        return merged
    }

    func refreshAccountInfo() async {
        hasConfig = WarpRegistration.hasConfig
        guard hasConfig, let config = try? WarpRegistration.loadConfigJSON() else {
            accountInfo = nil
            return
        }
        accountInfo = try? await UsqueFFI.inspectConfig(configJSON: config)
    }

    // MARK: - Snapshot polling

    private func trackConnectedSince() {
        let defaults = UserDefaults.standard
        switch status {
        case .connected, .reasserting:
            if connectedSince == nil {
                if let stored = defaults.object(forKey: "connectedSince") as? Date,
                   stored <= Date() {
                    connectedSince = stored
                } else {
                    connectedSince = Date()
                    defaults.set(connectedSince, forKey: "connectedSince")
                }
            }
        case .disconnected, .invalid:
            connectedSince = nil
            defaults.removeObject(forKey: "connectedSince")
        default:
            break
        }
    }

    private func updatePolling() {
        trackConnectedSince()
        if status == .connected || status == .reasserting {
            guard pollingTask == nil else { return }
            pollingTask = Task { [weak self] in
                while !Task.isCancelled {
                    self?.tick = Date()
                    await self?.pollSnapshot()
                    try? await Task.sleep(for: .seconds(1))
                }
            }
        } else if status == .disconnected || status == .invalid {
            pollingTask?.cancel()
            pollingTask = nil
            previousSnapshot = nil
            consecutivePollFailures = 0
            snapshot = nil
            snapshotUnavailable = false
            snapshotError = nil
            txRate = 0
            rxRate = 0
        }
        // .connecting/.disconnecting: leave any running poller alone;
        // the next status change starts or stops it definitively.
    }

    /// Re-sync status and polling when the app returns to the
    /// foreground, in case a status notification was missed while
    /// suspended (which would otherwise leave stats frozen).
    func refreshStatusAndPolling() {
        status = manager?.connection.status ?? status
        updatePolling()
        // Returning to the foreground is exactly when a stale
        // manager/session (app suspended, extension restarted,
        // profile changed in Settings) shows up as dead snapshot
        // polls, so re-fetch the manager while a tunnel is up (or
        // if we never found one). Cheap, and the poll loop picks up
        // the fresh session on its next tick.
        if isConnectedOrConnecting || manager == nil {
            Task { await refreshManagerFromPreferences() }
        }
    }

    private func pollSnapshot() async {
        tick = Date()
        // Channel order: loopback TCP first (POSIX server in the
        // extension + NWConnection here; bypasses ATS/URLSession and
        // does not depend on app-message routing, which returns nil
        // on this device under enterprise re-signing), then the
        // official app-message channel (WireGuard-style), then an
        // App Group file if the profile happens to carry the group.
        var failures: [String] = []
        if let data = await Self.fetchLoopbackSnapshot(reporting: &failures),
           await applySnapshotData(data) {
            return
        }
        if let data = await fetchAppMessageSnapshot(reporting: &failures),
           await applySnapshotData(data) {
            return
        }
        if let data = Self.readAppGroupSnapshot(),
           await applySnapshotData(data) {
            return
        }
        await notePollFailure(failures.joined(separator: "；"))
    }

    /// Last extension memory reading from the 1 s snapshot poll, kept
    /// even after the extension dies so a jetsam kill still leaves a
    /// waterline to report.
    @Published private(set) var lastExtensionMemoryMB: Int?
    /// Last physical-footprint reading (the jetsam-relevant figure).
    @Published private(set) var lastExtensionPhysMB: Int?
    @Published private(set) var diagnosticsText: String?
    /// Set when snapshot polls observe the extension session/pid
    /// change under a live VPN: proof of an extension restart, with
    /// wall time. Persisted so it survives app relaunch.
    private var extensionRestartNote: String? =
        UserDefaults.standard.string(forKey: "diagExtensionRestartNote")
    private var lastPersistedPollAt = Date.distantPast

    /// Fetch the extension diagnostic bundle (event ring, memory,
    /// snapshot with reconnect count / last error) over the same
    /// channels as the snapshot poll. Result lands in
    /// `diagnosticsText` for display/copy in the UI.
    func fetchDiagnostics() async {
        var failures: [String] = []
        var data = await Self.fetchLoopbackSnapshot(
            message: "diagnostics", reporting: &failures)
        if data == nil {
            data = await fetchAppMessageSnapshot(
                message: "diagnostics", reporting: &failures)
        }
        var lines: [String] = []
        lines.append("VPN 状态: \(statusText)")
        if let lastExtensionMemoryMB {
            lines.append("扩展内存(最后读数): \(lastExtensionMemoryMB) MB / ~50 MB")
        }
        if let lastExtensionPhysMB {
            lines.append("扩展物理足迹 phys(最后读数, jetsam 看这个): \(lastExtensionPhysMB) MB / ~50 MB")
        }
        if let extensionRestartNote {
            lines.append("主 App 观测到的扩展重启: \(extensionRestartNote)")
        }
        if let pollAt = UserDefaults.standard.object(
                forKey: "diagLastPollAt") as? Date,
           let pollJSON = UserDefaults.standard.string(
                forKey: "diagLastPollJSON") {
            lines.append("主 App 最后一次成功轮询: \(pollAt) \(pollJSON)")
        }
        if let snapshot {
            lines.append("引擎阶段: \(snapshot.phase) 运行时长: \(snapshot.uptimeSeconds)s")
            lines.append("重连次数: \(snapshot.reconnectCount ?? 0) 丢包: \(snapshot.droppedPackets) 网络变化: \(snapshot.networkChanges)")
            if let lastError = snapshot.lastError {
                lines.append("最近错误: \(lastError)")
            }
        }
        if let data, let text = String(data: data, encoding: .utf8) {
            lines.append(text)
        } else {
            lines.append("扩展诊断获取失败: \(failures.joined(separator: "；"))")
            lines.append("(扩展进程可能已死: 若刚发生图标消失, 上面的内存读数是死前水位)")
        }
        diagnosticsText = lines.joined(separator: "\n")
    }

    /// Decode + publish one snapshot payload. Returns false (and
    /// records why in snapshotError via the caller-visible failure
    /// list is not possible here, so it sets snapshotError directly
    /// only when every channel fails) -- actually: return false so
    /// the next channel gets a chance.
    private func applySnapshotData(_ data: Data) async -> Bool {
        guard !data.isEmpty else { return false }
        if let errorReply = try? JSONDecoder().decode(SnapshotErrorReply.self, from: data),
           let message = errorReply.error {
            snapshotError = "扩展返回错误：\(message)"
            return false
        }
        let decoded: EngineSnapshot
        do {
            decoded = try JSONDecoder().decode(EngineSnapshot.self, from: data)
        } catch {
            snapshotError = "snapshot JSON 解码失败（\(data.count) 字节）"
            return false
        }
        consecutivePollFailures = 0
        snapshotUnavailable = false
        snapshotError = nil
        let now = Date()
        if let previous = previousSnapshot {
            let elapsed = now.timeIntervalSince(previous.at)
            if elapsed > 0.2 {
                txRate = Double(decoded.txBytes &- previous.snapshot.txBytes) / elapsed
                rxRate = Double(decoded.rxBytes &- previous.snapshot.rxBytes) / elapsed
            }
        }
        // Extension restart detection: session id (or pid) changed
        // while we believed the tunnel was up. Record + persist it;
        // combined with the extension's own previous-session record
        // this distinguishes process death from tunnel restart.
        if let previous = previousSnapshot?.snapshot,
           let oldSession = previous.extSessionId,
           let newSession = decoded.extSessionId,
           oldSession != newSession {
            let note = "\(now) session \(oldSession.prefix(8))"
                + "(pid \(previous.extPid ?? -1), 进程运行"
                + "\(previous.extProcessUptimeSeconds ?? -1)s, phys"
                + "\(previous.extPhysMB ?? -1)MB) -> \(newSession.prefix(8))"
                + "(pid \(decoded.extPid ?? -1))"
            extensionRestartNote = note
            UserDefaults.standard.set(
                note, forKey: "diagExtensionRestartNote")
        }
        previousSnapshot = (decoded, now)
        snapshot = decoded
        if let memory = decoded.extMemoryMB {
            lastExtensionMemoryMB = memory
        }
        if let phys = decoded.extPhysMB {
            lastExtensionPhysMB = phys
        }
        // Persist the last successful poll (throttled): if the
        // extension dies while the app is backgrounded/suspended,
        // this is the final waterline the app saw.
        if now.timeIntervalSince(lastPersistedPollAt) >= 5,
           let text = String(data: data, encoding: .utf8) {
            lastPersistedPollAt = now
            UserDefaults.standard.set(now, forKey: "diagLastPollAt")
            UserDefaults.standard.set(text, forKey: "diagLastPollJSON")
        }
        return true
    }

    private func fetchAppMessageSnapshot(message: String = "snapshot", reporting failures: inout [String]) async -> Data? {
        guard let manager else {
            failures.append("VPN 配置未加载")
            return nil
        }
        guard let session = manager.connection as? NETunnelProviderSession else {
            failures.append("连接不是 NETunnelProviderSession")
            return nil
        }
        let result: SnapshotPollResult = await withCheckedContinuation { continuation in
            let gate = ResumeOnceGate(continuation)
            do {
                try session.sendProviderMessage(Data(message.utf8)) { response in
                    if let response {
                        gate.resume(returning: .data(response))
                    } else {
                        gate.resume(returning: .emptyReply)
                    }
                }
            } catch {
                gate.resume(returning: .sendFailed(error.localizedDescription))
                return
            }
            Task {
                try? await Task.sleep(for: .seconds(2))
                gate.resume(returning: .timeout)
            }
        }
        switch result {
        case .data(let data):
            return data
        case .emptyReply:
            failures.append("app message 回复 nil")
        case .timeout:
            failures.append("app message 超时")
        case .sendFailed(let message):
            failures.append("app message 发送失败：\(message)")
        }
        return nil
    }

    /// App Group snapshot file written by the extension every 2s.
    /// Only works if the signing profile actually carries the group
    /// (the current enterprise profile does not); kept as a free
    /// extra channel for properly-signed builds, like sing-box /
    /// Potatso rely on.
    private static func readAppGroupSnapshot() -> Data? {
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.com.dylan.usqueios")
        else { return nil }
        let url = container.appendingPathComponent("snapshot.json")
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let modified = attrs[.modificationDate] as? Date,
              Date().timeIntervalSince(modified) < 6,
              let data = try? Data(contentsOf: url), !data.isEmpty
        else { return nil }
        return data
    }

    /// Loopback snapshot channel: raw TCP to the extension's POSIX
    /// socket server on 127.0.0.1:47821 via NWConnection pinned to
    /// the loopback interface. Deliberately not URLSession: plain
    /// HTTP to 127.0.0.1 can be blocked by ATS / local-networking
    /// policy (no NSAllowsLocalNetworking in the generated
    /// Info.plist) and URLSession may route through proxy/VPN
    /// settings; NWConnection with requiredInterfaceType=.loopback
    /// cannot enter the tunnel. The server replies with bare JSON
    /// and closes; we read to EOF.
    private static func fetchLoopbackSnapshot(message: String = "snapshot", reporting failures: inout [String]) async -> Data? {
        let result: (Data?, String?) = await withCheckedContinuation { continuation in
            let gate = ResumeOnceGate(continuation)
            let parameters = NWParameters.tcp
            parameters.requiredInterfaceType = .loopback
            parameters.allowLocalEndpointReuse = true
            let connection = NWConnection(
                host: "127.0.0.1", port: 47821, using: parameters)
            let queue = DispatchQueue(label: "com.dylan.usqueios.snapshot-client")
            let bufferBox = SnapshotBufferBox()
            let finish: @Sendable (Data?, String?) -> Void = { data, error in
                connection.cancel()
                gate.resume(returning: (data, error))
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: Data((message + "\n").utf8),
                                    completion: .contentProcessed { _ in })
                    func receive() {
                        connection.receive(minimumIncompleteLength: 1,
                                           maximumLength: 65536) { data, _, isComplete, error in
                            if let data { bufferBox.append(data) }
                            if let error {
                                finish(bufferBox.data,
                                       "loopback 读取失败：\(error.localizedDescription)")
                            } else if isComplete {
                                finish(bufferBox.data,
                                       bufferBox.data == nil ? "loopback 空回复" : nil)
                            } else {
                                receive()
                            }
                        }
                    }
                    receive()
                case .failed(let error):
                    finish(nil, "loopback 连接失败：\(error.localizedDescription)")
                case .waiting(let error):
                    finish(nil, "loopback 等待：\(error.localizedDescription)")
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 1.5) {
                finish(bufferBox.data,
                       bufferBox.data == nil ? "loopback 超时" : nil)
            }
        }
        if let error = result.1 { failures.append(error) }
        return result.0
    }

    private func notePollFailure(_ reason: String) async {
        snapshotError = reason
        consecutivePollFailures += 1
        // ~5s of silence while connected: tell the UI instead of
        // leaving frozen zeros on screen.
        if consecutivePollFailures >= 5, status == .connected {
            snapshotUnavailable = true
        }
        // Self-heal a stale manager/session: after 2 consecutive
        // failures re-fetch the manager from preferences, then at
        // most once per 5 further failures so a genuinely dead
        // extension does not turn polling into a reload loop. The
        // poll loop keeps running and uses the fresh session on its
        // next tick.
        let failures = consecutivePollFailures
        if failures == 2 || (failures > 2 && (failures - 2) % 5 == 0) {
            await refreshManagerFromPreferences()
        }
    }

    /// Replace `manager` with a fresh object from preferences,
    /// re-hang the status observer on its (possibly new) connection,
    /// and sync status/polling. Used when snapshot polls fail and on
    /// foreground return; never saves the profile, so it is safe
    /// while the tunnel is up.
    private func refreshManagerFromPreferences() async {
        guard !isRefreshingManager else { return }
        isRefreshingManager = true
        defer { isRefreshingManager = false }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            guard let fresh = Self.pickManager(from: managers) else {
                snapshotError = "刷新 VPN 配置失败：未找到 Usque 配置"
                return
            }
            manager = fresh
            status = fresh.connection.status
            if Self.providerConfigurationNeedsRepair(fresh),
               status != .disconnected, status != .invalid {
                // Cannot save while the tunnel is up; connect()
                // repairs before the next start.
                needsProviderConfigurationRepair = true
            }
            observeStatus()
            updatePolling()
        } catch {
            snapshotError = "刷新 VPN 配置失败：\(error.localizedDescription)"
        }
    }

    // MARK: - VPN profile

    /// Create + save the VPN profile on first use. Saving triggers the
    /// system "allow VPN configuration" prompt.
    private func ensureManager() async throws -> NETunnelProviderManager {
        if let manager { return manager }

        // load() may not have finished (or may have failed) when the
        // user taps connect; check preferences before creating a
        // profile so we never end up with a duplicate Usque config.
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        if let existing = Self.pickManager(from: managers) {
            self.manager = existing
            status = existing.connection.status
            observeStatus()
            return existing
        }

        let manager = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.providerBundleIdentifier
        // serverAddress is required by the API but not used by our provider;
        // the real WARP endpoint lives in the Rust engine config.
        proto.serverAddress = "WARP"
        // Must be non-empty: profiles without providerConfiguration
        // can fail to route app messages (sendProviderMessage) to the
        // extension, which is exactly the dead snapshot polling seen
        // on device. The content is not read by the extension.
        proto.providerConfiguration = [
            "providerBundleIdentifier": Self.providerBundleIdentifier,
        ]
        manager.protocolConfiguration = proto
        manager.localizedDescription = "Usque"
        manager.isEnabled = true

        try await manager.saveToPreferences()
        // Reload so `connection` is valid after the first save.
        try await manager.loadFromPreferences()
        self.manager = manager
        observeStatus()
        return manager
    }

    /// True when the saved profile lacks a usable
    /// providerConfiguration (older builds never set one) or its
    /// protocol is not a tunnel-provider protocol at all.
    private static func providerConfigurationNeedsRepair(
        _ manager: NETunnelProviderManager
    ) -> Bool {
        guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol
        else { return true }
        return proto.providerConfiguration?.isEmpty ?? true
    }

    /// Fill in providerConfiguration (and providerBundleIdentifier /
    /// serverAddress if missing) on the manager's protocol. Mutates
    /// in memory only; the caller saves + reloads.
    private static func applyProviderConfiguration(
        to manager: NETunnelProviderManager
    ) {
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol)
            ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = providerBundleIdentifier
        if proto.serverAddress?.isEmpty ?? true {
            proto.serverAddress = "WARP"
        }
        var configuration = proto.providerConfiguration ?? [:]
        configuration["providerBundleIdentifier"] = providerBundleIdentifier
        proto.providerConfiguration = configuration
        // Reassign so NetworkExtension registers the change for the
        // next saveToPreferences even though proto is the same object.
        manager.protocolConfiguration = proto
    }

    /// Apply + save + reload a providerConfiguration repair. Only
    /// call while the tunnel is down: saving a profile mid-tunnel
    /// can disconnect it. Reloading also refreshes `connection`, so
    /// the status observer is re-hung and status re-synced.
    private func repairProviderConfiguration(
        _ manager: NETunnelProviderManager
    ) async throws {
        Self.applyProviderConfiguration(to: manager)
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        needsProviderConfigurationRepair = false
        status = manager.connection.status
        observeStatus()
        updatePolling()
    }

    /// Last step before startVPNTunnel: make sure the manager is the
    /// preferences-backed object (not a stale copy whose session no
    /// longer reaches the extension) and that its profile carries a
    /// providerConfiguration, saving + reloading if a repair is due.
    private func prepareManagerForConnection(
        _ manager: NETunnelProviderManager
    ) async throws -> NETunnelProviderManager {
        if isConnectedOrConnecting {
            // Should not happen (toggle/reconnect disconnect first),
            // but never save/reload a profile under a live tunnel.
            if Self.providerConfigurationNeedsRepair(manager) {
                needsProviderConfigurationRepair = true
            }
            return manager
        }
        do {
            try await manager.loadFromPreferences()
        } catch {
            // The saved profile is gone or invalid (e.g. deleted in
            // Settings while the app was running): this manager is
            // stale and its session reaches nothing. Drop it and
            // create a fresh profile instead of failing every
            // connect until the app is relaunched.
            self.manager = nil
            needsProviderConfigurationRepair = false
            let fresh = try await ensureManager()
            status = fresh.connection.status
            return fresh
        }
        status = manager.connection.status
        observeStatus()
        if Self.providerConfigurationNeedsRepair(manager)
            || needsProviderConfigurationRepair
            || !manager.isEnabled {
            try await repairProviderConfiguration(manager)
        }
        return manager
    }

    private func observeStatus() {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        guard let connection = manager?.connection else { return }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: connection,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.status = self.manager?.connection.status ?? .invalid
                self.updatePolling()
            }
        }
    }
}


/// Outcome of one snapshot poll, kept distinct so the UI can say
/// *why* stats are unavailable (thrown send vs silent extension
/// vs empty reply) instead of a generic "not responding".
private enum SnapshotPollResult: Sendable {
    case data(Data)
    case emptyReply
    case timeout
    case sendFailed(String)
}

/// `{"error": "..."}` reply from the extension (see
/// PacketTunnelProvider.handleAppMessage).
private struct SnapshotErrorReply: Decodable {
    var error: String?
}

/// Thread-safe one-shot gate for resuming a checked continuation from
/// racing callbacks (provider reply vs timeout).
private final class ResumeOnceGate<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Value, Never>?

    init(_ continuation: CheckedContinuation<Value, Never>) {
        self.continuation = continuation
    }

    func resume(returning value: Value) {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(returning: value)
    }
}


/// Thread-safe byte accumulator for the loopback snapshot client
/// (NWConnection callbacks + timeout race on different queues).
private final class SnapshotBufferBox: @unchecked Sendable {
    private let lock = NSLock()
    private var storage = Data()
    func append(_ data: Data) {
        lock.lock(); storage.append(data); lock.unlock()
    }
    var data: Data? {
        lock.lock(); defer { lock.unlock() }
        return storage.isEmpty ? nil : storage
    }
}
