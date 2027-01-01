import Darwin
import Foundation
import Network
import NetworkExtension
import os.log

/// Packet tunnel provider for Usque.
///
/// Referenced from PacketTunnel-Info.plist as
/// `PacketTunnel.PacketTunnelProvider`
/// (module name = SwiftPM target name).
///
/// Startup order: start the Rust engine first (its sockets are not routed
/// into this tunnel), learn the WARP-assigned addresses from the status
/// callback, then apply network settings and begin the packet read loop.
// @unchecked Sendable: callbacks arrive on Rust/system queues; shared
// mutable state is guarded by `lock` (packetFlow and the engine bridge
// are thread-safe).
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let log = OSLog(subsystem: "com.dylan.usqueios.PacketTunnel", category: "tunnel")
    private let engine = RustEngineBridge()
    private var isReading = false
    private var networkParameters: RustEngineBridge.NetworkParameters?
    /// Downlink packets that arrive before settings are applied.
    private var earlyPackets: [Data] = []
    private var settingsApplied = false
    private let lock = NSLock()
    private let pathMonitor = NWPathMonitor()
    /// Loopback snapshot server (fallback IPC). App messages
    /// (`handleAppMessage`) have been observed returning nil on the
    /// user's device even though the handler always replies, so the
    /// extension also serves the snapshot JSON over 127.0.0.1 and the
    /// main app falls back to it. Loopback traffic is not captured by
    /// the tunnel, and the listener only ever returns counters.
    private var snapshotServerThread: Thread?
    private var snapshotListenFD: Int32 = -1
    private var snapshotFileTimer: DispatchSourceTimer?
    static let snapshotPort: UInt16 = 47821
    private var pathSignature: String?
    private var pathMonitorStarted = false
    /// Diagnostic event ring (last 200 events), persisted to this
    /// extension's own sandbox container on every event plus a 5 s
    /// heartbeat. No App Group is needed: the container survives the
    /// process, so after a jetsam kill / crash / abort the next
    /// extension instance reads the previous session back (start and
    /// last-heartbeat wall times, pid, memory waterline, last events,
    /// whether stopTunnel ever ran cleanly) and includes it in the
    /// diagnostics export. The previous in-memory-only ring lost
    /// exactly the evidence needed when the process died.
    private var diagEvents: [String] = []
    private let diagStartedAt = Date()
    private let sessionID = UUID().uuidString
    /// Process identity, captured once per process: comparing pid /
    /// process start across sessions distinguishes "process died and
    /// was relaunched" from "same process, tunnel restarted".
    private static let processStartedAt = Date()
    private static let processID = ProcessInfo.processInfo.processIdentifier
    private var previousSession: [String: Any]?
    private var previousPanicLog: String?
    private var cleanStopReason: String?
    private var peakPhysMB = 0
    private var heartbeatTimer: DispatchSourceTimer?
    private var snapshotBindFailures = 0
    /// Memory-pressure self-rescue state (see heartbeat).
    private var pressureReliefDone = false
    private var highPhysHeartbeats = 0

    private func diag(_ event: String) {
        // diag is reachable from Rust tokio threads (onDiag/onStatus)
        // and the snapshot thread, neither of which has an
        // autorelease pool; the JSON object graph built by
        // persistDiagSession would leak per event. Pool here covers
        // every caller (nesting inside an existing pool is fine).
        autoreleasepool { diagPooled(event) }
    }

    private func diagPooled(_ event: String) {
        let t = Int(Date().timeIntervalSince(diagStartedAt))
        let phys = Self.physFootprintMB()
        lock.lock()
        peakPhysMB = max(peakPhysMB, phys, Self.physPeakFootprintMB())
        diagEvents.append(
            "[+\(t)s mem=\(Self.memoryFootprintMB())MB phys=\(phys)MB] \(event)")
        if diagEvents.count > 200 { diagEvents.removeFirst(diagEvents.count - 200) }
        let events = diagEvents
        lock.unlock()
        persistDiagSession(events: events)
        os_log("%{public}@", log: log, type: .info, event)
    }

    // MARK: - Diagnostic session persistence (extension container)

    private static func diagDirectory() -> URL? {
        guard let base = FileManager.default.urls(
            for: .applicationSupportDirectory, in: .userDomainMask).first
        else { return nil }
        let dir = base.appendingPathComponent("usque-diag", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Rotate the previous session record aside, pick up any Rust
    /// panic log left by the previous process, and start a fresh
    /// session record. Called at the top of startTunnel.
    private func beginDiagSession() {
        guard let dir = Self.diagDirectory() else { return }
        let currentURL = dir.appendingPathComponent("session-current.json")
        let previousURL = dir.appendingPathComponent("session-previous.json")
        if let data = try? Data(contentsOf: currentURL),
           let object = (try? JSONSerialization.jsonObject(with: data))
               as? [String: Any] {
            previousSession = object
            try? data.write(to: previousURL, options: .atomic)
        }
        let panicURL = dir.appendingPathComponent("panic.log")
        if let text = try? String(contentsOf: panicURL, encoding: .utf8),
           !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            previousPanicLog = String(text.suffix(4000))
        }
        // Fresh panic log for this session; the Rust panic hook
        // appends to it (panic=abort: the hook is the last code that
        // runs before the process dies).
        try? Data().write(to: panicURL, options: .atomic)
        engine.setDiagPath(panicURL.path)
        persistDiagSession(events: [])
        startHeartbeat()
    }

    private func persistDiagSession(events: [String]) {
        guard let dir = Self.diagDirectory() else { return }
        lock.lock()
        let peak = peakPhysMB
        let cleanStop = cleanStopReason
        lock.unlock()
        var object: [String: Any] = [
            "session_id": sessionID,
            "pid": Int(Self.processID),
            "process_started_at": Self.processStartedAt.timeIntervalSince1970,
            "session_started_at": diagStartedAt.timeIntervalSince1970,
            "last_heartbeat_at": Date().timeIntervalSince1970,
            "clean_stop": cleanStop != nil,
            "events": events,
            "last_resident_mb": Self.memoryFootprintMB(),
            "last_phys_mb": Self.physFootprintMB(),
            "peak_phys_mb": peak,
        ]
        if let cleanStop { object["stop_reason"] = cleanStop }
        if let snapshot = engine.snapshotJSON(),
           let data = snapshot.data(using: .utf8),
           let parsed = (try? JSONSerialization.jsonObject(with: data))
               as? [String: Any] {
            object["last_snapshot"] = parsed
        }
        guard let data = try? JSONSerialization.data(
            withJSONObject: object, options: [.sortedKeys])
        else { return }
        try? data.write(
            to: dir.appendingPathComponent("session-current.json"),
            options: .atomic)
    }

    /// 5 s heartbeat: refreshes last_heartbeat_at + memory waterline
    /// in the persisted session record, so a sudden death still
    /// bounds the previous session's lifetime and final footprint.
    private func startHeartbeat() {
        guard heartbeatTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(
            queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 5, repeating: 5)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            let phys = Self.physFootprintMB()
            self.lock.lock()
            self.peakPhysMB = max(
                self.peakPhysMB, phys, Self.physPeakFootprintMB())
            let events = self.diagEvents
            self.lock.unlock()
            self.persistDiagSession(events: events)
            self.memoryPressureCheck(physMB: phys)
        }
        timer.resume()
        heartbeatTimer = timer
    }

    private func stopHeartbeat() {
        heartbeatTimer?.cancel()
        heartbeatTimer = nil
    }

    /// Jetsam self-rescue. The packet-tunnel phys_footprint budget is
    /// ~50 MB; on 2026-12-31 the extension was killed at 49 MB after
    /// 418 s (downlink packets leaked via missing autorelease pools
    /// on Rust threads -- fixed in the bridge/provider). This is the
    /// safety net if anything still grows:
    ///   >= 36 MB: ask malloc to return free pages to the OS, once
    ///             per crossing, and record it.
    ///   >= 42 MB for two consecutive heartbeats (10 s): controlled
    ///             tunnel restart via cancelTunnelWithError --
    ///             on-demand relaunches a fresh process. Same brief
    ///             icon gap as a jetsam kill, but earlier, recorded
    ///             as a clean stop with reason, and before traffic
    ///             blackholes at the limit.
    private func memoryPressureCheck(physMB: Int) {
        guard physMB > 0 else { return }
        if physMB < 34 {
            pressureReliefDone = false
            highPhysHeartbeats = 0
            return
        }
        if physMB >= 36 && !pressureReliefDone {
            pressureReliefDone = true
            let relieved = Self.mallocPressureRelief()
            diag("memory pressure: phys=\(physMB)MB, malloc relief=\(relieved) bytes")
        }
        if physMB >= 42 {
            highPhysHeartbeats += 1
            if highPhysHeartbeats >= 2 {
                diag("memory pressure: phys=\(physMB)MB sustained, "
                    + "controlled restart before jetsam")
                lock.lock()
                cleanStopReason = "memory-pressure-restart phys=\(physMB)MB"
                let events = diagEvents
                lock.unlock()
                persistDiagSession(events: events)
                cancelTunnelWithError(NSError(
                    domain: "com.dylan.usqueios.PacketTunnel", code: 5,
                    userInfo: [NSLocalizedDescriptionKey:
                        "memory pressure restart (phys \(physMB) MB)"]))
            }
        } else {
            highPhysHeartbeats = 0
        }
    }

    /// malloc_zone_pressure_relief(nil, 0): return free malloc pages
    /// to the OS. Resolved via dlsym so a missing symbol degrades to
    /// a no-op instead of a link failure.
    private static func mallocPressureRelief() -> Int {
        typealias ReliefFn = @convention(c) (UnsafeMutableRawPointer?, Int) -> Int
        guard let handle = dlopen(nil, RTLD_NOW),
              let sym = dlsym(handle, "malloc_zone_pressure_relief")
        else { return 0 }
        let fn = unsafeBitCast(sym, to: ReliefFn.self)
        return fn(nil, 0)
    }

    /// Resident memory of this extension process in MB (jetsam budget
    /// for packet-tunnel providers is ~50 MB).
    static func memoryFootprintMB() -> Int {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(
            MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { return -1 }
        return Int(info.resident_size / (1024 * 1024))
    }

    /// Physical footprint (MB) -- the figure jetsam actually limits
    /// (~50 MB for packet-tunnel providers). Resident size alone
    /// under-reads it (compressed pages, IOKit/graphics mappings and
    /// thread stacks count toward phys_footprint), so a "20 MB"
    /// resident reading never ruled out a jetsam kill.
    static func physFootprintMB() -> Int {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size
                / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { return -1 }
        return Int(info.phys_footprint / (1024 * 1024))
    }

    /// Kernel-tracked peak physical footprint (MB) for this process:
    /// catches transient spikes between heartbeat samples.
    static func physPeakFootprintMB() -> Int {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size
                / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        guard result == KERN_SUCCESS, info.ledger_phys_footprint_peak > 0
        else { return -1 }
        return Int(info.ledger_phys_footprint_peak / (1024 * 1024))
    }

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        beginDiagSession()
        diag("startTunnel options=\(options == nil ? "none(system restart)" : "app")"
            + " pid=\(Self.processID) session=\(sessionID.prefix(8))"
            + " prev=\(previousSession == nil ? "none" : "recorded")"
            + " prevPanic=\(previousPanicLog == nil ? "no" : "YES")")
        startSnapshotServer()

        engine.onPacketFromEngine = { [weak self] packet in
            guard let self else { return }
            self.lock.lock()
            if !self.settingsApplied {
                if self.earlyPackets.count < 256 {
                    self.earlyPackets.append(packet)
                }
                self.lock.unlock()
                return
            }
            self.lock.unlock()
            self.writeToDevice(packet)
        }
        engine.onDiag = { [weak self] message in
            self?.diag("engine: \(message)")
        }
        engine.onStatus = { [weak self] phase, parameters in
            guard let self else { return }
            self.diag("engine phase=\(phase)")
            // Surface in-place recovery to the system: while the
            // transport re-dials, the VPN is reasserting (icon stays,
            // traffic pauses) instead of looking connected-but-dead.
            if phase == "reconnecting" {
                self.reasserting = true
            } else if phase == "connected" {
                self.reasserting = false
            }
            if let parameters {
                self.lock.lock()
                self.networkParameters = parameters
                self.lock.unlock()
            }
            if phase == "error" || phase == "disconnected" {
                // Engine died under a live tunnel: ask the system to tear
                // the VPN down instead of blackholing traffic.
                self.lock.lock()
                let wasApplied = self.settingsApplied
                self.lock.unlock()
                if wasApplied {
                    self.diag("cancelling tunnel: engine \(phase)")
                    self.cancelTunnelWithError(NSError(
                        domain: "com.dylan.usqueios.PacketTunnel", code: 3,
                        userInfo: [NSLocalizedDescriptionKey: "engine \(phase)"]))
                }
            }
        }

        do {
            let configJSON = try loadConfigJSON(options: options)
            // Blocks until the MASQUE session is connected (or fails).
            try engine.start(configJSON: configJSON)
        } catch {
            os_log("engine start failed: %{public}@",
                   log: log, type: .error, error.localizedDescription)
            completionHandler(error)
            return
        }

        lock.lock()
        let parameters = networkParameters
        lock.unlock()
        let settings = makeNetworkSettings(parameters: parameters)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { completionHandler(error); return }
            if let error {
                os_log("setTunnelNetworkSettings failed: %{public}@",
                       log: self.log, type: .error, error.localizedDescription)
                self.engine.stop()
                completionHandler(error)
                return
            }
            self.lock.lock()
            self.settingsApplied = true
            let early = self.earlyPackets
            self.earlyPackets = []
            self.lock.unlock()
            for packet in early { self.writeToDevice(packet) }
            self.diag("network settings applied, packet loop starting")
            self.startPacketReadLoop()
            self.startPathMonitor()
            completionHandler(nil)
        }
    }

    /// The device slept: timers (QUIC keepalive) were suspended and
    /// the UDP NAT mapping may be gone, so the MASQUE session is
    /// likely dead even though nothing reported an error. Ask the
    /// engine to recover proactively instead of waiting for the
    /// 90-second idle timeout / first failed packet after wake --
    /// that window looked like "connected but no network", and the
    /// eventual error used to tear the tunnel down.
    override func wake() {
        diag("wake: requesting engine recovery")
        _ = engine.notifyNetworkChanged()
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        diag("stopTunnel reason=\(reason.rawValue)")
        lock.lock()
        cleanStopReason = "\(reason.rawValue)"
        let eventsAtStop = diagEvents
        lock.unlock()
        persistDiagSession(events: eventsAtStop)
        stopHeartbeat()
        stopSnapshotServer()
        isReading = false
        pathMonitor.cancel()
        pathMonitorStarted = false
        pathSignature = nil
        lock.lock()
        settingsApplied = false
        earlyPackets = []
        lock.unlock()
        engine.stop()
        completionHandler()
    }


    // MARK: - Loopback snapshot server (primary IPC)
    //
    // Why not NWListener + URLSession (the previous attempt, which
    // never answered on device): NWListener failure is silent
    // without a state handler, and plain-HTTP URLSession to
    // 127.0.0.1 can be blocked by ATS/local-networking policy.
    // A plain POSIX listening socket bound explicitly to
    // 127.0.0.1 is deterministic, retries binding if a previous
    // extension instance still holds the port, and the main app
    // talks to it with NWConnection pinned to loopback. Reply is
    // bare snapshot JSON, then close. Only counters are exposed,
    // and only on loopback.

    private func startSnapshotServer() {
        guard snapshotServerThread == nil else { return }
        let thread = Thread { [weak self] in
            self?.snapshotServerLoop()
        }
        thread.name = "com.dylan.usqueios.snapshot-server"
        thread.qualityOfService = .utility
        snapshotServerThread = thread
        thread.start()
        startSnapshotFileWriter()
    }

    private func stopSnapshotServer() {
        snapshotFileTimer?.cancel()
        snapshotFileTimer = nil
        lock.lock()
        let fd = snapshotListenFD
        snapshotListenFD = -1
        lock.unlock()
        if fd >= 0 {
            // shutdown() wakes a blocked accept(); close() alone does
            // not reliably do so on Darwin, which leaked the thread
            // (and the port) across restarts in the same process.
            shutdown(fd, SHUT_RDWR)
            close(fd)
        }
        lock.lock()
        snapshotServerThread = nil
        lock.unlock()
    }

    private func snapshotServerLoop() {
        while true {
            lock.lock()
            let stopped = snapshotServerThread == nil
            lock.unlock()
            if stopped { return }
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            if fd < 0 {
                Thread.sleep(forTimeInterval: 2)
                continue
            }
            var reuse: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse,
                       socklen_t(MemoryLayout<Int32>.size))
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = Self.snapshotPort.bigEndian
            addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
            let bound = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bound == 0, listen(fd, 4) == 0 else {
                os_log("snapshot server bind/listen failed errno=%d, retrying",
                       log: log, type: .error, errno)
                snapshotBindFailures += 1
                if snapshotBindFailures == 1 {
                    diag("snapshot server bind/listen failed errno=\(errno)")
                }
                close(fd)
                Thread.sleep(forTimeInterval: 2)
                continue
            }
            snapshotBindFailures = 0
            lock.lock()
            snapshotListenFD = fd
            lock.unlock()
            os_log("snapshot server listening on 127.0.0.1:%d",
                   log: log, type: .info, Self.snapshotPort)
            while true {
                let client = accept(fd, nil, nil)
                if client < 0 {
                    // Closed by stop, or error: rebind. Back off so a
                    // persistent accept failure (e.g. fd exhaustion)
                    // cannot spin a CPU in a bind/accept loop -- a
                    // CPU-spinning extension is a system-kill risk.
                    Thread.sleep(forTimeInterval: 0.25)
                    break
                }
                autoreleasepool {
                var timeout = timeval(tv_sec: 2, tv_usec: 0)
                setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                           socklen_t(MemoryLayout<timeval>.size))
                var request = [UInt8](repeating: 0, count: 1024)
                let received = recv(client, &request, request.count, 0)
                let requestText = received > 0
                    ? String(bytes: request[..<received], encoding: .utf8) ?? ""
                    : ""
                let body = requestText.contains("diagnostics")
                    ? diagnosticsJSON()
                    : snapshotJSONWithMemory()
                let bytes = Array(body.utf8)
                bytes.withUnsafeBufferPointer { buffer in
                    var sent = 0
                    while sent < buffer.count {
                        let n = send(client, buffer.baseAddress! + sent,
                                     buffer.count - sent, 0)
                        if n <= 0 { break }
                        sent += n
                    }
                }
                close(client)
                }  // autoreleasepool: this thread has no runloop pool;
                   // the 1 Hz snapshot JSON object graph leaked per poll
            }
            lock.lock()
            if snapshotListenFD == fd { snapshotListenFD = -1 }
            lock.unlock()
            close(fd)
        }
    }

    /// Opportunistic App Group channel (sing-box/Potatso style):
    /// if the signing profile carries the group, publish the
    /// snapshot to a shared file every 2 seconds. No-op when the
    /// container is unavailable (current enterprise profile).
    private func startSnapshotFileWriter() {
        guard snapshotFileTimer == nil,
              let container = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: "group.com.dylan.usqueios")
        else { return }
        let url = container.appendingPathComponent("snapshot.json")
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + 1, repeating: 2)
        timer.setEventHandler { [weak self] in
            guard let self, let json = self.engine.snapshotJSON() else { return }
            try? Data(json.utf8).write(to: url, options: .atomic)
        }
        timer.resume()
        snapshotFileTimer = timer
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        // Main app polls "snapshot" once a second while connected for
        // the traffic/duration display. Always reply with JSON --
        // never nil -- so the app can tell "extension answered but
        // the engine has no snapshot" apart from "message never
        // arrived / extension never replied" (its send timeout).
        let message = String(data: messageData, encoding: .utf8)
        os_log("handleAppMessage received %d bytes: %{public}@",
               log: log, type: .info, messageData.count,
               String((message ?? "<non-utf8>").prefix(64)))
        let responseData: Data
        if message == "diagnostics" {
            responseData = Data(diagnosticsJSON().utf8)
        } else if message == "snapshot" {
            let json = snapshotJSONWithMemory()
            if !json.isEmpty {
                responseData = Data(json.utf8)
            } else {
                responseData = Self.errorResponseData(
                    "snapshot unavailable: engine returned no snapshot")
            }
        } else {
            responseData = Self.errorResponseData(
                "unknown message: \(String((message ?? "<non-utf8>").prefix(64)))")
        }
        os_log("handleAppMessage replying %d bytes",
               log: log, type: .info, responseData.count)
        completionHandler?(responseData)
    }

    /// Engine snapshot JSON plus this process's memory footprint, so
    /// the main app's 1 s poll doubles as a jetsam waterline record.
    private func snapshotJSONWithMemory() -> String {
        guard let json = engine.snapshotJSON(), !json.isEmpty,
              let data = json.data(using: .utf8),
              var object = (try? JSONSerialization.jsonObject(with: data))
                as? [String: Any]
        else { return engine.snapshotJSON() ?? "" }
        object["ext_memory_mb"] = Self.memoryFootprintMB()
        object["ext_phys_mb"] = Self.physFootprintMB()
        object["ext_pid"] = Int(Self.processID)
        object["ext_process_uptime_seconds"] =
            Int(Date().timeIntervalSince(Self.processStartedAt))
        object["ext_session_id"] = sessionID
        guard let merged = try? JSONSerialization.data(withJSONObject: object)
        else { return json }
        return String(data: merged, encoding: .utf8) ?? json
    }

    /// Full diagnostic bundle for export from the main app: snapshot,
    /// memory footprint, process uptime and the event ring.
    private func diagnosticsJSON() -> String {
        lock.lock()
        let events = diagEvents
        lock.unlock()
        let snapshot = engine.snapshotJSON()
            .flatMap { $0.data(using: .utf8) }
            .flatMap { try? JSONSerialization.jsonObject(with: $0) }
        lock.lock()
        let peak = peakPhysMB
        lock.unlock()
        var object: [String: Any] = [
            "ext_memory_mb": Self.memoryFootprintMB(),
            "ext_phys_mb": Self.physFootprintMB(),
            "ext_peak_phys_mb": peak,
            "ext_pid": Int(Self.processID),
            "ext_process_uptime_seconds":
                Int(Date().timeIntervalSince(Self.processStartedAt)),
            "ext_session_id": sessionID,
            "ext_uptime_seconds": Int(Date().timeIntervalSince(diagStartedAt)),
            "snapshot": snapshot ?? NSNull(),
            "events": events,
        ]
        // Previous session record from the extension container: if
        // clean_stop is false, that session ended without stopTunnel
        // (process killed/crashed/aborted, or tunnel torn down by the
        // system without a clean stop). Compare pid with ext_pid to
        // tell process death from same-process tunnel restart.
        if let previousSession {
            object["previous_session"] = previousSession
        }
        if let previousPanicLog {
            object["previous_panic_log"] = previousPanicLog
        }
        guard let data = try? JSONSerialization.data(
            withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
        else { return #"{"error":"diagnostics encode failed"}"# }
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    /// `{"error": "..."}` reply body for handleAppMessage.
    private static func errorResponseData(_ message: String) -> Data {
        (try? JSONSerialization.data(withJSONObject: ["error": message]))
            ?? Data(#"{"error":"unknown"}"#.utf8)
    }

    // MARK: - Network change recovery

    /// Watch the underlay path (Wi-Fi <-> cellular, interface changes)
    /// and tell the engine to recover its MASQUE session in place
    /// instead of waiting for QUIC timers to notice a dead path. The
    /// first callback only records the baseline signature; the tunnel
    /// coming up itself also produces path updates, and those must not
    /// trigger a spurious recovery.
    private func startPathMonitor() {
        guard !pathMonitorStarted else { return }
        pathMonitorStarted = true
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let signature = [
                "\(path.status)",
                path.availableInterfaces.map { "\($0.type)" }.sorted().joined(separator: ","),
                path.isExpensive ? "expensive" : "",
                path.isConstrained ? "constrained" : "",
                // Gateway identity catches AP switches and same-interface
                // IP/NAT changes that interface types alone miss -- those
                // silently kill the UDP NAT mapping under a live session.
                path.gateways.map { "\($0)" }.sorted().joined(separator: ","),
            ].joined(separator: "|")
            self.lock.lock()
            let previous = self.pathSignature
            self.pathSignature = signature
            let applied = self.settingsApplied
            self.lock.unlock()
            guard let previous, previous != signature, applied,
                  path.status == .satisfied
            else { return }
            let notified = self.engine.notifyNetworkChanged()
            self.diag("network path changed, recovery notified=\(notified)")
        }
        pathMonitor.start(queue: DispatchQueue(label: "com.dylan.usqueios.path-monitor"))
    }

    // MARK: - Network settings

    private func makeNetworkSettings(
        parameters: RustEngineBridge.NetworkParameters?
    ) -> NEPacketTunnelNetworkSettings {
        // tunnelRemoteAddress is nominal for packet-tunnel providers;
        // the real MASQUE endpoint is dialed by the Rust engine.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "162.159.198.1")
        // 1280 floor: profile MTU from the engine, capped for safety until
        // PMTU behaviour on iOS is measured on device.
        settings.mtu = NSNumber(value: min(parameters?.mtu ?? 1280, 1280))

        let ipv4 = NEIPv4Settings(
            addresses: [parameters?.ipv4 ?? "172.16.0.2"],
            subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(
            addresses: [parameters?.ipv6 ?? "fd00:1::2"],
            networkPrefixLengths: [128])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: parameters?.dnsServers ?? ["1.1.1.1"])
        dns.matchDomains = [""]  // route all DNS through the tunnel
        settings.dnsSettings = dns

        return settings
    }

    // MARK: - Config

    /// Config resolution order:
    /// 1. `startVPNTunnel(options:)` -- the normal app-initiated start.
    /// 2. The saved VPN profile's `providerConfiguration` -- the main
    ///    app writes the same config JSON there on every connect.
    ///    This is what makes system-initiated restarts work: when iOS
    ///    relaunches this extension itself (jetsam kill, crash,
    ///    on-demand reconnect, reboot), there are no start options,
    ///    and the enterprise profile has no App Group, so without the
    ///    persisted copy the extension died with "App Group container
    ///    unavailable" and the VPN stayed down.
    /// 3. App Group container (only if a future profile carries it).
    private func loadConfigJSON(options: [String: NSObject]?) throws -> String {
        if let json = options?["configJSON"] as? String, !json.isEmpty {
            return json
        }
        if let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let json = proto.providerConfiguration?["configJSON"] as? String,
           !json.isEmpty {
            return json
        }
        let fileName = (options?["configPath"] as? String) ?? "config.json"
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.com.dylan.usqueios"
        ) else {
            throw NSError(domain: "com.dylan.usqueios.PacketTunnel", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "App Group container unavailable"])
        }
        let url = container.appendingPathComponent(fileName)
        do {
            return try String(contentsOf: url, encoding: .utf8)
        } catch {
            throw NSError(domain: "com.dylan.usqueios.PacketTunnel", code: 4,
                          userInfo: [NSLocalizedDescriptionKey:
                                        "no WARP config yet; open the app and register first"])
        }
    }

    // MARK: - Packet loops

    private static let protoIPv4 = NSNumber(value: AF_INET)
    private static let protoIPv6 = NSNumber(value: AF_INET6)

    private func writeToDevice(_ packet: Data) {
        // packetFlow.writePackets is thread-safe; protocol number is
        // AF_INET / AF_INET6 derived from the IP version nibble.
        // Runs on a Rust tokio thread: the autorelease pool that
        // drains the ObjC-bridged temporaries is in the bridge's
        // packet callback. NSNumber is cached -- allocating one per
        // packet was part of the leak surface.
        let version = packet.first.map { $0 >> 4 } ?? 4
        packetFlow.writePackets(
            [packet],
            withProtocols: [version == 6 ? Self.protoIPv6 : Self.protoIPv4])
    }

    /// packetFlow -> engine. `readPackets` delivers batches; re-arm after
    /// each batch. This replaces Android's TUN fd read loop.
    private func startPacketReadLoop() {
        isReading = true
        readNextBatch()
    }

    private func readNextBatch() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.isReading else { return }
            autoreleasepool {
                for packet in packets {
                    self.engine.inject(packet: packet)
                }
            }
            self.readNextBatch()
        }
    }
}
