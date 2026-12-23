# Usque for iOS

非官方 Cloudflare WARP MASQUE 客户端的 iOS 版。SwiftUI App + PacketTunnel 扩展，Rust 引擎来自 [GeorgeXie2333/usque-app](https://github.com/GeorgeXie2333/usque-app)（官方支持 Windows/macOS/Linux/Android，本仓库是其 iOS 移植，已向原项目提交 [PR #241](https://github.com/GeorgeXie2333/usque-app/pull/241)）。

*Unofficial iOS port of [Usque](https://github.com/GeorgeXie2333/usque-app), a Cloudflare WARP MASQUE client. SwiftUI + PacketTunnel extension hosting the Rust engine via a small C ABI crate. Verified on a real iPhone. Not affiliated with Cloudflare.*

## 截图

<p align="center">
  <img src="docs/screenshots/connect.jpg" width="300" alt="连接页" />
  <img src="docs/screenshots/account.jpg" width="300" alt="账号页" />
</p>

## 功能

- 免费 WARP：首次连接自动注册账号，一键连接
- WARP+：license 绑定/解绑（在官方 WARP App 设置里可查看 license）
- Zero Trust：填团队名 → Safari 登录 → 粘贴回调链接注册
- `config.json` 导入/导出（兼容上游格式；导出含密钥，注意保管）
- 实时流量统计：上下行速率/总量、连接时长、丢包
- 网络切换自动恢复（Wi-Fi/蜂窝切换不断线重连）
- 无 App Group 也能用：配置存主 App 容器，启动时传给扩展（企业签描述文件常缺 App Group）
- 深色模式，UI 配色与原项目 Flutter 版一致
- 链式代理：SOCKS5 / HTTP 上游出口（可选账号密码）或 VPNGate（OpenVPN），流量先经 WARP 再经代理/VPNGate 服务器出去；账号页「链式代理」卡片设置，VPNGate 服务器列表在主 App 拉取（上游镜像池），扩展只接收选定服务器的配置，改后断开重连生效

不做的（扩展约 50MB 内存上限 + iOS 平台限制）：WireGuard 链式出口、Proton、分应用代理、SOCKS5/HTTP 前端、路由规则 UI。

## 下载安装

到 [Releases](https://github.com/huangyebiaoke/usque-ios/releases) 下载未签名 IPA，**需要自己签名**后安装：

- 签名证书/描述文件必须带 NetworkExtension（`packet-tunnel-provider`）权限——企业签、付费开发者证书一般都有；免费个人证书没有，装上也起不了 VPN
- 主 App 和 PacketTunnel 扩展要分别签名（多数签名工具会自动处理）
- 不需要 App Group 权限
- bundleID 为 `com.dylan.usqueios`，签名工具改 ID 时注意扩展 ID 保持 `主ID.PacketTunnel` 的对应关系

## 从源码构建

在 Linux 上即可构建未签名 IPA（无需 Mac），用 [xtool](https://github.com/xtool-org/xtool)：

前置：

- Swift 6.4.1 工具链（版本须与 Xcode SDK 的 Swift 接口匹配）
- Xcode.xip（从 Apple Developer 下载），`xtool sdk install Xcode.xip` 安装**完整版** SDK（不要 `--slim`，slim 版 clang 头文件有问题）
- Rust 工具链 + `aarch64-apple-ios` target、cmake、ninja

步骤：

```bash
git clone https://github.com/huangyebiaoke/usque-ios.git
cd usque-ios
python3 Resources/make-icon.py        # 生成 App 图标（仓库不含 PNG 二进制）
./Engine/build-engine.sh              # 编 Rust 引擎并打包 xcframework
xtool dev build --ipa -c release      # 产出 xtool/UsqueIOS.ipa（未签名）
```

引擎源码在上游 usque-app workspace 里（`crates/usque-ios` 依赖 `usque-core`/`usque-transport`）。`build-engine.sh` 会自动把 fork 的 `ios-support` 分支克隆到 `.usque-app/` 再构建；已有 checkout 的话用 `USQUE_APP=/path/to/usque-app` 指定。本仓库 `crates/usque-ios/` 是同一份 C ABI 源码的副本，供阅读。

## 仓库结构

```
Sources/UsqueIOS/       SwiftUI 主 App
Sources/PacketTunnel/   PacketTunnel 扩展
Engine/                 引擎构建脚本 + C 头文件（xcframework 由脚本生成，不入库）
crates/usque-ios/       Rust C ABI 边界层源码副本
FFI.md                  FFI 设计说明
Resources/make-icon.py  图标生成脚本
```

## 已知限制

- Zero Trust 的 Safari 回调流程已实现但未真机完整验证
- 长时间连接跨 endpoint 变更可能需要重连（网络切换恢复覆盖常见情况）
- 扩展内存上限约 50MB，极端流量下可能被系统杀掉

## 致谢与 License

引擎与设计来自 [GeorgeXie2333/usque-app](https://github.com/GeorgeXie2333/usque-app)，感谢原作者。MIT License，见 [LICENSE](LICENSE)（保留上游版权声明）。

本项目与 Cloudflare 无关。WARP 是 Cloudflare 的商标。
