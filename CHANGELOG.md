# Changelog

All notable changes to **Twine** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26

### Added
- **Dual-Core Proxy Engine (`sing-box v1.14.10` + `Xray-core v26.12.22`):**
  - `Auto`, `sing-box`, and `Xray` core modes with automatic `sing-box -> xray` tandem chaining for `xhttp` (`splithttp`) and Xray-specific parameters.
  - Triple TUN Anti-Loop protection (`auto_detect_interface`, full `process_path` exclusion for `xray.exe`, deterministic server IP/CIDR + direct DNS exclusion).
  - Protocol support: VLESS (Reality, Vision, WS, gRPC, `xhttp`), VMess, Trojan, Shadowsocks, Hysteria2, TUIC, and WireGuard (`sing-box` `endpoints[]`).
- **Inbound Modes & Windows 11 Integration:**
  - `Proxy` (WinINet System Proxy + out-of-process `--proxy-guard` crash watchdog), `TUN` (IPv4 + IPv6 via privileged `TwineService` without daily UAC prompts), and `Mixed` (`Proxy + TUN`).
  - Native Rust + Slint 1.19 desktop UI (FemtoVG GPU renderer, dark/light theme, 6 accent colors, `reduce-motion` support) and custom Windows 11 Tray Flyout (`DWMWCP_ROUND`).
  - Single-instance Named Mutex + hardened per-user Named Pipe, deep-link URI handling (`twine://`, `vless://`, `happ://`), Windows autostart, global hotkey (`Ctrl+Alt+T`), sleep/wake recovery, and physical network-change watcher.
- **Zero SSD Wear Architecture:**
  - `cache_file` permanently disabled; configs piped to cores over `stdin`; logs and Clash API telemetry (`/traffic`, `/connections`, `/memory`) stored exclusively in bounded RAM ring buffers.
- **Subscriptions, Routing, Probing & Diagnostics:**
  - Subscription/URI/Clash YAML/JSON import, QR code scanner (file + screen capture), QR export, server/subscription editors, server archive, and global/per-subscription Auto-Select groups.
  - Non-blocking background ping (`Proxy GET/HEAD`, `TCP`, `ICMP`) and speed tests (`Cloudflare`, `CacheFly`, `Ookla`).
  - Local `.srs`/`.dat` rule-set management, per-process (`.exe`) routing rules, Split-DNS (`RealIP` / RAM `FakeIP`), Kill Switch (fail-closed), Raw JSON Inspector (with secret redaction), Backup/Restore (full & settings-only), and Network Trace Cleaner.
- **Security & Distribution:**
  - Hardened `twine-svc.exe` IPC security policy (case-insensitive structural allowlist, anti-TOCTOU SHA-256 verification, DLL search path restriction, caller process verification).
  - Verified Windows x64 Portable archive (`SHA256SUMS.txt`) and Inno Setup installer/uninstaller with clean in-place upgrades and spotless uninstall.
