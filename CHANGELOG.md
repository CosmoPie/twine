# Changelog

All notable changes to **Twine** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2027-01-02

### Added
- **OLED Dark theme (`#000000`) & optional Windows 11 backdrop materials:**
  - Refined `Dark` (`#141416`), added pure-black `OLED Dark` (`#000000` with softer OLED halftone dots), and refreshed `Light` (`#F3F4F6`).
  - Added optional `Window material` selector in `Settings -> Themes`: `Solid` (default), `Mica`, `Mica Alt`, and `Acrylic` (`DWMSBT_TRANSIENTWINDOW`), with opaque `bg-popover` and tray flyout surfaces so menus, modals, tooltips, and the tray popup remain legible.
- **Hover Tooltips, Floating Toasts & Hero Routing Pill:**
  - Added smooth animated `TwineTooltipPopup` with keycap shortcut badges (`Ctrl+1..4`, `Ctrl+,`, `Ctrl+K`) and glide transitions across navigation rail icons, toolbar buttons, and status LED.
  - Added distinct `subscriptions.svg` navigation icon, unified floating `TwineToastHost` notifications, and a 1-click **Routing Profile + Mode** dropdown directly in the Hero top bar.
- **Command Palette (`Ctrl+K`) & Favorites (`★`):**
  - Added keyboard-navigable `Ctrl+K` palette with instant input auto-focus for switching servers, routing profiles, modes, themes/materials, pinging, and verifying Exit IP.
  - Added persistent `favorite_nodes` (surviving subscription refreshes) with a collapsible **Favorites** card above subscriptions.
- **Routing 2.0 & Activity upgrades:**
  - Added offline **Test route** simulator (`twine-core::builder::matcher`) in `Routing -> Rules` that highlights the matching rule in exact priority order.
  - Added **`Sockets | By App`** traffic breakdown with real cached `.exe` icons and 1-click **`Domain → Direct/Proxy`** / **`App → Direct/Proxy`** rule creation.
- **Opt-in Traffic Sparkline & Exit IP Verification:**
  - Added opt-in **Traffic sparkline** (Hero + `Activity` toolbar) and on-demand **Exit IP check button** (`api.ip.sb` → `ipwho.is` fallback, zero disk writes, privacy mask toggle), **both OFF by default** in `Settings -> Themes`.
  - Left-clicking a displayed Exit IP result or error immediately resets the pill back to `Verify Exit IP` (with `Click to reset` tooltip).
- **Live speed in Tray Flyout** when connected.

### Fixed
- **Zero-flash cold start on Windows 11:**
  - Added thread-local `WH_CBT` (`HCBT_CREATEWND`) `CreateCloakGuard` to apply `DWMWA_CLOAK`, dark/OLED titlebar, and backdrop material *before* the first `ShowWindow`, plus dynamic `WM_ERASEBKGND` canvas filling and `DwmFlush()` before uncloaking after Slint's second `AfterRendering` frame.
- **Sparkline overflow & Connections table alignment:**
  - Replaced `TwineTrafficSparkline` flex layout with deterministic `x: i * step-w` clipped positioning inside a fixed `88×18px` toolbar container (preventing overlap with `↓ / ↑` speed text).
  - Fixed `Activity -> Connections` column widths (`preferred-width: 0px` on stretched columns) so long `process_name=[...]` rules never crush `Destination` or shift columns.
- **Responsive Hero header & DWM sync:**
  - Balanced Hero top bar control widths for `min-width: 740px`, synced Win32 DWM titlebar/material when switching from Command Palette, and applied `SWP_FRAMECHANGED` on material changes.

## [0.2.0] - 2026-12-30

### Fixed
- **Pure TUN mode on Windows 11:**
  - Switched `sing-box` TUN inbound stack from `"mixed"` to `"gvisor"` (`mtu: 9000`, `endpoint_independent_nat: true`) to prevent TCP hangs under Windows Public Firewall.
  - Made TUN addressing strategy-aware: IPv4-only (`172.19.0.1/30`) with `AAAA` `NOERROR` suppression when `PreferIpv4`/`Ipv4Only` is selected (eliminating IPv6 blackhole resets on IPv4-only networks), while keeping dual-stack for `PreferIpv6`/`Ipv6Only`.
  - Added `find_process: true`, raw `port: 53` `hijack-dns`, direct-rule DNS mirroring in both `RealIP` and `FakeIP` modes, and automatic cleanup of stale Twine loopback System Proxy entries when connecting in pure `TUN` mode.
- **Logical-OR multi-matcher routing rules:**
  - Compiled multi-matcher `RoutingRule` entries as `type: "logical", mode: "or"` in `sing-box`, and split combined `domain`/`ip` rules into separate OR rules in `Xray`.
  - Emitted only actively referenced `.srs` rule-sets into `route.rule_set`.
- **Persistent process icons in Routing Rules:**
  - Added fast Windows Registry discovery for closed applications (`App Paths`, `Uninstall` `DisplayIcon`/`InstallLocation` including Squirrel `app-*` folders, and `MuiCache`).
  - Switched icon extraction to thread-safe `ExtractIconExW` (32×32 large icon with `SHGetFileInfoW` fallback), persisted `RoutingProfile.process_icon_hints` on explicit rule edits, stopped overwriting known paths, and stopped caching `None` misses permanently.
- **Eliminated blinding white startup flash:**
  - Added `DWMWA_CLOAK`, synchronous `DWMWA_USE_IMMERSIVE_DARK_MODE` + `DWMWA_CAPTION_COLOR`, and immediate theme-colored background painting on first `show()`, uncloaking strictly after Slint's first `RenderingState::AfterRendering` frame.

### Added
- **Full Geo database catalog & on-demand `.srs` compilation:**
  - Added zero-dependency pure-Rust protobuf reader (`twine-core::storage::geo_dat`) exposing all downloaded `geosite.dat` (1,572+ categories) and `geoip.dat` (261+ countries/services) tags with smart ranking, country/service descriptions, entry counts, and popover header totals.
  - Automatically compiles selected `geosite`/`geoip` tags once on demand via `sing-box.exe rule-set compile` into local `rules/compiled/*.srs` files (zero SSD writes on subsequent connects, full `twine-svc.exe` IPC security compliance, auto-invalidation on `.dat` updates).
  - Wired `XRAY_LOCATION_ASSET` for pure `Xray` mode when both `.dat` files exist in user rules storage.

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
