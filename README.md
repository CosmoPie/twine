<div align="center">

<img src="apps/desktop/assets/twine-icon-256.png" alt="Twine Logo" width="96" height="96" />

# Twine

**Native Windows 11 dual-core VPN & proxy client built with Rust and Slint — zero Electron, zero SSD wear.**

**[English](README.md) | [Русский](README.ru.md)**

[![Latest Release](https://img.shields.io/github/v/release/CosmoPie/twine?style=flat-square&logo=github&color=e11d48)](https://github.com/CosmoPie/twine/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Windows%2011-x64-0078D4?style=flat-square&logo=windows11&logoColor=white)](https://github.com/CosmoPie/twine/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-2024%20%2B%20Slint%201.19-orange?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![CI](https://img.shields.io/github/actions/workflow/status/CosmoPie/twine/ci.yml?style=flat-square&label=CI)](https://github.com/CosmoPie/twine/actions/workflows/ci.yml)

</div>

---

## Why Twine?

Most modern desktop proxy clients wrap a heavy Chromium/Electron runtime, leave background disk caches hammering your SSD, or force you to choose between `sing-box` and `Xray-core`. **Twine** is engineered from scratch to solve all three:

- **Native Rust + Slint UI (Zero Electron / WebView):** Fast, crisp GPU-rendered interface (FemtoVG) with native Windows 11 dark/light themes, 6 accent colors, `reduce-motion` support, and a custom rounded **Windows 11 Tray Flyout** (`DWMWCP_ROUND`) with near-zero idle memory and CPU usage.
- **Dual-Core `sing-box` + `Xray-core` Tandem (`Auto` Mode):**
  - Runs pure **`sing-box v1.14.10`** for VLESS (Reality/Vision/WS/gRPC), VMess, Trojan, Shadowsocks, Hysteria2, TUIC, and WireGuard (`endpoints[]`).
  - Automatically spins up a **tandem chain** (`sing-box` → ephemeral localhost SOCKS5 with one-time credentials → **`Xray-core v26.12.22`**) whenever a server uses **`xhttp` (`splithttp`)**, DPI fragmentation, or Xray-specific parameters — keeping `sing-box` TUN, Split-DNS, `.srs` rule-sets, and per-process (`.exe`) routing intact.
  - **Triple TUN Anti-Loop Protection:** `route.auto_detect_interface`, top-priority `process_path` exclusion for Twine's `xray.exe`, and deterministic IP/CIDR + direct DNS exclusion of active proxy servers.
- **Strict Zero SSD Wear Guarantee:**
  - `sing-box` `cache_file` is **permanently disabled** (zero `cache.db` / `bbolt` writes).
  - Core logs (`stdout`/`stderr`) and live Clash API telemetry (`/traffic`, `/connections`, `/memory`) live exclusively in bounded **RAM ring buffers**.
  - Core JSON configs are piped directly via **`stdin`** (`sing-box run -c stdin`, `xray run -config stdin:`).
  - Rule databases (`.srs` / `.dat`) are strictly `"type": "local"` and updated only on explicit user action.
- **Hardened `TwineService` (`twine-svc.exe`):**
  - Eliminates daily UAC prompts for **TUN** and **Mixed (Proxy + TUN)** modes with full IPv4 + IPv6 coverage.
  - Verifies pinned **SHA-256** hashes of `sing-box.exe` and `xray.exe` while holding anti-TOCTOU file locks, restricts DLL search paths (`LOAD_LIBRARY_SEARCH_SYSTEM32`), authenticates caller process paths on a DACL/SACL-hardened Named Pipe, and rejects any config containing disk writes or non-loopback binds.
- **Clean Installer & Spotless Uninstaller:**
  - Smooth in-place upgrades over running `twine.exe` and `TwineService`.
  - Complete removal stops/deletes `TwineService`, restores Windows System Proxy if owned by Twine, cleans Twine registry keys without touching unrelated apps (e.g. third-party `happ://` handlers or services), and optionally removes `%LOCALAPPDATA%\Twine`.

---

## Screenshots

> Add screenshots to `docs/screenshots/` (`hero-dark.png`, `tray-flyout.png`) to showcase the live UI here.

| Main Window (Dark) | Windows 11 Tray Flyout |
| :---: | :---: |
| ![Twine Main Window](docs/screenshots/hero-dark.png) | ![Twine Tray Flyout](docs/screenshots/tray-flyout.png) |

---

## Core Capabilities

- **Inbound Modes:** `Proxy` (WinINet System Proxy + out-of-process `--proxy-guard` crash watchdog), `TUN` (`twine-tun0`, IPv4 + IPv6), and `Mixed` (`Proxy + TUN`).
- **Protocols:** VLESS (`Reality`, `Vision`, `xhttp`, WS, gRPC), VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard.
- **Subscriptions & Management:** URL / URI / Clash YAML / sing-box & Xray JSON import, QR code import (file & screen capture), QR export, server/subscription editors, server archive, global & per-subscription **Auto-Select** groups.
- **Diagnostics & Probing:** Non-blocking background ping (`Proxy GET/HEAD`, `TCP`, `ICMP`), speed tests (`Cloudflare`, `CacheFly`, `Ookla`), Raw JSON Inspector with automatic secret redaction, Backup/Restore (full & settings-only), and built-in Network Trace Cleaner.
- **Windows 11 Integration:** Single-instance guard, `twine://` deep links, autostart (`Start minimized`), auto-connect, global hotkey (`Ctrl+Alt+T`), sleep/wake recovery, and physical NIC change watcher (ignores virtual/Wintun adapters).

---

## Architecture

```text
apps/desktop (twine.exe — Rust + Slint 1.19 GUI & Tray Flyout)
       │  Tokio mpsc commands / Slint event loop
       ▼
crates/twine-core (100% platform-independent Rust, zero WinAPI/GUI)
       │  Platform traits (CoreRunner, SystemProxyAdapter, ProcessEnumerator)
       ▼
crates/twine-win (Win32 FFI, System Proxy, Tray, Job Objects, IPC Client)
       │  Hardened Named Pipe IPC (\\.\pipe\twine-service)
       ▼
apps/service (twine-svc.exe — LocalSystem Windows Service with SHA-256 & policy checks)
       │  stdin JSON config (zero disk writes)
       ▼
vendor/cores: sing-box.exe (v1.14.10) + xray.exe (v26.12.22)
```

Deep-dive docs: [docs/architecture.md](docs/architecture.md) · [docs/core-schemas.md](docs/core-schemas.md) · [docs/AUDIT_VERIFICATION_REPORT.md](docs/AUDIT_VERIFICATION_REPORT.md)

---

## Installation (Windows 11 x64)

Download the latest release from [**GitHub Releases**](https://github.com/CosmoPie/twine/releases/latest):

### Option 1: Installer (Recommended)
1. Download `Twine-0.1.0-win64-setup.exe`.
2. Verify integrity against the published SHA-256 checksum in PowerShell:
   ```powershell
   Get-FileHash .\Twine-0.1.0-win64-setup.exe -Algorithm SHA256
   ```
3. Run the installer, choose the target folder, and pick optional components (`TwineService` for TUN mode, `twine://` URI scheme, autostart, desktop shortcut).

### Option 2: Portable Archive
1. Download `Twine-0.1.0-win64-portable.zip` and `SHA256SUMS.txt`.
2. Extract to any directory and verify file hashes against `SHA256SUMS.txt`.
3. Launch `twine.exe` (for TUN mode in portable mode, Twine can install `TwineService` on demand via a single UAC prompt).

---

## Building from Source

### Prerequisites
- **Windows 11 x64**
- **Rust `>= 1.95`** (`edition = "2024"`, `x86_64-pc-windows-msvc`)
- **Visual Studio 2022 Build Tools** (Desktop development with C++ / MSVC + Windows 10/11 SDK)
- *(Optional, for installer builds)* **Inno Setup 6** (`ISCC.exe`)

```powershell
# 1. Clone the repository
git clone https://github.com/CosmoPie/twine.git
cd twine

# 2. Download and SHA-256 verify pinned sing-box v1.14.10 & Xray-core v26.12.22 binaries
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\fetch-cores.ps1

# 3. Run formatting, lint, and full workspace tests (includes real core config validation)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 4. Build verified portable release + SHA256SUMS.txt + ZIP
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1 -Version 0.1.0

# 5. (Optional) Also build the Inno Setup installer (dist/Twine-0.1.0-win64-setup.exe)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1 -Version 0.1.0 -BuildInstaller
```

---

## Security & Privacy

- **Zero telemetry**, zero analytics, zero silent background downloads (the update checker runs strictly on manual click against GitHub Releases API and never auto-executes files).
- Full pre-release security audit & remediation report: [docs/AUDIT_VERIFICATION_REPORT.md](docs/AUDIT_VERIFICATION_REPORT.md).
- To report a security vulnerability privately, see [SECURITY.md](SECURITY.md) ([Русский](SECURITY.ru.md)).

---

## Contributors & Acknowledgments

- **CosmoPie** — Creator & maintainer.
- **Google Antigravity** & **Gemini** — AI-assisted engineering, security auditing, refactoring, and release preparation.

---

## License

Twine is licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)**.
See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for full details on Slint, `sing-box`, `Xray-core`, routing databases, and Rust crate dependencies.
