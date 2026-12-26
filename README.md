<div align="center">

<img src="apps/desktop/assets/twine-icon-256.png" alt="Twine" width="88" height="88" />

# Twine

**Deep routing and power-user proxy settings in a clean, native Windows 11 interface.**

**[English](README.md) | [Русский](README.ru.md)**

[![Latest Release](https://img.shields.io/github/v/release/CosmoPie/twine?style=flat-square&color=e11d48)](https://github.com/CosmoPie/twine/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue?style=flat-square)](LICENSE)
[![Windows 11 x64](https://img.shields.io/badge/Windows%2011-x64-0078D4?style=flat-square)](https://github.com/CosmoPie/twine/releases/latest)

</div>

---

Most proxy clients force an awkward choice: either a minimal one-button app where you can't customize routing, or a power-user tool buried in raw JSON files and cluttered menus.

**Twine** brings both together — full visual routing profiles, per-app split tunneling, dual-core `sing-box` + `Xray-core` support, custom DNS, and DPI tuning inside a fast, modern desktop UI built with **Rust** and **Slint** (no Electron).

<p align="center">
  <img src="docs/screenshots/hero-dark.png" alt="Twine Main Window" width="820" />
</p>

<p align="center">
  <img src="docs/screenshots/routing-dark.png" alt="Twine Visual Routing Rules" width="820" />
</p>

---

## Download

Grab the latest Windows 11 (x64) build from the [**Releases page**](https://github.com/CosmoPie/twine/releases/latest):

- **Installer (`Twine-0.1.0-win64-setup.exe`)** — recommended. Lets you pick the install path, optionally registers `TwineService` (so TUN mode works without daily UAC prompts) and `twine://` links, and includes a clean uninstaller that removes everything without touching other apps.
- **Portable (`Twine-0.1.0-win64-portable.zip`)** — unzip anywhere and run `twine.exe`. Checksums are in `SHA256SUMS.txt`.

> **Note:** Because Twine is an independent open-source project without a paid code-signing certificate, Windows SmartScreen may show a warning on first launch (*More info → Run anyway*). You can always verify the SHA-256 checksum or build directly from source below.

---

## What It Can Do

### Visual Routing & Split Tunneling
- **Multiple routing profiles** you can switch on the fly from the main window or the system tray.
- **Visual rule editor** — match traffic by Windows app (`.exe` / full path), domain, domain suffix/keyword, IP/CIDR, or local geo rule-sets (`.srs` / `.dat`) and send it to **Proxy**, **Direct**, or **Block**.
- **Built-in presets** (Bypass LAN, AdBlock, regional split templates) plus `Rule` / `Global` / `Direct` modes.

### Dual-Core (`sing-box` + `Xray-core`) Without Switching Manually
- **Auto mode** uses `sing-box` natively for VLESS (Reality / Vision / WS / gRPC), VMess, Trojan, Shadowsocks, Hysteria2, TUIC, and WireGuard.
- When you select a server with **`xhttp` (`splithttp`)** or Xray-specific options, Twine automatically chains `sing-box` and `Xray-core` in tandem so your TUN interface, split-DNS, and per-app routing keep working seamlessly.
- You can still force **sing-box only** or **Xray only** whenever you want.

### Deep Controls, Clean UX
- **Inbound modes:** `Proxy` (Windows System Proxy with crash-safe auto-restore), `TUN` (full IPv4 + IPv6 via background `TwineService`), and `Mixed` (`Proxy + TUN`).
- **Network & DPI settings:** Custom Remote (DoH) and Direct DNS, `RealIP` or RAM-only `FakeIP`, Kill Switch, TCP/TLS Fragmentation, and UDP Noise.
- **Smart server management:** Import via URL, clipboard, or QR code (file or screen capture); custom **Auto-Select** groups with keyword include/exclude filters; non-blocking background ping (`Proxy`, `TCP`, `ICMP`) and speed tests (`Cloudflare`, `CacheFly`, `Ookla`); server archive and JSON backup/restore (full or settings-only).
- **Lightweight native Windows 11 app:** Custom rounded tray flyout, dark/light themes with 6 accent colors, global hotkey (`Ctrl+Alt+T`), Raw JSON Inspector (with secrets redacted), and logs/telemetry kept in RAM with no background cache files cluttering your disk.

---

## Quick Start

1. Install or extract Twine and open it.
2. Click **`+`** on the Servers panel to import a subscription URL, proxy URI, or QR code.
3. Choose **Proxy**, **TUN**, or **Mixed** at the top, optionally set up a profile in **Routing**, and click **Connect**.

---

## Building from Source

**Requirements:** Windows 11 x64, Rust `>= 1.95` (`x86_64-pc-windows-msvc`), Visual Studio 2022 Build Tools (C++ & Windows SDK). *(Inno Setup 6 is optional if you want to build the `.exe` installer.)*

```powershell
git clone https://github.com/CosmoPie/twine.git
cd twine

# Download and SHA-256 verify pinned sing-box and Xray-core binaries
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\fetch-cores.ps1

# Run formatting, lint, and tests (including real core config validation)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Build portable release (+ add -BuildInstaller for the Inno Setup .exe)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1 -Version 0.1.0
```

Technical docs for contributors: [Architecture](docs/architecture.md) · [Core Schemas](docs/core-schemas.md) · [Security Audit Report](docs/AUDIT_VERIFICATION_REPORT.md) · [Contributing](CONTRIBUTING.md)

---

## Privacy & Security

Twine has no telemetry, no analytics, and no silent background downloads. The update check only runs when you click **Check** in Settings.

To report a security issue privately, see [SECURITY.md](SECURITY.md) ([Русский](SECURITY.ru.md)).

---

## Acknowledgments

- **CosmoPie** — creator & maintainer.
- **Google Antigravity** & **Gemini** — AI-assisted development, auditing, and release preparation.
- Built on top of the open-source ecosystems of [sing-box](https://github.com/SagerNet/sing-box), [Xray-core](https://github.com/XTLS/Xray-core), and [Slint](https://github.com/slint-ui/slint).

## License

Licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)** — see [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
