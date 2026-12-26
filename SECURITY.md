# Security Policy

**[English](SECURITY.md) | [Русский](SECURITY.ru.md)**

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Report vulnerabilities privately using **GitHub Private Vulnerability Reporting (Security Advisories)**:

- https://github.com/CosmoPie/twine/security/advisories/new

Please include:
- A clear description of the vulnerability and its impact (e.g., privilege escalation in `twine-svc.exe`, DNS/IP leak, SSRF, IPC bypass, parser crash).
- Steps to reproduce or a minimal proof of concept.
- The Twine version and Windows 11 build tested.

We aim to acknowledge reports within **72 hours** and coordinate a fix before public disclosure.

## Security Architecture Highlights

- **`twine-svc.exe` Privilege Boundary:**
  - Runs as `LocalSystem` solely to manage Wintun (`twine-tun0`) without daily UAC prompts.
  - Listens on a hardened Named Pipe (`\\.\pipe\twine-service`) with explicit DACL + Medium Integrity SACL (`S:(ML;;NW;;;ME)`), `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and caller image-path verification (`twine.exe`).
  - Restricts DLL search paths via `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`.
  - Launches `sing-box.exe` and `xray.exe` strictly from its fixed installation directory after verifying pinned SHA-256 hashes while holding anti-TOCTOU read-shared file handles.
  - Enforces a strict case-insensitive structural allowlist on all configs (rejecting duplicate JSON keys, disk writes such as `cache_file` / `log.output`, non-loopback binds, UNC/NTFS ADS paths, and untrusted endpoints).
- **Network & Client Protections:**
  - Strict SSRF filtering and bounded response reads on subscription, asset, speed-test, and update fetchers.
  - Secrets redacted by default in the Raw JSON Inspector and sanitized in exported diagnostic logs.
  - Out-of-process `--proxy-guard` watchdog restores Windows System Proxy if `twine.exe` terminates unexpectedly.

Full pre-release security audit and remediation log: [docs/AUDIT_VERIFICATION_REPORT.md](docs/AUDIT_VERIFICATION_REPORT.md).
