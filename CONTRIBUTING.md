# Contributing to Twine

Thank you for your interest in contributing to **Twine**!

## Development Setup

1. Install **Rust `>= 1.95`** (`x86_64-pc-windows-msvc`) and **Visual Studio 2022 Build Tools** (C++ toolchain + Windows 10/11 SDK).
2. Fetch and verify the pinned proxy cores:
   ```powershell
   .\scripts\fetch-cores.ps1
   ```
3. Run the verification suite before and after your changes:
   ```powershell
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```

## Core Architectural Rules (Non-Negotiable)

All contributions must preserve Twine's core invariants:

1. **Zero SSD Wear:**
   - Never enable `sing-box` `cache_file` or write core logs (`log.output`, `log.access`, `log.error`) to disk.
   - Never use `"type": "remote"` rule-sets in generated runtime configs — rule-sets must remain `"type": "local"`.
   - Pass generated configs to cores via `stdin`; keep logs and Clash API telemetry in bounded RAM ring buffers.
2. **Real Core Config Validation:**
   - Any change to `SingBoxConfigBuilder`, `XrayConfigBuilder`, `TandemPlanner`, routing, or DNS must pass validation against the real pinned binaries (`sing-box.exe check` and `xray.exe run -test`, exercised by `cargo test --workspace`) and `crates/twine-ipc/tests/policy.rs`.
3. **Platform Separation (`twine-core`):**
   - Keep `crates/twine-core` 100% platform-independent (zero WinAPI or GUI dependencies).
4. **`unsafe` Discipline (`twine-win` / `twine-service`):**
   - Every `unsafe` block must carry a `// SAFETY:` comment explaining all upheld invariants (`unsafe_op_in_unsafe_fn = "warn"` and `clippy::pedantic` are enforced workspace-wide).
5. **No Personal Data or Secrets:**
   - Never commit real subscription URLs, server IPs/credentials, local paths, or compiled artifacts (`target/`, `dist/`, `vendor/`).

## Pull Request Process

1. Fork the repository and create a focused feature/fix branch.
2. Write unit or integration tests covering your change (especially security/policy regressions or config generation edge cases).
3. Ensure `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` all exit with `0`.
4. Open a Pull Request describing the motivation, changes, and verification steps.

## Acknowledgments

Parts of this project were developed, audited, and prepared for release with assistance from **Google Antigravity** and **Gemini**.

## Licensing

By contributing to Twine, you agree that your contributions will be licensed under the project's license (**`GPL-3.0-only`** — see [LICENSE](LICENSE)).
