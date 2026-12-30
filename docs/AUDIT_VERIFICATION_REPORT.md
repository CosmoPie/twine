# Twine — Security Audit, Fact-Check & Remediation Report (Phase 0 + Phase 1)

> Дата проверки и исправлений: **2026-12-26**  
> Охват: **Фаза 0 (Факт-чекинг `docs/PROJECT_AUDIT.md`)** + **Фаза 1 (Задача №1: Безопасность, уязвимости, бэкдоры, `twine-svc`, `unsafe` FFI, утечки и Zero SSD Wear)**.  
> План проверки: `docs/superpowers/plans/2026-12-26-full-project-audit-and-factcheck.md`.

---

## 1. Executive Summary

- **Бэкдоры, скрытая телеметрия, обфускация, вредоносные зависимости:** **НЕ ОБНАРУЖЕНЫ (CLEAN)**.
  - Все 645 пакетов в `Cargo.lock` происходят исключительно из `crates.io` (ноль git/сторонних registry).
  - В коде ровно один `include_bytes!` (`apps/desktop/src/tray.rs:8`, PNG-иконка трея).
  - Никакого скрытого скачивания/выполнения кода (`updater.rs` делает только запрос по кнопке и копирует URL в буфер), никакого `danger_accept_invalid_certs`, никакого фонового чтения буфера обмена или захвата экрана.
  - Проверен полный список внешних URL и порождаемых процессов — каждый объясним и привязан к явному функционалу.
- **Уязвимости и нарушения границ безопасности:** выявлен и **устранён** ряд критичных и высоких проблем в привилегированном сервисе `twine-svc.exe`, IPC-политике, парсерах/загрузчиках, `unsafe` Win32 FFI, сетевой приватности (утечки IPv6/DNS, Kill Switch, Raw JSON секреты) и инсталляторе.
- **Итоговая верификация после всех правок:**
  - `cargo fmt --all -- --check` → `0`
  - `cargo clippy --workspace --all-targets -- -D warnings` → `0`
  - `cargo test --workspace` → `0` (**54 passed, 0 failed**, включая валидацию реальными `sing-box.exe v1.14.10` и `xray.exe v26.12.22`)
  - `cargo check -p twine-service` → `0`

---

## 2. Таблица факт-чекинга `docs/PROJECT_AUDIT.md` (Фаза 0)

| Утверждение в `PROJECT_AUDIT.md` | Статус | Фактическая проверка |
|---|---|---|
| 84 Rust-файла (~24.9k строк) + 12 Slint-файлов (~9.9k строк) | **Confirmed** | Ровно **84 `.rs`** (24 922 строки) и **12 `.slint`** (9 887 строк) до правок. |
| `edition = "2024"`, MSRV `1.95`, `clippy::pedantic` | **Confirmed** | `rustc 1.100.1`, `Cargo.toml` соответствует. |
| `sing-box v1.14.10` + `Xray-core v26.12.22` + SHA-256 | **Confirmed** | Реальные версии и SHA-256 (`60B73361...`, `AE822A90...`) полностью совпали с `twine-ipc` и `docs/core-schemas.md`. |
| Чистота `twine-core` (нет WinAPI / GUI) | **Confirmed (с оговоркой)** | В `twine-core/Cargo.toml` ноль прямых WinAPI/GUI-зависимостей (`windows-sys` тянется только транзитивно через `tokio`/`reqwest` на Windows-таргете). |
| `archive/hero-ip-and-sparkline/` вырезана из билда | **Confirmed** | Ноль ссылок в `crates/` и `apps/`. |
| Базовые проверки (`fmt`, `clippy`, `50 passed`) | **Confirmed** | До правок: ровно **50 passed, 0 failed**; после добавления регрессионных тестов безопасности: **54 passed, 0 failed**. |
| «Безопасность `twine-svc.exe`: проверка SHA-256, запрет disk-write и non-loopback биндов» | **Discrepancy → Fixed** | Обнаружены обход через регистр JSON-ключей Go, обходы allowlist (`inbounds`, `endpoints`, UNC-пути), TOCTOU и fallback на `find_cores_dir()`. **Исправлено.** |
| «Kill Switch (TUN)» реализован | **Discrepancy → Hardened** | Тумблер `kill_switch_enabled` ранее нигде не читался, а падение ядра не отслеживалось (`try_wait()` не вызывался). Добавлен live-контроль процессов + мгновенный детект обрыва + fail-closed/автореконнект (см. замечание про WFP ниже). |
| «Zero SSD Wear» (нет лишних записей на диск) | **Partially True → Fixed** | Ядра действительно работают без `cache_file`/`log.output` через `stdin`, но `finish_connect` делал лишний `fsync` `settings.json`, а реконнект пересоздавал `sysproxy-backup.json`. **Исправлено.** |
| Инсталлятор `installer/twine.iss` устанавливает и удаляет `TwineService` | **Discrepancy → Fixed** | `twine.iss` передавал `install`/`start`/`stop`/`uninstall`, а `twine-svc.exe` принимал только `--install`/`--uninstall`. **Исправлено с обеих сторон.** |

---

## 3. Реестр найденных и исправленных проблем безопасности (Фаза 1)

### 3.1 Привилегированный сервис `twine-svc.exe`, IPC и инсталлятор

| ID | Severity | Проблема и местоположение | Внесённое исправление |
|---|---|---|---|
| **SEC-01** | **Critical** | Обход политики `twine-ipc` через регистронезависимый JSON-парсер Go (`"Log": {"Output": ...}`) и дубликаты ключей (`crates/twine-ipc/src/security.rs`). | Введена рекурсивная проверка дубликатов ключей с точностью до регистра (`reject_case_insensitive_duplicates`) и полностью регистронезависимый allowlist (`get_ci`). |
| **SEC-02** | **Critical** | Риск LPE через подмену директории ядер: `resolve_fixed_cores_dir()` (`apps/service/src/main.rs`) искал `C:\vendor\cores` через `ancestors().skip(1)` и падал в `find_cores_dir()` (`TWINE_CORES_DIR` / CWD) под `LocalSystem`. | Удалён fallback на `find_cores_dir()`; в release проверяются строго `<exe_dir>\vendor\cores` и `<exe_dir>\cores` (`ancestors` закрыт под `#[cfg(debug_assertions)]` + проверка `Cargo.toml`). |
| **SEC-03** | **Critical** | TOCTOU между `verify_file_sha256` и `Command::spawn` + риск DLL-hijacking в `twine-svc.exe` (`apps/service/src/{main.rs,pipe_server.rs}`). | В `main()` добавлен `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`. В `twine-ipc` добавлен `open_and_verify_sha256` с `FILE_SHARE_READ` (блокирует запись/удаление); открытые хэндлы удерживаются в `handle_start` поверх `runner.start()`. |
| **SEC-04** | **Critical** | Пробелы в валидации конфигов под `SYSTEM`: `sing-box` `inbounds[].listen`, `endpoints[]` (`tailscale`/`state_directory`), `services[]`, `v2ray_api`, слабый `clash_api.secret`, CORS `*`, UNC-пути `\\attacker\share\x.srs` и NTFS ADS (утечка Net-NTLM `SYSTEM`), `tls.certificate_path`/`acme`; в `Xray` — `api`, `reverse`, `dokodemo-door`, `ext:` UNC-пути, `certificateFile`/`keyFile`, `XrayOnly` на сервисе (`crates/twine-ipc/src/security.rs`, `apps/service/src/pipe_server.rs`). | Переведён на строгий top-level и structural allowlist для `sing-box` и `Xray`; рекурсивный запрет файловых/дисковых ключей; блокировка UNC/device-префиксов, NTFS ADS и симлинков; обязательный `127.0.0.1:<port >= 1024>` и `secret >= 16`; проверка совпадения портов с планом; запрет `XrayOnly` в `twine-svc.exe`. |
| **SEC-05** | **High** | Pipe squatting (`CreateNamedPipeW` без `FILE_FLAG_FIRST_PIPE_INSTANCE`), широкий `PIPE_SDDL` без SACL, отсутствие проверки процесса-клиента и проверки сервера со стороны GUI, DoS при 4 соединениях и гонка PID reuse в watchdog (`apps/service/src/pipe_server.rs`, `crates/twine-win/src/ipc_client.rs`). | Добавлены `FILE_FLAG_FIRST_PIPE_INSTANCE` на первый инстанс, SACL `S:(ML;;NW;;;ME)`, лимит 16 воркеров, немедленное закрепление хэндла клиента (`OpenProcess`) с проверкой имени/пути `twine.exe`, фиксация `last_os_error()` до `LocalFree`. В `ipc_client.rs` — `SECURITY_SQOS_PRESENT \| SECURITY_ANONYMOUS` + проверка `GetNamedPipeServerProcessId` (`twine-svc.exe`). |
| **SEC-06** | **High** | Рассинхронизация флагов `installer/twine.iss` (`install`/`start`/`stop`/`uninstall`) и `apps/service/src/main.rs` (`--install`/`--uninstall`), проглатывание ошибки `change_config` и фиксированный sleep `800ms` в `uninstall_service`. | `twine-svc.exe` поддерживает обе формы флагов + `--start`/`--stop`; `twine.iss` обновлён на `--install`/`--uninstall`; `change_config` пробрасывает ошибку; `uninstall_service` ждёт реального `ServiceState::Stopped`. |
| **SEC-07** | **High** | Незащищённый Named Pipe `single_instance.rs` (`\\.\pipe\twine-ui-activate` без DACL/remote-reject/first-instance, DoS через `"__QUIT_LISTENER__"`), а также риск инъекции `--proxy-guard` через URI-схему и произвольный `backup_path` (`single_instance.rs`, `cleanup.rs`, `main.rs`). | Pipe скоупирован по пользователю с Owner-only SDDL + `S:(ML;;NW;;;ME)` + `PIPE_REJECT_REMOTE_CLIENTS` + `FILE_FLAG_FIRST_PIPE_INSTANCE`, удалён `"__QUIT_LISTENER__"`, клиент использует `SECURITY_ANONYMOUS`, URI-схемы регистрируются как `"<exe>" --deep-link "%1"`, а `run_proxy_guard` игнорирует внешний путь и всегда использует фиксированный `%LOCALAPPDATA%\Twine\sysproxy-backup.json` после валидного `OpenProcess`. |
| **SEC-08** | **High** | Неквалифицированные вызовы `Command::new("sc.exe" / "ipconfig" / "netsh")` в `crates/twine-win/src/cleanup.rs` (CWD/portable-dir hijacking) и PID-reuse в `terminate_pid`. | Все системные утилиты резолвятся строго из `%SystemRoot%\System32\...`; `terminate_verified_pid` проверяет канонический путь процесса по открытому хэндлу перед `TerminateProcess`. |
| **SEC-09** | **Medium** | `scripts/fetch-cores.ps1` пропускал проверку SHA-256 уже лежащих на диске `.exe`. | Запинены и проверяются SHA-256 самих `sing-box.exe` и `xray.exe` как при распаковке, так и при наличии на диске. |

### 3.2 Сетевая приватность, утечки, парсеры, хранилище и Zero SSD Wear

| ID | Severity | Проблема и местоположение | Внесённое исправление |
|---|---|---|---|
| **SEC-10** | **Critical** | `kill_switch_enabled` был заглушкой; `WinCoreRunner::state()` не проверял `try_wait()`, а падение ядра оставляло UI в статусе `Connected` с тихой утечкой трафика (`process.rs`, `connect.rs`, `mod.rs`). | `WinCoreRunner::state()` проверяет `try_wait()` обоих ядер (`sing-box` и `xray`) и чисто гасит вторую половину тандема. Добавлена мгновенная детекция обрыва по закрытию `/traffic` WS + 3-секундный liveness-контроль. При включённом `Kill Switch` Proxy/Mixed остаётся fail-closed с немедленным алертом и автореконнектом; при выключенном — UI честно переходит в `Disconnected`. *(Примечание: для жёсткой блокировки TUN-трафика на уровне ядра ОС при краше самого `sing-box` в будущем рекомендуется отдельный WFP-саблейер в `twine-svc.exe`.)* |
| **SEC-11** | **High** | Полная утечка IPv6-трафика и IPv6 DNS мимо TUN (`tun-in` содержал только IPv4 `172.19.0.1/30`, `crates/twine-core/src/builder/singbox.rs`). | В `tun.address` добавлен ULA-префикс `fdfe:dcba:9876::1/126` (`["172.19.0.1/30", "fdfe:dcba:9876::1/126"]`) — валидировано реальным `sing-box.exe check`. |
| **SEC-12** | **High** | 100% утечка DNS провайдеру в режиме чистого `Xray-core` (`domainStrategy: "IPIfNonMatch"` без блока `dns`, `crates/twine-core/src/builder/xray.rs`). | В `Global` выставлен `"domainStrategy": "AsIs"`; для `build_standalone` и `build_balancer_standalone` добавлен явный блок `"dns"` (удалённый DoH через прокси + прямой резолв строго для домена самого сервера и `BypassRuCis`) — валидировано реальным `xray.exe run -test`. |
| **SEC-13** | **High** | SSRF (loopback/LAN/169.254.169.254/редиректы с HTTPS→HTTP даунгрейдом), отправка `x-hwid` по HTTP и неограниченное чтение HTTP-ответов (OOM / gzip-bomb) в `fetcher.rs`, `assets.rs`, `updater.rs`, `url_test.rs`, `parser/mod.rs`. | Введена единая проверка SSRF (`validate_remote_url_static` + `resolve_and_validate_public_addrs` с пиннингом IP + `safe_redirect_policy` макс. 5 хопов без даунгрейда), запрет `x-hwid` по `http://`, потоковое чтение с жёсткими лимитами (4 MiB подписки / 2000 узлов, 64 MiB ассеты + проверка magic `"SRS"`, 512 KiB updater + валидация `https://github.com/<repo>/releases/...`, 256 KiB Ookla + валидация хоста). |
| **SEC-14** | **High** | Секреты (UUID, пароли, WireGuard `private_key`, Reality-ключи) отображались и копировались в `RawJsonView` открытым текстом (`preview.rs`, `routing.rs`). | В `CompiledPreview::from_plan` включено маскирование секретов в `"<REDACTED>"` по умолчанию; для валидации бинарниками (`handle_validate_raw_preview`) используется отдельный `build_unredacted` строго в RAM. |
| **SEC-15** | **Medium** | Clash API WS передавал секрет в `?token=` вместо `Authorization: Bearer`, отсутствовало ограничение CORS, не кодировались path-параметры (`clash_api.rs`, `singbox.rs`). | WS переведён на заголовок `Authorization: Bearer <secret>`, path-параметры экранируются через `utf8_percent_encode`, в `sing-box` `clash_api` добавлены `"access_control_allow_origin": ["http://127.0.0.1"]` и `"access_control_allow_private_network": false`. |
| **SEC-16** | **Medium** | Утечка секретных URL подписок и токенов в `reqwest::Error`, RAM-логах и "sanitized" `Twine-Diagnostics-*.txt` (`fetcher.rs`, `assets.rs`, `routing.rs`, `ui_sync.rs`). | `FetchError`/`AssetError` очищают URL через `err.without_url()`, `routing.rs` логирует только хост, а `build_diagnostics_report` прогоняет строки через `sanitize_diagnostics_line` (маскирует URL-пути, `token=`/`secret=`/`password=`, `Bearer`, UUID). |
| **SEC-17** | **Medium** | Неполный TUN Anti-Loop для тандемного Auto-Select (`target_members[1..]`), отсутствие `domain_resolver` для DoH-хостов, незеркалированные `Direct`-правила в FakeIP (`planner.rs`, `singbox.rs`). | `SingBoxTarget::Tandem` принимает `&[&Node]` (все домены/IP участников попадают в исключения); для не-IP `remote_server` выставляется `domain_resolver`; пользовательские `Direct`-домены зеркалируются перед FakeIP catch-all. |
| **SEC-18** | **Medium** | Неатомарная замена файлов (`remove_file` перед `rename`), лишний `save_settings` на каждом `Connect`, пересоздание `sysproxy-backup.json` (и окно утечки) при реконнекте, неограниченный/невалидируемый импорт бэкапов (`store.rs`, `assets.rs`, `connect.rs`, `backup.rs`, `extras.rs`). | Убран `remove_file` перед `fs::rename` + уникальные `.tmp`-имена; убран лишний `save_settings` в `finish_connect`; системный прокси удерживается при бесшовном реконнекте; добавлена семантическая санитизация `TwineSettingsExportV1`/`TwineBackupV1`, лимит размера файла импорта (4/16 MiB) и сохранение локальных OS-флагов. |
| **SEC-19** | **Medium** | Невалидируемый `xhttpSettings.extra` (возможность пробросить `downloadSettings`/`allowInsecure`) и пробелы парсеров (`port == 0`, пустые креды, смешанный регистр `vmess://`/`ss://`, IPv6 loopback placeholder, невалидные схемы `support-url`). | В `xray.rs` добавлен `sanitize_xhttp_extra` (allowlist безопасных ключей); исправлены проверки в `uri.rs`, `parser/mod.rs` (`IpAddr`), `headers.rs`. |

### 3.3 Аудит всех `unsafe` Win32 FFI блоков (`crates/twine-win`)

| ID | Severity | Проблема и местоположение | Внесённое исправление |
|---|---|---|---|
| **SEC-20** | **High** | Heap out-of-bounds read при чтении `CF_UNICODETEXT` без `GlobalSize` + утечка `HGLOBAL` при ошибках `GlobalLock`/`SetClipboardData` (`crates/twine-win/src/clipboard.rs`). | Длина сканирования строго ограничена `GlobalSize(hglobal) / 2`; добавлен `GlobalFree` на ветках ошибок. |
| **SEC-21** | **Medium** | Опасности времени жизни в `SetWindowSubclass` (`window_nav.rs`, `tray_icon.rs`): реентрантный UAF, утечка при повторной установке, double-free при переиспользовании `HWND`, отсутствие проверки `hwnd_raw == 0`. | Переведены на `Rc<...>` + уникальный монотонный `subclass_id` + прямое снятие `RemoveWindowSubclass` по паре `(proc, subclass_id)` в `Drop` (без `GetWindowSubclass`, т.к. `comctl32.dll` v5.82 без манифеста v6 не экспортирует её по имени) + временное клонирование `Rc` в callback + guard `hwnd_raw == 0`. |

### Пост-аудит исправления (2026-12-26)
- **`service_ctl.rs` / `connect.rs`**: `install_service_elevated_with_cancel()` переведён на `ShellExecuteExW` (`SEE_MASK_NOCLOSEPROCESS`) с ожиданием завершения, проверкой кода выхода и отменой; `ensure_service_ready_for_tun()` различает таймаут недоступности службы и несовпадение `IPC_PROTOCOL_VERSION`.
- **Отмена подключения (`WAIT` ↔ `CANCEL` / `STOPPING`)**: добавлен `ConnectCancelState` (`SharedConnectCancel`) в обход занятого канала `rx`, атомарный откат `ServiceIpcClient::stop()` / `runner.stop()` внутри `spawn_blocking` при отмене, сохранение `kill_switch_holding`, кликабельные кнопки отмены в `app.slint` и `tray.slint`.
- **Анимация трея**: в `tray.slint` добавлен `reveal-shell` (fade + scale + slide от края панели задач через `position_and_show_flyout() -> bool`), единый `hide_tray_flyout()` на всех 7 точках скрытия и `AtomicU64`-таймер в `main.rs` против гонок при быстром переоткрытии.
| **SEC-22** | **Medium** | `GetMessageW(...).as_bool()` зацикливается при ошибке `-1`, утечка `HDC` при ошибке `CreateDIBSection`, лишний `unsafe impl Send + Sync` (`crates/twine-win/src/tray_icon.rs`). | Исправлено на `.0 > 0`, `ReleaseDC` вызывается безусловно до `?`, добавлена проверка `is_invalid()`, убран лишний `unsafe impl`. |
| **SEC-23** | **Medium** | Нарушение предусловия MSDN для `GetDIBits` (`hbm` оставался выбранным в `hdc_mem`), непроверенные GDI-хэндлы и `saturating_mul` вместо `checked_mul` (`crates/twine-win/src/{qr.rs,icons.rs}`). | `SelectObject(hdc_mem, old)` перенесён до `GetDIBits`; добавлены проверки `is_invalid()` и `checked_mul` с лимитом размеров. |
| **SEC-24** | **Low** | Безусловный `Arc::from_raw` при ошибке `CancelMibChangeNotify2` (`net_watch.rs`) и отсутствие повторной проверки `kind == REG_SZ` + `len` в `sysproxy.rs`. | `Arc::from_raw` вызывается только при `CancelMibChangeNotify2().is_ok()`; `query_sz` проверяет `kind == REG_SZ` и ограничивает срез по `len`. |

---

## 4. Фаза 2 (Задача №2): Работа и стабильность подключения (Tasks 6–8)

### 4.1 Итоги проверки совместимости с `twine-ipc/src/security.rs`
- Все легитимные конфигурации, порождаемые `TandemPlanner::plan` (`Auto`/`SingBox`/`Xray`, `TUN`/`Mixed`, `Rule`/`Global`/`Direct`, `RealIP`/`FakeIP`, `WireGuard`, `xhttp`), **проходят** ужесточённую политику `validate_plan_security` — закреплено новым кросс-крейтовым тестом `real_planner_outputs_across_modes_pass_service_security_policy` в `crates/twine-ipc/tests/policy.rs`.

### 4.2 Реестр найденных и исправленных проблем подключения и стабильности

| ID | Severity | Проблема и местоположение | Внесённое исправление |
|---|---|---|---|
| **CONN-01** | **Critical** | **Xray-core v26.12.22 полностью отвергает `allowInsecure: true` (`EXIT=23`)** (`crates/twine-core/src/builder/xray.rs`). Любой узел с `insecure: true` ломал чистый Xray, тандем и целый батч URL-проб. | `insert_security_settings` больше не эмитит `allowInsecure: true`, возвращая понятный `BuildError::UnsupportedByXray` (валидировано тестом). |
| **CONN-02** | **Critical** | **Ловушка Kill Switch fail-closed** (`apps/desktop/src/controller/connect.rs`): после падения ядра с включённым `kill_switch_enabled` системный прокси оставался включённым, `is_connected()` возвращал `false`, а клик по `ToggleConnect` снова вызывал `connect()` вместо сброса прокси. | Добавлен флаг `kill_switch_holding`; в состоянии fail-closed клик по кнопке подключения (или выключение Kill Switch) чисто снимает системный прокси, останавливает `proxy_guard` и сбрасывает баннер. |
| **CONN-03** | **High** | **`SingBoxConfigBuilder::build_url_test_batch` клал WireGuard в `outbounds[]` вместо `endpoints[]` (`EXIT=1`)** (`crates/twine-core/src/builder/singbox.rs`), что роняло весь батч из 15 узлов. | WireGuard маршрутизируется в `endpoints[]` аналогично `build()` и `build_urltest()` (подтверждено реальным `sing-box.exe check`). |
| **CONN-04** | **High** | **Ошибки `build_xray_dns` на IPv6-литералах (`EXIT=23`), `final_action == Direct`, `direct_server` и балансировщиках** (`crates/twine-core/src/builder/xray.rs`). | Добавлено экранирование `[ipv6]` в `https://[...]/dns-query`, тег `"dns-in"` и явные routing-правила (`direct_server` → `direct`, остальной DoH → `proxy`/`auto-balancer` даже при `final_action == Direct`). Также добавлена регистронезависимая дедупликация ключей в `sanitize_xhttp_extra`. |
| **CONN-05** | **High** | **Утечка `sysproxy` при падении реконнекта (`keep_sysproxy == true`) + зависание в `"Reconnecting..."`** на ранних `return` в `connect()` (`apps/desktop/src/controller/connect.rs`). | `fail_connect()` снимает `sysproxy` и `proxy_guard` (если не активен `kill_switch_holding`); ранние `return` заменены на `fail_connect(...)`. |
| **CONN-06** | **High** | **Коллизия `xray_http_port = mixed_port.saturating_add(1)` при `mixed_port == 65535`** (`apps/desktop/src/controller/connect.rs`). | `handle_save_mixed_port` ограничен диапазоном `1024..=65534`, а в `build_context` добавлен защитный фолбэк `65534` при `u16::MAX`. |
| **CONN-07** | **High** | **Синхронная запись `stdin` до запуска читателей `stdout`/`stderr`** могла вызывать дедлок на больших конфигах (`crates/twine-win/src/process.rs`). | В `validate_core_config` и `spawn_core` запись `stdin` вынесена в отдельный поток после запуска pipe readers; при ошибке `job.assign_child` процесс принудительно убивается и ожидается. |
| **CONN-08** | **High** | **Гонка `probe_gen` и устаревшие тики пингов/спидтестов** перезатирали прогресс/кнопку отмены нового запуска и воскрешали удалённые подписки (`apps/desktop/src/controller/{mod.rs,probe.rs}`). | Добавлен монотонный `probe_gen` во все `UiCommand::Probe*`/`Speed*`; устаревшие сообщения и сообщения для удалённых подписок отбрасываются. |
| **CONN-09** | **High** | **`drain_service_logs_loop` навсегда замирал после рестарта `twine-svc.exe`** (`since_seq` desync) и спамил пайп без backoff (`protocol.rs`, `pipe_server.rs`, `ipc_client.rs`, `controller/mod.rs`). | В `ServiceResponse::Logs` добавлен `instance_id` (сброс `last_seq` при смене инстанса сервиса) и экспоненциальный backoff (1s → 8s) + 3s таймаут. |
| **CONN-10** | **High** | **`IPC_PROTOCOL_VERSION` не проверялся** — устаревший `twine-svc.exe` не обновлялся автоматически; IPC-вызовы не имели таймаута (`apps/desktop/src/controller/connect.rs`). | Сохраняется `service_protocol_version`, `ensure_service_ready_for_tun()` автообновляет сервис при несовпадении; все `ServiceIpcClient` вызовы обёрнуты в `tokio::time::timeout`. |
| **CONN-11** | **Medium** | **DNS-парсинг `sing-box` ломался на `https://` URL в `remote_server` и хостнейме в `direct_server`** (`crates/twine-core/src/builder/singbox.rs`, `extras.rs`). | Добавлен `parse_doh_endpoint` (`server`, `server_port`, `path`), bootstrap `"type": "local"` для не-IP `direct_server`, и отклонение пробелов в `handle_save_dns_config`. |
| **CONN-12** | **Medium** | **TOCTOU-гонка `reserve_free_port` и отсутствие `Drop`-гарда у эфемерных батчей** (`crates/twine-win/src/{process.rs,probe.rs}`, `connect.rs`). | Добавлен `reserve_free_port_guards(count)` (удержание `TcpListener` до старта ядра) и `EphemeralCoreGuard` с `kill()+wait()` в `Drop`. |
| **CONN-13** | **Medium** | **Последовательный резолв до 16 серверов (до 32с задержки)** и отсутствие фильтра `0.0.0.0`/`127.0.0.1`/`::`/`::1` в `route_exclude_address` (`controller/mod.rs`, `singbox.rs`). | `resolve_target_ips` дедуплицирует домены и резолвит все параллельно под общим таймаутом 3с; `collect_server_cidrs` и `build_urltest` фильтруют loopback/unspecified/multicast IP и снимают `[...]` у IPv6. |
| **CONN-14** | **Medium** | **Обрыв `/traffic` WS после сна оставлял телеметрию мёртвой**, `WM_POWERBROADCAST` срабатывал дважды, `build_context` падал на GUI `xray.exe` в TUN/Mixed (`connect.rs`, `extras.rs`, `clash_api.rs`). | При живом ядре после EOF потока `start_telemetry_streams` перезапускается автоматически; добавлен отдельный `last_power_resume` debounce (5с); убран фолбэк на локальный `xray.exe` в TUN/Mixed. |
| **CONN-15** | **Medium** | **Безлимитные `read_line` / удержание capacity в `LogRingBuffer`**, несбалансированный таймаут download+upload/Ookla, и пропуск первых 4с в `NetworkChangeWatcher` (`process.rs`, `ring_buffer.rs`, `url_test.rs`, `net_watch.rs`). | Лимит 8 KiB на строку лога + `shrink_to_fit()` после truncate; единый `deadline` (60%/40% и макс. 5с на Ookla discovery); немедленная готовность `NetworkChangeWatcher` при старте (`u64::MAX`). |

### 4.3 Итоговая верификация после Фазы 2
- `cargo fmt --all -- --check` → `0`
- `cargo clippy --workspace --all-targets -- -D warnings` → `0`
- `cargo test --workspace` → **`56 passed, 0 failed`** (включая валидацию реальными `sing-box.exe v1.14.10` и `xray.exe v26.12.22`)
- `cargo check -p twine-service` → `0`

---

## 5. Пост-аудит исправления: чистый TUN, иконки процессов и полные Geo-базы (2026-12-30)

План: `docs/superpowers/plans/2026-12-29-tun-routing-icons-geo.md`.

| ID | Область | Найденная первопричина | Внесённое исправление |
|---|---|---|---|
| **TUN-01** | Чистый `TUN` (Win11) | `stack: "mixed"` зависал по TCP через Public Firewall на `twine-tun0` (10.45 с timeout против 0.23 с через `mixed-in`); безусловный IPv6-адрес `fdfe:dcba:9876::1/126` при IPv4-only сети вызывал сбросы `Connection was reset`; отсутствовали `find_process: true`, сырой `port: 53 hijack-dns`, зеркалирование `Direct`-доменов в DNS (`RealIP`) и сброс зависшего loopback System Proxy. | Переход на `stack: "gvisor"` + `mtu: 9000` + `endpoint_independent_nat: true`; IPv4-only TUN-адрес при `PreferIpv4`/`Ipv4Only` + `AAAA` `NOERROR` (для `PreferIpv6`/`Ipv6Only` сохраняется dual-stack); `find_process: true`; `{"port": 53, "action": "hijack-dns"}`; зеркалирование `Direct`-правил (домены и `geosite`) в `dns.rules` в `RealIP` и `FakeIP`; сброс Twine loopback `ProxyServer` (`reset_if_twine_owned`) при старте чистого `TUN`. |
| **ROUTE-01** | Комбинированные правила | В `sing-box` разные типы матчеров внутри одного правила объединялись по `AND`, а в `Xray` `domain` + `ip` в одном правиле также давали `AND` (правило `Ru` не срабатывало). | В `SingBoxConfigBuilder` многоматчерные правила компилируются в `{"type": "logical", "mode": "or", "rules": [...]}`; в `XrayConfigBuilder` `domain` и `ip` разделяются на два отдельных OR-правила; в `route.rule_set` подключаются только реально используемые `.srs`. |
| **ICON-01** | Иконки процессов | `resolve_icon_for_entry` искал пути `.exe` только в снимке запущенных процессов; закрытые приложения (`Discord.exe`, `Gemini.exe`, `Comfy Desktop.exe`) теряли иконки, а промахи навсегда кэшировались как `None`. | Добавлен быстрый поиск установленных `.exe` через реестр Windows (`App Paths`, `Uninstall` `DisplayIcon`/`InstallLocation` включая Squirrel `app-*`, `MuiCache`), потокобезопасное извлечение чётких 32×32 иконок через `ExtractIconExW` (fallback: `SHGetFileInfoW`), монотонный `known_process_paths`, персистентные `RoutingProfile.process_icon_hints` (пишутся только при правке правил) и запрет кэширования `None`. |
| **GEO-01** | Полные Geo-базы | Автодополнение использовало 15 жёстких строк вместо скачанных `geosite.dat` (1 572 категории) и `geoip.dat` (261 регион); `SingBoxConfigBuilder` игнорировал `geosite_tags`/`geoip_tags`; чистый `Xray` не получал `XRAY_LOCATION_ASSET`. | Добавлен чисто-Rust protobuf-парсер `crates/twine-core/src/storage/geo_dat.rs` (с защитой от усечённых/битых файлов и лимитом 128 МиБ); умное ранжирование + названия стран/сервисов + счётчик в заголовке поповера; однократная атомарная компиляция выбранных тегов через `sing-box.exe rule-set compile` в `rules/compiled/*.srs` (0 записей на SSD при повторных подключениях, полная совместимость с `twine-svc.exe` и лимитом IPC 2 МиБ, авто-инвалидация при обновлении `.dat`); передача `XRAY_LOCATION_ASSET` в `WinCoreRunner` для чистого `Xray`. |
| **UI-01** | Белая вспышка при холодном старте | `window.show()` показывал пустой белый Win32 HWND и белый titlebar до первого кадра Slint и 120-мс таймера `set_window_dark_titlebar`. | В `show_main_window` добавлено мгновенное скрытие через `DWMWA_CLOAK`, синхронная установка `DWMWA_USE_IMMERSIVE_DARK_MODE` + `DWMWA_CAPTION_COLOR` и заливка DC цветом холста (`#171717` / `#F3F3F3`), снятие `DWMWA_CLOAK` строго после первого `RenderingState::AfterRendering` (с защитным fallback-таймером). |

### Итоговая верификация (2026-12-30)
- `cargo fmt --all -- --check` → `0`
- `cargo clippy --workspace --all-targets -- -D warnings` → `0`
- `cargo test --workspace` → **`73 passed, 0 failed`** (`twine-core`: 42, `twine-ipc`: 6, `twine-win`: 16, `twine-desktop`: 9; включая реальные `sing-box.exe check`, `sing-box.exe rule-set compile`, `xray.exe run -test` и `twine-ipc` policy check для `gvisor` + logical-OR + `compiled/*.srs`)

---

## 5. Фаза 3 (Задача №3): UI, системный трей, формы, хоткеи, автозапуск и упаковка (Tasks 9–10)

### 5.1 Проверенные базовые инварианты
- Все **126** callback'ов `Logic` в `apps/desktop/ui/globals.slint` подключены в `apps/desktop/src/main.rs` (0 потерянных).
- В `apps/desktop/src/main.rs` **0** `.unwrap()` (единственный `.expect` на создании Tokio runtime).
- В `crates/twine-win/src/tray_icon.rs` **0** утечек `HICON` / `HDC` / `HBITMAP` (все хэндлы освобождаются на всех ветках возврата и при выходе из цикла сообщений).
- Синхронизация `TrayApp` `Theme.dark_mode` / `Theme.accent_idx` работает на старте и при переключениях; `autostart.rs` корректно квотирует путь с пробелами.
- Отрицательные координаты мониторов в `position_and_show_flyout` обрабатываются без переполнения (`i32::midpoint`).

### 5.2 Реестр найденных и исправленных UI, трей- и packaging-багов

| ID | Severity | Проблема и местоположение | Внесённое исправление |
|---|---|---|---|
| **UI-01** | **Critical** | **`select-overlay` был объявлен *позади* `NodeEditorDialog`** (`apps/desktop/ui/app.slint`): все выпадающие списки внутри редактора сервера (Protocol, Transport, XHTTP mode, Security) открывались под модалкой и были невидимы/некликабельны. | `select-overlay` перенесён в самый конец `AppWindow` (поверх всех модальных диалогов). |
| **UI-02** | **Critical** | **Двухшаговые подтверждения сбросов** (`confirm-reset-settings`, `confirm-factory-reset` в `settings.slint`, `confirm-delete` в `subscriptions.slint`) не сбрасывались при уходе со страницы — допускали случайный сброс одним кликом при возврате. | Добавлены `in property <bool> is-active` + сброс флагов подтверждения в `changed is-active` и `changed page-idx`/`changed sub-page`. |
| **UI-03** | **High** | **Приоритет `Esc` и утечка глобальных хоткеев сквозь модалки** (`apps/desktop/ui/app.slint`): `Esc` закрывал `NodeEditorDialog`, оставляя `SelectOverlay` висеть; `Ctrl+1..5`/`F5`/`Alt+Left`/`Alt+Right` срабатывали под открытыми модалками. | `Esc` сначала закрывает верхние dropdown-оверлеи, при закрытии модалок вызывается `close-all-menus()`, добавлен guard `any-modal-open` для глобальных хоткеев. |
| **UI-04** | **High** | **Гонка при открытии настроек подписки из бургер-меню** (`app.slint`): выставлялся `pending-edit-sub-id` *до* ответа контроллера, из-за чего мелькали старые данные предыдущей подписки. | Убраны преждевременные `pending-edit-sub-id`/`sub-sub-page` в `app.slint` — переход выполняет `handle_open_subscription_settings` после загрузки данных. |
| **UI-05** | **High** | **Оптимистичные переключения несовместимых режимов `TUN/Mixed + Xray`** сохранялись в `settings.json` и убивали активный туннель до проверки совместимости (`apps/desktop/src/controller/connect.rs`). | Проверка `(inbound_mode, core_mode)` выполняется *до* изменения настроек и отключения; при отказе UI (`AppData`) откатывается к предыдущему значению. |
| **UI-06** | **High** | **`handle_import_backup` не синхронизировал тему, акцент, `editing_routing_id`, `selected_rule_id`, `active_auto` и кэши пингов/скоростей** (`apps/desktop/src/controller/extras.rs`). | Полная синхронизация `dark_mode`, `Theme`, `refresh_accent_visuals()`, сброс временных кэшей/выделений и корректный `disconnect()` при пустом бэкапе. |
| **UI-07** | **High** | **Архивные серверы оставались активными, в Hero и в пулах Auto-Select** (`controller/{mod.rs,auto_select.rs}`). | Добавлена фильтрация `!is_node_archived` в `active_node()`, `sub_group_members()` и `global_group_members()`. |
| **UI-08** | **High** | **`HighResTimerGuard` удерживался при запуске с `--minimized` и не восстанавливался при ЛКМ по трею / втором запуске** (`apps/desktop/src/main.rs`). | `high_res_slot` переведён на `Arc<Mutex<...>>`, начальный захват отключён при `start_hidden`, при ЛКМ и `SingleInstance` восстановлении таймер перезахватывается и отправляется `WindowVisibility(true)`. |
| **UI-09** | **Medium** | **Дублирующийся `WM_RBUTTONUP | WM_CONTEXTMENU` в трее** (риск мгновенного закрытия flyout) и суррогатное обрезание UTF-16 tooltip на 127 юнитах (`crates/twine-win/src/tray_icon.rs`). | `RightClick` вызывается только по `WM_RBUTTONUP`; перед обрезанием `tip_wide` проверяется висячий high-surrogate (`0xD800..=0xDBFF`). |
| **UI-10** | **Medium** | **`animation-tick()` продолжал работать при скрытом окне** (`conn-fade`/`busy-fade`/LED pulse в `app.slint`), rail indicator игнорировал `reduce-motion`. | Анимации подключения и пульс LED привязаны к `root.window-revealed`, rail indicator уважает `Theme.reduce-motion`. |
| **UI-11** | **Medium** | **`RawJsonView` без пометки о маскировании секретов, устаревший JSON при навигации и прыгающая кнопка Copy** (`raw_json.slint`, `app.slint`). | Добавлена пометка `Secrets redacted`, автообновление при `changed settings-show-raw-json`, `min-width: 96px` у кнопки Copy. |
| **UI-12** | **Medium** | **Профили в `TrayApp` устаревали при правках в Routing**; O(N×S×M)-поиск архивных узлов в `sync_tray_ui`; сброс `auto_now_label` при смене группы/ошибке (`routing.rs`, `ui_sync.rs`, `mod.rs`, `extras.rs`). | `handle_activate/create/delete_routing_profile` вызывают `sync_full_ui()`, `sync_tray_ui` строит `HashSet<Uuid>` один раз, `auto_now_label` очищается при смене группы и ошибке `get_proxy_now`. |
| **UI-13** | **Medium** | **Баги в Routing (`was_active` при `None`, частичная мутация при невалидном CIDR в списке)** и контрастность `text-muted` (`routing.rs`, `theme.slint`). | `was_active` проверяется через `active_routing_index() == pos`, добавление записей сначала валидируется на клоне; `text-muted` скорректирован (`#9a9a9a` dark / `#5f5f5f` light). |
| **UI-14** | **Medium** | **Неограниченный `FLAG_CACHE` на неизвестных кодах стран и `NaN` в `scale_factor`** (`textures.rs`), лишние разделители в `node_editor.slint`. | Неизвестные коды схлопываются в `"__GLOBE__"`, добавлен `scale_factor.is_finite()`, исправлены `show-divider`. |
| **UI-15** | **Medium** | **`autostart.rs`**: `RegOpenKeyExW` вместо `RegCreateKeyExW`, игнорирование ошибок удаления и проверка только `len > 0`; `build-release.ps1` без `-Recurse`; `twine.iss` без `AppMutex`/`CloseApplications`. | Исправлены все три файла (`RegCreateKeyExW`, `ERROR_FILE_NOT_FOUND`, `REG_SZ && len > 2`, `-Recurse`, `AppMutex=Local\TwineDesktopSingleInstance`, `CloseApplications=yes`). |

---

## 6. Что осталось на следующие шаги (неблокирующие улучшения / рефакторинг)

1. **Релизная папка `dist/`:** пересобрать portable-пакет скриптом `scripts/build-release.ps1` (сейчас на диске лежит старая папка `dist\Twine-0.1.0-win64-portable\` с legacy-путём `cores\` без `vendor\cores\` и `SHA256SUMS.txt`), добавить файл `LICENSE`.
2. **Опциональные улучшения по UI/UX:**
   - Живое применение переключателя глобального хоткея `Ctrl+Alt+T` (с показом ошибки конфликта `GetLastError()`) и регистрация хоткея на постоянно живом окне `WinTrayIcon`.
   - Показ inline `error-text` прямо внутри `NodeEditorDialog`, более строгая валидация UUID/ключей WireGuard и очистка скрытых draft-полей.
   - Углублённый `focus()` на `FocusScope` в `tray.slint` при открытии flyout (для `Esc`), вызов `position_and_show_flyout` с учётом `GetDpiForMonitor` и перемещение/настройка до `show()`.
   - Перенос `auto_tag -> node_name` карты из скомпилированного плана в `Controller` (для 100% точности подписи Auto-Select в смешанных группах `native + xhttp`).
   - Дальнейшее углубление WCAG-контраста для светлого `Emerald`/`Amber` и белого текста на тёмных акцентах.
   - Удаление dead code (`halftone_timer`, `TwinePulseDots`).
3. **Опциональные улучшения по Фазам 1–2:**
   - WFP-саблейер в `twine-svc.exe` для аппаратной блокировки утечек при краше самого `sing-box` в чистом TUN-режиме.
   - Мониторинг падения `xray.exe` в тандеме внутри `twine-svc.exe` без ожидания 3с опроса GUI.
   - DPAPI-шифрование `subscriptions.json`, выбор файла/шифрование `twine-backup.json`, визуальный бейдж `Insecure TLS` и поддержка `RoutingPreset::AdBlock` в чистом `Xray`.
