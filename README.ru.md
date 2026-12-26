<div align="center">

<img src="apps/desktop/assets/twine-icon-256.png" alt="Логотип Twine" width="96" height="96" />

# Twine

**Нативный двухъядерный VPN/прокси-клиент для Windows 11 на Rust и Slint — без Electron и с нулевым износом SSD.**

**[English](README.md) | [Русский](README.ru.md)**

[![Latest Release](https://img.shields.io/github/v/release/CosmoPie/twine?style=flat-square&logo=github&color=e11d48)](https://github.com/CosmoPie/twine/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Windows%2011-x64-0078D4?style=flat-square&logo=windows11&logoColor=white)](https://github.com/CosmoPie/twine/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-2024%20%2B%20Slint%201.19-orange?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![CI](https://img.shields.io/github/actions/workflow/status/CosmoPie/twine/ci.yml?style=flat-square&label=CI)](https://github.com/CosmoPie/twine/actions/workflows/ci.yml)

</div>

---

## Почему Twine?

Большинство современных десктопных прокси-клиентов тащат за собой тяжёлый Chromium/Electron, постоянно пишут кэш и логи на SSD или заставляют выбирать между `sing-box` и `Xray-core`. **Twine** спроектирован с нуля, чтобы решить все эти проблемы:

- **Нативный Rust + Slint (без Electron и WebView):** быстрый интерфейс с GPU-рендерингом (FemtoVG), тёмная и светлая темы Windows 11, 6 цветовых акцентов, уважение системной настройки `reduce-motion` и собственный скруглённый **Tray Flyout** (`DWMWCP_ROUND`) с минимальным потреблением RAM и CPU.
- **Двойное ядро `sing-box` + `Xray-core` в тандеме (режим `Auto`):**
  - Для протоколов VLESS (Reality/Vision/WS/gRPC), VMess, Trojan, Shadowsocks, Hysteria2, TUIC и WireGuard (`endpoints[]`) запускается чистый **`sing-box v1.14.10`**.
  - При выборе узла с **`xhttp` (`splithttp`)**, DPI-фрагментацией или Xray-специфичными параметрами автоматически поднимается **тандем** (`sing-box` → локальный SOCKS5 с одноразовым паролем → **`Xray-core v26.12.22`**), сохраняя `sing-box` TUN, Split-DNS, локальные `.srs`-правила и маршрутизацию по процессам (`.exe`).
  - **Тройная защита TUN Anti-Loop:** `route.auto_detect_interface`, правило верхнего приоритета по полному `process_path` нашего `xray.exe` и детерминированное исключение IP/CIDR + прямой DNS-резолв активных серверов.
- **Гарантия нулевого износа SSD (Zero SSD Wear):**
  - `cache_file` в `sing-box` **отключён навсегда** (никаких записей `cache.db` / `bbolt`).
  - Логи ядер (`stdout`/`stderr`) и живая телеметрия Clash API (`/traffic`, `/connections`, `/memory`) хранятся строго в ограниченных **кольцевых буферах в RAM**.
  - JSON-конфигурации передаются ядрам напрямую через **`stdin`** (`sing-box run -c stdin`, `xray run -config stdin:`).
  - Базы правил (`.srs` / `.dat`) подключаются строго как `"type": "local"` и обновляются только по явному действию пользователя.
- **Защищённая служба `TwineService` (`twine-svc.exe`):**
  - Работа режимов **TUN** и **Mixed (Proxy + TUN)** с полным IPv4 + IPv6 без ежедневных запросов UAC.
  - Жёсткая проверка зафиксированных **SHA-256** хешей `sing-box.exe` и `xray.exe` с удержанием anti-TOCTOU блокировки файлов, ограничение поиска DLL (`LOAD_LIBRARY_SEARCH_SYSTEM32`), проверка пути процесса-клиента на защищённом Named Pipe и строгий запрет любых полей записи на диск или не-loopback биндов.
- **Идеальный установщик и чистый деинсталлятор:**
  - Корректное обновление поверх работающих `twine.exe` и `TwineService` без ошибок блокировки файлов.
  - Полное удаление мягко закрывает `twine.exe`, останавливает и удаляет `TwineService`, восстанавливает системный прокси Windows (если его включал Twine), чистит ключи реестра Twine без вмешательства в сторонние программы (чужие `happ://` и службы не трогает) и предлагает полностью удалить `%LOCALAPPDATA%\Twine`.

---

## Скриншоты

> Добавьте скриншоты в `docs/screenshots/` (`hero-dark.png`, `tray-flyout.png`), чтобы отобразить интерфейс на этой странице.

| Главное окно (Тёмная тема) | Меню трея Windows 11 |
| :---: | :---: |
| ![Главное окно Twine](docs/screenshots/hero-dark.png) | ![Меню трея Twine](docs/screenshots/tray-flyout.png) |

---

## Основные возможности

- **Режимы входа:** `Proxy` (системный прокси WinINet + внешний сторожевой процесс `--proxy-guard`), `TUN` (`twine-tun0`, IPv4 + IPv6) и `Mixed` (`Proxy + TUN`).
- **Протоколы:** VLESS (`Reality`, `Vision`, `xhttp`, WS, gRPC), VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard.
- **Подписки и серверы:** импорт по URL / URI / Clash YAML / sing-box и Xray JSON, сканирование QR-кода (из файла и с экрана), экспорт в QR, редакторы серверов и подписок, архив узлов, настраиваемые группы **Auto-Select** (глобально и на подписку).
- **Диагностика и замеры:** неблокирующий фоновый пинг (`Proxy GET/HEAD`, `TCP`, `ICMP`), спидтест (`Cloudflare`, `CacheFly`, `Ookla`), инспектор Raw JSON с автоматическим маскированием секретов, бэкап/восстановление (полный и только настройки), встроенная очистка сетевых следов.
- **Интеграция с Windows 11:** single-instance, диплинки `twine://`, автозапуск (`Start minimized`), автоподключение, глобальный хоткей (`Ctrl+Alt+T`), восстановление после сна и отслеживание смены физических сетевых интерфейсов (виртуальные/Wintun адаптеры игнорируются).

---

## Архитектура

```text
apps/desktop (twine.exe — Rust + Slint 1.19 GUI и Tray Flyout)
       │  Tokio mpsc команды / Slint event loop
       ▼
crates/twine-core (100% кроссплатформенный Rust, без WinAPI/GUI)
       │  Платформенные трейты (CoreRunner, SystemProxyAdapter, ProcessEnumerator)
       ▼
crates/twine-win (Win32 FFI, System Proxy, Трей, Job Objects, IPC-клиент)
       │  Защищённый Named Pipe IPC (\\.\pipe\twine-service)
       ▼
apps/service (twine-svc.exe — Windows Service с проверкой SHA-256 и политики конфигов)
       │  stdin JSON конфиг (ноль записей на диск)
       ▼
vendor/cores: sing-box.exe (v1.14.10) + xray.exe (v26.12.22)
```

Подробная техническая документация: [docs/architecture.md](docs/architecture.md) · [docs/core-schemas.md](docs/core-schemas.md) · [docs/AUDIT_VERIFICATION_REPORT.md](docs/AUDIT_VERIFICATION_REPORT.md)

---

## Установка (Windows 11 x64)

Скачайте последний релиз в разделе [**GitHub Releases**](https://github.com/CosmoPie/twine/releases/latest):

### Вариант 1: Установщик (рекомендуется)
1. Скачайте `Twine-0.1.0-win64-setup.exe`.
2. При желании проверьте SHA-256 контрольную сумму в PowerShell:
   ```powershell
   Get-FileHash .\Twine-0.1.0-win64-setup.exe -Algorithm SHA256
   ```
3. Запустите установщик, выберите папку установки и нужные опции (служба `TwineService` для TUN-режима, схема `twine://`, автозапуск, ярлык на рабочем столе).

### Вариант 2: Portable-версия
1. Скачайте `Twine-0.1.0-win64-portable.zip` и `SHA256SUMS.txt`.
2. Распакуйте в любую папку и сверьте контрольные суммы по `SHA256SUMS.txt`.
3. Запустите `twine.exe` (для TUN-режима в portable-версии службу `TwineService` можно установить прямо из интерфейса по одному запросу UAC).

---

## Сборка из исходников

### Требования
- **Windows 11 x64**
- **Rust `>= 1.95`** (`edition = "2024"`, `x86_64-pc-windows-msvc`)
- **Visual Studio 2022 Build Tools** (Разработка классических приложений на C++ / MSVC + Windows 10/11 SDK)
- *(Опционально, для сборки установщика)* **Inno Setup 6** (`ISCC.exe`)

```powershell
# 1. Клонируйте репозиторий
git clone https://github.com/CosmoPie/twine.git
cd twine

# 2. Скачайте и проверьте по SHA-256 зафиксированные ядра sing-box v1.14.10 и Xray-core v26.12.22
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\fetch-cores.ps1

# 3. Прогоните форматирование, линтер и тесты (включая валидацию реальными ядрами)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 4. Соберите верифицированную portable-версию + SHA256SUMS.txt + ZIP
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1 -Version 0.1.0

# 5. (Опционально) Соберите также установщик Inno Setup (dist/Twine-0.1.0-win64-setup.exe)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1 -Version 0.1.0 -BuildInstaller
```

---

## Безопасность и приватность

- **Ноль телеметрии**, аналитики и скрытых фоновых загрузок (проверка обновлений выполняется строго по нажатию кнопки через GitHub Releases API и ничего сама не скачивает).
- Полный предрелизный отчёт об аудите безопасности и исправлениях: [docs/AUDIT_VERIFICATION_REPORT.md](docs/AUDIT_VERIFICATION_REPORT.md).
- Как конфиденциально сообщить об уязвимости: [SECURITY.ru.md](SECURITY.ru.md) ([English](SECURITY.md)).

---

## Участники и благодарности

- **CosmoPie** — создатель и мейнтейнер проекта.
- **Google Antigravity** и **Gemini** — ИИ-ассистенты при разработке, аудите безопасности, рефакторинге и подготовке релизов.

---

## Лицензия

Twine распространяется под лицензией **GNU General Public License v3.0 only (`GPL-3.0-only`)**.
Подробности о лицензиях Slint, `sing-box`, `Xray-core`, гео-баз и всех Rust-зависимостей приведены в [LICENSE](LICENSE), [NOTICE](NOTICE) и [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
