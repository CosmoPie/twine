<div align="center">

<img src="apps/desktop/assets/twine-icon-256.png" alt="Twine" width="88" height="88" />

# Twine

**Мощный роутинг и глубокие настройки прокси в простом нативном интерфейсе для Windows 11.**

**[English](README.md) | [Русский](README.ru.md)**

[![Latest Release](https://img.shields.io/github/v/release/CosmoPie/twine?style=flat-square&color=e11d48)](https://github.com/CosmoPie/twine/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue?style=flat-square)](LICENSE)
[![Windows 11 x64](https://img.shields.io/badge/Windows%2011-x64-0078D4?style=flat-square)](https://github.com/CosmoPie/twine/releases/latest)

</div>

---

В большинстве VPN/прокси-клиентов приходится выбирать: либо предельно простое приложение с одной кнопкой и минимумом настроек, либо сложный инструмент для гиков с ручным редактированием JSON и перегруженным интерфейсом.

**Twine** объединяет оба мира — гибкие профили маршрутизации, правила по приложениям, двойное ядро `sing-box` + `Xray-core`, тонкие настройки DNS и DPI-обхода в быстром, понятном нативном интерфейсе на **Rust** и **Slint** (без Electron).

<p align="center">
  <img src="docs/screenshots/demo.gif" alt="Демонстрация интерфейса Twine" width="820" />
</p>

<details>
<summary>Статичные скриншоты (главное окно и визуальный редактор правил роутинга)</summary>

<p align="center">
  <img src="docs/screenshots/hero-dark.png" alt="Главное окно Twine" width="820" />
</p>

<p align="center">
  <img src="docs/screenshots/routing-dark.png" alt="Визуальный редактор правил роутинга Twine" width="820" />
</p>

</details>

---

## Скачать

Актуальную сборку для Windows 11 (x64) можно скачать в разделе [**Releases**](https://github.com/CosmoPie/twine/releases/latest):

- **Установщик (`Twine-0.1.0-win64-setup.exe`)** — рекомендуемый вариант. Позволяет выбрать папку установки, по желанию ставит службу `TwineService` (TUN работает без ежедневных запросов UAC) и схему `twine://`, а при удалении чисто убирает за собой всё, не затрагивая сторонние программы.
- **Portable (`Twine-0.1.0-win64-portable.zip`)** — распакуйте в любую папку и запустите `twine.exe`. Контрольные суммы приложены в `SHA256SUMS.txt`.

> **Примечание:** так как Twine — независимый open-source проект без платной цифровой подписи, при первом запуске Windows SmartScreen может показать предупреждение (*Подробнее → Выполнить в любом случае*). Вы всегда можете сверить SHA-256 или собрать клиент из исходников самостоятельно.

---

## Особенности

### Нативный автовыбор (Auto-Select)
- **Собственные кнопки автовыбора** прямо над списком серверов — как **внутри каждой подписки**, так и **глобально** сразу по всем провайдерам.
- **Фильтры `Include` / `Exclude` и ключевые слова** — собирайте отдельные пулы (например, *Europe*, *Low Ping* или *Work*) вручную или по части названия; настройки сохраняются при обновлении подписки.
- **Прозрачность работы** — всегда видно, какой именно сервер сейчас выбран автовыбором, плюс кнопка быстрого **перетеста** прямо на главном экране.

### Глубокий визуальный роутинг
- **Несколько профилей роутинга** с мгновенным переключением из главного окна или системного трея.
- **Без ручной правки JSON** — направляйте трафик в **Proxy**, **Direct** или **Block** по приложениям Windows (`.exe` / полный путь), доменам, суффиксам, ключевым словам, IP/CIDR и локальным базам правил (`.srs` / `.dat`).
- **Готовые пресеты** (обход локальной сети, AdBlock, шаблоны регионального сплит-туннелинга), режимы `Rule` / `Global` / `Direct` и свои URL для гео-баз.

### Спидтест и пинг серверов
- **Неблокирующий фоновый спидтест** через **Cloudflare** (5/10 МБ), **CacheFly** (10 МБ) или **Ookla** — пока идёт замер, можно спокойно переключать серверы, подключаться и менять правила.
- **Гибкий замер задержки** — **via Proxy** (`GET`/`HEAD`, keep-alive или double), прямой **TCP** (IPv4/IPv6) и **ICMP** пинг, с возможностью исключать отдельные узлы из пинга или спидтеста.
- **Сортировка по скорости, пингу или имени** независимо для каждой подписки.

### Двойное ядро (`sing-box` + `Xray-core`) без ручной возни
- В режиме **Auto** используется нативный `sing-box` для VLESS (Reality / Vision / WS / gRPC), VMess, Trojan, Shadowsocks, Hysteria2, TUIC и WireGuard.
- Если выбран сервер с **`xhttp` (`splithttp`)** или Xray-специфичными параметрами, Twine сам поднимает тандем `sing-box` + `Xray-core` — при этом сохраняются ваш TUN, Split-DNS и маршрутизация по приложениям.
- При желании всегда можно переключиться вручную на чистый **sing-box** или чистый **Xray**.

### Другие особенности проекта
- **Три режима работы:** `Proxy` (системный прокси с защитой от «залипания» при сбое), `TUN` (полный IPv4 + IPv6 через службу `TwineService` без ежедневных UAC-запросов) и `Mixed` (`Proxy + TUN`).
- **Сеть и обход DPI:** настройка Remote (DoH) и Direct DNS, `RealIP` или `FakeIP` в памяти, Kill Switch, фрагментация TCP/TLS и UDP Noise.
- **Удобная работа с подписками:** импорт по URL, из буфера обмена, Clash YAML, JSON или по **QR-коду** (из файла и прямо с экрана); экспорт подписки в QR; встроенные редакторы серверов и подписок; **Архив** для скрытия лишних узлов.
- **Нативный Windows 11 интерфейс:** собственный скруглённый **Tray Flyout** с поиском серверов и сменой профиля роутинга, тёмная и светлая темы с 6 акцентами, поддержка `reduce-motion`, глобальный хоткей (`Ctrl+Alt+T`), восстановление после сна и отслеживание смены сети.
- **Инструменты для продвинутых пользователей:** инспектор Raw JSON (с авто-маскированием секретов), полный и **settings-only** JSON-бэкап, встроенная очистка сетевых следов, а логи и статистика живут в RAM без фоновых кэш-файлов на диске.

---

## Быстрый старт

1. Установите или распакуйте Twine и откройте приложение.
2. Нажмите **`+`** на панели серверов, чтобы добавить ссылку подписки, URI или QR-код.
3. Выберите режим **Proxy**, **TUN** или **Mixed** сверху, при желании настройте профиль в разделе **Routing** и нажмите **Connect**.

---

## Сборка из исходников

**Требования:** Windows 11 x64, Rust `>= 1.95` (`x86_64-pc-windows-msvc`), Visual Studio 2022 Build Tools (C++ и Windows SDK). *(Inno Setup 6 нужен только для сборки `.exe`-установщика.)*

```powershell
git clone https://github.com/CosmoPie/twine.git
cd twine

# Скачать и проверить по SHA-256 зафиксированные бинарники sing-box и Xray-core
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\fetch-cores.ps1

# Проверить форматирование, линтер и тесты (включая валидацию реальными ядрами)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Собрать portable-релиз (+ флаг -BuildInstaller для сборки setup.exe)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1 -Version 0.1.0
```

Техническая документация: [Архитектура](docs/architecture.md) · [Схемы ядер](docs/core-schemas.md) · [Отчёт аудита безопасности](docs/AUDIT_VERIFICATION_REPORT.md) · [Участие в разработке](CONTRIBUTING.md)

---

## Приватность и безопасность

В Twine нет телеметрии, аналитики и скрытых фоновых загрузок. Проверка обновлений запускается только по нажатию кнопки **Check** в настройках.

Как конфиденциально сообщить об уязвимости: [SECURITY.ru.md](SECURITY.ru.md) ([English](SECURITY.md)).

---

## Участники и благодарности

- **CosmoPie** — создатель и мейнтейнер проекта.
- **Google Antigravity** и **Gemini** — ИИ-ассистенты при разработке, аудите и подготовке релизов.
- Проект опирается на открытые разработки [sing-box](https://github.com/SagerNet/sing-box), [Xray-core](https://github.com/XTLS/Xray-core) и [Slint](https://github.com/slint-ui/slint).

## Лицензия

Распространяется под лицензией **GNU General Public License v3.0 only (`GPL-3.0-only`)** — подробности в [LICENSE](LICENSE), [NOTICE](NOTICE) и [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
