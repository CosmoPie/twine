# Twine Architecture

**Twine** — нативный VPN/прокси-клиент для Windows 11 на Rust + Slint с архитектурой, изначально подготовленной к переносу всей бизнес-логики на Android (`UniFFI`).

## 1. Слои Cargo Workspace

```text
apps/desktop (twine.exe / Slint 1.19)
       │  mpsc commands / invoke_from_event_loop
       ▼
crates/twine-core (100% кроссплатформенный Rust, без WinAPI/GUI)
       │  Platform traits (CoreRunner, SystemProxyAdapter, ProcessEnumerator, RuleAssetManager)
       ▼
crates/twine-win (Windows 11)   ◄──►  apps/service (twine-svc.exe, Этап 5, Named Pipe IPC)
       │
       ▼
vendor/cores: sing-box.exe (v1.14.10) + xray.exe (v26.12.22)
```

Будущий Android-мост (Этап 7): `crates/twine-ffi` (`uniffi 0.33`) экспортирует DTO, команды и callback-интерфейсы поверх `twine-core` без внесения FFI-ограничений в саму библиотеку.

---

## 2. Двойное ядро и тандем `sing-box + Xray`

### Матрица режимов (`CoreMode`)

| Режим | Узел | Исполняемые ядра |
|---|---|---|
| `Auto` *(по умолчанию)* | Совместим с `sing-box` (VLESS Reality/Vision/WS/gRPC, VMess, Trojan, SS, Hysteria2, TUIC) | Только `sing-box.exe` |
| `Auto` | `xhttp` (`splithttp`), `mkcp`, Xray-специфичные параметры (`xhttpSettings.extra`, VLESS encryption) | Тандем: `sing-box.exe` → локальный SOCKS5 (`127.0.0.1:<ephemeral>`, `udp: true`, одноразовый auth) → `xray.exe` |
| `sing-box` | Любой совместимый | Только `sing-box.exe` (для `xhttp` UI предупреждает и предлагает `Auto`) |
| `Xray` | Любой совместимый | Только `xray.exe` с локальными `geosite.dat`/`geoip.dat` |

### Усиленный TUN Anti-Loop в тандеме (Windows 11)

На Windows атрибуция процесса по имени (`process_name`) в TUN может запаздывать и приводить к петле трафика или дедлоку. Поэтому в режиме `Auto + TUN + xhttp` используется **тройная защита**:

1. `route.auto_detect_interface: true` в `sing-box`.
2. Правило верхнего приоритета по **полному пути** именно нашего бинарника `xray.exe`:
   `{ "process_path": ["<full_path_to_xray.exe>"], "action": "route", "outbound": "direct" }`.
3. **Детерминированное исключение IP прокси-сервера**: перед стартом тандема адрес удалённого сервера (если это домен — резолвится напрямую) добавляется в `ip_cidr -> direct` и/или `tun.route_exclude_address`, а домен сервера резолвится через прямой `default_domain_resolver`.

---

## 3. TUN DNS на Windows 11 (Этап 5)

- **По умолчанию используется `RealIP`** — максимальная совместимость с играми, античитами, корпоративным ПО и **0 зависимости от `cache_file`**.
- `FakeIP` вынесен в опциональное расширение (строго в RAM, без записи `cache.db` на диск).

---

## 4. Нулевой износ SSD (жёсткое ограничение)

1. **`sing-box` `cache_file` строго запрещён** (никакого `cache.db` / bbolt на диске).
2. **`.srs` и `.dat` базы правил** скачиваются вручную или по расписанию и подключаются строго как `"type": "local"`.
3. **Логи ядер (`stdout`/`stderr`) и живая телеметрия** (Clash API WebSocket `/traffic`, `/connections`, `/memory`) хранятся исключительно в ограниченных кольцевых буферах в RAM.
4. **Передача конфигов ядрам:**
   - `xray.exe`: через `stdin` (`xray run -config stdin:`) — 0 файлов на диске.
   - `sing-box.exe`: если `v1.14.10` не поддерживает `-c stdin`, используется прагматичная однократная запись `runtime-config.json` строго в момент явного `Connect` (и 0 записей во время сессии).
5. **Хранение настроек и подписок:** атомарная запись только при явных действиях пользователя (Connect, сохранение настроек, импорт/обновление подписки или баз правил).

---

## 5. Диагностика, пингер и трей (Этап 4)

- **Активные соединения:** WebSocket `/connections` локального Clash API (`127.0.0.1:<ephemeral>`, Bearer `secret`).
- **Батчевый URL-delay тест для `xhttp`:** вместо спавна отдельного `xray.exe` на каждый узел поднимается **один эфемерный `xray run -config stdin:` на батч из 10–20 `xhttp`-узлов** (разные локальные порты и outbounds в одном JSON), проводится параллельный HTTP 204 замер, после чего процесс немедленно завершается.
- **Фоновая работа в трее (Slint 1.19):**
  - Event loop запускается через `slint::run_event_loop_until_quit()`, чтобы приложение не завершалось при скрытии главного окна.
  - На Этапе 4 сначала оценивается встроенный `SystemTrayIcon` из Slint 1.19; переход на `tray-icon` + `muda` выполняется только если встроенного API не хватит для динамических подменю переключения узлов.

---

## 6. Безопасность Windows Service (`twine-svc.exe`, Этап 5)

- Защищённый Named Pipe (`\\.\pipe\twine-service`) с проверкой DACL (доступ только текущему авторизованному пользователю / Administrators).
- **Фиксированный путь и проверка SHA-256:** сервис запускает `sing-box.exe` и `xray.exe` строго из фиксированной директории установки после верификации их SHA-256.
- **Валидация конфигов от GUI:** сервис отклоняет любой конфиг, содержащий поля записи на диск (`experimental.cache_file.enabled == true`, `log.output`, сторонние файловые пути).
