# Twine Core Schemas Reference (`sing-box v1.14.10` & `Xray-core v26.12.22`)

Все примеры ниже проверены реальными бинарниками из `vendor/cores/` (`sing-box.exe check -c ...` и `xray.exe run -test -c ...`).

## 1. Зафиксированные версии и SHA-256

| Ядро | Версия | Архив (SHA-256) | Бинарник `.exe` (SHA-256) | `stdin`-конфиг |
|---|---|---|---|---|
| **sing-box** | `v1.14.10` | `d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77` | `60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663` | `sing-box run -c stdin` (**проверено, OK**) |
| **Xray-core** | `v26.12.22` | `911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d` | `ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb` | `xray run -config stdin:` (**проверено, OK**) |

*(Прагматичный фоллбэк: если в конкретном сценарии сервис или запуск потребует файл для `sing-box`, допускается однократная запись `runtime-config.json` строго в момент `Connect`.)*

---

## 2. Критичные изменения синтаксиса (чего НЕ писать)

### `sing-box v1.14.10`
- **УДАЛЕНЫ** поля `sniff`, `sniff_override_destination`, `sniff_timeout`, `domain_strategy` внутри `inbounds[]` → использовать правила в `route.rules`: `{"action": "sniff"}`.
- **УДАЛЁН** legacy outbound `"type": "dns"` → использовать правило `{"protocol": "dns", "action": "hijack-dns"}`.
- **ОБЯЗАТЕЛЕН** `route.default_domain_resolver` (строка с тегом DNS-сервера или объект), если outbounds/DNS используют домены.
- **НОВЫЙ формат `dns.servers`:** явные типы `{"type": "udp" | "https" | "tls" | "local", "tag": "...", "server": "..."}` (без legacy `address`).
- **НОВЫЙ формат `dns.rules`:** явный `"action": "route"` рядом с `"server": "..."`.
- **ЗАПРЕЩЕНО в Twine:** `experimental.cache_file` (нулевой износ SSD), `log.output` (логи только в stdout/stderr → RAM), `rule_set` типа `remote` (только локальные `.srs`).

### `Xray-core v26.12.22`
- **УДАЛЕНЫ `settings.vnext` и `settings.servers`!** В v26.12.22 outbound-ы (`vless`, `vmess`, `trojan`, `shadowsocks`) используют **плоский** объект `settings` (`address`, `port`, `id` / `password` / `method` / `encryption` напрямую в `settings`).
- **УСТАРЕЛ (deprecated) outbound `"protocol": "blackhole"`:** Xray предупреждает о миграции на `freedom` + блокирующее правило. В тандеме он вообще не нужен (блокировка выполняется в `sing-box` через `{"action": "reject"}`), а в чистом режиме Xray следует отслеживать миграцию.
- **`xhttp` транспорт:** задаётся через `"streamSettings": { "network": "xhttp", "xhttpSettings": { "path": "...", "host": "...", "mode": "auto", "extra": ... } }`.

---

## 3. Эталонные проверенные конфиги

### 3.1. `sing-box` Standalone (System Proxy, VLESS + Reality, Clash API, 0 SSD writes)

Валидация: `sing-box.exe check -c ...` → `EXIT=0`.

```json
{
  "log": { "level": "info", "timestamp": true },
  "dns": {
    "servers": [
      { "type": "udp", "tag": "dns-direct", "server": "1.1.1.1" },
      { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "proxy" }
    ],
    "rules": [
      { "domain_suffix": ["local", "lan"], "action": "route", "server": "dns-direct" }
    ],
    "final": "dns-remote",
    "strategy": "prefer_ipv4"
  },
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "proxy",
      "server": "example.com",
      "server_port": 443,
      "uuid": "00000000-0000-0000-0000-000000000000",
      "flow": "xtls-rprx-vision",
      "tls": {
        "enabled": true,
        "server_name": "www.microsoft.com",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": {
          "enabled": true,
          "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          "short_id": "01234567"
        }
      }
    },
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "auto_detect_interface": true,
    "default_domain_resolver": "dns-direct",
    "rules": [
      { "action": "sniff" },
      { "protocol": "dns", "action": "hijack-dns" },
      { "ip_is_private": true, "action": "route", "outbound": "direct" }
    ],
    "final": "proxy"
  },
  "experimental": {
    "clash_api": {
      "external_controller": "127.0.0.1:9090",
      "secret": "twine-ephemeral-secret"
    }
  }
}
```

### 3.2. Тандем `Auto` (TUN + усиленный Anti-Loop + `RealIP` DNS → `xray.exe` `xhttp`)

#### Часть A: `sing-box` (фронт: TUN, Split-DNS RealIP, `.srs`, `.exe`-правила, Clash API)
Валидация: `sing-box.exe check -c ...` → `EXIT=0`.

```json
{
  "log": { "level": "info", "timestamp": true },
  "dns": {
    "servers": [
      { "type": "udp", "tag": "dns-direct", "server": "1.1.1.1" },
      { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "xray-tandem" }
    ],
    "rules": [
      { "domain": ["vpn.example.com"], "action": "route", "server": "dns-direct" }
    ],
    "final": "dns-remote",
    "strategy": "prefer_ipv4"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "interface_name": "twine-tun0",
      "address": ["172.19.0.1/30"],
      "mtu": 9000,
      "auto_route": true,
      "strict_route": true,
      "stack": "gvisor",
      "endpoint_independent_nat": true,
      "route_exclude_address": ["198.51.100.10/32"]
    }
  ],
  "outbounds": [
    {
      "type": "socks",
      "tag": "xray-tandem",
      "server": "127.0.0.1",
      "server_port": 10808,
      "version": "5",
      "username": "twine",
      "password": "ephemeral-random-password"
    },
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "auto_detect_interface": true,
    "find_process": true,
    "default_domain_resolver": "dns-direct",
    "rules": [
      { "action": "sniff" },
      { "protocol": "dns", "action": "hijack-dns" },
      { "port": 53, "action": "hijack-dns" },
      { "process_path": ["C:\\dev\\twine\\vendor\\cores\\xray.exe"], "action": "route", "outbound": "direct" },
      { "ip_cidr": ["198.51.100.10/32"], "action": "route", "outbound": "direct" },
      { "ip_is_private": true, "action": "route", "outbound": "direct" }
    ],
    "final": "xray-tandem"
  },
  "experimental": {
    "clash_api": {
      "external_controller": "127.0.0.1:9090",
      "secret": "twine-ephemeral-secret"
    }
  }
}
```

#### Часть B: `xray.exe` (бэкенд-мост для `xhttp`, передаётся через `xray run -config stdin:`)
Валидация: `xray.exe run -test -config stdin:` → `Configuration OK.` (`EXIT=0`).

```json
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "tag": "tandem-socks-in",
      "listen": "127.0.0.1",
      "port": 10808,
      "protocol": "socks",
      "settings": {
        "auth": "password",
        "accounts": [{ "user": "twine", "pass": "ephemeral-random-password" }],
        "udp": true,
        "ip": "127.0.0.1"
      }
    }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {
        "address": "198.51.100.10",
        "port": 443,
        "id": "00000000-0000-0000-0000-000000000000",
        "encryption": "none"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "reality",
        "realitySettings": {
          "serverName": "www.microsoft.com",
          "fingerprint": "chrome",
          "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          "shortId": "01234567"
        },
        "xhttpSettings": {
          "path": "/api/v1/stream",
          "host": "www.microsoft.com",
          "mode": "auto"
        }
      }
    }
  ]
}
```
