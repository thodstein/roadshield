---
name: proxy-pac-windows
description: Раздача прокси на ноутбук Windows (Hotspot Proxy Share): генератор динамического proxy.pac без dnsResolve и с fail-closed AI Guard, локальный PAC-сервер :10809/proxy.pac, mixed inbound :10808 с авторизацией, PowerShell-скрипт roadshield-windows-proxy.ps1. Использовать при работе с PAC, прокси-раздачей и Windows-подключением.
---

# Proxy PAC и раздача на Windows (RoadShield v1.2.1)

## Компоненты

1. **Mixed inbound** в конфиге sing-box: `0.0.0.0:10808` (HTTP + SOCKS5 на одном порту), **обязательно** `users: [{ username, password }]`, `set_system_proxy: false`. Пароль генерируется случайно (`SecureRandom`), хранится в Keystore, не логируется, копируется по кнопке. При выключении VPN порты 10808/10809 закрываются.
2. **Локальный HTTP-сервер PAC**: порт `10809` (по умолчанию), путь `/proxy.pac`, ответ `200`, `Content-Type` для PAC (`application/x-ns-proxy-autoconfig` или `application/javascript`), без кэширования или с коротким кэшем; другие пути → `404`; защита от path traversal; только `GET`/`HEAD`; биндить на локальный интерфейс точки доступа/Wi-Fi (`0.0.0.0:10809` при активной раздаче — чтобы ноутбук в той же сети мог забрать PAC).
3. **Генератор `proxy.pac`** в `:core-network` по эталону `docs/reference/roadshield-v1.2.1-proxy.pac`.
4. **Команда для Windows** в карточке «Раздать на ноутбук»: однострочная PowerShell-команда, согласованная с `scripts/roadshield-windows-proxy.ps1`.

## Эталонный PAC: инварианты

Плейсхолдеры шаблона (подставляются сервером при отдаче):

| Плейсхолдер                 | Значение                                                                         |
| --------------------------- | -------------------------------------------------------------------------------- |
| `{{PHONE_IP}}`              | IP телефона в локальной сети (например `192.168.43.1` при точке доступа Android) |
| `{{PROXY_PORT}}`            | порт mixed inbound, по умолчанию `10808`                                         |
| `{{FULL_TUNNEL_MODE}}`      | `false` — Умный режим (Поездка) / `true` — Весь трафик (Отель Wi-Fi)             |
| `{{AI_GEO_LEAK_GUARD}}`     | `true` — fail-closed для AI/Telegram (нет DIRECT-fallback)                       |
| `{{YOUTUBE_PROXY_ENABLED}}` | `true` — YouTube через WARP UDP на телефоне                                      |

Переменные в эталоне: `PHONE_IP = "192.168.43.1"`, `PROXY_PORT = 10808`, `FULL_TUNNEL_MODE = false`, `AI_GEO_LEAK_GUARD = true`, `YOUTUBE_PROXY_ENABLED = true`, `HTTP_AND_SOCKS_STRICT = "PROXY <ip>:<port>; SOCKS5 <ip>:<port>"`, `HTTP_AND_SOCKS_FALLBACK = HTTP_AND_SOCKS_STRICT + "; DIRECT"`.

**Жёсткие правила PAC:**

- **Запрещён `dnsResolve`** (и любые DNS-вызовы) — только `isPlainHostName`, `dnsDomainIs`, `isInNet`, строковые проверки. Это исключает DNS-утечки и медленный PAC.
- `FindProxyForURL(url, host)` нормализует `host` в нижний регистр, срезает завершающую точку.
- Порядок:
  1. `isPlainHostName(host)`, `localhost`, `PHONE_IP`, `::1`, `[::1]` → `DIRECT`.
  2. IPv4-литерал: приватные (`10/8`, `172.16/12`, `192.168/16`, `127/8`, `169.254/16`) → `DIRECT`; Telegram CIDR (`91.108.4.0/22`, `91.108.8.0/22`, `91.108.12.0/22`, `91.108.16.0/22`, `91.108.20.0/22`, `91.108.56.0/22`, `149.154.160.0/20` в виде `[network, mask]`) → строгий прокси (при AI Guard) или fallback; остальные IPv4 → fallback в Full-режиме, иначе `DIRECT`.
  3. `DIRECT_TLDS` (`.ru`, `.xn--p1ai`, `.su`, `.by`, `.local`, `.lan`) и `DIRECT_SYSTEM_DOMAINS` (Windows Update: `windowsupdate.com`, `update.microsoft.com`, `download.windowsupdate.com`, `dl.delivery.mp.microsoft.com`, `msftconnecttest.com`, `msftncsi.com`) → `DIRECT`.
  4. AI (Claude, OpenAI, Google AI — списки из эталона) → `AI_GEO_LEAK_GUARD ? HTTP_AND_SOCKS_STRICT : HTTP_AND_SOCKS_FALLBACK`.
  5. Telegram и `CUSTOM_PROXY_DOMAINS` (пользовательские домены из Live Domain Sniffer) → то же.
  6. `YOUTUBE_PROXY_ENABLED && YouTube-домены` → `HTTP_AND_SOCKS_FALLBACK`.
  7. Иначе: `FULL_TUNNEL_MODE ? HTTP_AND_SOCKS_FALLBACK : "DIRECT"`.
- Домены (эталон): Claude — `anthropic.com`, `claude.ai`, `claude.com`, `servd-anthropic-website.b-cdn.net`; OpenAI — `openai.com`, `chatgpt.com`, `oaistatic.com`, `oaiusercontent.com`, `auth0.openai.com`, `ai.com`, `sora.com`; Google AI — `gemini.google.com`, `generativelanguage.googleapis.com`, `aistudio.google.com`, `makersuite.google.com`, `alkalimakersuite-pa.clients6.google.com`, `antigravity.google`, `labs.google`, `deepmind.google`, `proactivebackend-pa.googleapis.com`, `geller-pa.googleapis.com`, `flow.google`, `flow.google.com`, `flowmusic.google`, `aisandbox-pa.googleapis.com`, `notebooklm.google.com`, `notebooklm.google`, `jules.google.com`, `studio.firebase.google.com`, `ai.google.dev`; Telegram — `telegram.org`, `t.me`, `tdesktop.com`, `telegra.ph`, `telesco.pe`, `telegram.me`, `cdn-telegram.org`; YouTube — `youtube.com`, `youtu.be`, `googlevideo.com`, `ytimg.com`, `ggpht.com`, `youtubei.googleapis.com`.
- Списки доменов и TLD должны соответствовать эталону и `sing-box`-группам; пользовательские домены подставляются генератором в `CUSTOM_PROXY_DOMAINS` (экранирование строк, без инъекций кода).

## Генерация Windows-команды

Скрипт `scripts/roadshield-windows-proxy.ps1` (не менять без явной просьбы) — параметры:

- `-PhoneIp` (default `192.168.43.1`), `-ProxyPort` (default `10808`), `-PacPort` (default `10809`), `-User`, `-Pass`, `-Mode Pac|Full|EnvOnly`, `-PersistEnv`, `-Off`.
- `-Mode Pac`: проверяет `http://<PhoneIp>:<PacPort>/proxy.pac` (таймаут 3 с), ставит `HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings` `ProxyEnable=0`, `AutoConfigURL=<pacUrl>`, обновляет WinINet (`InternetSetOption` 39 и 37), задаёт `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (`socks5h://...`), `NO_PROXY` для текущей сессии (и в User при `-PersistEnv`).
- `-Mode Full`: `ProxyEnable=1`, `ProxyServer=<ip>:<port>`, `ProxyOverride`, удаляет `AutoConfigURL`.
- `-Mode EnvOnly`: только переменные среды текущей сессии.
- `-Off`: `ProxyEnable=0`, удаляет `AutoConfigURL`, чистит переменные среды (текущие и User), обновляет WinINet.
- Работает без прав администратора (HKCU + env).

Пример генерируемой команды (логин/пароль URL-кодируются):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\roadshield-windows-proxy.ps1 -PhoneIp 192.168.43.1 -ProxyPort 10808 -PacPort 10809 -User rsuser -Pass "<случайный пароль>" -Mode Pac
```

В карточке раздачи показывать: IP, порт, логин/пароль (кнопки копирования), URL PAC `http://<PHONE_IP>:10809/proxy.pac`, кнопку «Скопировать команду для Windows» и отключать раздачу вместе с VPN. Пароль и команду не логировать.

## Проверка

- `vpn_check_pac` (в Code Mode `tools.vpn.check_pac`) или `node scripts/test-vpn-toolkit.mjs`: статический линт (нет `dnsResolve`, есть обязательные переменные/функции) + поведенческая матрица в `node:vm` (AI/Telegram fail-closed, `.ru`/Windows Update → DIRECT, YouTube по флагу, Full-режим, приватные IP, localhost, Telegram CIDR, пользовательские домены).
- Тесты PAC-сервера: `GET /proxy.pac` → 200 и корректный Content-Type/тело без не подставленных `{{...}}`; `POST /proxy.pac` → 405; `/../secret` и прочие пути → 404; пароль раздачи случаен и не попадает в логи; при выключении VPN сервер и сокет закрыты.
- При наличии Gradle: `.\gradlew.bat :core-health:testDebugUnitTest` / `:core-network:testDebugUnitTest`.
