---
name: roadshield-routing
description: Умная маршрутизация RoadShield v1.2.1: режимы «Умный/Весь трафик», группы сервисов, Per-Service Outbound, AI Geo-Leak Guard, Smart Quarantine, Network-Aware Profiles, Captive Portal, Data Saver, обновление .srs. Использовать при проектировании и проверке правил маршрутизации на Android, в sing-box, PAC и Desktop.
---

# Маршрутизация RoadShield v1.2.1

## Режимы работы

- **«Умный режим (Поездка)»** (по умолчанию): через туннель идут только целевые домены, IP-диапазоны и выбранные пользователем приложения; остальное — `direct-out`. Базовые сервисы Google (Поиск, Gmail, Google Диск, Документы, Карты, Google Play) намеренно остаются в direct-out (скорость, капча на общих IP WARP).
- **«Весь трафик (Отель Wi-Fi)»**: весь трафик в туннель, кроме локальных подсетей и явно исключённых приложений (банки и т.п.). На новом незнакомом публичном Wi-Fi приложение автоматически предлагает/включает этот режим.
- **Data Saver («Роуминг / Слабый сигнал»)**: DNS-блокировка рекламы и трекеров (`rs-ads-block` → reject, `dns-block`), отключение фоновых проверок Светофора, увеличенные keepalive.

## Сервисные группы и каналы (Per-Service Outbound)

| Группа                                                  | Selector              | Каналы (эталон)                                                                                | Примечание                                                              |
| ------------------------------------------------------- | --------------------- | ---------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| Telegram                                                | `telegram-out`        | `warp-amnezia-out` (default), `cf-worker-vless-out`, `primary-auto-out`                        | UDP/звонки, IP-диапазоны + домены                                       |
| Claude / Anthropic                                      | `claude-out`          | `cf-worker-vless-out` (default), `warp-amnezia-out`, `ai-leak-guard-block`                     | Выделенный чистый IP; **без direct/primary-auto**                       |
| OpenAI / ChatGPT                                        | `ai-general-out`      | `primary-auto-out` (default), `warp-amnezia-out`, `cf-worker-vless-out`, `ai-leak-guard-block` |                                                                         |
| Google AI (Gemini, Antigravity, Flow, NotebookLM, Labs) | `ai-general-out`      | то же                                                                                          | См. список доменов в `singbox-config`                                   |
| YouTube                                                 | `youtube-out`         | `warp-amnezia-out` (default), `direct-out`                                                     | **Никогда Worker** (лимит 100 000 запросов/сутки); опциональный тумблер |
| Всё остальное (Умный)                                   | `direct-out`          | —                                                                                              | `route.final: "direct-out"`                                             |
| AI Guard                                                | `ai-leak-guard-block` | type `block`                                                                                   | Fail-closed при обрыве/переключении                                     |

Пользователь может менять привязку каналов внутри selector-ов (Per-Service Outbound), но инвариант YouTube ≠ Worker и Claude ≠ direct при активном AI Guard не нарушается.

## Правила прямого доступа (Direct)

- Приватные сети: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `fe80::/10` (`ip_is_private: true`).
- Зоны: `.ru`, `.рф`/`.xn--p1ai`, `.su`, `.by`.
- Windows Update и локальные домены в PAC: `windowsupdate.com`, `update.microsoft.com`, `download.windowsupdate.com`, `dl.delivery.mp.microsoft.com`, `msftconnecttest.com`, `msftncsi.com`, `.local`, `.lan` — DIRECT (см. `proxy-pac-windows`).
- Per-App Split Tunneling: `VpnService.Builder.addDisallowedApplication()` для выбранных приложений (банки, Госуслуги, такси, навигаторы, авиа/ЖД); Windows — `process_name` (Telegram.exe, процессы Antigravity, выбранные `.exe`).

## AI Geo-Leak Guard

- Вместо полной блокировки интернета при обрыве блокируются только домены AI-групп (Claude/Anthropic — обязательно; OpenAI/Gemini — опционально по настройке) через `block`-outbound (`ai-leak-guard-block`), чтобы банки/навигаторы/такси продолжили работать.
- В sing-box: `ai-leak-guard-block` присутствует в selector-ах `claude-out` и `ai-general-out`; при обрыве/переключении канала AI-группы переводятся на блок, если нет доверенного канала.
- В PAC: `AI_GEO_LEAK_GUARD=true` → для AI и Telegram доменов возвращается строка `PROXY <phone>:<port>; SOCKS5 <phone>:<port>` **без `DIRECT`** (fail-closed). `DIRECT`-fallback запрещён. `FULL_TUNNEL_MODE` не должен ослаблять этот инвариант.
- Кнопка «Сменить маршрут для Claude» переключает только группу anthropic (Worker ↔ Smart DNS ↔ WARP endpoint), не трогая остальной трафик.

## Светофор сервисов и диагностика

- Проверки через локальный прокси-порт: Telegram, Gemini, Antigravity (через прокси ноутбука/веб), ChatGPT, Claude.
- Зелёный: HTTP 200/301/302/401 (API), нет геоблока/жёсткой капчи, нормальная задержка. Жёлтый: > 1500 мс или Cloudflare Challenge / подозрительный статус. Красный: таймаут, сброс соединения, 403/451.
- Claude Safety: `claude.ai` + `api.anthropic.com`; 403/451/Challenge/заблокированная подсеть → красный + «Высокий риск для аккаунта Claude — смените узел перед входом».
- «Починить связь» (1 тап): диагностика → пересканирование WARP и/или смена пресета AmneziaWG → при неудаче Worker (TCP/443) → повторный Светофор → краткий итог, например «Переключено на WARP 162.159.192.x, 4/5 сервисов доступны».
- IP & DNS Audit: параллельно реальный IP (Direct), выходной IP туннеля (страна/ASN/провайдер) и фактический DNS-резолвер, карточка за ~2 с.
- Live Domain Sniffer: последние 20–30 доменов из кольцевого лога с маршрутом Direct/Proxy/Blocked и кнопкой «+ В туннель» (в пользовательские домены). Пример: добавить `*-pa.googleapis.com` / `lh3.googleusercontent.com` / `storage.googleapis.com` для Google Flow.

## Failover и сеть

- Каскад: WARP + AmneziaWG (UDP, последний успешный эндпоинт) → при неудаче за 4 с (рукопожатие + HTTPS-тест) перебор 3 сохранённых резервных эндпоинтов (таймаут 2 с каждый) → Cloudflare Worker (TCP/443) → Smart DNS (DoH) → ручной узел (VLESS Reality / Hysteria2).
- Тайминги: WARP-старт ≤ 4 с, полный цикл failover ≤ 8 с, холодный старт ≤ 3 с.
- Смена сети (Wi-Fi ↔ 4G/5G, смена вышки): `NetworkCallback` → мягкая проверка туннеля и автопереподключение без участия пользователя.
- **Smart Quarantine**: эндпоинт/ProxyIP, вернувший 403/451/Cloudflare Challenge на проверке Claude/ChatGPT, — в карантин на 24 ч; сканер и «Починить связь» его пропускают; ручной сброс/просмотр в настройках.
- **Network-Aware Profiles**: локально запоминается лучший канал, пресет и эндпоинт для SSID Wi-Fi или MCC/MNC оператора. Если оператор режет UDP — старт сразу с Worker без ожидания таймаута WARP.
- **Captive Portal Helper**: `ConnectivityManager` + `NET_CAPABILITY_CAPTIVE_PORTAL`; при обнаружении — пауза туннеля, уведомление/кнопка «Войти в Wi-Fi», после подтверждения — автоподъём «Весь трафик».

## Обновление баз .srs и вшитые правила

- Базовые домены/IP зашиты в APK/бинарник (локальные `./rules/*.srs`) для автономного первого запуска.
- Кнопка «Обновить базы правил»: загрузка свежих `.srs` **строго через активный туннель**, проверка SHA-256, атомарная замена с откатом при ошибке, дата последнего обновления.

## Инварианты для проверки

См. `singbox-config` (порядок правил, `logical mode: "or"`, DNS) и `proxy-pac-windows` (PAC fail-closed). Валидатор `vpn_validate_singbox` проверяет YouTube без Worker, наличие AI Guard, AmneziaWG-параметры, покрытие сервисных доменов.
