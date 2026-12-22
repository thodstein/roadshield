---
name: cloudflare-worker-vless
description: Резервный узел RoadShield — Cloudflare Worker (worker/, TypeScript): VLESS over WebSocket + TLS, early data 2048 через Sec-WebSocket-Protocol, ProxyIP fallback, DNS-over-HTTPS только для UDP:53, секреты через wrangler secret, безопасный деплой (OAuth или ограниченный API Token). Использовать при работе с worker/ и деплоем.
---

# Cloudflare Worker RoadShield (VLESS over WebSocket)

Baseline: `worker/src/index.ts`, `worker/wrangler.toml`, `worker/package.json`, `worker/README.md`. Гайд: `docs/requirements/cloudflare-worker-guide.txt`. ТЗ §3.2.

## Что уже реализовано (baseline)

- `fetch(request, env)`:
  - обычный HTTP (без `Upgrade: websocket`) → `200 "Service status: OK"` (`content-type: text/plain; charset=utf-8`) — не раскрывает, что это прокси;
  - `Upgrade: websocket` → проверка `env.UUID` (hex-формат UUID v4-подобный `8-4-4-4-12`, приводится к нижнему регистру); если не настроен/невалиден → `500 "Misconfigured server"`;
  - `?proxyip=host:port` из URL или `env.PROXY_IP` — fallback ProxyIP;
  - `handleVlessOverWebSocket`: `WebSocketPair`, `server.accept()`, early data из заголовка `sec-websocket-protocol` (base64url), поток `createWebSocketReadableStream`.
- Парсинг VLESS-заголовка (`parseVlessHeader`):
  - минимум 24 байта; `version = buffer[0]`, UUID = байты 1..16; `optLength = buffer[17]`, далее `command` (1 = TCP, 2 = UDP), `port` (2 байта big-endian), `addressType` (1 = IPv4, 2 = domain с длиной, 3 = IPv6), проверка границ буфера на каждом шаге;
  - ответ клиенту: `Uint8Array([version, 0])` + данные.
- TCP: `connect` из `cloudflare:sockets`; при обрыве/пустом ответе (типично для сайтов за Cloudflare: OpenAI, Anthropic) — fallback на ProxyIP (`retryWithProxyIp`), корректное закрытие сокета и WebSocket.
- UDP: **только порт 53**; DNS-запросы length-prefixed (`2 байта длина + DNS-пакет`) через DNS-over-HTTPS `POST https://1.1.1.1/dns-query` (`content-type: application/dns-message`); иной UDP порт → ошибка.
- `parseProxyTarget`: поддержка `[ipv6]:port`, `host:port`, просто `host` (тогда порт = порт назначения).

## Инварианты

1. **UUID никогда не хранится в `wrangler.toml [vars]`, в коде или репозитории.** Только `npx wrangler secret put UUID` (в PowerShell: `$uuid = [guid]::NewGuid().ToString(); $uuid | npx wrangler secret put UUID`). `wrangler.toml` содержит только `name`, `main`, `compatibility_date`, `compatibility_flags = ["nodejs_compat"]`, `[vars] PROXY_IP = ""`.
2. Клиент (sing-box `cf-worker-vless-out`) обращается к Worker так: `server_port: 443`, TLS/SNI = домен Worker, uTLS `chrome`, path `/?ed=2048&proxyip=<CLEAN_PROXY_IP>:443`, `Host: <WORKER_DOMAIN>`, `max_early_data: 2048`, `early_data_header_name: "Sec-WebSocket-Protocol"`. Изменения Worker не должны ломать эту схему.
3. Секреты Cloudflare:
   - ручной деплой с ПК: `npx wrangler login` (OAuth в браузере), без токенов;
   - деплой агентом/CI без браузера: ограниченный API Token по шаблону **Edit Cloudflare Workers** + Account ID в переменных окружения (`$env:CLOUDFLARE_API_TOKEN`, `$env:CLOUDFLARE_ACCOUNT_ID`), не в репозитории;
   - **Global API Key не использовать** никогда;
   - в приложение вводятся только URL Worker + UUID (и ProxyIP), токены Cloudflare в приложение не попадают.
4. Не деплоить и не менять аккаунт Cloudflare без явной просьбы пользователя.
5. Никакого Python, `TODO`/заглушек/моков в бизнес-логике; не ломать существующий рабочий baseline без причины.
6. Ответы с ошибками не должны раскрывать секреты/внутренние детали сверх baseline.
7. Лимит бесплатного тарифа — 100 000 запросов/сутки; YouTube через Worker запрещён (см. `roadshield-routing`).

## Команды

```powershell
cd worker
npm install          # если нет node_modules
npm run typecheck    # tsc --noEmit — обязательно 0 ошибок
npx wrangler login   # ручной деплой (OAuth)
npm run deploy       # wrangler deploy — только по явной просьбе
```

Локальная проверка: `npx wrangler dev` (или `--local`) + клиентский тест на Node.js/TypeScript (без Python): обычный GET → 200 `Service status: OK`; неверный Upgrade/без UUID и т.д.

## Чек-лист изменений Worker

- [ ] `npm run typecheck` — 0 ошибок.
- [ ] `node scripts/vpn-gates.mjs` — нет `UUID` в `[vars]`, нет секретов/TODO/Python.
- [ ] Обычный HTTP → 200 `Service status: OK`.
- [ ] Невалидный/пустой `env.UUID` → 500, без утечки значения.
- [ ] VLESS-заголовок: проверка длины, UUID, command 1/2, типов адресов 1/2/3, границ буфера.
- [ ] UDP только :53; TCP fallback ProxyIP работает; сокеты/WS закрываются.
- [ ] `worker/README.md` актуален (деплой, секреты, ограничения токена).
