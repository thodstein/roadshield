---
name: singbox-config
description: Генерация и валидация конфигурации sing-box для RoadShield v1.2.1: outbounds, DNS без утечек, логические правила mode or, AmneziaWG, VLESS/WS, mixed inbound, Clash API, rule_set .srs, Data Saver. Использовать при работе с core-network, генератором JSON и его тестами.
---

# sing-box конфигурация RoadShield

Эталон: `docs/reference/roadshield-v1.2.1-reference.json`. Генератор в `:core-network` обязан детерминированно воспроизводить эталон при подстановке параметров профиля. Валидатор: `vpn_validate_singbox` / `node scripts/test-vpn-toolkit.mjs`.

## Структура эталона

- `log`: `{ level: "info", timestamp: true }`.
- `experimental.cache_file`: `{ enabled: true, path: "cache.db", store_fakeip: false }`.
- `experimental.clash_api`: `external_controller: "127.0.0.1:9090"`, `secret: "<LOCAL_CLASH_API_SECRET>"` (в рантайме — случайный секрет).
- `inbounds`:
  - `tun` (`tag: "tun-in"`, `interface_name: "RoadShield-TUN"`, `address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]`, `mtu: 1280`, `auto_route: true`, `strict_route: true`, `stack: "mixed"`);
  - `mixed` (`tag: "mixed-lan-in"`, `listen: "0.0.0.0"`, `listen_port: 10808`, `users: [{ username, password }]`, `set_system_proxy: false`) — **обязательно с авторизацией**.
- `outbounds`: см. `references/outbounds.md`.
- `route`: `auto_detect_interface: true`, `final: "direct-out"`, правила, `rule_set`.

## Инварианты (обязательны)

1. **Разные семейства матчеров не смешивать в одном плоском правиле.** Если в одном правиле объединены `domain_suffix`, `ip_cidr`, `rule_set` и т.п. — только:
   ```json
   { "type": "logical", "mode": "or", "rules": [ { "domain_suffix": [...] }, { "ip_cidr": [...] }, { "rule_set": [...] } ], "outbound": "..." }
   ```
   Каждое вложенное правило содержит ровно одно семейство матчера.
2. **Порядок route.rules** (как в эталоне):
   1. `{ "action": "sniff" }`
   2. `{ "protocol": "dns", "action": "hijack-dns" }`
   3. `{ "ip_is_private": true, "outbound": "direct-out" }`
   4. `{ "rule_set": ["rs-ads-block"], "action": "reject" }` (Data Saver; в эталоне присутствует)
   5. `{ "domain_suffix": [".ru", ".xn--p1ai", ".su", ".by"], "outbound": "direct-out" }`
   6. Claude → `claude-out` (logical or: `domain_suffix` + `rs-anthropic`)
   7. Telegram → `telegram-out` (logical or: `domain_suffix` + `ip_cidr` + `rs-telegram`)
   8. OpenAI → `ai-general-out` (logical or: `domain_suffix` + `rs-openai`)
   9. Google AI → `ai-general-out` (logical or: `domain_suffix` + `rs-google-ai`)
   10. YouTube → `youtube-out` (logical or: `domain_suffix` + `rs-youtube`)
3. **YouTube никогда через Worker**: `youtube-out` — selector только из `warp-amnezia-out` и `direct-out` (в эталоне default `warp-amnezia-out`). Дневной лимит Cloudflare Worker — 100 000 запросов/сутки.
4. **AI Geo-Leak Guard**: `claude-out` и `ai-general-out` включают `ai-leak-guard-block` (type `block`) как fail-closed вариант; при обрыве блокируются только AI-домены.
5. **AmneziaWG для WARP**: `s1=0`, `s2=0`, `h1=1`, `h2=2`, `h3=3`, `h4=4` (совместимость с серверами WARP); `jc` 3–6, `jmin` 40–60, `jmax` 80–120; `peer_public_key` WARP — `bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=`; `reserved` — 3 байта из `client_id` (в эталоне `[0,0,0]`); `mtu: 1280`; `server_port: 2408`; адреса `172.16.0.2/32` + `<WARP_IPV6_ADDRESS>/128`.
6. **VLESS/WS**: `server_port: 443`, `tls.enabled: true`, `server_name: <WORKER_DOMAIN>`, `utls: { enabled: true, fingerprint: "chrome" }`, `transport: { type: "ws", path: "/?ed=2048&proxyip=<CLEAN_PROXY_IP>:443", headers: { Host: "<WORKER_DOMAIN>" }, max_early_data: 2048, early_data_header_name: "Sec-WebSocket-Protocol" }`.
7. **DNS**: см. `references/dns.md`; никаких утечек: `hijack-dns`, финальный `dns-direct`, `independent_cache: true`, `strategy: "prefer_ipv4"`.
8. **`rule_set`**: локальные бинарные `.srs` в `./rules/`: `rs-telegram`, `rs-anthropic`, `rs-openai`, `rs-google-ai`, `rs-youtube`, `rs-ads-block` (все теги должны быть объявлены и использованы).
9. **Плейсхолдеры** (в эталоне/шаблонах): `<LOCAL_CLASH_API_SECRET>`, `<WARP_IPV6_ADDRESS>`, `<WARP_PRIVATE_KEY_X25519>`, `<CLEAN_CLOUDFLARE_IP_OR_WORKER_HOST>`, `<WORKER_UUID>`, `<WORKER_DOMAIN>`, `<CLEAN_PROXY_IP>`, `<SMART_DNS_DOH_HOST>`, `<HOTSPOT_PROXY_USER>`, `<HOTSPOT_PROXY_PASSWORD>`. В реальном конфиге плейсхолдеров быть не должно; секреты приходят из хранилища и не логируются.
10. **Data Saver**: включает `rs-ads-block` (route `reject`, DNS-сервер `dns-block` `rcode://success`, `disable_cache: true`), отключает фоновые проверки Светофора, увеличивает keepalive.
11. **Пользовательские домены** (proxy/direct) и **Per-Service Outbound** добавляются генератором как дополнительные правила/selector-ы, не ломая базовые инварианты. Пользовательское правило имеет приоритет над общим fallback, но не над AI Guard (AI-домены при активном guard остаются fail-closed).
12. **Captive Portal / пауза**: при паузе туннеля конфиг не запускается или блокируется; после подтверждения — режим «Весь трафик» (final/селекторы меняются на туннель, кроме локальных сетей и исключённых приложений).

## Режимы

- **«Умный режим (Поездка)»** (по умолчанию) — эталонный `final: "direct-out"`: в туннель идут только правила Telegram/Claude/OpenAI/Google AI/YouTube и пользовательские домены; остальное (включая базовые Google: Поиск, Gmail, Диск, Карты, Play) — напрямую.
- **«Весь трафик (Отель Wi-Fi)»** — весь трафик в туннель, кроме локальных сетей (`ip_is_private`) и явно исключённых приложений (per-app через `VpnService.Builder.addDisallowedApplication`); генератор меняет `final` на `primary-auto-out` (или эквивалент) и сохраняет fail-closed AI Guard.

## Где искать сервисные домены

Полные списки — в эталоне (`references/service-domains.md` — выдержка). Claude: `anthropic.com`, `claude.ai`, `claude.com`, `servd-anthropic-website.b-cdn.net`. Telegram: `telegram.org`, `t.me`, `tdesktop.com`, `telegra.ph`, `telesco.pe`, `telegram.me`, `cdn-telegram.org` + CIDR `91.108.4.0/22`, `91.108.8.0/22`, `91.108.12.0/22`, `91.108.16.0/22`, `91.108.20.0/22`, `91.108.56.0/22`, `149.154.160.0/20`, `2001:b28:f23d::/48`, `2001:b28:f23f::/48`, `2001:67c:4e8::/48`. OpenAI: `openai.com`, `chatgpt.com`, `oaistatic.com`, `oaiusercontent.com`, `auth0.openai.com`, `ai.com`, `sora.com`. Google AI: `gemini.google.com`, `generativelanguage.googleapis.com`, `aistudio.google.com`, `makersuite.google.com`, `alkalimakersuite-pa.clients6.google.com`, `antigravity.google`, `labs.google`, `deepmind.google`, `proactivebackend-pa.googleapis.com`, `geller-pa.googleapis.com`, `flow.google`, `flow.google.com`, `flowmusic.google`, `aisandbox-pa.googleapis.com`, `notebooklm.google.com`, `notebooklm.google`, `jules.google.com`, `studio.firebase.google.com`, `ai.google.dev`. YouTube: `youtube.com`, `youtu.be`, `googlevideo.com`, `ytimg.com`, `ggpht.com`, `youtubei.googleapis.com`.

## Проверка

- `vpn_validate_singbox` (в Code Mode — `tools.vpn.validate_singbox`) или `node scripts/test-vpn-toolkit.mjs`.
- Unit-тесты генератора против эталона (подстановка тестовых параметров → структурное/семантическое сравнение).
- При наличии Gradle: `.\gradlew.bat :core-network:testDebugUnitTest`.
