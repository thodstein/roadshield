---
description: Задача по Cloudflare Worker RoadShield (worker/): VLESS/WS, ProxyIP, typecheck, проверка и деплой-инструкции
agent: worker-dev
subagent: true
---

Задача по Cloudflare Worker (зона `worker/`): $ARGUMENTS

Если задача не указана — проверь `worker/` (typecheck, инварианты VLESS/WS/ProxyIP/секретов) и устрани найденные дефекты.

Обязательно:

- Загрузи навыки `cloudflare-worker-vless` и `testing-quality-gates`, прочитай `docs/requirements/cloudflare-worker-guide.txt`, `worker/src/index.ts`, `worker/wrangler.toml`, `worker/README.md`, `docs/reference/roadshield-v1.2.1-reference.json` (outbound `cf-worker-vless-out`).
- Соблюдай: обычный HTTP → `200 "Service status: OK"`; WebSocket upgrade → VLESS; UUID только из `env.UUID` (секрет Wrangler), никогда в `wrangler.toml [vars]`/коде/репозитории; никакого Global API Key; UDP только DNS:53; fallback ProxyIP; early data 2048 через `Sec-WebSocket-Protocol`.
- Никакого Python, `TODO`/заглушек/моков в бизнес-логике. Не деплой в Cloudflare без явной просьбы пользователя.
- После изменений: `cd worker; npm run typecheck` — 0 ошибок; при необходимости локальный тест протокола (Node/TypeScript, без Python); `node scripts/vpn-gates.mjs`.
- Верни: файлы, что сделано, команды/результаты проверок (PASS/FAIL/BLOCKED), риски, следующий шаг.
