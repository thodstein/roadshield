---
description: Задача по диагностике RoadShield: Светофор сервисов, Claude Safety, IP & DNS Audit, Live Domain Sniffer, «Починить связь», .srs, Data Saver
agent: core-health-dev
subagent: true
---

Задача по модулю `core-health/` (диагностика и здоровье сервисов): $ARGUMENTS

Если задача не указана — возьми незавершённые пункты этапа 5 из `PROGRESS.md`.

Обязательно:

- Загрузи навыки `health-diagnostics`, `roadshield-routing`, `testing-quality-gates`; прочитай ТЗ §5 и §4.
- Реализуй по ТЗ: параллельные проверки 5 сервисов через локальный прокси (Telegram, Gemini, Antigravity, ChatGPT, Claude) лёгкими HEAD/GET без cookies/учётных данных; классификация зелёный (200/301/302/401 API) / жёлтый (>1500 мс или Cloudflare Challenge) / красный (таймаут, сброс, 403/451); Claude Safety для `claude.ai` и `api.anthropic.com` с предупреждением «Высокий риск для аккаунта Claude — смените узел перед входом» и кнопкой «Сменить маршрут для Claude» (только группа anthropic); «Починить связь» (диагностика → пересканирование WARP/смена пресета → Worker → повторный Светофор → итог, с учётом карантина 24 ч); IP & DNS Audit (реальный IP, выходной IP туннеля со страной/ASN, DNS-резолвер, за ~2 с); Live Domain Sniffer (последние 20–30 доменов с маршрутом Direct/Proxy/Blocked и «+ В туннель»); Data Saver (DNS-блокировка рекламы/трекеров, отключение фоновых проверок, увеличенные keepalive); обновление `.srs` строго через активный туннель с SHA-256 и атомарной заменой/откатом; Smart Quarantine запись 403/451/Challenge на 24 ч.
- Никакого Python, `TODO`/заглушек/моков в бизнес-логике, захардкоженных секретов. Сетевые вызовы — с таймаутами, отменой и лимитом размера; в тестах — инжектируемые клиенты.
- Проверки: unit-тесты классификации/сценариев, `node scripts/vpn-gates.mjs`; при наличии Gradle — `.\gradlew.bat :core-health:testDebugUnitTest`.
- Верни: файлы, результаты проверок, риски, следующий шаг.
