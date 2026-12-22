---
description: Генератор proxy.pac, PAC-сервер, hotspot proxy share и Windows-скрипт RoadShield
agent: core-health-dev
subagent: true
---

Задача по PAC-генератору, PAC-серверу и раздаче прокси на ноутбук: $ARGUMENTS

Если задача не указана — сверь генератор PAC с эталоном `docs/reference/roadshield-v1.2.1-proxy.pac` и проверь PAC-сервер `:10809/proxy.pac` и генерацию команды для Windows.

Обязательно:

- Загрузи навыки `proxy-pac-windows`, `roadshield-routing`, `testing-quality-gates`; прочитай эталонный PAC, `scripts/roadshield-windows-proxy.ps1` и ТЗ §6.
- Инварианты: плейсхолдеры `{{PHONE_IP}}`, `{{PROXY_PORT}}`, `{{FULL_TUNNEL_MODE}}`, `{{AI_GEO_LEAK_GUARD}}`, `{{YOUTUBE_PROXY_ENABLED}}`; **никакого `dnsResolve`**; fail-closed (без `DIRECT`-fallback) для AI (Claude, OpenAI, Google AI) и Telegram при `AI_GEO_LEAK_GUARD=true`; DIRECT для `.ru/.xn--p1ai/.su/.by/.local/.lan`, Windows Update, приватных IP и localhost; YouTube — только по флагу `YOUTUBE_PROXY_ENABLED`; mixed inbound `0.0.0.0:10808` с обязательной авторизацией; PAC-сервер только `GET /proxy.pac`, защита от path traversal, при выключении VPN порты закрываются; пароль раздачи генерируется случайно и не логируется; команда PowerShell согласована с `scripts/roadshield-windows-proxy.ps1 -PhoneIp ... -ProxyPort ... -PacPort ... -User ... -Pass ... -Mode Pac`.
- Никакого Python, `TODO`/заглушек/моков, захардкоженных секретов. Эталон и скрипт не менять без явной просьбы.
- Проверки: `node scripts/test-vpn-toolkit.mjs`, `vpn_check_pac` на сгенерированном PAC; unit-тесты генератора/сервера; при наличии Gradle — `.\gradlew.bat :core-health:testDebugUnitTest`.
- Верни: файлы, результаты проверок, риски, следующий шаг.
