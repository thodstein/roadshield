---
description: Генератор конфигов sing-box RoadShield: правила маршрутизации, DNS, AmneziaWG, Per-Service Outbound, AI Geo-Leak Guard, валидация по эталону
agent: core-network-dev
subagent: true
---

Задача по генератору `sing-box` JSON (зона `core-network/`, генератор конфигов): $ARGUMENTS

Если задача не указана — сверь текущий генератор с эталоном `docs/reference/roadshield-v1.2.1-reference.json`, исправь расхождения и прогони тесты.

Обязательно:

- Загрузи навыки `singbox-config`, `roadshield-routing`, `testing-quality-gates`; прочитай эталонный JSON и ТЗ §4.
- Инварианты: теги `primary-auto-out`, `telegram-out`, `claude-out`, `ai-general-out`, `youtube-out`, `warp-amnezia-out`, `cf-worker-vless-out`, `direct-out`, `ai-leak-guard-block`; правила с разными семействами матчеров — только `type: "logical"`, `mode: "or"`; `youtube-out` — строго `warp-amnezia-out` / `direct-out` (никогда Worker); AmneziaWG `s1=0, s2=0, h1..h4=1..4`, `jc` 3–6, `jmin` 40–60, `jmax` 80–120; DNS без утечек (`hijack-dns`, `dns-proxy` для AI/Telegram, `dns-direct` для `.ru` и остального, `dns-bootstrap` 77.88.8.8); mixed inbound `0.0.0.0:10808` только с авторизацией; Clash API `127.0.0.1:9090` со случайным секретом; плейсхолдеры вместо секретов; Data Saver (`rs-ads-block`, `dns-block`), `.srs` rule_set, пользовательские домены и Per-Service Outbound.
- Никакого Python, `TODO`/заглушек/моков, захардкоженных секретов. Эталон не менять.
- Проверки: unit-тесты генератора против эталона + `vpn_validate_singbox` (через плагин или `node scripts/test-vpn-toolkit.mjs`) на сгенерированном конфиге; при наличии Gradle — `.\gradlew.bat :core-network:testDebugUnitTest`.
- Верни: файлы, результаты проверок (команда/exit code), риски, следующий шаг.
