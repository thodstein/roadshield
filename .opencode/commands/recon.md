---
description: Разведка текущего состояния RoadShield: карта файлов, окружение, статус вех и гейтов без изменений кода
agent: roadshield-lead
subagent: false
---

Проведи быструю разведку состояния проекта RoadShield (read-only, без изменений файлов). Фокус (если указан): $ARGUMENTS

1. Прочитай `AGENTS.md`, `PROGRESS.md`, `docs/AGENTS-MEMORY.md` и (при необходимости) релевантные разделы `docs/requirements/TZ-v1.2.1.txt`.
2. Собери карту репозитория: какие модули/каталоги реально существуют (`worker/`, `core-network/`, `core-warp/`, `core-health/`, `core-storage/`, `app/`, `desktop/`, `scripts/`, `docs/`, `.opencode/`), какие файлы ключевые, что отсутствует.
3. Проверь состояние проверок без правок: `node scripts/vpn-gates.mjs`, `node scripts/test-vpn-toolkit.mjs`, `cd worker; npm run typecheck` (если установлены зависимости), наличие `gradlew.bat`/Android SDK, `cargo`/Rust, `scripts/setup-dev-env.ps1 -Check`.
4. Если полезно — запусти параллельно `explore` (карта кода) и `architect` (оценка пробелов и следующий шаг).
5. Верни сжатый отчёт: статус вех, что готово/чего нет, результаты проверок (PASS/FAIL/BLOCKED), окружение (что установлено/чего не хватает), риски и рекомендуемый следующий шаг. Файлы не меняй.
