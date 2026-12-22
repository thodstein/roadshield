---
description: Выполнить веху ТЗ RoadShield (1–6 или 2.1–2.4) силами профильных субагентов с проверкой
agent: roadshield-lead
subagent: false
---

Выполни веху (этап) ТЗ RoadShield v1.2.1: **$ARGUMENTS**

Если аргумент не указан — возьми ближайшую незавершённую веху из `PROGRESS.md`.

Порядок:

1. Открой `docs/requirements/TZ-v1.2.1.txt` (разделы 10–11 для вехи), `PROGRESS.md`, `docs/AGENTS-MEMORY.md`, `AGENTS.md`. Загрузи навык `roadshield-project` и профильные навыки вехи. Если `$ARGUMENTS` — не номер, а описание, сопоставь его с вехой ТЗ и действуй так же.
2. Выпиши точный чек-лист требований вехи и критерии приёмки (DoD) в `todowrite`.
3. Запусти `architect` для плана/контрактов и параллельно `explore` для карты текущего кода.
4. Реализуй веху волнами, максимально используя профильных субагентов:
   - веха 1: `android-dev` + `core-network-dev` (+ `worker-dev` при необходимости);
   - веха 2: `android-dev` + `core-network-dev`;
   - веха 3: `core-warp-dev` + `core-network-dev`/`core-storage-dev`;
   - веха 4: `worker-dev` + `core-network-dev` + `android-dev`;
   - веха 5: `core-health-dev` + `core-network-dev` + `android-dev`;
   - веха 6: `android-dev` + `core-storage-dev` + `core-health-dev` + `core-network-dev`;
   - вехи 2.1–2.4: `desktop-dev` (+ `protocol-researcher` по необходимости).
     Не давай двум субагентам одновременно менять одни файлы.
5. Проверки обязательны: `node scripts/vpn-gates.mjs`, профильные тесты/сборки (`.\gradlew.bat testDebugUnitTest assembleDebug`, `cd worker; npm run typecheck`, `cargo check`/`cargo test`/`npm run build`), `vpn_validate_singbox`/`vpn_check_pac` для артефактов. Финально — `qa-verifier` и `security-reviewer` параллельно; все замечания Critical/High исправить.
6. Не переходи к следующей вехе. Обнови `PROGRESS.md` (веха ✅, журнал, следующий шаг) и `docs/AGENTS-MEMORY.md`.
7. Отчёт: чек-лист требований (выполнено/нет + доказательство), изменённые файлы, результаты команд, блокеры (если тулчейн отсутствует — честно `BLOCKED` с деталями), следующий шаг.
