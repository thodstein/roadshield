---
description: Полный quality gate RoadShield: гейты, сборки, тесты, проверка ТЗ и отчёты верификатора/аудитора
agent: roadshield-lead
subagent: false
---

Проведи полный quality gate текущего состояния RoadShield. Фокус (если указан): $ARGUMENTS

1. Прочитай `AGENTS.md`, `PROGRESS.md`, `docs/AGENTS-MEMORY.md`; загрузи навык `testing-quality-gates`.
2. Запусти параллельно:
   - субагента `qa-verifier` — полный прогон всех доступных проверок с доказательствами;
   - субагента `security-reviewer` — аудит изменений/кода на секреты, утечки, криптографию;
   - `node scripts/vpn-gates.mjs` и `node scripts/test-vpn-toolkit.mjs` — сам (или через shell).
3. Проверь, какие модули существуют, и запусти профильные проверки:
   - `worker/`: `npm run typecheck` (при отсутствии `node_modules` — `npm install`);
   - Android (если есть `gradlew.bat`/`gradlew` и Android SDK): `.\gradlew.bat testDebugUnitTest assembleDebug`;
   - `desktop/` (если есть): `cargo check`, `cargo test`, `npm run build`;
   - сгенерированные конфиги/PAC: `vpn_validate_singbox` / `vpn_check_pac`.
4. Если найдены ошибки — исправь их (сам или через профильного субагента) и повтори проверки до зелёного состояния.
5. Убедись, что в репозитории нет `TODO`/`FIXME`/заглушек/моков в бизнес-логике, Python-файлов, захардкоженных секретов и временных файлов.
6. Отчёт: таблица «проверка → команда → exit code → PASS/FAIL/BLOCKED/SKIP», найденные дефекты и их статус, что не удалось проверить из-за отсутствия тулчейна. Обнови `PROGRESS.md` при изменении статуса.
