---
description: Финальная сборка и проверка Definition of Done RoadShield перед релизом
agent: roadshield-lead
subagent: false
---

Подготовь и проверь релиз RoadShield по Definition of Done. Фокус/этап (если указан): $ARGUMENTS

1. Прочитай `AGENTS.md`, `PROGRESS.md`, `docs/AGENTS-MEMORY.md`, разделы 10–11 ТЗ (DoD Этапа 1 и Этапа 2). Загрузи навык `testing-quality-gates`.
2. Запусти параллельно `qa-verifier` (полный прогон проверок и сверка с DoD) и `security-reviewer` (финальный аудит); сам проверь наличие артефактов сборки.
3. Обязательные проверки (что применимо к текущему состоянию проекта):
   - `node scripts/vpn-gates.mjs` — 0 ошибок; `node scripts/test-vpn-toolkit.mjs` — PASS;
   - `cd worker; npm run typecheck` — PASS;
   - Android: `.\gradlew.bat testDebugUnitTest assembleDebug` и `.\gradlew.bat assembleRelease` (arm64-v8a APK ≤ 40 МБ, без ошибок/предупреждений безопасности); проверь подпись/размер, если релизная сборка настроена;
   - Desktop: `cargo check`, `cargo test`, `npm run build`, упаковка MSI/NSIS + portable (если `desktop/` существует);
   - сгенерированные `sing-box` JSON и `proxy.pac` — `vpn_validate_singbox` / `vpn_check_pac`;
   - README актуален (сборка, деплой Worker, использование, ограничения).
4. Проверь отсутствие остатков: нет `TODO`/`FIXME`/заглушек/моков в бизнес-логике, Python-файлов, захардкоженных секретов, временных файлов; эталоны не изменены.
5. Если что-то падает — исправь (сам или через профильных субагентов) и повтори до зелёного; реальные внешние блокеры (нет тулчейна/подписи/аккаунта) зафиксируй как `BLOCKED` с доказательством.
6. Обнови `PROGRESS.md` (статус этапа, журнал, следующий шаг) и `docs/AGENTS-MEMORY.md` при новых знаниях.
7. Отчёт: таблица DoD-критерий → доказательство → PASS/FAIL/BLOCKED; артефакты (пути, размеры); оставшиеся блокеры; следующий шаг. `git commit`/`git push` и публикация/деплой — только по явной просьбе пользователя.
