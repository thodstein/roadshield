# Рабочий процесс и агенты RoadShield

## Команды OpenCode

| Команда                    | Назначение                                                                                                                                                     |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/max [задача]`            | Максимальное выполнение: максимум профильных субагентов волнами, полный цикл проверок, ноль остатков. Без аргументов — закрыть незавершённое из `PROGRESS.md`. |
| `/stage <N>`               | Выполнить веху ТЗ: 1–6, 2.1–2.4.                                                                                                                               |
| `/check`                   | Полный quality gate: `qa-verifier` + `security-reviewer` + гейты/сборки/тесты.                                                                                 |
| `/recon`                   | Read-only разведка состояния проекта и окружения.                                                                                                              |
| `/worker [задача]`         | Cloudflare Worker.                                                                                                                                             |
| `/android [задача]`        | Android-модули (`app/`, Gradle).                                                                                                                               |
| `/singbox [задача]`        | Генератор `sing-box` JSON и маршрутизация.                                                                                                                     |
| `/pac [задача]`            | Генератор PAC, PAC-сервер, раздача прокси, Windows-скрипт.                                                                                                     |
| `/health [задача]`         | `core-health`: Светофор, Claude Safety, IP & DNS Audit, сниффер, Data Saver, `.srs`.                                                                           |
| `/warp [задача]`           | `core-warp`: WARP, AmneziaWG, сканер, карантин, профили сетей.                                                                                                 |
| `/desktop [задача]`        | `desktop/` (Tauri v2).                                                                                                                                         |
| `/security-review [фокус]` | Аудит безопасности (read-only).                                                                                                                                |
| `/learn [заметка]`         | Зафиксировать знание в `docs/AGENTS-MEMORY.md`.                                                                                                                |
| `/release`                 | Финальная сборка и проверка DoD.                                                                                                                               |

## Субагенты (`.opencode/agents/`)

- `roadshield-lead` — primary-оркестратор (владеет интеграцией и финальным результатом).
- `architect` — план, контракты, волны, риски (read-only).
- `protocol-researcher` — внешние факты и API со ссылками (read-only).
- `android-dev` — `app/`, Gradle-каркас.
- `core-network-dev` — `core-network/` (sing-box JSON, PAC, FailoverEngine, libbox, Data Saver).
- `core-warp-dev` — `core-warp/` (WARP, X25519, AmneziaWG, сканер, карантин, профили сетей).
- `core-health-dev` — `core-health/` (Светофор, Claude Safety, IP & DNS Audit, сниффер, `.srs`, proxy share, PAC-сервер).
- `core-storage-dev` — `core-storage/` (Keystore, `.rshield`, логи, бэкапы, биометрия).
- `worker-dev` — `worker/`.
- `desktop-dev` — `desktop/`.
- `qa-verifier` — проверки и доказательства (read-only).
- `security-reviewer` — аудит безопасности (read-only).
- Глобальные: `explore`, `researcher`, `implementer`, `reviewer`, `verifier`, `general`.

## Правила делегирования

- Не давай двум субагентам одновременно править одни файлы: разводи по путям или делай последовательные волны.
- Каждому субагенту передавай: цель, зону файлов, инварианты, критерии приёмки, команды проверки и требуемый формат отчёта.
- Проверяй выводы субагентов сам (открывай файлы, запускай проверки).
- Внешние факты — только с источниками (`protocol-researcher` / `websearch` / `webfetch`).

## Плагин `vpn-toolkit`

`.opencode/plugins/vpn-toolkit/index.ts` регистрирует инструменты Code Mode:

- `tools.vpn.gates` (`vpn_gates`) — гейты репозитория: Python-файлы, `TODO`/`FIXME`/`XXX`, заглушки, захардкоженные секреты/UUID в `wrangler.toml [vars]`.
- `tools.vpn.validate_singbox` (`vpn_validate_singbox`) — валидация `sing-box` JSON по инвариантам эталона.
- `tools.vpn.check_pac` (`vpn_check_pac`) — линт PAC (без `dnsResolve`) + поведенческая матрица в `node:vm`.

CLI-эквиваленты (тот же код): `node scripts/vpn-gates.mjs` и `node scripts/test-vpn-toolkit.mjs`.

## Память проекта

`docs/AGENTS-MEMORY.md` — append-only. Формат записи:

```md
## YYYY-MM-DD — <тема>

- **Факт/Решение/Грабли:** ...
- **Где:** `path` или команда
- **Проверка/доказательство:** ...
- **Последствие для агентов:** ...
```

`PROGRESS.md` — статус вех, журнал, следующий шаг. Обновляй в конце каждой задачи.
