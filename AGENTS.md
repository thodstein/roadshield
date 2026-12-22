# RoadShield — инструкции для агентов

Проект: **RoadShield v1.2.1** — личное автономное VPN/прокси-приложение для поездок (Zero-VPS, Local-First).

- **Этап 1 (Android 10+, API 29+)**: Kotlin, Jetpack Compose + Material 3, Clean Architecture + MVVM, `sing-box` через `libbox.aar`, `AmneziaWG`/WARP, `VLESS over WebSocket + TLS` через личный Cloudflare Worker, `Android VpnService`, foreground service, Quick Settings Tile.
- **Резервный узел**: Cloudflare Worker (`TypeScript`, VLESS/WS + ProxyIP).
- **Этап 2 (Windows 10/11)**: Tauri v2 (Rust + TypeScript), sidecar `sing-box.exe` + `wintun.dll`, служба `RoadShieldCoreService` (Named Pipes), DPAPI + Windows Hello, локальная Wi-Fi синхронизация (mDNS + mTLS + `.rshield`).
- **Hotspot Proxy Share**: mixed inbound `0.0.0.0:10808` (HTTP+SOCKS5 с логином/паролем), локальный HTTP-сервер `:10809/proxy.pac`, PowerShell-скрипт для Windows.

## Источники истины (читать до начала работы)

1. `docs/requirements/TZ-v1.2.1.txt` — полное ТЗ (главный документ требований).
2. `docs/requirements/starter-prompt.txt` — стартовый промпт и правила этапов.
3. `docs/requirements/cloudflare-worker-guide.txt` — деплой Worker и доступы Cloudflare.
4. `docs/reference/roadshield-v1.2.1-reference.json` — эталонный валидный конфиг `sing-box`.
5. `docs/reference/roadshield-v1.2.1-proxy.pac` — эталонный динамический PAC-скрипт.
6. `worker/` — базовый Cloudflare Worker (копия `roadshield-worker/worker`), `scripts/roadshield-windows-proxy.ps1` — скрипт прокси для Windows.
7. `PROGRESS.md` — статус вех и следующий шаг. `docs/AGENTS-MEMORY.md` — накопленная память проекта (факты, решения, грабли).

## Жёсткие правила (не нарушать никогда)

- **Никакого Python** в репозитории: ни `.py`, ни скриптов, ни зависимостей. Только Bash, PowerShell, Kotlin/Gradle, TypeScript/Node.js, Rust/Cargo. (Python есть на машине — не использовать.)
- **Никаких заглушек**: запрещены `TODO`, `FIXME`, `XXX`, `mock`/фиктивные имитации в бизнес-логике, генераторе `sing-box`, регистрации WARP, UDP-сканере, health-check, шифровании. Заглушка = незавершённая задача.
- **Никаких захардкоженных секретов** (UUID, приватные ключи WARP, пароли, токены Cloudflare). В эталонах — только плейсхолдеры `<...>`; в рантайме — Keystore (Android) / DPAPI (Windows) / `wrangler secret`.
- **Эталонные файлы — неприкосновенны**: `docs/reference/*`, `worker/wrangler.toml` (UUID только через secret), `scripts/roadshield-windows-proxy.ps1`. Генераторы обязаны воспроизводить эталон (семантически), а не наоборот.
- **Никаких секретов и токенов в логах и сообщениях**; логи ядра маскируются (до 500 строк, кольцевой буфер).
- **После каждого изменения — проверка**:
  - `worker/`: `cd worker; npm run typecheck`
  - Android (когда появится каркас): `./gradlew testDebugUnitTest assembleDebug` (Windows: `.\gradlew.bat ...`)
  - Desktop (когда появится `desktop/`): `cargo check`, `cargo test`, `npm run build`
  - Плагин/гейты: `node scripts/test-vpn-toolkit.mjs`, `node scripts/vpn-gates.mjs`
- **Git**: `git commit`/`git push` — только по явной просьбе пользователя. Не откатывать чужие изменения.
- **Язык**: отвечай пользователю по-русски; код, идентификаторы, логи — на английском.

## Ключевые архитектурные инварианты

- **Failover**: WARP+AmneziaWG (UDP) → 3 резервных эндпоинта WARP (таймаут 2 с) → Cloudflare Worker (TCP/443) → Smart DNS (DoH) → ручной узел (VLESS Reality / Hysteria2). WARP-старт: рукопожатие + HTTPS-тест ≤ 4 с; полный цикл failover ≤ 8 с; холодный старт ≤ 3 с.
- **sing-box**: правила с разными семействами матчеров (`domain_suffix`, `ip_cidr`, `rule_set`) не смешивать в одном плоском правиле — только `{"type": "logical", "mode": "or", "rules": [...]}`. AmneziaWG для WARP: `s1=0`, `s2=0`, `h1..h4=1..4`, `jc` 3–6, `jmin` 40–60, `jmax` 80–120; `peer_public_key` WARP фиксированный, `reserved` — 3 байта из `client_id`.
- **Маршрутизация**: Telegram → `telegram-out` (по умолчанию WARP UDP), Claude → `claude-out` (по умолчанию Worker, fail-closed `ai-leak-guard-block`), OpenAI/Google AI → `ai-general-out` (по умолчанию `primary-auto-out`), YouTube → `youtube-out` строго `warp-amnezia-out`/`direct-out` (никогда Worker — лимит 100 000 запросов/сутки), `.ru/.рф/.su/.by` и приватные сети → `direct-out`. Базовые сервисы Google (Поиск, Gmail, Диск, Карты, Play) в «Умном режиме» — напрямую.
- **AI Geo-Leak Guard**: при обрыве/переключении блокируются только AI-домены (Claude, опционально OpenAI/Gemini) через `block`-outbound, а не весь интернет. В PAC — fail-closed: для AI/Telegram доменов запрещён `DIRECT`-fallback; `dnsResolve` в PAC не использовать.
- **DNS**: DNS-запросы перехватываются (`protocol: dns` → `hijack-dns`); AI/Telegram-домены резолвятся через `dns-proxy` (detour `primary-auto-out`), `.ru` и остальное — `dns-direct` (`direct-out`); `dns-bootstrap` — `77.88.8.8` через `direct-out`.
- **Smart Quarantine**: IP/эндпоинт, вернувший 403/451/Cloudflare Challenge на проверке Claude/ChatGPT, — в карантин на 24 часа (сканер и «Починить связь» его пропускают, ручной сброс в настройках).
- **Network-Aware Profiles**: запоминать лучший канал и пресет обфускации для SSID Wi-Fi / MCC-MNC оператора; если оператор режет UDP — сразу стартовать с Worker.
- **Captive Portal**: по `NET_CAPABILITY_CAPTIVE_PORTAL` приостановить туннель, показать «Войти в Wi-Fi», после подтверждения — поднять «Весь трафик».
- **Сеть**: mixed inbound `0.0.0.0:10808` с обязательной авторизацией; PAC-сервер `:10809/proxy.pac`; при выключении VPN порты закрываются. `proxy.pac` — без `dnsResolve`.
- **Секреты**: Android Keystore AES-256-GCM; `.rshield` — PBKDF2 + AES-256-GCM; Desktop — DPAPI/Credential Manager + Windows Hello; пароль раздачи генерируется случайно.
- **Никакой телеметрии**, аналитики и рекламных SDK. Local-First.

## Целевая структура репозитория

```
roadshield/
├── app/                  # UI Compose, ViewModels, VpnService, TileService
├── core-network/         # libbox.aar, генератор sing-box JSON, FailoverEngine, PAC-генератор
├── core-warp/            # регистрация WARP, X25519, сканер UDP-эндпоинтов, AmneziaWG
├── core-health/          # «Светофор сервисов», Claude Safety, IP & DNS Audit, сниффер
├── core-storage/         # Keystore, DataStore, .rshield экспорт/импорт
├── worker/               # Cloudflare Worker (уже есть базовая реализация)
├── desktop/              # Этап 2: Tauri v2 (Rust + TS)
├── scripts/              # PowerShell/Bash/Node скрипты (без Python)
└── docs/                 # requirements/, reference/, AGENTS-MEMORY.md
```

Вехи: Этап 1 — 6 вех, Этап 2 — 4 вехи (2.1–2.4). Детали и DoD — в ТЗ, разделы 10–11. Актуальный статус — `PROGRESS.md`.

## Команды OpenCode (проект `.opencode/`)

| Команда                    | Назначение                                                                                                                             |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `/max [задача]`            | Максимальное выполнение: максимум субагентов, волны, проверки, ноль остатков. Без аргументов — закрыть незавершённое из `PROGRESS.md`. |
| `/stage <N>`               | Выполнить веху ТЗ (1–6, 2.1–2.4) силами профильных субагентов с проверкой.                                                             |
| `/check`                   | Полный quality gate: сборки, тесты, `vpn_gates`, поиск заглушек/секретов/Python.                                                       |
| `/recon`                   | Read-only разведка: карта репозитория, окружение, статус вех и гейтов без изменений кода.                                              |
| `/worker [задача]`         | Задачи по Cloudflare Worker (typecheck, проверка, деплой-инструкции).                                                                  |
| `/android [задача]`        | Задачи Android-модулей.                                                                                                                |
| `/singbox [задача]`        | Генератор конфигов sing-box, правила, валидация по эталону.                                                                            |
| `/pac [задача]`            | Генератор PAC, прокси-раздача, Windows-скрипт.                                                                                         |
| `/health [задача]`         | Светофор сервисов, Claude Safety, IP & DNS Audit, сниффер, Data Saver.                                                                 |
| `/warp [задача]`           | WARP, AmneziaWG, сканер эндпоинтов, карантин, network profiles.                                                                        |
| `/desktop [задача]`        | Windows-компаньон (Tauri v2).                                                                                                          |
| `/security-review [фокус]` | Аудит безопасности и утечек (read-only).                                                                                               |
| `/learn [заметка]`         | Зафиксировать знание/решение в `docs/AGENTS-MEMORY.md`, при необходимости — в `AGENTS.md`/`PROGRESS.md`.                               |
| `/release`                 | Финальная сборка и проверка DoD.                                                                                                       |

## Субагенты (`.opencode/agents/`, запуск через `subagent`)

`roadshield-lead` (primary, оркестратор) · `architect` · `protocol-researcher` · `android-dev` · `core-network-dev` · `core-warp-dev` · `core-health-dev` · `core-storage-dev` · `worker-dev` · `desktop-dev` · `qa-verifier` (read-only) · `security-reviewer` (read-only). Также доступны глобальные: `explore`, `researcher`, `implementer`, `reviewer`, `verifier`, `general`.

## Навыки (`.opencode/skills/`, загружать через `skill` или `@id`)

`roadshield-project` (обзор) · `singbox-config` · `roadshield-routing` · `proxy-pac-windows` · `cloudflare-worker-vless` · `warp-amneziawg` · `android-vpn-app` · `health-diagnostics` · `roadshield-security` · `desktop-tauri` · `testing-quality-gates`.

Перед работой над модулем загрузи профильный навык; при старте новой сессии — `roadshield-project`.

## Инструменты плагина `vpn-toolkit` (`.opencode/plugins/vpn-toolkit/`)

В Code Mode: `tools.vpn.gates`, `tools.vpn.validate_singbox`, `tools.vpn.check_pac` (эффективные имена инструментов: `vpn_gates`, `vpn_validate_singbox`, `vpn_check_pac`).

- `vpn_gates` — гейты репозитория: Python-файлы, `TODO/FIXME/XXX`, заглушки, захардкоженные секреты/`UUID` в `wrangler.toml [vars]`.
- `vpn_validate_singbox` — проверка конфига sing-box: теги, ссылки outbound/DNS/rule_set, `logical mode:or`, YouTube без Worker, AI Guard, AmneziaWG-параметры, покрытие сервисных доменов, плейсхолдеры.
- `vpn_check_pac` — статический линт PAC (без `dnsResolve`) + поведенческая матрица в `node:vm` (fail-closed AI/Telegram, `.ru`/Windows Update → DIRECT, YouTube, Full-режим, приватные IP).

Те же проверки из shell: `node scripts/vpn-gates.mjs`, `node scripts/test-vpn-toolkit.mjs`.

## Окружение и рабочая дисциплина

- ОС Windows, shell — PowerShell. Кириллица в консоли может отображаться битой: читай файлы инструментом `read` (UTF-8), для вывода в консоль при необходимости задавай `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`.
- Установлено: Node.js 24, npm, JDK 21, git, gh. Тяжёлые тулчейны (Android SDK, Gradle, Rust, Go, MSVC) проверяются скриптом `scripts/setup-dev-env.ps1 -Check` — см. `docs/AGENTS-MEMORY.md`.
- Не оставляй временные файлы и отладочный вывод. Не переписывай чужие файлы без причины.
- В конце задачи обнови `PROGRESS.md` (статус, следующий шаг) и, если появилось новое знание, `docs/AGENTS-MEMORY.md`.
- Не заканчивай работу, пока проверки не зелёные или пока явно не зафиксирован внешний блокер с доказательствами.
