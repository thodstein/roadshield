---
name: roadshield-project
description: Обзор проекта RoadShield v1.2.1: цели, модули, вехи, источники истины, жёсткие правила и рабочий процесс агентов. Загружать в начале любой сессии и перед выбором профильного навыка.
---

# RoadShield v1.2.1 — обзор проекта

Личное автономное VPN/прокси-приложение для поездок (Zero-VPS, Local-First): Android 10+ (Kotlin, Compose M3, sing-box/libbox, AmneziaWG/WARP, VLESS через личный Cloudflare Worker) + резервный Cloudflare Worker + Windows-компаньон (Tauri v2).

## Источники истины (читай первыми)

| Документ                           | Путь                                                              |
| ---------------------------------- | ----------------------------------------------------------------- |
| ТЗ v1.2.1 (главный)                | `docs/requirements/TZ-v1.2.1.txt`                                 |
| Стартовый промпт/правила этапов    | `docs/requirements/starter-prompt.txt`                            |
| Деплой Worker и доступы Cloudflare | `docs/requirements/cloudflare-worker-guide.txt`                   |
| Эталон `sing-box` JSON             | `docs/reference/roadshield-v1.2.1-reference.json`                 |
| Эталон `proxy.pac`                 | `docs/reference/roadshield-v1.2.1-proxy.pac`                      |
| Windows proxy-скрипт               | `scripts/roadshield-windows-proxy.ps1`                            |
| Worker (baseline)                  | `worker/src/index.ts`, `worker/wrangler.toml`, `worker/README.md` |
| Статус и следующий шаг             | `PROGRESS.md`                                                     |
| Память проекта                     | `docs/AGENTS-MEMORY.md`                                           |

Эталоны неприкосновенны: генераторы обязаны воспроизводить их семантически, а не наоборот.

## Целевая структура

```
app/            # UI Compose, ViewModels, RoadShieldVpnService, TileService, MainActivity
core-network/   # libbox.aar, генератор sing-box JSON, генератор proxy.pac, FailoverEngine, Clash API, .srs
core-warp/      # регистрация WARP, X25519, reserved, пресеты AmneziaWG, UDP-сканер, Smart Quarantine, Network-Aware Profiles
core-health/    # Светофор сервисов, Claude Safety, «Починить связь», IP & DNS Audit, Live Domain Sniffer, .srs-обновление, proxy share + PAC-сервер
core-storage/   # Android Keystore AES-256-GCM, DataStore, .rshield (PBKDF2 + AES-256-GCM), маскирование логов, BiometricPrompt
worker/         # Cloudflare Worker: VLESS over WebSocket + TLS, ProxyIP, early data
desktop/        # Этап 2: Tauri v2 (Rust + TS), sing-box.exe + wintun.dll, RoadShieldCoreService, mDNS/mTLS sync
scripts/        # PowerShell/Bash/Node (без Python)
docs/           # requirements/, reference/, AGENTS-MEMORY.md
```

Вехи: Этап 1 — 1.1 каркас + генераторы, 1.2 libbox/VpnService/Tile, 1.3 core-warp + сканер, 1.4 Worker + Failover/Quarantine/Network-Aware/Captive Portal, 1.5 core-health + прокси для ноутбука, 1.6 UI/безопасность/релиз. Этап 2 — 2.1 каркас Tauri + служба, 2.2 Rust WARP/Failover/Светофор, 2.3 Wi-Fi-синхронизация + DPAPI/Hello, 2.4 UI/трей/инсталлятор. Детали — ТЗ §10–11.

## Жёсткие правила (никогда не нарушать)

1. **Никакого Python** в репозитории — только Bash, PowerShell, Kotlin/Gradle, TypeScript/Node.js, Rust/Cargo.
2. **Никаких заглушек**: `TODO`, `FIXME`, `XXX`, `mock`/фиктивные имитации в бизнес-логике, генераторе, WARP, сканере, health-check, шифровании.
3. **Никаких захардкоженных секретов** (UUID, приватные ключи WARP, пароли, токены). В эталонах — плейсхолдеры `<...>`; в рантайме — Keystore (Android) / DPAPI (Windows) / `wrangler secret`.
4. **Никаких секретов в логах**; логи маскируются, кольцевой буфер ≤ 500 строк.
5. **Никакой телеметрии**, аналитики и рекламных SDK. Local-First.
6. **Проверки после каждого изменения** (см. `testing-quality-gates`): `node scripts/vpn-gates.mjs`, `node scripts/test-vpn-toolkit.mjs`, `cd worker; npm run typecheck`, Android `./gradlew testDebugUnitTest assembleDebug` (Windows: `.\gradlew.bat`), Desktop `cargo check`, `cargo test`, `npm run build`.
7. **Git**: `git commit`/`git push` — только по явной просьбе. Не откатывать чужие изменения.
8. Язык ответов — русский; код, идентификаторы, логи — английский.

## Рабочий процесс агента

1. Загрузи этот навык + профильный навык по модулю (`singbox-config`, `roadshield-routing`, `proxy-pac-windows`, `cloudflare-worker-vless`, `warp-amneziawg`, `android-vpn-app`, `health-diagnostics`, `roadshield-security`, `desktop-tauri`, `testing-quality-gates`).
2. Прочитай `AGENTS.md`, `PROGRESS.md`, `docs/AGENTS-MEMORY.md` и релевантные разделы ТЗ.
3. Составь план (`todowrite`), при большой задаче — параллельные субагенты по зонам (`.opencode/agents/`), без одновременного редактирования одних файлов.
4. Реализуй по ТЗ и эталонам, пиши тесты на новое поведение.
5. Прогони проверки, исправь до зелёного, обнови `PROGRESS.md` и `docs/AGENTS-MEMORY.md`.
6. Отчёт: файлы, что сделано, команды → exit code/PASS/FAIL/BLOCKED, риски/блокеры, следующий шаг.

## Архитектурные инварианты (кратко)

- Failover: WARP+AmneziaWG (UDP) → 3 резервных эндпоинта WARP (по 2 с) → Cloudflare Worker (TCP/443) → Smart DNS (DoH) → ручной узел. WARP-старт ≤ 4 с, полный цикл ≤ 8 с, холодный старт ≤ 3 с.
- Маршрутизация: Telegram → `telegram-out`; Claude → `claude-out` (Worker, fail-closed `ai-leak-guard-block`); OpenAI/Google AI → `ai-general-out`; YouTube → `youtube-out` (только WARP/direct, никогда Worker); `.ru/.рф/.su/.by` и приватные сети → `direct-out`; базовые сервисы Google в «Умном режиме» — direct.
- AI Geo-Leak Guard: при обрыве блокируются только AI-домены (`block`-outbound), не весь интернет; в PAC — fail-closed без DIRECT.
- DNS: `hijack-dns`, AI/Telegram → `dns-proxy` (detour `primary-auto-out`), `.ru`/остальное → `dns-direct`, bootstrap `77.88.8.8`.
- Smart Quarantine: 403/451/Cloudflare Challenge → 24 ч, сканер и «Починить связь» пропускают.
- Network-Aware Profiles: лучший канал/пресет/эндпоинт на SSID / MCC-MNC; при блокировке UDP — сразу Worker.
- Captive Portal: `NET_CAPABILITY_CAPTIVE_PORTAL` → пауза туннеля, «Войти в Wi-Fi», после подтверждения — «Весь трафик».
- Раздача: mixed `0.0.0.0:10808` с логином/паролем (случайный), PAC-сервер `:10809/proxy.pac`, порты закрываются при выключении VPN, `proxy.pac` без `dnsResolve`.
- Секреты: Keystore AES-256-GCM; `.rshield` = PBKDF2 + AES-256-GCM; Desktop — DPAPI/Credential Manager + Windows Hello.

## Ограничения окружения

ОС Windows, shell PowerShell. Кириллица в консоли может отображаться битой — читай файлы инструментом `read` (UTF-8). Тяжёлые тулчейны проверяются `scripts/setup-dev-env.ps1 -Check`; подробности — в `docs/AGENTS-MEMORY.md`. Дополнительно см. `references/agent-workflow.md`.
