# RoadShield — прогресс разработки

> Обновляй этот файл после каждой завершённой вехи/задачи. Источник требований: `docs/requirements/TZ-v1.2.1.txt`.

## Текущий статус

- **Репозиторий:** https://github.com/thodstein/roadshield (private), ветка `main`.
- **CI:** `.github/workflows/ci.yml` (push/PR: gates + vpn-toolkit self-test, Worker typecheck, Android unit tests + debug/release APK, desktop при наличии `desktop/src-tauri/Cargo.toml`); `.github/workflows/build.yml` (сборка по кнопке через `workflow_dispatch`, артефакты `roadshield-apk-<run>`).
- **Статус CI (проверено):** CI на `main` — ✅ success (run `51187120316`, все 4 job'а: gates, Worker, Android, Desktop skip); ручной запуск Build (manual) через `workflow_dispatch` — ✅ success (run `51189018555`), артефакты `roadshield-apk-1` (debug + release unsigned). В CI-артефактах: `roadshield-debug-apk` 12.6 МБ, `roadshield-release-apk-unsigned` 1.8 МБ.
- **Дата обновления:** 2026-12-23.
- **Главный внешний блокер:** нативный `libbox.aar` (sing-box с AmneziaWG, сборка Go/gomobile) не собран и не подключён — без него реальный VPN-туннель на устройстве не поднимается (адаптер `LibboxSingBoxCore` честно сообщает «libbox.aar не подключён»). Также отсутствуют встроенные `.srs`-файлы правил (генератор ссылается на `./rules/rs-*.srs`) и release-keystore для подписи APK.

## Этап 1 — Android + Cloudflare Worker

| Веха | Содержание (ТЗ §10)                                                                                                                                                                                                                                                                             | Статус                                                                          | Проверка                                                                                                |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| 1.1  | Многомодульный проект (Gradle KTS, Kotlin 2.2.20, Compose BOM 2025.12.01, AGP 8.13.0, Gradle 8.14.3), модели, детерминированный генератор `sing-box` JSON (семантически равен эталону) и `proxy.pac` (текстово равен эталону), unit-тесты                                                       | ✅ выполнено                                                                    | `:core-network:test` — 27 тестов PASS; `vpn_validate_singbox`/`vpn_check_pac` на эталонах PASS          |
| 1.2  | `LibboxSingBoxCore` (reflection-адаптер), `RoadShieldVpnService` (TUN `RoadShield-TUN`, foreground-уведомление с «Починить»/«Отключить», Per-App Split Tunneling, PAC-сервер), `RoadShieldTileService`, `NetworkMonitor` (Captive Portal/сеть)                                                  | 🟡 код готов, сборка PASS; **native `libbox.aar` отсутствует** (внешний блокер) | `assembleDebug` PASS; `app-debug.apk` 37.3 МБ                                                           |
| 1.3  | `:core-warp`: X25519 (RFC 7748 вектор), регистрация Cloudflare WARP (OkHttp + парсинг, `reserved` 3 байта), пресеты AmneziaWG, многопоточный UDP-сканер (7 подсетей × 7 портов, топ-5, RTT ≤ 300 мс, 0% потерь, ≤ 4 с), Smart Quarantine 24 ч, Network-Aware Profiles                           | ✅ выполнено                                                                    | `:core-warp:testDebugUnitTest` — 20 тестов PASS                                                         |
| 1.4  | Worker (baseline + `npm run typecheck`), `FailoverEngine` (WARP 4 с → 3 резервных параллельно 2 с → Worker → Smart DNS → ручной узел, бюджет 8 с, карантин, network hint), Captive Portal pause/resume в репозитории                                                                            | ✅ выполнено (код + тесты)                                                      | `:core-network:test` (FailoverEngineTest), `worker: npm run typecheck` PASS                             |
| 1.5  | `:core-health`: Светофор 5 сервисов через локальный прокси, Claude Safety Indicator, «Починить связь», IP & DNS Audit, Live Domain Sniffer (Clash API, 30 доменов, «+ В туннель»), `SrsUpdater` (SHA-256 + атомарная замена/откат), `PacServer` (`:10809/proxy.pac`), генерация команды Windows | ✅ выполнено (код + тесты)                                                      | `:core-health:testDebugUnitTest` PASS; `vpn_check_pac` PASS                                             |
| 1.6  | UI Compose M3 (Dashboard, Маршрутизация, Каналы и настройки), Koin DI, Android Keystore `SecretStore`, `.rshield` экспорт/импорт (PBKDF2 + AES-256-GCM), маскированные логи ≤ 500 строк, BiometricPrompt, release-сборка                                                                        | ✅ сборка и тесты; release APK без подписи                                      | `.\gradlew.bat testDebugUnitTest assembleDebug assembleRelease` PASS; `app-release-unsigned.apk` 3.8 МБ |

### Проверки (2026-12-23)

- `node scripts/vpn-gates.mjs` → PASS (87 файлов, 0 ошибок).
- `node scripts/test-vpn-toolkit.mjs` → 51/51 PASS.
- `cd worker; npm run typecheck` → PASS (exit 0).
- `.\gradlew.bat testDebugUnitTest assembleDebug` → BUILD SUCCESSFUL.
- `.\gradlew.bat :app:assembleRelease` → BUILD SUCCESSFUL (R8 + shrinkResources, `app-release-unsigned.apk` 3.8 МБ).

### Осталось до полного DoD Этапа 1 (внешние блокеры / требуется окружение и данные)

- Собрать/подключить `libbox.aar` (sing-box fork с AmneziaWG через gomobile; нужен Go и исходники форка) и прокинуть TUN fd через `PlatformInterface` — без этого реальный трафик через приложение не идёт.
- Вшить бинарные `.srs` (`rs-telegram`, `rs-anthropic`, `rs-openai`, `rs-google-ai`, `rs-youtube`, `rs-ads-block`) в `assets`/`files` и manifest SHA-256 для обновления через туннель.
- Настроить release-keystore (GitHub Secrets) для подписи APK.
- Проверка на реальном устройстве/эмуляторе: регистрация WARP, сканер, Светофор, Claude Safety, раздача прокси/PAC на Windows, Captive Portal.

## Этап 2 — RoadShield Desktop (Windows, Tauri v2)

| Веха | Содержание (ТЗ §11)                                                                                                    | Статус                                                                                                                 | Проверка                       |
| ---- | ---------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| 2.1  | Каркас Tauri v2, IPC-служба `RoadShieldCoreService`, sidecar `sing-box.exe` + `wintun.dll`, генератор с `process_name` | ⛔ не начат (BLOCKED: нет Rust/Cargo, MSVC Build Tools, Go; `scripts/setup-dev-env.ps1 -Install` требует winget/админ) | `cargo check`, `npm run build` |
| 2.2  | WARP-сканер на Rust (tokio), Failover, «Светофор» + Claude Safety                                                      | ⛔ не начат                                                                                                            | `cargo test`                   |
| 2.3  | Wi-Fi синхронизация: mDNS `_roadshield-sync._tcp.local.`, mTLS/Ed25519, `.rshield`, DPAPI + Windows Hello              | ⛔ не начат                                                                                                            | `cargo test`                   |
| 2.4  | UI, трей, горячая клавиша, выход из сна, MSI/NSIS + portable                                                           | ⛔ не начат                                                                                                            | сборка инсталлятора, DoD       |

## Журнал

- **2026-12-22** — установлена агентская инфраструктура: `.opencode/agents` (12), `.opencode/commands` (14), `.opencode/skills` (11), плагин `vpn-toolkit`; разложены эталоны и требования; созданы `AGENTS.md`, `README.md`, `docs/AGENTS-MEMORY.md`, `scripts/setup-dev-env.ps1`.
- **2026-12-23** — реализован Этап 1 (код всех модулей `:core-network`, `:core-warp`, `:core-health`, `:core-storage`, `:app`), юнит-тесты, генераторы по эталонам, CI/build workflows, репозиторий GitHub `thodstein/roadshield`; сборки debug/release PASS; CI и сборка по кнопке на GitHub — зелёные (runs `51187120316`, `51189018555`); `libbox.aar` и `.srs` остаются внешними блокерами.

## Следующий шаг

1. Собрать `libbox.aar` (AmneziaWG-форк sing-box, gomobile) → `core-network/libs/libbox.aar` + `implementation(files("libs/libbox.aar"))`, реализовать `PlatformInterface.openTun` с передачей TUN fd из `RoadShieldVpnService`.
2. Скачать/сгенерировать `.srs` и вшить в `app/src/main/assets/rules/` + manifest SHA-256.
3. Прогнать на устройстве сценарий DoD (WARP → Worker failover, 5 сервисов, прокси на Windows, `.rshield`).
4. Этап 2: установить Rust + MSVC + Go (`scripts/setup-dev-env.ps1 -Install`), начать с вехи 2.1 (`desktop/`).
