# RoadShield v1.2.1

[![CI](https://github.com/thodstein/roadshield/actions/workflows/ci.yml/badge.svg)](https://github.com/thodstein/roadshield/actions/workflows/ci.yml)
[![Build (manual)](https://github.com/thodstein/roadshield/actions/workflows/build.yml/badge.svg)](https://github.com/thodstein/roadshield/actions/workflows/build.yml)

Личное автономное VPN/прокси-приложение для поездок (**Zero-VPS, Local-First**): Android 10+ (Kotlin, Jetpack Compose + Material 3, Clean Architecture + MVVM, Koin, `sing-box` через `libbox.aar`, AmneziaWG/WARP, VLESS over WebSocket + TLS через личный Cloudflare Worker), резервный Cloudflare Worker и Windows-компаньон (Tauri v2, Этап 2). Полное ТЗ — [`docs/requirements/TZ-v1.2.1.txt`](docs/requirements/TZ-v1.2.1.txt).

## Возможности (Этап 1)

- **Auto-Failover**: WARP + AmneziaWG (UDP, ≤ 4 с) → 3 резервных эндпоинта WARP (параллельно, 2 с) → Cloudflare Worker (TCP/443) → Smart DNS (DoH) → ручной узел; общий бюджет ≤ 8 с.
- **Генератор `sing-box` JSON** (детерминированный, семантически равен эталону `docs/reference/roadshield-v1.2.1-reference.json`): AmneziaWG (`s1=s2=0`, `h1..h4=1..4`, `jc 3–6`, `jmin 40–60`, `jmax 80–120`), VLESS/WS+TLS (`ed=2048`, `Sec-WebSocket-Protocol`), DNS без утечек (`hijack-dns`, `dns-proxy`/`dns-direct`/`dns-bootstrap` 77.88.8.8), `logical mode: "or"`, mixed LAN inbound `0.0.0.0:10808` с авторизацией, Clash API `127.0.0.1:9090`, Per-Service Outbound (`telegram-out`, `claude-out`, `ai-general-out`, `youtube-out`), AI Geo-Leak Guard (`ai-leak-guard-block`), Data Saver (`rs-ads-block`), YouTube только `warp-amnezia-out`/`direct-out` (никогда Worker).
- **Генератор `proxy.pac`** по эталону: без `dnsResolve`, fail-closed для AI/Telegram, DIRECT для `.ru/.xn--p1ai/.su/.by`, Windows Update и приватных сетей, YouTube по флагу, пользовательские домены; локальный PAC-сервер `:10809/proxy.pac` и mixed proxy `:10808`.
- **`core-warp`**: X25519 (RFC 7748, проверено тест-вектором), регистрация WARP через Cloudflare Client API, `client_id → reserved` (3 байта), генератор пресетов AmneziaWG, многопоточный UDP-сканер (7 подсетей × 7 портов, топ-5, RTT ≤ 300 мс, 0% потерь, бюджет 4 с), Smart Quarantine 24 ч, Network-Aware Profiles.
- **`core-health`**: «Светофор сервисов» (Telegram, Gemini, Antigravity, ChatGPT, Claude), Claude Safety Indicator + «Сменить маршрут для Claude», «Починить связь» (1 тап), IP & DNS Audit, Live Domain Sniffer (Clash API, 30 доменов, «+ В туннель»), обновление `.srs` с SHA-256 и откатом, PAC-сервер.
- **`core-storage`**: Android Keystore AES-256-GCM, `.rshield` (PBKDF2-HMAC-SHA256 + AES-256-GCM, версия формата, AAD), двусторонний merge по timestamp, маскирование логов (кольцевой буфер ≤ 500 строк), генерация случайных паролей/секретов.
- **UI (Compose M3, тёмная тема)**: Dashboard (кнопка подключения, канал, таймер, Светофор, режим Умный/Весь трафик, Data Saver, Hotspot Share с PAC URL и командой PowerShell, IP & DNS Audit, баннер Captive Portal), Маршрутизация (приложения/домены/сниффер, Per-Service Outbound, AI Guard), Каналы и настройки (WARP, Worker, Smart DNS, биометрия, `.rshield` экспорт/импорт, логи, память сетей, карантин).
- **Системная интеграция**: `RoadShieldVpnService` (TUN `RoadShield-TUN`, foreground-уведомление с действиями «Починить»/«Отключить», Per-App Split Tunneling через `addDisallowedApplication`), Quick Settings Tile, `NetworkCallback` + `NET_CAPABILITY_CAPTIVE_PORTAL`, `POST_NOTIFICATIONS`, `BiometricPrompt`.
- **Cloudflare Worker** (`worker/`): VLESS over WebSocket + TLS, early data 2048, ProxyIP fallback, DNS-over-HTTPS только для UDP:53, UUID только через `wrangler secret put UUID`.

## Структура репозитория

```
app/                 # Compose UI, ViewModel, VpnService, TileService, Koin
core-network/        # модели, генератор sing-box JSON, генератор PAC, FailoverEngine, libbox-адаптер
core-warp/           # X25519, WARP-регистрация, AmneziaWG-пресеты, UDP-сканер, Smart Quarantine, профили сетей
core-health/         # Светофор, Claude Safety, «Починить связь», IP & DNS Audit, сниффер, .srs, PAC-сервер
core-storage/        # Keystore, .rshield (PBKDF2 + AES-256-GCM), маскирование логов, DataStore
worker/              # Cloudflare Worker (TypeScript) + wrangler.toml + README по деплою
scripts/             # vpn-gates.mjs, test-vpn-toolkit.mjs, roadshield-windows-proxy.ps1, setup-dev-env.ps1
docs/                # requirements/ (ТЗ), reference/ (эталоны), AGENTS-MEMORY.md
.opencode/           # агенты, команды (/max, /stage, /check …), навыки, плагин vpn-toolkit
.github/workflows/   # CI (push/PR) и Build (сборка по кнопке workflow_dispatch)
```

## Быстрый старт

```powershell
# 1. Проверка окружения (JDK 21, Android SDK, Node.js, Rust/Go/MSVC)
powershell -ExecutionPolicy Bypass -File .\scripts\setup-dev-env.ps1 -Check

# 2. Гейты и self-test инструментов (sing-box + PAC валидаторы)
node .\scripts\vpn-gates.mjs
node .\scripts\test-vpn-toolkit.mjs

# 3. Cloudflare Worker
cd worker; npm install; npm run typecheck; cd ..

# 4. Android: unit-тесты, debug и release APK
$env:JAVA_HOME = 'D:\tools\jdk-21'
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
.\gradlew.bat testDebugUnitTest assembleDebug
.\gradlew.bat assembleRelease
```

Артефакты: `app/build/outputs/apk/debug/app-debug.apk` (debug, подписан debug-ключом) и `app/build/outputs/apk/release/app-release.apk` (подписанный) либо `app-release-unsigned.apk` (R8 + shrinkResources, ~4 МБ), если release-keystore не задан.

### Подпись release APK

Сборка поддерживает опциональную подпись через переменные окружения (в репозиторий секреты не попадают):

```powershell
$env:ROADSHIELD_KEYSTORE_PATH = 'D:\keys\roadshield-release.jks'
$env:ROADSHIELD_KEYSTORE_PASSWORD = '<пароль хранилища>'
$env:ROADSHIELD_KEY_ALIAS = 'roadshield'
$env:ROADSHIELD_KEY_PASSWORD = '<пароль ключа>'
.\gradlew.bat assembleRelease
```

Для CI добавьте GitHub Secrets: `ROADSHIELD_KEYSTORE_BASE64` (base64 от `.jks`), `ROADSHIELD_KEYSTORE_PASSWORD`, `ROADSHIELD_KEY_ALIAS`, `ROADSHIELD_KEY_PASSWORD` — workflows декодируют keystore и подпишут `app-release.apk`; без секретов собирается unsigned-вариант.

### CI и сборка по кнопке

- **CI** (`.github/workflows/ci.yml`): на `push`/`pull_request` — гейты и self-test `vpn-toolkit`, `worker: npm run typecheck`, Android `testDebugUnitTest assembleDebug assembleRelease` с загрузкой APK-артефактов, опционально desktop (если появится `desktop/src-tauri/Cargo.toml`).
- **Build (manual)** (`.github/workflows/build.yml`): кнопка **Run workflow** (`workflow_dispatch`) — собирает debug APK и (опционально) release APK, прикладывает их к артефактам `roadshield-apk-<run_number>`.

## Деплой Cloudflare Worker

```powershell
cd worker
npm install
npm run typecheck
npx wrangler login
$uuid = [guid]::NewGuid().ToString()
$uuid | npx wrangler secret put UUID
npm run deploy
```

Подробнее — [`worker/README.md`](worker/README.md) и [`docs/requirements/cloudflare-worker-guide.txt`](docs/requirements/cloudflare-worker-guide.txt). В приложение вводятся только Host/Domain, UUID и ProxyIP; токены Cloudflare в приложении не хранятся.

## Этап 2 (Windows, Tauri v2)

Планируется в `desktop/` (ТЗ §11): Tauri v2, sidecar `sing-box.exe` + `wintun.dll`, служба `RoadShieldCoreService` (Named Pipes), Split Tunneling по `process_name`, DPAPI + Windows Hello, mDNS `_roadshield-sync._tcp.local.` + mTLS/Ed25519 + `.rshield`. На текущей машине отсутствуют Rust/MSVC/Go — см. `PROGRESS.md` и `docs/AGENTS-MEMORY.md`.

## Жёсткие правила

Никакого Python в репозитории. Никаких `TODO/FIXME/XXX`, заглушек и моков в бизнес-логике. Никаких захардкоженных секретов (эталоны — только с плейсхолдерами; секреты — Keystore/DPAPI/`wrangler secret`). Эталоны `docs/reference/*` и `scripts/roadshield-windows-proxy.ps1` неприкосновенны. Никакой телеметрии и рекламных SDK. Проверки — `node scripts/vpn-gates.mjs`, `node scripts/test-vpn-toolkit.mjs`, `cd worker; npm run typecheck`, `.\gradlew.bat testDebugUnitTest assembleDebug`.

## Агентская инфраструктура (`.opencode/`)

12 агентов, 14 команд (`/max`, `/stage`, `/check`, `/recon`, `/worker`, `/android`, `/singbox`, `/pac`, `/health`, `/warp`, `/desktop`, `/security-review`, `/learn`, `/release`), 11 навыков и плагин `vpn-toolkit` (`tools.vpn.gates`, `tools.vpn.validate_singbox`, `tools.vpn.check_pac`). Подробнее — [`AGENTS.md`](AGENTS.md).
