# RoadShield v1.2.1

[![CI](https://github.com/thodstein/roadshield/actions/workflows/ci.yml/badge.svg)](https://github.com/thodstein/roadshield/actions/workflows/ci.yml)
[![Build (manual)](https://github.com/thodstein/roadshield/actions/workflows/build.yml/badge.svg)](https://github.com/thodstein/roadshield/actions/workflows/build.yml)
[![RoadShield Release](https://github.com/thodstein/roadshield/actions/workflows/release.yml/badge.svg)](https://github.com/thodstein/roadshield/actions/workflows/release.yml)
[GitHub Releases](https://github.com/thodstein/roadshield/releases)

Личное автономное VPN/прокси-приложение для поездок (**Zero-VPS, Local-First**): Android 10+ (Kotlin, Jetpack Compose + Material 3, Clean Architecture + MVVM, Koin, `sing-box` через `libbox.aar`, AmneziaWG/WARP, VLESS over WebSocket + TLS через личный Cloudflare Worker), резервный Cloudflare Worker и Windows-компаньон (Tauri v2, Этап 2). Полное ТЗ — [`docs/requirements/TZ-v1.2.1.txt`](docs/requirements/TZ-v1.2.1.txt).

## Возможности (Этап 1)

- **Auto-Failover**: WARP + AmneziaWG (UDP, ≤ 4 с) → 3 резервных эндпоинта WARP (параллельно, 2 с) → Cloudflare Worker (TCP/443) → Smart DNS (DoH) → ручной узел; общий бюджет ≤ 8 с.
- **Генератор `sing-box` JSON** (детерминированный, семантически равен эталону `docs/reference/roadshield-v1.2.1-reference.json`): AmneziaWG (`s1=s2=0`, `h1..h4=1..4`, `jc 3–6`, `jmin 40–60`, `jmax 80–120`), VLESS/WS+TLS (`ed=2048`, `Sec-WebSocket-Protocol`), DNS без утечек (`hijack-dns`, `dns-proxy`/`dns-direct`/`dns-bootstrap` 77.88.8.8), `logical mode: "or"`, mixed LAN inbound `0.0.0.0:10808` с авторизацией, Clash API `127.0.0.1:9090`, Per-Service Outbound (`telegram-out`, `claude-out`, `ai-general-out`, `youtube-out`), AI Geo-Leak Guard (`ai-leak-guard-block`), Data Saver (`rs-ads-block`), YouTube только `warp-amnezia-out`/`direct-out` (никогда Worker).
- **Генератор `proxy.pac`** по эталону: без `dnsResolve`, fail-closed для AI/Telegram, DIRECT для `.ru/.xn--p1ai/.su/.by`, Windows Update и приватных сетей, YouTube по флагу, пользовательские домены; локальный PAC-сервер `:10809/proxy.pac` и mixed proxy `:10808`.
- **`core-warp`**: X25519 (RFC 7748, проверено тест-вектором), регистрация WARP через Cloudflare Client API, `client_id → reserved` (3 байта), генератор пресетов AmneziaWG, многопоточный UDP-сканер (7 подсетей × 7 портов, топ-5, RTT ≤ 300 мс, 0% потерь, бюджет 4 с), Smart Quarantine 24 ч, Network-Aware Profiles.
- **`core-health`**: «Светофор сервисов» (Telegram, Gemini, Antigravity, ChatGPT, Claude), Claude Safety Indicator + «Сменить маршрут для Claude», «Починить связь» (1 тап), IP & DNS Audit, Live Domain Sniffer (Clash API, 30 доменов, «+ В туннель»), обновление `.srs` с SHA-256 и откатом, PAC-сервер.
- **`core-storage`**: Android Keystore AES-256-GCM, `.rshield` (PBKDF2-HMAC-SHA256 + AES-256-GCM, версия формата, AAD), двусторонний merge по timestamp, маскирование логов (кольцевой буфер ≤ 500 строк), генерация случайных паролей/секретов.
- **UI (Compose M3, тёмная тема)**: Dashboard (кнопка подключения, канал, таймер, Светофор, режим Умный/Весь трафик, Data Saver, Hotspot Share с PAC URL и командой PowerShell, IP & DNS Audit, баннер Captive Portal), Маршрутизация (приложения/домены/сниффер, Per-Service Outbound, AI Guard), Каналы и настройки (WARP, Worker, Smart DNS, биометрия, `.rshield` экспорт/импорт, логи, память сетей, карантин).
- **Системная интеграция**: `RoadShieldVpnService` (реальный `libbox.aar` с AmneziaWG, TUN через `PlatformInterface.openTun`, foreground-уведомление с действиями «Починить»/«Отключить», Per-App Split Tunneling через `addDisallowedApplication`), Quick Settings Tile, `NetworkCallback` + `NET_CAPABILITY_CAPTIVE_PORTAL`, `POST_NOTIFICATIONS`, `BiometricPrompt`.
- **Cloudflare Worker** (`worker/`): VLESS over WebSocket + TLS, early data 2048, ProxyIP fallback, DNS-over-HTTPS только для UDP:53, UUID только через `wrangler secret put UUID`.

## Структура репозитория

```
app/                 # Compose UI, ViewModel, VpnService, TileService, Koin
core-network/        # модели, генератор sing-box JSON, генератор PAC, FailoverEngine, libbox-адаптер
core-warp/           # X25519, WARP-регистрация, AmneziaWG-пресеты, UDP-сканер, Smart Quarantine, профили сетей
core-health/         # Светофор, Claude Safety, «Починить связь», IP & DNS Audit, сниффер, .srs, PAC-сервер
core-storage/        # Keystore, .rshield (PBKDF2 + AES-256-GCM), маскирование логов, DataStore
worker/              # Cloudflare Worker (TypeScript) + wrangler.toml + README по деплою
desktop/             # Windows-компаньон: Tauri v2 (React+TS+Tailwind), Rust-ядро, core-service (SCM + Named Pipes)
scripts/             # vpn-gates.mjs, test-vpn-toolkit.mjs, PowerShell-скрипты сборки/установки, roadshield-windows-proxy.ps1
docs/                # requirements/ (ТЗ), reference/ (эталоны), AGENTS-MEMORY.md
.opencode/           # агенты, команды (/max, /stage, /check …), навыки, плагин vpn-toolkit
.github/workflows/   # CI (push/PR), Build (кнопка), Desktop Release и RoadShield Release (релиз по кнопке → GitHub Releases)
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

Артефакты: `app/build/outputs/apk/debug/app-debug.apk` (debug) и `app/build/outputs/apk/release/app-release.apk` (подписанный) либо `app-release-unsigned.apk` (R8 + shrinkResources + сжатый `libgojni.so`, ~17 МБ), если release-keystore не задан.

### Нативное ядро Android (`libbox.aar`)

В `app/libs/libbox.aar` лежит собранный `sing-box` v1.15.0-alpha.13 + AmneziaWG (`with_awg`, `wireguard-go-awg`, патчи `sing-box-ext-build`), ABI `arm64-v8a`, собранный `gomobile bind` (Go 1.27, Android NDK 30.0.16248370). `RoadShieldVpnService` реализует `libbox.PlatformInterface.openTun` (создаёт TUN по `TunOptions` и возвращает fd) и управляет ядром через `Libbox.setup` + `CommandServer.startOrReloadService`. Пересборка AAR (при наличии Go + NDK):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-libbox.ps1
```

Примечание: для сборки использован upstream тег `v1.15.0-alpha.13` (патчи `0001-amneziawg`/`0002-masque-outbound`/`0003-xhttp-client` применяются без конфликтов), теги сборки: `with_wireguard,with_utls,with_clash_api,with_awg`, линковка с `-checklinkname=0` и заменённым `pidfd_android.go` (Go 1.27 linkname).

### Подпись release APK

Сборка поддерживает опциональную подпись через переменные окружения (в репозиторий секреты не попадают):

```powershell
$env:ROADSHIELD_KEYSTORE_PATH = 'D:\keys\roadshield-release.jks'
$env:ROADSHIELD_KEYSTORE_PASSWORD = '<пароль хранилища>'
$env:ROADSHIELD_KEY_ALIAS = 'roadshield'
$env:ROADSHIELD_KEY_PASSWORD = '<пароль ключа>'
.\gradlew.bat assembleRelease
```

Для CI заданы GitHub Secrets: `ROADSHIELD_KEYSTORE_BASE64` (base64 от `.jks`), `ROADSHIELD_KEYSTORE_PASSWORD`, `ROADSHIELD_KEY_ALIAS`, `ROADSHIELD_KEY_PASSWORD` — workflows декодируют keystore и подписывают `app-release.apk`; production keystore создан в `%USERPROFILE%\.roadshield\roadshield-release.jks` (пароль DPAPI в `%USERPROFILE%\.roadshield\release-keystore.dpapi.json`, helper `load-release-keystore.ps1`); без Secrets собирается unsigned-вариант, но зеркало автообновлений его не публикует. Нужен бэкап keystore/пароля.

### CI и сборка по кнопке

- **CI** (`.github/workflows/ci.yml`): на `push`/`pull_request` — SHA-пиннинг actions (`scripts/check-actions-pinned.mjs`, 6 workflows/33 actions), гейты и self-test `vpn-toolkit`, Worker `typecheck` + 33 теста, Android `testDebugUnitTest :core-network:test assembleDebug assembleRelease` (**152 теста**, включая 30 JVM-тестов `core-network`; APK-артефакты) и Desktop job на `windows-latest` (сборка `roadshield-core-service`, `cargo check/test --workspace` — **71 тест**, `npm run build`). `build.yml` также запускает `:core-network:test` перед сборкой APK. В настройках репозитория включён `sha_pinning_required=true`; `desktop/src-tauri/Cargo.lock` закоммичен. Проверено: run [`51727855273`](https://github.com/thodstein/roadshield/actions/runs/51727855273) (`7a80298`) — **success** (gates 155 файлов, toolkit 51/51, Android 152 / Rust 71, Worker 33).
- **Build (manual)** (`.github/workflows/build.yml`): кнопка **Run workflow** (`workflow_dispatch`) — собирает debug APK и (опционально) release APK, прикладывает их к артефактам `roadshield-apk-<run_number>`.
- **Desktop Release** (`.github/workflows/desktop-release.yml`): кнопка **Run workflow** — собирает `roadshield-core-service.exe`, NSIS-установщик и portable zip; артефакт `roadshield-desktop-installer` (также вызывается из `release.yml` через `workflow_call`).
- **RoadShield Release** (`.github/workflows/release.yml`): кнопка **Run workflow** (input тега по умолчанию `v1.2.3`, опционально `prerelease`) — запускает проверки, собирает Android debug/release APK и Windows NSIS-установщик + portable zip, job `publish` (`permissions: contents: write` только у этого job) создаёт/обновляет **GitHub Release** с 4 ассетами, job `mirror` публикует **только подписанный** APK и `latest.json` в Cloudflare KV, а job `verify-mirror` (timeout 15 мин, валидация `sizeBytes` 1..150 MiB) скачивает полный APK с публичного Worker, сверяет versionCode/versionName/size/SHA-256 с Release-ассетом и проверяет Range `0-15` → `206` (если keystore-секретов нет — mirror пропускается и verify-mirror skipped). Проверено: run [`51723194493`](https://github.com/thodstein/roadshield/actions/runs/51723194493) (`2db958c`) — **success** (checks + Android + Desktop + Publish + Update mirror + Verify update mirror) → Release [`v1.2.3`](https://github.com/thodstein/roadshield/releases/tag/v1.2.3): `roadshield-debug.apk` 53 217 263 Б (sha256 `30e49a54…`), signed `roadshield-release.apk` **18 007 809 Б** (sha256 `48d459ca…`, `apksigner` v2 cert `458b79ac…`), `RoadShield_1.2.3_x64-setup.exe` 22 601 560 Б, `roadshield-portable.zip` 32 799 336 Б (sha256 `a6950988…`). Зеркало `/updates/latest.json` → `versionCode=3`, `versionName=1.2.3`, sha256 `48d459ca…`, size 18 007 809; `verify-mirror` PASS (`Mirror verified: versionCode 3, 18007809 bytes, sha256 48d459ca…`). Portable 1.2.3 скачан и проверен: SHA-256 совпал, `install-core-service.ps1 -VerifyOnly` PASS (service exe `6283f2be…`, 6 `.srs`). После CI-фикса `7a80298` `build.yml`/`ci.yml` запускают и `:core-network:test` (30 JVM-тестов). Actions default permissions `read`; `publish` получает `contents: write` на уровне job; 4 keystore-секрета передаются явной мапой; тег валидируется regex.
- **Cloudflare Worker Deploy** (`.github/workflows/worker-deploy.yml`): кнопка **Run workflow** (`worker_url`, опционально `proxy_ip`) — проверяет `CLOUDFLARE_API_TOKEN`/`CLOUDFLARE_ACCOUNT_ID`/`ROADSHIELD_WORKER_UUID`, запускает тесты Worker, деплоит `roadshield-relay`, обновляет secret `UUID` без вывода значения и проверяет `Service status: OK` через `scripts/verify-worker.mjs`. Проверено: run `51723001323` — **success** (live Range 206 `Content-Range: bytes 0-15/18002065` до обновления зеркала).
- **WARP Smoke** (`.github/workflows/warp-smoke.yml`): кнопка **Run workflow** или еженедельный `schedule` — скачивает Linux `sing-box-ext-build` (SHA-256 закреплён `077833bd…`), выполняет throwaway-регистрацию WARP (`api.cloudflareclient.com/v0a5641/reg`, X25519 локально), поднимает AmneziaWG endpoint и проверяет `https://www.cloudflare.com/cdn-cgi/trace` → `warp=on` (приватные ключи только в памяти/временном файле, логи редактируются, каталог удаляется). Проверено: run `51723005923` — **success** (`warp=on`, colo LAX).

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

**Рабочий деплой Worker:** `https://roadshield-relay.roadshield-a14334134.workers.dev` (аккаунт Cloudflare, workers.dev subdomain `roadshield-a14334134`). Обычный `GET /` → `200 Service status: OK`; VLESS over WebSocket + TLS с early data проверен реальным `sing-box.exe` через Worker (`https://ifconfig.me/ip` вернул IPv6 Cloudflare, `https://www.google.com/generate_204` → `204`). Деплой по кнопке — workflow **Cloudflare Worker Deploy** (`.github/workflows/worker-deploy.yml`; secrets `CLOUDFLARE_API_TOKEN` с ограниченными правами Workers Scripts + KV + Account Settings Read, `CLOUDFLARE_ACCOUNT_ID`, `ROADSHIELD_WORKER_UUID`; scoped-токен ротирован: создан `…-v3`, старый удалён). В `worker/wrangler.toml` KV binding `RELEASES`; `nodejs_compat` удалён (Worker использует только Web APIs и `cloudflare:sockets`, полифилл Node на текущем runtime давал 500), Wrangler `4.177.0`, **33 unit-теста** (`cd worker; npm test`, включая Range/206/416). Зеркало `/updates/roadshield.apk` поддерживает `GET/HEAD`, `Accept-Ranges: bytes`, `Range: bytes=start-[end]`/`bytes=-N` → `206` с `Content-Range` (KV `arrayBuffer`-срез), некорректный/множественный/неудовлетворимый Range → `416`; без Range — прежний потоковый `200`. В приложение вводятся только URL/Host, UUID и ProxyIP; токены Cloudflare в приложении не хранятся.

**Автообновление Android:** карточка «Автообновление» в настройках проверяет зеркало `https://roadshield-relay.roadshield-a14334134.workers.dev/updates/latest.json`, сравнивает `versionCode`, скачивает APK `.../updates/roadshield.apk` (OkHttp, лимит 150 MiB), проверяет точный размер и SHA-256 и через FileProvider открывает системный установщик (`REQUEST_INSTALL_PACKAGES`). `UpdateManager` делает retry/backoff при `IOException`/429/5xx, докачивает существующий `.part` через `Range: bytes=<offset>-` (строгая проверка `Content-Range`/длины), при `200` перезаписывает файл, при `416` на полном `.part` переходит к SHA, ошибки размера/SHA не ретраит; итоговая проверка размера и SHA-256 до переименования. Job `mirror` в `RoadShield Release` публикует только signed APK (18 007 809 Б, sha256 `48d459ca…`, versionCode 3) и `latest.json`; job `verify-mirror` на GitHub runner скачал полный 18-МБ APK с публичного Worker и сверил размер/SHA/манифест + Range `0-15` → `206`. **E2E на AVD API 36:** установлен signed R8 release APK v1.2.3 (код 3); локальный HTTPS-стенд с system CA + hosts (namespace zygote) для тестового signed APK 12 634 Б (тот же package/cert, versionCode 4/1.2.4): первый GET оборван на 6317/12634 Б → приложение повторило `Range: bytes=6317-` → `206` → «Обновление скачано: 1.2.4» → «Установить обновление» → системный установщик → Update → `versionCode=4/versionName=1.2.4` («App installed.»); production KV не менялся, тестовый APK/CA/сервер/AVD удалены. С локальной сети реальный APK зеркала по-прежнему троттлится (~0.5–1 КБ/с), поэтому полная загрузка проверяется на GitHub runner (`verify-mirror`), а докачка/retry — тестами и AVD-стендом.

## Этап 2 — RoadShield Desktop (Windows, Tauri v2)

Реализовано в `desktop/` (Rust + Tauri v2, React + TypeScript + Tailwind, окно 420×680):

- **Профиль и ядро:** поля WARP (private key, IPv6, endpoint, jc/jmin/jmax, reserved), Cloudflare Worker (host/domain, UUID, ProxyIP), Smart DNS, Clash secret, раздача прокси, режимы «Умный/Весь трафик», Data Saver, AI Geo-Leak Guard, YouTube-канал, пользовательские домены (в туннель и напрямую) и `.exe`-процессы. Профиль сохраняется в `%APPDATA%\RoadShield\profile.dpapi` (DPAPI); при включённой защите Windows Hello доступ к ключам/бэкапам требует `UserConsentVerifier`. Конфиг `sing-box` генерируется детерминированно (`config.rs`) с `process_name` Split Tunneling (`Telegram.exe`, `Antigravity.exe`, выбранные `.exe`) и **runtime-мигрируется** в актуальную схему sing-box 1.15 (`migrate_config_to_current_schema`/`generate_runtime_config`: typed DNS `https/udp`, `predefined/NOERROR`, `route.default_domain_resolver`, WireGuard в `endpoints`); parity-тест с эталоном v1.2.1 не менялся, реальный `get_config_preview` проходит `sing-box check` exit 0 (WARN только deprecated TUN `stack`). Sidecar запускается `sing-box.exe run -D <sidecar dir> -c <config>`.
- **Диагностика:** «Светофор» 5 сервисов через локальный mixed-proxy `127.0.0.1:10808`, Claude Safety, IP & DNS Audit, Live Domain Sniffer (Clash API), многопоточный сканер WARP (топ-5, ≤300 мс, бюджет 4 с, Smart Quarantine 24 ч, Network-Aware Profiles), FailoverEngine (WARP → Worker → Smart DNS → ручной, ≤8 с), обновление `.srs` через туннель с SHA-256, генератор PAC и команда PowerShell.
- **Служба `RoadShieldCoreService`:** отдельный workspace-крейт `desktop/src-tauri/core-service` (Windows SCM-служба, `windows-service`), Named Pipe `\\.\pipe\RoadShieldCore` с явным DACL (SYSTEM/Administrators + SID пользователя из `--allowed-sid`); принимает только валидированные конфиги схемы RoadShield, копирует их в защищённый `Program Files\RoadShieldCore\data` (владелец SYSTEM, ACL только SYSTEM/Administrators, запрет reparse point) и запускает `sing-box.exe` от LocalSystem без повторных UAC. Установка: `scripts/install-core-service.ps1` (копирует бинарник и зависимости в `Program Files\RoadShieldCore`, выставляет ACL, проверяет опциональный SHA-256, регистрирует службу).
- **Fallback без администратора:** локальный запуск `sing-box.exe` из каталога приложения + `scripts/roadshield-windows-proxy.ps1` (`HKCU\...\Internet Settings`), локальный PAC-сервер `127.0.0.1:10809/proxy.pac` (fail-closed при ошибке генерации, лимит одновременных соединений) и mixed-proxy `127.0.0.1:10808`.
- **Синхронизация (Desktop ↔ Android):** mDNS `_roadshield-sync._tcp.local.` (Desktop `mdns-sd` + Android `NsdManager`), TLS 1.3 mTLS (постоянные self-signed ECDSA P-256 сертификаты в `sync-state.dpapi`/Keystore, только TLS 1.3), Ed25519-hello + эфемерный X25519 ECDH, разовый 6-значный PIN с HMAC-подтверждением обеих сторон (PBKDF2 600k), ключ `.rshield` выводится из PIN-транспорта и X25519 shared secret (офлайн-перебор PIN не расшифровывает перехваченный payload). Записи `warp`/`worker`/`smart_dns`/`hotspot`/`domains` (PROXY/DIRECT)/`routing`/`network_profiles`, двусторонний merge по timestamp (при равенстве побеждает сервер), пустой `domains` — tombstone; обе стороны валидируют записи и применяют их к профилю (Desktop — в DPAPI-профиль, сохраните его перед sync; Android — Keystore/DataStore). DNS/порт `:45873`, только приватные/локальные адреса, лимит handshake-кадра 4 КБ. Сервер отправляет `ServerProof` только после проверки `ClientProof`; общий дедлайн handshake 10 с. Android регистрирует mDNS после bind, Desktop — только на время ожидания (60 с) и слушает только приватный LAN IPv4 (исключая wintun/VPN-адаптеры через `if-addrs`). Стороны хранят постоянные Ed25519-ключ и ECDSA P-256 TLS-сертификат (Desktop — `%APPDATA%\RoadShield\sync-state.dpapi` под DPAPI, Android — `sync_identity_state` в Keystore SecretStore) и после первого успешного сопряжения закрепляют SHA-256 сертификата и Ed25519-ключ пира (TOFU-пиннинг): при подмене handshake отклоняется до передачи записей. PIN в UI скрыт по умолчанию (кнопка «Показать»), одноразовый: после серверной попытки генерируется новый, после клиентской поле очищается, в результат синхронизации PIN не возвращается; кнопка «Забыть доверенное устройство» ротирует локальную identity.
- **Системная интеграция:** системный трей с меню (подключить/отключить, починить связь, режим, показать окно, выход), глобальная горячая клавиша `Ctrl+Alt+R`, автоперезапуск туннеля после выхода из сна, очистка системного прокси при отключении/выходе.

### Сборка Desktop

```powershell
# 1. Sidecar sing-box (AmneziaWG-сборка) + wintun.dll + правила .srs (каталог в .gitignore; SHA-256 закреплены в скрипте)
powershell -ExecutionPolicy Bypass -File .\scripts\fetch-desktop-binaries.ps1

# 2. Frontend, служба и приложение
cd desktop
npm install
npm run build
cd src-tauri
cargo build --release -p roadshield-core-service --bin roadshield-core-service
cd ..
npm run tauri -- build --bundles nsis
```

Готовый установщик NSIS и portable-архив собираются workflow **Desktop Release** и публикуются workflow **RoadShield Release**; проверено run `51723194493` (`2db958c`) — **success** → Release [`v1.2.3`](https://github.com/thodstein/roadshield/releases/tag/v1.2.3). Portable содержит `roadshield-desktop.exe`, `roadshield-core-service.exe` (строгий validator схемы 1.15), `install-core-service.ps1`, `roadshield-windows-proxy.ps1`, `sing-box.exe` (build-45), `wintun.dll` и 6 `.srs`. Проверки portable: SHA-256 `a6950988…` совпал с digest GitHub; `install-core-service.ps1 -VerifyOnly` PASS (6 `.srs`); `get_config_preview` → `sing-box check` **exit 0** (WARN только про deprecated TUN `stack`), конфиг содержит `endpoints: warp-amnezia-out`, DNS `https/udp`, `predefined/NOERROR`, `route.default_domain_resolver=dns-bootstrap`. Валидатор службы дополнительно проверяет значения: DNS tag `[A-Za-z0-9._-]` (уникальные), host/IP, path без `..`/пробелов, `domain_resolver`/`route.default_domain_resolver` на существующий тег, wireguard base64-ключи ровно 44 символа с `=`, `address`/`allowed_ips` как IP/CIDR с корректным префиксом, peer host/port; placeholder-ключи из несохранённого профиля отклоняются fail-closed. Служба `RoadShieldCoreService` установлена через UAC: SCM Running/Automatic, `LocalSystem`, `C:\Program Files\RoadShieldCore` (exe sha256 `880d44ba…`), pipe `\\.\pipe\RoadShieldCore`; каталог `data` закрыт ACL (пользователю доступ denied).

### Требования и ограничения Desktop

- Полный TUN-режим требует прав администратора (установленная служба `RoadShieldCoreService`); без неё доступен fallback через системный прокси Windows и локальный sidecar.
- Локальная синхронизация Android↔Desktop реализована (`SyncProtocol.kt`/`SelfSignedTls.kt`/`SyncIdentityStore.kt` + `sync.rs`/`tls.rs`/`sync_state.rs`/`profile_sync.rs`) и проверена E2E на AVD API 36 + Windows portable: первая сессия — TOFU-сопряжение с сохранением SHA-256 TLS-сертификата и Ed25519-ключа пира (`sync-state.dpapi`, Android `sync_identity_state` в Keystore), вторая — с pinned-проверкой; после «Забыть доверенное устройство» новая identity отклоняется `pinned certificate mismatch` до передачи записей. На подписанном R8 release APK v1.2.2 + portable: Desktop применил Android-записи `warp/worker/smart_dns/hotspot/domains/routing` и сохранил свои `custom_proxy_domains`/`custom_direct_domains`; Android получил Worker UUID/endpoints и домены `desktop-proxy.example.org`/`desktop-direct.example.org`. Desktop mDNS-анонс `_roadshield-sync._tcp.local` подтверждён raw UDP-запросом во время ожидания (ответ с `192.168.0.8:5353`, IP `192.168.0.8`, `RoadShield`); Desktop слушает только приватный LAN IPv4 и рекламирует mDNS только на время ожидания (60 с), PIN скрыт по умолчанию и одноразовый. Реальное физическое устройство/Wi‑Fi-пара и `NsdManager`↔`mdns-sd` не проверялись (внешний блокер).
- Остаточный риск (принят): 6-значный PIN по ТЗ без PAKE (аудируемой Android PAKE-библиотеки нет, самодельная криптография не используется): перехваченный `ClientProof` допускает одноразовый офлайн-подбор PIN rogue-сервером, активный MITM с известным онлайн PIN в пределах 10-секундного handshake или повторное использование PIN остаются теоретическим риском; снижают риск одноразовый PIN (скрыт по умолчанию, ротируется/очищается), X25519 ECDH + mixing payload, TLS 1.3 mTLS и TOFU-пиннинг сертификата/Ed25519 после первого сопряжения. Первое сопряжение — TOFU (доверие после успешного PIN-обмена). Для продакшена рекомендуется PAKE/QR/проверка отпечатков. Ручной `.rshield`-бэкап Android хранит JSON профиля, а Desktop sync — записи; основной кросс-платформенный перенос — синхронизация.
- Реальные ключи WARP/Worker не входят в репозиторий. Worker развёрнут live и проверен VLESS-трафиком; scoped API token и Worker UUID — только в GitHub Secrets; URL/UUID — в `%APPDATA%\RoadShield\cloudflare-worker.dpapi` (DPAPI, не в git). **WARP:** реальная регистрация выполнена (X25519 локально, приватный ключ не покидал машину), результат — `%APPDATA%\RoadShield\warp-registration.dpapi` (DPAPI); CI workflow **WARP Smoke** run `51723005923` подтвердил сквозной AmneziaWG-туннель через throwaway WARP (`cdn-cgi/trace` → `warp=on`, colo LAX); с локальной сети UDP 2408 по-прежнему не отвечает. **MASQUE/TCP-443 fallback:** исследован `0002-masque-outbound.patch` — outbound `masque` требует ECDSA-ключ/сертификат, зачисленный в Cloudflare Access (pinning публичного ключа endpoint), а consumer `/reg` возвращает только `config=[client_id,interface,peers,services]` без ECDSA enrollment; документированного API enrollment нет → fallback не реализован (внешний блокер). **Cloudflare Global API Key**, попавший в чат, **не ротирован**: API не имеет endpoint ротации, dashboard требует входа/MFA; пользователю нужно сменить пароль и нажать Change в dashboard (Profile → API Keys). Scoped-токен CI ротирован (`v3`).
- Production-подпись настроена: PKCS12 keystore `%USERPROFILE%\.roadshield\roadshield-release.jks` (RSA 4096, alias `roadshield`), пароль DPAPI-зашифрован в `release-keystore.dpapi.json` (+ helper `load-release-keystore.ps1`); 4 GitHub Secrets `ROADSHIELD_KEYSTORE_*` заданы. Release APK `v1.2.3` (versionCode 3) подписан (v2 verified, cert SHA-256 `458b79ac…`, 18 007 809 Б) и опубликован в Release и зеркале; подпись/установка проверены, E2E обновления с Range-докачкой — на AVD. Без Secrets собирается unsigned-вариант, но зеркало его не публикует. Пользователю нужен бэкап keystore и пароля; автообновление требует unknown sources и одинаковой подписи.
- Реальное Android-устройство отсутствует: `adb devices` — без физических устройств; e2e sync и автообновление проверены на временном AVD API 36 (удалён). Для физической Wi‑Fi-пары подготовлен [`docs/android-mdns-acceptance.md`](docs/android-mdns-acceptance.md) (BLOCKED до подключения устройства). `NsdManager`↔`mdns-sd` на реальной Wi‑Fi-паре не проверялись (Desktop mDNS подтверждён raw UDP, sync — на AVD). **R2/Pages:** R2 API 10042 (нужно включение/биллинг в dashboard), Pages projects=0 и у scoped-токена нет Pages Write → альтернативный CDN не создан (внешний блокер dashboard); зеркало на Workers KV + `verify-mirror`. **MSVC Build Tools 2022** (VCTools workload; MSVC 14.44.35207 + Windows SDK 10.0.26100) установлены в `D:\BuildTools` (vswhere 17.14.38010.16, `isComplete=true`, `isRebootRequired=false`); локально `cargo check --workspace --locked --offline` — exit 0 и `cargo test --workspace --locked --offline` — exit 0 (**71 тест**: 7 core-service + 64 desktop_lib). `RoadShieldCoreService` установлена и работает (UAC; `-VerifyOnly` PASS).

## Жёсткие правила

Никакого Python в репозитории. Никаких `TODO/FIXME/XXX`, заглушек и моков в бизнес-логике. Никаких захардкоженных секретов (эталоны — только с плейсхолдерами; секреты — Keystore/DPAPI/`wrangler secret`). Эталоны `docs/reference/*` и `scripts/roadshield-windows-proxy.ps1` неприкосновенны. Никакой телеметрии и рекламных SDK. Проверки — `node scripts/vpn-gates.mjs`, `node scripts/test-vpn-toolkit.mjs`, `cd worker; npm run typecheck`, `.\gradlew.bat testDebugUnitTest assembleDebug`.

## Агентская инфраструктура (`.opencode/`)

12 агентов, 14 команд (`/max`, `/stage`, `/check`, `/recon`, `/worker`, `/android`, `/singbox`, `/pac`, `/health`, `/warp`, `/desktop`, `/security-review`, `/learn`, `/release`), 11 навыков и плагин `vpn-toolkit` (`tools.vpn.gates`, `tools.vpn.validate_singbox`, `tools.vpn.check_pac`). Подробнее — [`AGENTS.md`](AGENTS.md).
