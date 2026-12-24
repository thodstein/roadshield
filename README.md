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

Для CI добавьте GitHub Secrets: `ROADSHIELD_KEYSTORE_BASE64` (base64 от `.jks`), `ROADSHIELD_KEYSTORE_PASSWORD`, `ROADSHIELD_KEY_ALIAS`, `ROADSHIELD_KEY_PASSWORD` — workflows декодируют keystore и подпишут `app-release.apk`; без секретов собирается unsigned-вариант.

### CI и сборка по кнопке

- **CI** (`.github/workflows/ci.yml`): на `push`/`pull_request` — SHA-пиннинг actions (`scripts/check-actions-pinned.mjs`), гейты и self-test `vpn-toolkit`, Worker `typecheck` + 13 тестов, Android `testDebugUnitTest assembleDebug assembleRelease` (142 теста, APK-артефакты) и Desktop job на `windows-latest` (сборка `roadshield-core-service`, `cargo check/test --workspace` — 63 теста, `npm run build`). В настройках репозитория включён `sha_pinning_required=true`.
- **Build (manual)** (`.github/workflows/build.yml`): кнопка **Run workflow** (`workflow_dispatch`) — собирает debug APK и (опционально) release APK, прикладывает их к артефактам `roadshield-apk-<run_number>`.
- **Desktop Release** (`.github/workflows/desktop-release.yml`): кнопка **Run workflow** — собирает `roadshield-core-service.exe`, NSIS-установщик и portable zip; артефакт `roadshield-desktop-installer` (также вызывается из `release.yml` через `workflow_call`).
- **RoadShield Release** (`.github/workflows/release.yml`): кнопка **Run workflow** (`workflow_dispatch`, input тега по умолчанию `v1.2.1`, опционально `prerelease`) — запускает проверки, собирает Android debug/release APK и Windows NSIS-установщик + portable zip, job `publish` (`permissions: contents: write` только у этого job) создаёт или обновляет **GitHub Release** с тегом и 4 ассетами, а job `mirror` публикует APK и `latest.json` в Cloudflare KV для автообновления Android. Вкладка **[Releases](https://github.com/thodstein/roadshield/releases)** доступна; повторный запуск с тем же тегом перезаливает ассеты (`--clobber`) и зеркало. Проверено: run [`51587314161`](https://github.com/thodstein/roadshield/actions/runs/51587314161) (`ee0a44e`) — **success** (включая `Update mirror (Cloudflare KV)`) → Release [`v1.2.1`](https://github.com/thodstein/roadshield/releases/tag/v1.2.1). В настройках репозитория Actions → Workflow permissions остаётся минимальный `read`; `publish` получает `contents: write` на уровне job, а `build.yml` получает 4 keystore-секрета явной мапой; тег валидируется regex.
- **Cloudflare Worker Deploy** (`.github/workflows/worker-deploy.yml`): кнопка **Run workflow** (`worker_url`, опционально `proxy_ip`) — проверяет `CLOUDFLARE_API_TOKEN`/`CLOUDFLARE_ACCOUNT_ID`/`ROADSHIELD_WORKER_UUID`, запускает тесты Worker, деплоит `roadshield-relay`, обновляет secret `UUID` без вывода значения и проверяет `Service status: OK` через `scripts/verify-worker.mjs`. Проверено: run `51585688819` — **success**.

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

**Рабочий деплой Worker:** `https://roadshield-relay.roadshield-a14334134.workers.dev` (аккаунт Cloudflare, workers.dev subdomain `roadshield-a14334134`). Обычный `GET /` → `200 Service status: OK`; VLESS over WebSocket + TLS с early data проверен реальным `sing-box.exe` через Worker (`https://ifconfig.me/ip` вернул IPv6 Cloudflare, `https://www.google.com/generate_204` → `204`). Деплой по кнопке — workflow **Cloudflare Worker Deploy** (`.github/workflows/worker-deploy.yml`; secrets `CLOUDFLARE_API_TOKEN` с ограниченными правами Workers Scripts + KV + Account Settings Read, `CLOUDFLARE_ACCOUNT_ID`, `ROADSHIELD_WORKER_UUID`; проверено run `51585688819` — success). В `worker/wrangler.toml` добавлена KV binding `RELEASES` для зеркала обновлений; `nodejs_compat` удалён (Worker использует только Web APIs и `cloudflare:sockets`, полифилл Node на текущем runtime давал 500), Wrangler обновлён до `4.177.0`, добавлены 13 unit-тестов (`cd worker; npm test`).

**Автообновление Android:** карточка «Автообновление» в настройках проверяет зеркало `https://roadshield-relay.roadshield-a14334134.workers.dev/updates/latest.json`, сравнивает `versionCode`, скачивает APK `.../updates/roadshield.apk` потоково, проверяет точный размер и SHA-256, затем через FileProvider открывает системный установщик (`REQUEST_INSTALL_PACKAGES`; при необходимости пользователь разрешает установку из неизвестных источников). Job `mirror` в `RoadShield Release` автоматически публикует APK и `latest.json` в Cloudflare KV. Проверено на AVD API 36: кнопка показала «Установлена последняя версия 1.2.1»; с тестовым `versionCode=2` APK скачался (17 958 037 Б, SHA-256 совпал) и появилась кнопка «Установить обновление»; финальное зеркало отдаёт APK 17 981 353 Б (`sha256 ea3b5906…`) и манифест `versionCode=1`.

## Этап 2 — RoadShield Desktop (Windows, Tauri v2)

Реализовано в `desktop/` (Rust + Tauri v2, React + TypeScript + Tailwind, окно 420×680):

- **Профиль и ядро:** поля WARP (private key, IPv6, endpoint, jc/jmin/jmax, reserved), Cloudflare Worker (host/domain, UUID, ProxyIP), Smart DNS, Clash secret, раздача прокси, режимы «Умный/Весь трафик», Data Saver, AI Geo-Leak Guard, YouTube-канал, пользовательские домены (в туннель и напрямую) и `.exe`-процессы. Профиль сохраняется в `%APPDATA%\RoadShield\profile.dpapi` (DPAPI); при включённой защите Windows Hello доступ к ключам/бэкапам требует `UserConsentVerifier`. Конфиг `sing-box` генерируется детерминированно (`config.rs`) с `process_name` Split Tunneling (`Telegram.exe`, `Antigravity.exe`, выбранные `.exe`); sidecar запускается `sing-box.exe run -D <sidecar dir> -c <config>`.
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

Готовый установщик NSIS и portable-архив собираются workflow **Desktop Release** (`.github/workflows/desktop-release.yml`, кнопка Run workflow) и публикуются в GitHub Release workflow **RoadShield Release** (`.github/workflows/release.yml`): проверено run `51587314161` (`ee0a44e`) — **success** (Repository checks, Android, Desktop, Publish GitHub Release и Update mirror Cloudflare KV), Release [`v1.2.1`](https://github.com/thodstein/roadshield/releases/tag/v1.2.1) (`Latest`) с ассетами `roadshield-debug.apk` (53 180 747 Б), `roadshield-release-unsigned.apk` (17 981 353 Б, sha256 `ea3b5906…`), `RoadShield_1.2.1_x64-setup.exe` (22 593 822 Б) и `roadshield-portable.zip` (32 771 248 Б); описание релиза содержит предупреждение об unsigned APK и SHA коммита сборки. Ассеты скачиваются из приватного репозитория (release APK скачан, SHA-256 сверялся с digest GitHub); API-дайджесты SHA-256 присутствуют у всех файлов. Portable-архив содержит `roadshield-desktop.exe`, `roadshield-core-service.exe`, `install-core-service.ps1`, `roadshield-windows-proxy.ps1`, `sing-box.exe`, `wintun.dll` и 6 `.srs`; portable-приложение запускалось на Windows, WebView UI загрузился под CSP, PAC-сервер `127.0.0.1:10809/proxy.pac` ответил 200; E2E синхронизации Android↔Desktop выполнен на эмуляторе API 36 + Windows portable (PIN, TLS 1.3, X25519, обмен записями в обе стороны).

### Требования и ограничения Desktop

- Полный TUN-режим требует прав администратора (установленная служба `RoadShieldCoreService`); без неё доступен fallback через системный прокси Windows и локальный sidecar.
- Локальная синхронизация Android↔Desktop реализована (`SyncProtocol.kt`/`SelfSignedTls.kt`/`SyncIdentityStore.kt` + `sync.rs`/`tls.rs`/`sync_state.rs`/`profile_sync.rs`) и проверена E2E на эмуляторе API 36 + Windows portable (PIN, TLS 1.3, X25519): первая сессия — TOFU-сопряжение с сохранением закреплённого SHA-256 TLS-сертификата и Ed25519-ключа пира (`sync-state.dpapi`, Android `sync_identity_state` в Keystore), вторая сессия — с pinned-проверкой; после «Забыть доверенное устройство» на Android новая identity отклоняется пиром с `pinned certificate mismatch` до передачи записей (проверено). Android получил Worker host/UUID/ProxyIP, WARP (KeyStore) и кастомные домены PROXY+DIRECT; Desktop сохранил `custom_proxy_domains`/`custom_direct_domains` и получил Android hotspot/Smart DNS. Свежий Android и свежий Desktop без `sync-meta.json` не отправляют пустой `domains`; после первой синхронизации очистка передаётся tombstone. Desktop слушает только приватный LAN IPv4 и рекламирует mDNS только на время ожидания; PIN в UI скрыт по умолчанию. Поиск устройств через mDNS (`NsdManager`) на реальной Wi-Fi-паре и sync в R8-сжатом release APK на физическом устройстве не проверялись — внешний блокер (нет реального устройства/второго Wi-Fi-хоста).
- Остаточный риск (принят): 6-значный PIN по ТЗ без PAKE (аудируемой Android PAKE-библиотеки нет, самодельная криптография не используется): перехваченный `ClientProof` допускает одноразовый офлайн-подбор PIN rogue-сервером, активный MITM с известным онлайн PIN в пределах 10-секундного handshake или повторное использование PIN остаются теоретическим риском; снижают риск одноразовый PIN (скрыт по умолчанию, ротируется/очищается), X25519 ECDH + mixing payload, TLS 1.3 mTLS и TOFU-пиннинг сертификата/Ed25519 после первого сопряжения. Первое сопряжение — TOFU (доверие после успешного PIN-обмена). Для продакшена рекомендуется PAKE/QR/проверка отпечатков. Ручной `.rshield`-бэкап Android хранит JSON профиля, а Desktop sync — записи; основной кросс-платформенный перенос — синхронизация.
- Реальные ключи WARP/Worker не входят в репозиторий; Cloudflare Worker развёрнут и проверен реальным VLESS-трафиком, но UUID и scoped API token хранятся только в секретах GitHub/Cloudflare и `%APPDATA%\RoadShield\cloudflare-worker.dpapi` (DPAPI). WARP-регистрация с этой сети недоступна (`api.cloudflareclient.com` таймаут, UDP 2408 не отвечает); код обновлён на актуальный `v0a5641` и покрыт 32 тестами, живая регистрация требует сети/устройства.
- Release APK подписывается только при заданных `ROADSHIELD_KEYSTORE_*`/GitHub Secrets; эфемерная подпись (v2) проверена локально, production-keystore — внешний шаг. В GitHub Release `v1.2.1` сейчас приложен `roadshield-release-unsigned.apk`; автообновление на Android требует, чтобы новая сборка была подписана тем же ключом, что и установленная (иначе системный установщик отклонит), и разрешения «Установка неизвестных приложений» для RoadShield.
- Реальное Android-устройство отсутствует (`adb devices` пуст); E2E и автообновление проверены на AVD API 36. Установка `RoadShieldCoreService` требует прав администратора (`net session` → access denied, скрипт установки exit 1); `scripts/install-core-service.ps1 -VerifyOnly` с реальным portable прошёл (зависимости/SHA-256). Rust 1.100.1 и Go 1.27.5 установлены и добавлены в PATH, но MSVC Build Tools отсутствуют (`cargo check` → `linker link.exe not found`, установка требует UAC); Rust проверяется в CI (63 теста).

## Жёсткие правила

Никакого Python в репозитории. Никаких `TODO/FIXME/XXX`, заглушек и моков в бизнес-логике. Никаких захардкоженных секретов (эталоны — только с плейсхолдерами; секреты — Keystore/DPAPI/`wrangler secret`). Эталоны `docs/reference/*` и `scripts/roadshield-windows-proxy.ps1` неприкосновенны. Никакой телеметрии и рекламных SDK. Проверки — `node scripts/vpn-gates.mjs`, `node scripts/test-vpn-toolkit.mjs`, `cd worker; npm run typecheck`, `.\gradlew.bat testDebugUnitTest assembleDebug`.

## Агентская инфраструктура (`.opencode/`)

12 агентов, 14 команд (`/max`, `/stage`, `/check`, `/recon`, `/worker`, `/android`, `/singbox`, `/pac`, `/health`, `/warp`, `/desktop`, `/security-review`, `/learn`, `/release`), 11 навыков и плагин `vpn-toolkit` (`tools.vpn.gates`, `tools.vpn.validate_singbox`, `tools.vpn.check_pac`). Подробнее — [`AGENTS.md`](AGENTS.md).
