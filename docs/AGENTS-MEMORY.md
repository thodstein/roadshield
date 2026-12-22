# Память проекта RoadShield (append-only)

> Сюда агенты дописывают подтверждённые факты, принятые решения и найденные грабли, чтобы не переоткрывать их в новых сессиях. Команда `/learn` помогает оформить запись. Не удаляй старые записи; устаревшее помечай `[УСТАРЕЛО]` с датой и причиной.

## Формат записи

```md
## YYYY-MM-DD — <короткая тема>

- **Факт/Решение/Грабли:** ...
- **Где:** `path` или команда
- **Проверка/доказательство:** ...
- **Последствие для агентов:** ...
```

---

## 2026-12-22 — Инвентаризация рабочей папки

- **Факт:** в `D:\NahemVPN` изначально лежали: `roadshield-worker/worker/` (распакованный модуль Worker), `roadshield-worker.zip`, `roadshield-v1.2-proxy.pac`, `roadshield-v1.2.1-proxy.pac`, `roadshield-v1.2-reference.json`, `roadshield-v1.2.1-reference.json`, `roadshield-windows-proxy.ps1` и три `.docx` (ТЗ v1.2.1, стартовый промпт, гайд Cloudflare Worker). Git-репозитория нет.
- **Решение:** оригиналы не тронуты; канонические копии разложены по структуре ТЗ: `worker/`, `scripts/roadshield-windows-proxy.ps1`, `docs/reference/*`, а текст из `.docx` извлечён в `docs/requirements/*.txt` (UTF-8, HTML-сущности раскрыты, управляющие символы Word удалены).
- **Последствие:** дальше правим канонические пути (`worker/`, `docs/reference/*`); `roadshield-worker/` и корневые версии v1.2 считаем исходниками/архивом. При расхождении эталона и кода — истина эталон и ТЗ.

## 2026-12-22 — Правила проекта из ТЗ и стартового промпта

- **Факт:** запрещён Python в любом виде; запрещены заглушки/TODO/mock в бизнес-логике, генераторе конфигов, WARP, сканере, health-check и шифровании; запрещены захардкоженные секреты; после каждого этапа — `./gradlew testDebugUnitTest assembleDebug`, для desktop — `cargo check`/`cargo test`/`npm run build`.
- **Факт:** эталонный конфиг `sing-box` требует `logical`/`mode: "or"` для групп с несколькими семействами матчеров; AmneziaWG-совместимость с WARP: `s1=0, s2=0, h1..h4=1..4`; `youtube-out` — только `warp-amnezia-out`/`direct-out` (никогда Worker).
- **Последствие:** см. навыки `roadshield-project`, `singbox-config`, `roadshield-routing`; любые отступления согласовывать с пользователем явно.

## 2026-12-22 — Окружение машины (Windows)

- **Факт (проверено 2026-12-22):** установлены Node.js v24.16.0, npm 11.13.0, pnpm, JDK 21 (Temurin, `java` через `C:\Users\thods\.local\bin\java.cmd`; `JAVA_HOME` не задан), git 2.56.1, GitHub CLI, dotnet, winget, choco. Python 3.14 есть в `C:\Python314\python.exe` — **проектом не использовать**.
- **Факт:** отсутствуют `gradle`, Android SDK (`ANDROID_HOME`/`ANDROID_SDK_ROOT` пусты), `adb`, `cargo`/`rustc`/`rustup`, `go`, MSVC (`cl`/`msbuild`), глобальный `wrangler` (используется `npx wrangler` из `worker/`). **[УСТАРЕЛО 2026-12-22: Android SDK и кэш Gradle найдены в путях по умолчанию — см. запись «Окружение: уточнение» ниже.]**
- **Грабли:** консоль PowerShell по умолчанию отображает кириллицу из UTF-8 файлов как мусор; для вывода использовать `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`, для чтения — инструмент `read`. Некоторые старые docx/файлы могут иметь CRLF/BOM — писать новые файлы в UTF-8 без BOM.
- **Последствие:** `scripts/setup-dev-env.ps1 -Check` показывает готовность тулчейнов; `-Install` — ставит недостающее (Android cmdline-tools + SDK, Rust, Go). До установки Android SDK/Gradle собирать APK нельзя.

## 2026-12-22 — OpenCode окружение и агентская инфраструктура

- **Факт:** глобальный конфиг `~/.config/opencode/opencode.jsonc` (V2, opencode v2.3.2) уже разрешает `subagent`/`skill`/`websearch`/`webfetch`, включает `experimental.todo` и `subagent_depth: 2`, провайдеры `elysiumai.net`, wordsearch `local-bing`, плагины `opencode-design-system@1.1.0`, `@frontendxlab/opencode-visual-inspector@1.5.1`, глобальные агенты `implementer`/`researcher`/`reviewer`/`verifier` и глобальную команду `/max`.
- **Решение:** проектная конфигурация — в `.opencode/opencode.jsonc`; проектные команды/агенты/навыки имеют приоритет над глобальными (в частности, проектный `/max` заменяет глобальный). Плагин `.opencode/plugins/vpn-toolkit/index.ts` подхватывается автоматически; `@opencode/plugin` импортируется так же, как в глобальном `web_search.ts` и `D:\NahemShare\.opencode\plugins\lan-sync-tools.ts`.
- **Факт:** в OpenCode V2 команды — `commands/` (не `command/`), агенты — `agents/`, навыки — `skills/<id>/SKILL.md`, плагины — `plugins/`. Маршрутизация инструментов плагина: `editor.namespace({name:"vpn"})` + `editor.add({name, input (JSON Schema), options:{namespace:"vpn", codemode:true}, execute})`; возврат `{ content: string }`.
- **Последствие:** после правок `.opencode` перезагрузка не требуется (hot reload), но для проверки логов можно `opencode api get /api/info` / смотреть `~/.local/share/opencode/log/opencode.log`; при необходимости `opencode service restart`.

## 2026-12-22 — Worker: исходное состояние

- **Факт:** `worker/src/index.ts` (13639 байт) — рабочая реализация VLESS over WebSocket: проверка `Upgrade`, валидация UUID (hex-формат), early data через `Sec-WebSocket-Protocol`, парсинг VLESS-заголовка (IPv4/domain/IPv6, TCP/UDP), UDP только для DNS (53) через DoH `1.1.1.1`, fallback на ProxyIP (`?proxyip=host:port` или `PROXY_IP`), ответ `200 "Service status: OK"` на обычный HTTP. `wrangler.toml`: name `roadshield-relay`, compat `2026-01-01`, `nodejs_compat`, `PROXY_IP = ""`, UUID — только через `wrangler secret put UUID`.
- **Грабли:** сравнение UUID в Worker — обычное строковое (`!==`), не constant-time; при аудите безопасности учитывать, но без отдельного требования не переписывать. В `package.json` имя `roadshield-worker`, зависимость `wrangler ^3.99.0`; `node_modules` не был установлен.
- **Последствие:** baseline Worker принимается как есть; задачи на него — через `/worker` и навык `cloudflare-worker-vless`.

## 2026-12-22 — Агентская инфраструктура установлена и проверена

- **Факт:** созданы `.opencode/opencode.jsonc`, 12 агентов (`.opencode/agents/`: `roadshield-lead` primary, `architect`, `protocol-researcher`, `android-dev`, `core-network-dev`, `core-warp-dev`, `core-health-dev`, `core-storage-dev`, `worker-dev`, `desktop-dev`, `qa-verifier`, `security-reviewer`), 14 команд (`.opencode/commands/`: `max`, `stage`, `check`, `worker`, `android`, `singbox`, `pac`, `health`, `warp`, `desktop`, `security-review`, `learn`, `release`, `recon`), 11 навыков (`.opencode/skills/`: `roadshield-project`, `singbox-config`, `roadshield-routing`, `proxy-pac-windows`, `cloudflare-worker-vless`, `warp-amneziawg`, `android-vpn-app`, `health-diagnostics`, `roadshield-security`, `desktop-tauri`, `testing-quality-gates`), плагин `.opencode/plugins/vpn-toolkit/` (`index.ts` + `core.ts`) и скрипты `scripts/vpn-gates.mjs`, `scripts/test-vpn-toolkit.mjs`, `scripts/setup-dev-env.ps1`; `AGENTS.md`, `PROGRESS.md`, `README.md`, `docs/AGENTS-MEMORY.md`.
- **Факт:** плагин реально загружен OpenCode: в `~/.local/share/opencode/log/opencode.log` есть `loading plugin id="D:\NahemVPN\.opencode\plugins\vpn-toolkit" entrypoint=.../index.ts`; каталог Code Mode показывает namespace `vpn`. **В Code Mode имена инструментов — snake_case:** `tools.vpn.gates`, `tools.vpn.validate_singbox`, `tools.vpn.check_pac` (эффективные имена `vpn_gates`, `vpn_validate_singbox`, `vpn_check_pac`), и вызов возвращает уже развёрнутую строку `content`, а не объект `{content}`.
- **Факт:** `core.ts` написан на erasable TypeScript и импортируется напрямую из Node 24 (type stripping): `node scripts/vpn-gates.mjs`, `node scripts/test-vpn-toolkit.mjs` используют тот же код, что и плагин. Self-test: 51/51 PASS, gates: 0 ошибок.
- **Грабли:** Node 24 `node:vm` с `{ timeout }` на каждый короткий вызов `runInContext` (матрица PAC × 61 кейс × 2 вызова) уронил процесс с native assertion в `node::Watchdog` (exit 134). Решение: выполнять всю матрицу PAC одним вызовом `runInContext` с одним timeout.
- **Грабли:** плейсхолдеры `{{...}}` в комментариях-заголовке эталонного PAC — не ошибка; валидатор анализирует и подставляет плейсхолдеры только вне JS-комментариев (иначе эталонный PAC ложно падал).
- **Факт:** `worker/`: `npm run typecheck` → exit 0 (PASS). Из-за нехватки памяти на машине (8 ГБ RAM, свободной физической < 100 МБ в пике) `npm install`/`pnpm install` падали с `JavaScript heap out of memory` / `Committing semi space failed`; сработал `NODE_OPTIONS='--max-old-space-size=256 --max-semi-space-size=1'; npm install --no-save --no-package-lock --ignore-scripts --no-audit --no-fund @cloudflare/workers-types@4.20260101.0` (поставил 60 пакетов, включая `typescript` и `wrangler`, в `worker/node_modules`; `package-lock.json` не создан). При OOM повторять с уменьшенным heap и без параллельных тяжёлых процессов.
- **Последствие:** `vpn_gates` сканирует только кодовые расширения вне `docs/`, `.opencode/`, vendor/build-каталогов (документация и правила содержат слова-триггеры); `scripts/vpn-gates.mjs` и `scripts/test-vpn-toolkit.mjs` — тонкие обёртки над `core.ts`, поэтому не содержат запрещённых маркеров.

## 2026-12-22 — Окружение: уточнение (Android SDK и Gradle)

- **Факт (проверено `scripts/setup-dev-env.ps1 -Check`):** Android SDK есть в пути по умолчанию `C:\Users\thods\AppData\Local\Android\Sdk` (переменные `ANDROID_HOME`/`ANDROID_SDK_ROOT` не заданы): `platform-tools` (adb 1.0.41), `platforms/android-36`, `platforms/android-36.1`, `build-tools/35.0.0`, `build-tools/36.0.0`, `cmdline-tools/16.0`, `emulator`, `system-images`; в `%USERPROFILE%\.gradle\wrapper\dists` закэширован `gradle-8.14.3-all`. Глобального `gradle` нет, но для проекта достаточно Gradle wrapper (создать в вехе 1.1, дистрибутив уже в кэше).
- **Факт:** JDK 21 — `C:\Users\thods\.local\bin\java.cmd`; при сильной нехватке памяти JVM может печатать `os::commit_memory` warning в `java -version` — парсер скрипта берёт строку с `version "..."`.
- **Факт:** по-прежнему отсутствуют `cargo`/`rustc`/`rustup`, `go`, MSVC (`cl`/Build Tools) — нужны для `desktop/` (Tauri) и сборки `libbox.aar` (`gomobile`); `scripts/setup-dev-env.ps1 -Install` ставит Rust/Go/Android packages через winget/Google ZIP без Python.
- **Грабли:** PowerShell 5.1 читает `.ps1` без BOM как ANSI (cp1251), поэтому кириллица в `scripts/setup-dev-env.ps1` ломает парсер — файл сохранён в UTF-8 **с BOM**; при правке сохранять BOM (или писать текст без кириллицы).
- **Последствие:** в вехе 1.1 генерировать Gradle wrapper (`gradle-8.14.3`), проверить сборку с `ANDROID_HOME=C:\Users\thods\AppData\Local\Android\Sdk` (или `local.properties` с `sdk.dir`); Android-сборка не заблокирована наличием SDK — осталось создать каркас проекта.

## 2026-12-22 — Автообучение: гейт UUID и GUID-литералы

- **Грабли:** правило `hardcoded-uuid` в `vpn_gates` (`core.ts`) ловит любой литерал вида `8-4-4-4-12`, включая публичные GUID из документации/реестра Windows. `scripts/setup-dev-env.ps1` с ключом реестра WebView2 `{F3017226-...}` упал на гейте; исправлено проверкой `msedgewebview2.exe` в `%ProgramFiles(x86)%\Microsoft\EdgeWebView\Application` без GUID-литерала. Вывод: не встраивать GUID-константы в код (или добавлять их в явный allowlist гейта при необходимости).
- **Где:** `.opencode/plugins/vpn-toolkit/core.ts` (`uuidRe`, `hardcoded-uuid`), `scripts/setup-dev-env.ps1` (проверка WebView2).
- **Проверка/доказательство:** `node scripts/vpn-gates.mjs` → PASS (15 файлов, 0 ошибок) после замены проверки WebView2.
- **Последствие:** при добавлении в код Windows-интерфейсов/реестра не использовать GUID-литералы; искать по имени/пути. Инструменты `project_learn`/`project_learn_skill` в этом окружении OpenCode V2 не зарегистрированы — запись сделана напрямую в `docs/AGENTS-MEMORY.md` (как в команде `/learn`).

## 2026-12-23 — Этап 1 реализован: сборка, тесты, GitHub и CI

- **Факт (сборка Android):** рабочий стек — Gradle 8.14.3 (wrapper), AGP 8.13.0, Kotlin 2.2.20, Compose BOM 2025.12.01, activity-compose 1.11.0, lifecycle 2.9.4, Koin 4.1.1, OkHttp 5.3.2, kotlinx-serialization-json 1.9.0; `compileSdk = 36`, `minSdk = 29`, JDK 21 (`JAVA_HOME=D:\tools\jdk-21`), `ANDROID_HOME=C:\Users\thods\AppData\Local\Android\Sdk` (platform android-36, build-tools 36.0.0). `core-network` — Kotlin JVM-модуль; `core-warp`, `core-health`, `core-storage` — Android library; `app` — Android application.
- **Факт (результаты):** `.\gradlew.bat testDebugUnitTest assembleDebug` → BUILD SUCCESSFUL; `.\gradlew.bat :app:assembleRelease` → BUILD SUCCESSFUL (R8 + shrinkResources): `app-release-unsigned.apk` ≈ 3.8 МБ, `app-debug.apk` ≈ 37.3 МБ; `node scripts/vpn-gates.mjs` PASS (87 файлов, 0 ошибок); `node scripts/test-vpn-toolkit.mjs` 51/51 PASS; `cd worker; npm run typecheck` PASS.
- **Факт (генераторы):** `:core-network` тест сравнивает `SingboxConfigGenerator.generate(profile)` с эталоном `docs/reference/roadshield-v1.2.1-reference.json` после подстановки плейсхолдеров как `JsonElement` (семантическое равенство, 27 тестов PASS); `PacGenerator` строит PAC из ресурса `core-network/src/main/resources/pac-template.pac` и при дефолтном `PacConfig` даёт текст, совпадающий с эталонным PAC (нормализация CRLF); плейсхолдеры `{{...}}` в комментариях шаблона не трогаются (заменяются только строки `var ...`).
- **Факт (GitHub/CI):** репозиторий `https://github.com/thodstein/roadshield` (private), аккаунт `gh` — `thodstein`; workflows `.github/workflows/ci.yml` (push/PR: gates, vpn-toolkit, Worker typecheck, Android unit + assembleDebug/assembleRelease + артефакты, desktop-job только при наличии `desktop/src-tauri/Cargo.toml`) и `.github/workflows/build.yml` (`workflow_dispatch` — сборка по кнопке, артефакты `roadshield-apk-<run_number>`).
- **Факт (внешние блокеры Этапа 1):** нет `libbox.aar` (AmneziaWG-форк sing-box, gomobile/Go) — `LibboxSingBoxCore` грузит `io.nekohasekai.libbox.Libbox` рефлексией и без AAR честно завершает подключение ошибкой «libbox.aar не подключён»; нет вшитых `.srs` в `assets`/`rules/` и manifest SHA-256; release APK не подписан (нет keystore). Этап 2 (`desktop/`) не начат: отсутствуют Rust/Cargo, Go, MSVC Build Tools.
- **Грабли (Kotlin/Gradle/Compose):** в `core-network/build.gradle.kts` нельзя одновременно `kotlin { jvmToolchain(21) }` и `JavaVersion.VERSION_17` — ошибка «Inconsistent JVM Target Compatibility»; задавать `compilerOptions.jvmTarget = JvmTarget.JVM_17`. Для `JsonObjectBuilder`/`JsonArrayBuilder` нужны явные импорты `kotlinx.serialization.json.put`/`add`, иначе ошибки «Argument type mismatch: actual type is 'String', but 'JsonElement' was expected». В Koin 4.1.1 `viewModel` DSL импортируется из `org.koin.core.module.dsl.viewModel` (старый `org.koin.androidx.viewmodel.dsl.viewModel` deprecated); в Activity ViewModel — `by viewModel()` из `org.koin.androidx.viewmodel.ext.android.viewModel`; `Icons.AutoMirrored.Filled.List` вместо `Icons.Default.List`; `LocalClipboardManager` deprecated — использовать системный `ClipboardManager`. Для `ServiceHealthChecker` с `fun interface HttpProbe` и default-параметром лямбда в конце конструктора работает только если `probe` — последний параметр.
- **Грабли (OpenCode formatter):** после `write`/`edit` Kotlin-файлы автоматически переформатируются (ktfmt-подобно), поэтому повторный `edit` по старому фрагменту может не совпасть — читать актуальный фрагмент перед правкой.
- **Последствие:** следующий шаг — `libbox.aar` + `PlatformInterface.openTun` (TUN fd), вшитые `.srs` + manifest, keystore для подписи, проверка на устройстве; затем Этап 2 после установки Rust/MSVC/Go.

## 2026-12-23 — CI GitHub Actions: грабли и итог

- **Факт:** CI `.github/workflows/ci.yml` и ручной Build `.github/workflows/build.yml` (`gh workflow run build.yml -f include_release=true -f run_tests=true`) прошли зелёными: run `51187120316` (gates, Worker typecheck, Android unit + assembleDebug/assembleRelease + артефакты, Desktop skip) и run `51189018555` (manual build, артефакт `roadshield-apk-1`). В CI debug APK ≈ 12.6 МБ, release unsigned ≈ 1.8 МБ (локально debug 37.3 МБ / release 3.8 МБ).
- **Грабли (workflow validation):** `hashFiles(...)` в job-level `if:` может приводить к «This run likely failed because of a workflow file issue» (run с именем файла вместо `name:`); надёжнее — шаг `Detect ...` с `$GITHUB_OUTPUT` и step-level `if: steps.detect.outputs.present == 'true'`.
- **Грабли (Android на ubuntu-latest):** `android-actions/setup-android@v3` падает на cmdline-tools 16 (`sdkmanager tools` → «Failed to find package 'tools'»), а `sdkmanager` может отсутствовать в PATH. Решение: не использовать setup-android v3; искать `sdkmanager` в `command -v` или `$ANDROID_HOME/cmdline-tools/*/bin/sdkmanager`, принимать лицензии `yes | ... --licenses`, доустанавливать `platform-tools`, `platforms;android-36`, `build-tools;36.0.0` (или полагаться на preinstalled SDK).
- **Последствие:** при правках workflow сначала валидировать YAML (`npx --yes js-yaml .github/workflows/<file>`) и запускать проверку через `gh workflow run build.yml`; `actions/checkout@v4` и `actions/setup-java@v4` пока работают, но GitHub уже помечает Node 20/ setup-java v4 как deprecated (можно обновить до v5/новых версий при следующей правке).

## 2026-12-23 — Вшитые .srs и обновление через туннель

- **Факт:** бинарные rule-set взяты из `https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/` (проверено HTTP 200): `geosite-telegram.srs` → `rs-telegram.srs` (262 Б), `geosite-anthropic.srs` → `rs-anthropic.srs` (340 Б), `geosite-openai.srs` → `rs-openai.srs` (539 Б), `geosite-google-gemini.srs` → `rs-google-ai.srs` (683 Б), `geosite-youtube.srs` → `rs-youtube.srs` (1303 Б), `geosite-category-ads-all.srs` → `rs-ads-block.srs` (8252 Б). Лежат в `app/src/main/assets/rules/`; `app/src/main/assets/srs-manifest.json` хранит `tag`, `fileName`, `urls`, `sha256`, `size`.
- **Факт:** `RuleSetAssets` (`app/.../data/RuleSetAssets.kt`) при `connect()` копирует и сверяет SHA-256 ассетов в `filesDir/rules/` (там их ждёт sing-box путь `./rules/rs-*.srs`); `RoadShieldRepository.updateSrs()` работает только при `CONNECTED`, скачивает через mixed-proxy `127.0.0.1:10808` с Basic-авторизацией, проверяет SHA-256 через `SrsUpdater` (атомарная замена/откат) и сохраняет `lastSrsUpdateEpochMs` в DataStore.
- **Проверка/доказательство:** `.\gradlew.bat testDebugUnitTest assembleDebug assembleRelease` → BUILD SUCCESSFUL; `jar tf app-debug.apk` содержит `assets/rules/rs-*.srs` (6 шт.) и `assets/srs-manifest.json`; SHA-256 всех 6 файлов совпадают с манифестом (mismatches=0); `node scripts/vpn-gates.mjs` PASS (91 файл).
- **Последствие:** после обновления `.srs` на устройстве или при смене версии баз нужно обновлять `srs-manifest.json` (SHA-256) в APK; при несовпадении SHA обновление отклоняется и старый файл сохраняется.

## 2026-12-23 — Аудит безопасности: исправления и принятые исключения

- **Факт (security-reviewer):** Critical — 0, High — 0, Medium — 2, Low — 9. Доступные исправления внесены: `VpnService` удаляет `files/singbox/config.json` сразу после чтения, в Intent передаётся санитизированный профиль (без WARP private key, Worker UUID, hotspot password, clash secret); `clashApiSecret` больше не пишется в DataStore (только Keystore); `LogMasker` маскирует `Bearer`/`Basic`-токены и `Proxy user:pass@` (регулярка `Proxy` не должна перехватывать URL со схемой — иначе ломается `http://***:***@`); `RshieldCrypto.DEFAULT_ITERATIONS = 600_000` (MIN_ITERATIONS = 10_000 для старых файлов); `PacServer` ограничивает число ожидающих соединений `Semaphore(maxRequests * 4)`; `WorkerConfig`/`SmartDnsConfig.validate()` запрещают пробелы/`/?#&` в host/domain/proxyIp и проверяются при импорте `.rshield`; в парольном поле `.rshield` — `PasswordVisualTransformation`, `CharArray` зануляются в `finally`; флаг биометрической блокировки хранится в DataStore (`biometric_lock_enabled`) и настройки заблокированы при старте до биометрии.
- **Факт (Worker):** `parseVlessHeader` проверяет `portRemote` 1..65535, `addressIndex >= byteLength` и `domainLength > 0` для domain-адреса, `Number.isFinite(rawDataIndex)`; обработчик ошибок возвращает нейтральный `500 "Internal error"`. `npm run typecheck` PASS.
- **Принятое исключение:** X25519 реализован на `BigInteger` (RFC 7748) ради API 29; он не constant-time и не должен использоваться для shared secret с недоверенными ключами (в приложении — только генерация ключей WARP). `hotspotEnabled=true` по умолчанию сохранён ради семантического равенства эталону (mixed inbound с обязательной авторизацией и случайным 20-символьным паролем).
- **Проверка/доказательство:** `.\gradlew.bat testDebugUnitTest assembleDebug assembleRelease` → BUILD SUCCESSFUL (86 тестов, 0 failures); `node scripts/vpn-gates.mjs` PASS (91 файл); `node scripts/test-vpn-toolkit.mjs` 51/51 PASS; `cd worker; npm run typecheck` PASS.
- **Последствие:** изменения этого шага (правила `.srs`, security-фиксы, документация) закоммичены и запушены (`5eee942`), CI на GitHub зелёный (run `51193382900`).

## 2026-12-23 — Опциональная подпись release APK

- **Факт:** `app/build.gradle.kts` создаёт `signingConfigs.release` только если заданы ВСЕ env-переменные `ROADSHIELD_KEYSTORE_PATH`, `ROADSHIELD_KEYSTORE_PASSWORD`, `ROADSHIELD_KEY_ALIAS`, `ROADSHIELD_KEY_PASSWORD` и файл keystore существует; тогда `assembleRelease` даёт `app-release.apk`, иначе `app-release-unsigned.apk`. Проверено локально без env: `:app:assembleRelease` → BUILD SUCCESSFUL, `app-release-unsigned.apk` 3.87 МБ.
- **Факт:** workflows `ci.yml`/`build.yml` декодируют `secrets.ROADSHIELD_KEYSTORE_BASE64` в `$RUNNER_TEMP/roadshield-release.jks` через `$GITHUB_ENV` (пусто → unsigned-сборка, шаг не падает); артефакты публикуются как `roadshield-release-apk` (glob `app/build/outputs/apk/release/*.apk`) и `roadshield-apk-<run>` (включая `roadshield-release.apk` при подписи).
- **Грабли:** в GitHub Actions нельзя проверять `secrets.*` напрямую в `if:` — использовать `env: KEYSTORE_BASE64: ${{ secrets... }}` и `if [ -n "$KEYSTORE_BASE64" ]` в shell-шаге; YAML валидировать `npx --yes js-yaml`.
- **Последствие:** для подписанных релизов пользователю нужно создать keystore и добавить 4 GitHub Secrets; без них CI остаётся зелёным и отдаёт unsigned APK.
