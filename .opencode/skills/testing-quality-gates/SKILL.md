---
name: testing-quality-gates
description: Проверки и quality gates RoadShield: vpn_gates / vpn-gates.mjs, vpn_validate_singbox, vpn_check_pac, self-test плагина, typecheck Worker, Gradle-тесты и сборка Android, cargo check/test и npm run build для Desktop, критерии PASS/FAIL/BLOCKED и формат отчёта верификатора. Использовать перед завершением любой задачи и в /check, /release, работе qa-verifier.
---

# Проверки и quality gates RoadShield

## Обязательные гейты (запускать после каждого изменения)

| Что                            | Команда (из корня `D:\NahemVPN`, PowerShell)                                                          | Ожидание                  |
| ------------------------------ | ----------------------------------------------------------------------------------------------------- | ------------------------- |
| Гейты репозитория              | `node scripts/vpn-gates.mjs`                                                                          | exit 0, 0 ошибок          |
| Self-test инструментов плагина | `node scripts/test-vpn-toolkit.mjs`                                                                   | exit 0, все проверки PASS |
| Worker typecheck               | `cd worker; npm run typecheck` (при отсутствии `node_modules` — `npm install`)                        | exit 0, 0 ошибок          |
| Android unit + debug-сборка    | `.\gradlew.bat testDebugUnitTest assembleDebug` (когда есть каркас и Android SDK)                     | BUILD SUCCESSFUL          |
| Android release                | `.\gradlew.bat assembleRelease` (веха 1.6/релиз)                                                      | APK arm64-v8a ≤ 40 МБ     |
| Desktop                        | `cargo check`, `cargo test` в `desktop/src-tauri`; `npm run build` в `desktop`                        | exit 0                    |
| sing-box JSON                  | `vpn_validate_singbox` (Code Mode `tools.vpn.validate_singbox`) или встроено в `test-vpn-toolkit.mjs` | `ok: true`, 0 ошибок      |
| PAC                            | `vpn_check_pac` (Code Mode `tools.vpn.check_pac`) или `test-vpn-toolkit.mjs`                          | `ok: true`, матрица PASS  |
| Окружение                      | `powershell -ExecutionPolicy Bypass -File .\scripts\setup-dev-env.ps1 -Check`                         | отчёт о тулчейнах         |

## Что проверяет `vpn_gates` / `scripts/vpn-gates.mjs`

- Ни одного `.py`/`.pyw` файла (кроме игнорируемых каталогов вроде `node_modules`, `.git`, `target`, `build`, `.gradle`, `roadshield-worker/` — архив-исходник не сканируется; при сомнении сверься с `scripts/vpn-gates.mjs`).
- Запрещённые маркеры в исходниках: `TODO`, `FIXME`, `XXX`, `NotImplemented`, `UnimplementedError`, `заглушк` (без «заглушек» в смысле тестовых doubles? — маркер ищется в коде; в документации и этом навыке слово может встречаться только в правилах, поэтому в новых исходниках его быть не должно).
- Заглушки/фиктивные реализации в бизнес-логике (`mock`/`fake` в production-коде — проверяй вручную; в тестах допустимы test doubles).
- Захардкоженные секреты: UUID-литералы в исходниках (кроме тестовых векторов/документации — проверяется по правилам скрипта), приватные ключи (`private_key`, `PRIVATE KEY`), пароли/токены; `UUID` в `worker/wrangler.toml [vars]`.
- Эталонные файлы `docs/reference/*` на месте.

Если гейт упал — исправляй причину, а не ослабляй проверку без явного решения пользователя.

## `vpn_validate_singbox`

Проверяет JSON-конфиг sing-box по инвариантам RoadShield v1.2.1:

- обязательные outbounds и селекторы: `primary-auto-out` (urltest), `telegram-out`, `claude-out`, `ai-general-out`, `youtube-out` (selectors), `warp-amnezia-out` (wireguard), `cf-worker-vless-out` (vless), `direct-out` (direct), `ai-leak-guard-block` (block);
- уникальность тегов; ссылки outbounds/селекторов/urltest/DNS detour/`route.final`/`rule_set` ведут на существующие теги;
- правила маршрутизации: правило с несколькими семействами матчеров (`domain_suffix`, `ip_cidr`, `rule_set`, `domain`, `domain_keyword`, `geosite`, `geoip`) в одном плоском правиле — ошибка (нужен `logical` + `mode: "or"`); у `logical` есть `mode: "or"` и вложенные правила с одним семейством;
- `youtube-out` — только `warp-amnezia-out`/`direct-out` (никогда Worker);
- AI Guard: `ai-leak-guard-block` в `claude-out` и `ai-general-out`; `claude-out` не содержит `direct-out`/`primary-auto-out`;
- AmneziaWG: `s1=0`, `s2=0`, `h1..h4=1..4`, `jc` 3–6, `jmin` 40–60, `jmax` 80–120, `jmin < jmax`, `peer_public_key` WARP, `mtu: 1280`, `reserved` — 3 байта;
- VLESS/WS: TLS enabled, `ws` транспорт, `max_early_data: 2048`, `early_data_header_name: "Sec-WebSocket-Protocol"`, путь с `ed=2048`, `utls` chrome, `server_port: 443`;
- DNS: `hijack-dns` в route, серверы `dns-proxy`/`dns-direct`/`dns-bootstrap`/`dns-smart-ai`/`dns-block`, `dns-proxy` detour `primary-auto-out`, `final: "dns-direct"`, AI/Telegram-домены в DNS-правиле `dns-proxy`, `.ru/.xn--p1ai/.su/.by` → `dns-direct`, bootstrap `77.88.8.8`, `store_fakeip: false`;
- покрытие сервисных доменов (Claude, OpenAI, Google AI, Telegram, YouTube) в route-правилах;
- mixed inbound `0.0.0.0:10808` с непустыми `users` (username/password), `set_system_proxy: false`; TUN `RoadShield-TUN`;
- Clash API `127.0.0.1:9090` с непустым секретом;
- отсутствие незаполненных плейсхолдеров `<...>` в реальном конфиге (в эталоне/шаблоне плейсхолдеры допустимы — см. `allowPlaceholders: true`).

## `vpn_check_pac`

Статический линт:

- нет `dnsResolve` (и любых вызовов DNS);
- присутствуют `FindProxyForURL`, переменные `PHONE_IP`, `PROXY_PORT`, `FULL_TUNNEL_MODE`, `AI_GEO_LEAK_GUARD`, `YOUTUBE_PROXY_ENABLED`, `HTTP_AND_SOCKS_STRICT`, `HTTP_AND_SOCKS_FALLBACK`, списки доменов/TLD/CIDR;
- нет не подставленных плейсхолдеров `{{...}}` в готовом PAC (в шаблоне допускаются).
  Поведенческая матрица (исполнение в `node:vm` со стабами `dnsDomainIs`, `isInNet`, `isPlainHostName`):
- AI (claude.ai, api.anthropic.com, chatgpt.com, gemini.google.com, antigravity.google, notebooklm.google.com) → строгий `PROXY ...; SOCKS5 ...` **без DIRECT** при `AI_GEO_LEAK_GUARD=true`;
- Telegram домены и IP CIDR (91.108.4.0/22, 149.154.160.0/20) → строгий прокси без DIRECT;
- `.ru`, `.xn--p1ai`, `.su`, `.by`, `windowsupdate.com`, `update.microsoft.com`, `msftconnecttest.com` → `DIRECT`;
- приватные IP (10/8, 172.16/12, 192.168/16, 127/8), `localhost`, `PHONE_IP` → `DIRECT`;
- YouTube при `YOUTUBE_PROXY_ENABLED=true` → fallback с DIRECT; при `false` → `DIRECT` (в Умном режиме);
- Умный режим: прочие домены (example.com, google.com) → `DIRECT`; Full-режим (`FULL_TUNNEL_MODE=true`): прочие домены → fallback с DIRECT;
- пользовательские домены (`CUSTOM_PROXY_DOMAINS`) → прокси;
- `AI_GEO_LEAK_GUARD=false`: AI-домены → fallback с DIRECT (но не при AI Guard по умолчанию);
- при Full-режиме AI/Telegram остаются fail-closed (без DIRECT).

## Отчёт верификатора

Таблица: `проверка | команда | exit code | PASS/FAIL/BLOCKED/SKIP | краткая выдержка`. Затем дефекты с `file:line` и следующим шагом. Отсутствие тулчейна (Android SDK, Gradle, Rust, MSVC, WebView2) — это `BLOCKED` с указанием, какого компонента нет, а не `PASS`/`FAIL`.

## Definition of Done (сводка)

- APK собирается без ошибок и предупреждений безопасности; первый запуск без платных ключей регистрирует WARP, находит эндпоинт и поднимает соединение одной кнопкой.
- Все 5 сервисов маршрутизируются, банки/локальные сервисы — напрямую.
- Светофор реально отражает доступность, предупреждает о проблемах IP для Claude.
- При блокировке UDP — автопереключение на Worker ≤ 8 с.
- Тумблер «Прокси для ноутбука» даёт Windows-ноутбуку доступ через телефон (HTTP + PAC).
- Чувствительные настройки в Keystore; перенос через `.rshield`.
- AI Geo-Leak Guard блокирует утечку к AI-доменам, не ломая исключённые приложения.
- Captive Portal, Network-Aware Profiles, карантин 24 ч, IP & DNS Audit, сниффер, Data Saver, обновление `.srs`, PAC на Windows — работают.
- Desktop: установка, TUN без повторных UAC, умный режим по процессам, синхронизация по Wi-Fi, восстановление после сна (см. `desktop-tauri`).

## Окружение

`scripts/setup-dev-env.ps1 -Check` показывает готовность тулчейнов; `-Install` устанавливает недостающее (Android cmdline-tools + SDK, Rust, Go). Не запускай тяжёлые установки без согласия пользователя. Текущие факты — в `docs/AGENTS-MEMORY.md`.

## Добавление/изменение `.srs`, проверка runtime-конфига и служба Windows

- **Новый/удалённый rule-set:** файл в `app/src/main/assets/rules/rs-*.srs` + запись в `app/src/main/assets/srs-manifest.json` (`tag`, `fileName`, `urls`, `sha256`, `size`); `scripts/fetch-desktop-binaries.ps1` копирует все `*.srs` в `desktop/src-tauri/binaries/rules`. Обязательно обновить тест `desktop/src-tauri/src/diagnostics.rs::embedded_manifest_matches_core_rules_count` — он и сверяет число артефактов с числом `.srs` в assets, и содержит жёсткое `assert_eq!(manifest.artifacts.len(), 39)`.
- **Проверка сгенерированного sing-box конфига:** выгрузить runtime-JSON в отдельный каталог, скопировать туда ВСЕ `rs-*.srs` (иначе `sing-box check` падает на `open ...rs-*.srs`), запустить `sing-box.exe check -D <каталог> -c <config.json>`. Ожидаемый WARN только про `tun.stack`. Для тестовых Reality-узлов `public_key` должен быть base64 RawURL без `=` (43 символа), иначе `sing-box check` падает `decode public_key`.
- **Служба Windows после новых `.srs`:** установленное приложение (`%LOCALAPPDATA%\RoadShield\rules`) и служба (`C:\Program Files\RoadShieldCore\rules`) держат РАЗНЫЕ копии правил, а служба запускает sing-box из своего каталога. После установки сборки с новыми `.srs` обновить службу через UAC: `install-core-service.ps1 -BinaryPath <installed roadshield-core-service.exe>` (лежит в `%LOCALAPPDATA%\RoadShield`), иначе mesh/geoip-конфиг упадёт на отсутствующем `./rules/rs-geoip-*.srs`. Проверка: число `.srs` в Program Files = числу в assets, `Get-Service RoadShieldCoreService` = Running, Named Pipe `PING` → `{"status":"ok"}`.
