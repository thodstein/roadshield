# RoadShield — анализ GitHub-репозиториев и план «качество на уровне топ» (2027-01-01)

> Практический разбор открытых проектов (звёзды/лицензии/язык — с GitHub API на 2027-01-01) и
> пошаговый план внедрения. Использование кода/идей разрешено владельцем проекта без ограничений по лицензии.

## 1. Диагноз жалоб «VPN не меняет IP / Google не открывается»

Проверено по коду генераторов (Kotlin `SingboxConfigGenerator`, Rust `config.rs`) и живым тестам:

1. **«Умный VPN» не менял публичный IP.** `route.final` был `direct-out`, поэтому весь неперечисленный
   трафик (в т.ч. сайты проверки IP) шёл напрямую. Это было сделано в 2.6.0 как обход «один узел заливает
   фоновый трафик», но ценой ожидания пользователя «VPN включён → IP изменён».
2. **Google в «Умном VPN» шёл напрямую** (базовые домены Google не имели правила и попадали в `final=direct`),
   поэтому в РФ страница не открывалась; в «Весь трафик» + Mesh базовые Google-домены перехватывались
   mesh-geoip (`mesh-us-auto`) и зависали на заблокированном Google публичном exit-узле.
3. **В «Весь трафик» домены `.ru/.рф/.su/.by` и geoip RU всё равно шли напрямую** — проверка IP на российских
   сайтах (2ip.ru и т.п.) показывала реальный IP, хотя туннель активен.
4. **Раздача (Hotspot Proxy Share) при включении на живом туннеле** делала in-place reload: старый сервис
   держал 10808 → выбирался 10818, а UI/команда Windows/`pacUrl()` показывали 10808. Исправлено: чистый
   реконнект + сохранение фактических портов в профиль.
5. **Итоговое исправление (3.0.2, Android + Desktop, паритет тестами):**
   - `final` в обоих VPN-режимах — через VPN: `primary-auto-out` (Smart и Full без mesh),
     `mesh-auto-out` (Full + mesh);
   - `.ru/.рф/.su/.by` + `DIRECT_RU_SERVICES` и geoip RU → `direct-out` **только в Smart**; в Full всё идёт
     через VPN (кроме private IP и пользовательских direct-доменов);
   - базовые Google-домены (`google.com`, `googleapis.com`, `gstatic.com`, `googleusercontent.com`,
     `gvt1.com`, `gvt2.com`) — всегда через `primary-auto-out` и **до** mesh-geoip; более специфичные правила
     (Google AI, Auth, YouTube, HF, свои домены) остаются выше по приоритету;
   - тесты: `GoogleMeshRoutingTest` (+3), обновлены `ServerUriParserTest`, `MeshConfigGeneratorTest`,
     Rust `config.rs` тесты (112/112).
   - Ожидаемое поведение: IP меняется в обоих режимах; в Smart российские сайты идут напрямую (быстро/без
     лишней нагрузки), в Full — через VPN; Google/AI Studio работают при любом режиме и при включённом Mesh.

## 2. GitHub-репозитории: что берём и для чего

| Репозиторий                                                   |                       ★ | Лицензия                     | Язык       | Что даёт RoadShield                                                                                          | Приоритет |
| ------------------------------------------------------------- | ----------------------: | ---------------------------- | ---------- | ------------------------------------------------------------------------------------------------------------ | --------- |
| SagerNet/sing-box                                             |                  41 529 | NOASSERTION                  | Go         | Ядро; следить за стабильными релизами (1.15/1.16), новыми протоколами (AnyTLS и др.)                         | P0        |
| SagerNet/sing-box-for-android                                 |                   1 505 | NOASSERTION                  | Kotlin     | Эталон `VpnService`/`PlatformInterface`, always-on, tile, уведомления, per-app                               | P1        |
| MetaCubeX/ClashMetaForAndroid                                 |                  52 786 | GPL-3.0                      | Kotlin     | UI групп/прокси, живые соединения, Clash API, управление задержками                                          | P1        |
| hiddify/Hiddify-App (+ hiddify-core)                          |            35 621 / 253 | GPL-3.0                      | Dart/Go    | UX подписок/профилей, конструктор маршрутов, локализация, quick-settings                                     | P1        |
| 2dust/v2rayNG                                                 |                  68 954 | GPL-3.0                      | Kotlin     | UX обновления подписок, QR/шаринг, работа с большими списками                                                | P2        |
| MatsuriDayo/NekoBoxForAndroid                                 |                  23 809 | NOASSERTION                  | Kotlin     | Паттерны обёртки sing-box на Android, конфиг-менеджер                                                        | P2        |
| amnezia-vpn/amnezia-client                                    |                  16 712 | GPL-3.0                      | C++        | UX AmneziaWG, split tunneling, мастер self-hosted сервера                                                    | P1        |
| XTLS/Xray-core + XTLS/Reality                                 |          43 823 / 5 678 | MPL-2.0                      | Go         | Приватные Reality-узлы, генератор ключей/конфигов, серверные скрипты                                         | P1        |
| apernet/hysteria                                              |                  23 481 | MIT                          | Go         | Hysteria2 (уже поддержан) — серверная часть для приватного узла                                              | P2        |
| anytls/anytls-go                                              |                   1 626 | —                            | Go         | Новый анти-DPI протокол AnyTLS для будущих обфусцированных узлов                                             | P2        |
| Diniboy1123/usque                                             |                   1 720 | MIT                          | Go         | Реализация Cloudflare WARP **MASQUE (TCP/443)** — закрывает прошлый блокер WARP на сетях с закрытым UDP 2408 | P0        |
| bepass-org/warp-plus                                          |                   1 979 | MIT                          | Go         | Идеи WARP+Psiphon fallback (альтернативные транспорты)                                                       | P2        |
| ViRb3/wgcf                                                    |                   9 050 | MIT                          | Go         | Референс регистрации WARP/генерации WG-конфига (сверить наш registrar)                                       | P2        |
| DNSCrypt/dnscrypt-resolvers                                   |                   1 618 | NOASSERTION                  | Go         | Актуальный каталог приватных DoH/DoT/DNSCrypt-резолверов (обновлять `DnsCatalog`)                            | P1        |
| DNSCrypt/dnscrypt-proxy + AdguardTeam/dnsproxy                |          13 991 / 3 457 | ISC / Apache-2.0             | Go         | Паттерны локального DNS-прокси, ODoH/DoQ, кэширование                                                        | P2        |
| celzero/rethink-app                                           |                   6 228 | Apache-2.0                   | Kotlin     | DNS+firewall на Android, трекинг соединений, UX диагностики                                                  | P1        |
| serverless-dns/serverless-dns                                 |                   3 866 | MPL-2.0                      | JS         | Личный serverless-DoH резолвер (Cloudflare Workers/Deno) — «свой приватный DNS»                              | P1        |
| ImMALWARE/dns.malw.link                                       |                     501 | MIT                          | Shell      | Архив; идея SNI-прокси DNS (уже используем `tls://dns.malw.link:853`)                                        | P3        |
| MHSanaei/3x-ui / Gozargah/Marzban / alireza0/s-ui             | 52 476 / 7 578 / 10 530 | GPL-3.0 / AGPL-3.0 / GPL-3.0 | Go/Python  | Панели приватных VPS-узлов → автогенерация подписки/URI в один клик                                          | P1        |
| wg-easy/wg-easy + hiddify/Hiddify-Manager                     |          27 885 / 9 930 | AGPL-3.0 / GPL-3.0           | TS / Shell | Приватные WireGuard/AmneziaWG/мультипротокольные серверы                                                     | P2        |
| Jigsaw-Code/outline-sdk                                       |                     692 | Apache-2.0                   | Go         | Транспортные примитивы Outline (tun2socks и др.)                                                             | P2        |
| tailscale/tailscale-android                                   |                   3 210 | BSD-3-Clause                 | Kotlin     | Эталон always-on VPN, split DNS, network callbacks                                                           | P2        |
| SagerNet/sing-geosite / sing-geoip / MetaCubeX/meta-rules-dat |     1 052 / 341 / 6 017 | —                            | Go         | Актуальные `.srs`-базы (уже используем; обновлять через скрипт + манифест)                                   | P1        |
| android/nowinandroid + android/compose-samples                |         22 260 / 23 621 | Apache-2.0                   | Kotlin     | Архитектурные/UI-паттерны Compose, модульность, тестируемость                                                | P2        |
| mobile-dev-inc/maestro                                        |                  16 918 | Apache-2.0                   | Kotlin     | E2E UI-прогоны на реальном устройстве (сценарии «подключить → Google → DNS»)                                 | P1        |
| cashapp/paparazzi + takahirom/roborazzi                       |           2 662 / 1 121 | Apache-2.0                   | Kotlin     | Скриншот-тесты Compose без устройства (защита редизайна от регрессий)                                        | P1        |
| detekt/detekt + pinterest/ktlint                              |           7 160 / 6 812 | Apache-2.0 / MIT             | Kotlin     | Статический анализ и форматирование Kotlin                                                                   | P1        |
| gitleaks/gitleaks + trufflesecurity/trufflehog                |         32 297 / 30 468 | MIT / AGPL-3.0               | Go         | Сканирование секретов в истории/коде (усиление `vpn_gates`)                                                  | P1        |
| renovatebot/renovate                                          |                  23 696 | AGPL-3.0                     | TS         | Автообновление зависимостей и GitHub Actions (сейчас pinned вручную)                                         | P2        |
| serverless-dns, liberapay/opencollective (донаты)             |                       — | —                            | —          | Внешние ссылки/QR «Поддержать проект» без SDK и телеметрии                                                   | P3        |

Примечание: `square/mockwebserver` теперь часть `square/okhttp` (артефакт `com.squareup.okhttp3:mockwebserver`).

## 3. План внедрения (по приоритетам, с критериями приёмки)

### P0 — стабильность и корректность (сделать первым)

1. **Семантика режимов (3.0.2, сделано в коде, ждёт проверки на устройстве):**
   Smart/Full меняют IP; Google всегда через проверенный пул; Full туннелирует RU. Приёмка: на телефоне
   `ifconfig.me`/`ipify` в обоих режимах показывает exit-IP; `2ip.ru` в Smart — реальный IP, в Full — exit-IP;
   google.com/aistudio.google.com открываются в обоих режимах и с Mesh ON.
2. **WARP MASQUE fallback (usque):** при недоступности UDP 2408 поднимать TCP/443 MASQUE-туннель (или
   делегировать Worker/собственному узлу). Приёмка: на сети с закрытым UDP 2408 WARP-канал стартует ≤ 8 с.
3. **Авто-починка и мониторинг:** прогнать полный цикл «мёртвый узел → live switch → recovery» на 3.0.2,
   зафиксировать soak ≥ 15 мин без реконнектов; логи watchdog без ложных срабатываний.
4. **Тесты на устройстве:** скрипт `scripts/device-smoke` (adb): установка APK → запуск → подключение →
   проверка Google/AI Studio/YouTube/DNS/PAC → отчёт. Запускать перед каждым релизом.

### P1 — «топ-качество» продукта

5. **Личные серверы вместо публичных (не быть публичными = меньше банов):**
   мастер «Мой сервер» на базе 3x-ui/Marzban/s-ui (VPS) и `wg-easy`/AmneziaWG: ввод IP/пароля панели →
   создание Reality/Hysteria2/AWG-конфига → автоимпорт в приложение как `PRIVATE_RELAY`; подписка
   автообновляется по API панели. Плюс свой DoH через `serverless-dns` (Deno/Workers) как приватный резолвер.
6. **DNS:** подтянуть актуальный список из `DNSCrypt/dnscrypt-resolvers`, добавить ODoH/DoH3 при поддержке
   ядром, переключатель «свой DoH», health-мониторинг резолверов (RethinkDNS-подход).
7. **UI/UX по эталонам:** из Hiddify-App/ClashMetaForAndroid/amnezia-client взять: экран «Профили/Подписки»
   с массовым обновлением, живые соединения с группировкой и переключением узла в 1 тап, мастер приватного
   сервера, локализацию RU/EN, понятные пустые/ошибочные состояния.
8. **Скриншот- и E2E-тесты:** Roborazzi/Paparazzi для ключевых экранов, Maestro-сценарии (подключение,
   смена режима, DNS, раздача, импорт узла), запуск в CI (когда восстановится биллинг) или локально.
9. **Качество кода:** Detekt + Ktlint в `verify`, Gitleaks/TruffleHog в pre-commit/CI (вместо самописного
   поиска секретов), Renovate для зависимостей.

### P2 — расширение и масштаб

10. **Протоколы:** AnyTLS (anytls-go), Hysteria2-сервер, AmneziaWG-сервер, Xray Reality; импорт
    подписок из панелей 3x-ui/Marzban.
11. **Дистрибуция:** F-Droid/IzzyOnDroid, Obtainium (автообновления из GitHub Releases), подпись релизов
    и публикация через GitHub Release workflow (когда GitHub Actions снова доступны).
12. **Desktop:** обновить NSIS/portable 3.0.x, добавить автообновление через GitHub Releases/KV (KV упал
    из-за Cloudflare — предусмотреть GitHub Releases fallback), E2E на Windows (WebView2/CDP).

### P3 — будущие фичи (например, донаты)

13. **Донаты без телеметрии:** раздел «Поддержать проект» — статические ссылки/QR на Boosty/DonationAlerts/
    Tribute/Liberapay/GitHub Sponsors, крипто-адреса (TON/USDT/BTC) как build-time конфиг (не секреты).
    Никаких SDK и трекеров; всё открывается во внешнем браузере. Для сторов — IAP только при публикации в
    Google Play (в РФ альтернативы). Кнопка не должна влиять на VPN-функциональность.
14. **Прочее:** Always-on/VPN-плитка как в tailscale-android, пер-приложенческий DNS, экспорт диагностики.

## 4. Что уже сделано по этому плану

- [x] P0.1 Семантика режимов + Google-base правило (3.0.2, Android+Desktop, тесты 83 core-network + 112 Rust).
- [x] P0.1 проверено вживую на Huawei HBN-LX9 (Full: 2ip.ru/ipify → exit IP; Smart: ipify → exit IP; Google/AI Studio в обоих режимах).
- [x] Hotspot/PAC: чистый реконнект при переключении, сохранение фактических портов (10808/10809).
- [x] Стабильность: ClashApiClient + ConnectionStabilityPolicy, живой watchdog (секрет из репозитория),
      live-repair селекторов, дебаунс смены сети, clean reconnect.
- [x] DNS-каталог 34 эндпоинта (anti-DPI, privacy-флаги) в UI обоих платформ; trust-скоринг серверов.
- [x] Редизайн Signal 3.0 Android+Desktop, Hotspot UI возвращён.
- [x] P0.4 `scripts/device-smoke.mjs` (`npm run smoke:android`): версия, UI-статус, порты, PAC (без `dnsResolve`),
      mixed-proxy 407, Google/AI Studio/ipify через туннель, новые краши.
- [x] P1.9 `renovate.json` (npm/cargo/gradle/github-actions, pinDigests, lockFileMaintenance).
- [x] P2.12 Desktop auto-update fallback: KV primary + GitHub Releases API fallback уже реализованы в `updater.rs`.
- [ ] P0.3 soak 15 мин на устройстве (блокировался отвалом USB — повторить после переподключения).
- [ ] P0.2 usque MASQUE (требует Go-сайдкар/`masque` outbound в libbox — отдельная веха с NDK/Go сборкой).
- [x] P1.6 `scripts/sync-dns-resolvers.mjs` (DNSCrypt/dnscrypt-resolvers: декодер DNS Stamp DoH/DoT/DoQ + живые пробы, отчёт `docs/DNS-CANDIDATES.md`: 16 живых резолверов из 28) и `fastlane/metadata/android/en-US/*` (P2.11 частично: Obtainium/GitHub Releases, метаданные для F-Droid).\n- [ ] P1.5 мастер приватного сервера 3x-ui/Marzban/s-ui (API-панели, автоподписка).
- [ ] P1.7 локализация RU/EN и профили подписок; P1.8 Maestro/Roborazzi скриншот-тесты; Detekt/Ktlint/Gitleaks в CI.
- [ ] P2.10 AnyTLS/новые протоколы; P2.11 F-Droid/Obtainium; P3.13 донаты (нужны реальные платёжные ссылки).
