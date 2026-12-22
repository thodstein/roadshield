---
name: android-vpn-app
description: Android-приложение RoadShield (Android 10+, API 29+): Kotlin, Jetpack Compose Material 3, Clean Architecture + MVVM, Hilt/Koin, RoadShieldVpnService (TUN, Per-App Split Tunneling), Foreground Service с уведомлением, TileService, ConnectivityManager/Captive Portal, BiometricPrompt, три экрана UI. Использовать при работе с модулем app/ и Android-интеграцией.
---

# Android-приложение RoadShield (Этап 1, ТЗ §2, §8–10)

## Стек

- Kotlin (JDK 17+), Coroutines, `StateFlow`/`SharedFlow`; Gradle KTS, многомодульный проект: `:app`, `:core-network`, `:core-warp`, `:core-health`, `:core-storage`.
- Jetpack Compose + Material 3 (динамическая цветовая схема, тёмная тема по умолчанию, светлая поддерживается).
- DI: Hilt (Dagger) или Koin.
- Сеть/данные: OkHttp 4 + kotlinx.serialization, DataStore/SQLite; секреты — через `:core-storage` (Android Keystore AES-256-GCM).
- Clean Architecture + MVVM: UI (Compose) → ViewModel (StateFlow) → UseCase/Repository → data/domain; ядро (`:core-network`, `:core-warp`, `:core-health`, `:core-storage`) не зависит от UI.
- Минимальная версия — Android 10 (API 29+).

## Системная интеграция

- **VPN**: `VpnService.prepare(context)` с понятным объяснением; `RoadShieldVpnService : VpnService` — TUN-интерфейс, запуск/остановка sing-box через `libbox.aar` (`:core-network`), корректный `establish()`/`Builder` (адреса, DNS, routes, `setMetered`), `addDisallowedApplication()` для Per-App Split Tunneling (исключённые приложения — банки, Госуслуги, такси, навигаторы, авиа/ЖД).
- **Foreground Service**: постоянное уведомление с активным каналом, скоростью трафика, кнопками «Починить» и «Отключить»; канал уведомлений; `startForeground` в срок; корректная остановка (закрытие портов 10808/10809, остановка ядра).
- **TileService**: включение/выключение VPN из шторки Quick Settings без открытия приложения; обновление состояния плитки (`onStartListening`, `onClick`).
- **Сеть**: `ConnectivityManager.NetworkCallback` (`registerDefaultNetworkCallback`) — отслеживание смены сети (Wi-Fi ↔ 4G/5G, смена вышки) → мягкая проверка туннеля и автопереподключение; `NET_CAPABILITY_CAPTIVE_PORTAL` → Captive Portal Helper: пауза туннеля, баннер/уведомление «Войти в Wi-Fi», после подтверждения доступа — автоподъём «Весь трафик».
- **Разрешения**: `VpnService.prepare`, `POST_NOTIFICATIONS` (Android 13+) с объяснением, биометрия с пояснением; запрос исключения из оптимизации батареи (Doze) — только по согласию пользователя.
- **Биометрия**: `BiometricPrompt` — опциональная блокировка входа в «Настройки и ключи» или всего приложения; fallback при отсутствии биометрии (PIN/пароль устройства).
- **Quick Settings / уведомления**: см. выше; тексты — в `strings.xml` (русский/английский), никаких хардкод-секретов.

## Экраны (ТЗ §8)

### 1. Главный экран (Dashboard)

- Крупная центральная кнопка подключения: состояния «Отключено / Подключение / Подключено / Поиск маршрута».
- Под кнопкой: активный канал (например, «WARP + AmneziaWG • 48 мс»), таймер сессии, живые счётчики Upload/Download.
- Кнопка «Починить связь» (видима при подключении/ошибке) — 1 тап: диагностика → пересканирование WARP/смена пресета → при неудаче Worker → повторный Светофор → краткий итог с учётом карантина.
- Панель «Светофор сервисов»: 5 индикаторов (Telegram, Gemini, Antigravity, ChatGPT, Claude) с задержкой в мс и кнопкой обновления; предупреждение Claude Safety.
- Сегментированный переключатель режима: «Умный (Поездка)» / «Весь трафик».
- Тумблер «Прокси для ноутбука» (Hotspot Proxy Share): при включении раскрывается строка IP:Port, URL `proxy.pac`, логин/пароль с копированием, «Скопировать команду для Windows».
- Быстрый тумблер «Роуминг / Экономия» (Data Saver).
- Баннер-кнопка «Войти в Wi-Fi» при Captive Portal.
- Кнопка перехода к «IP & DNS Audit».

### 2. Маршрутизация (Split Tunneling)

- Вкладка «Приложения»: поиск по установленным приложениям, быстрые фильтры (Банки/Госуслуги/Транспорт), переключатели «В обход VPN» / «Через VPN».
- Вкладка «Домены»: предустановленные группы (Telegram, Google AI / Flow / Antigravity, ChatGPT, Claude) + отдельный переключатель YouTube через WARP + редактор пользовательских доменов (Proxy/Direct).
- Кнопка/вкладка «Что не открылось? (Сниффер)» — Live Domain Sniffer, кнопка «+ В туннель» у каждого домена.
- Настройка AI Geo-Leak Guard (какие AI-группы защищать: Claude обязательно, OpenAI/Gemini опционально) и Per-Service Outbound (привязка групп к каналам).
- Кнопка «Обновить базы правил» `.srs` сквозь туннель с датой последнего обновления.

### 3. Каналы и Настройки

- WARP + AmneziaWG: статус ключей, «Перегенерировать аккаунт WARP», «Запустить сканер эндпоинтов», выбор/перегенерация пресета обфускации.
- Cloudflare Worker: поля Host/Domain, UUID, ProxyIP, «Проверить связь с Worker», краткая памятка по деплою (без секретов Cloudflare в приложении!).
- Smart DNS: выбор/ввод DoH-сервера, привязка к группе AI-доменов.
- Безопасность и бэкап: биометрия, экспорт/импорт `.rshield`, просмотр логов ядра (маскированные, кольцевой буфер ≤ 500 строк), управление памятью сетей (SSID/операторы), просмотр/сброс карантина IP (24 ч).
- Ручной узел (VLESS Reality / Hysteria2) — импорт URI (опционально).

## Правила кода

- Никакого Python; никаких `TODO`/заглушек/моков в бизнес-логике; никаких `println()`/`print()` для отладки в production; логгер — с маскированием секретов.
- Секреты не в UI-состояниях логов, не в `SavedStateHandle` в открытом виде; показ UUID/пароля — только по явному действию, с копированием.
- Строки/цвета/размеры — в ресурсах и теме; интерфейс управляется одной рукой.
- Никакой телеметрии/аналитики/рекламных SDK.
- Релизный APK для arm64-v8a — ≤ 40 МБ; холодный старт ≤ 3 с; остановка сканера/health-check при сворачивании экрана.
- Взаимодействие с другими модулями — через чистые интерфейсы/контракты (`:core-network`, `:core-warp`, `:core-health`, `:core-storage`), не дублировать их логику в UI.

## Проверки

- `.\gradlew.bat testDebugUnitTest assembleDebug` (Windows) / `./gradlew testDebugUnitTest assembleDebug`; для релиза — `.\gradlew.bat assembleRelease`.
- Unit-тесты ViewModel/логики (JVM), тесты форматирования состояний, навигации.
- `node scripts/vpn-gates.mjs`.
- Если Android SDK/Gradle отсутствуют — не имитировать сборку: зафиксировать `BLOCKED` и что установить (`scripts/setup-dev-env.ps1 -Install`).
