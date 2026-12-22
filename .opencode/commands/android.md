---
description: Задача по Android-части RoadShield (app/, Gradle-каркас, Compose, VpnService, TileService, Keystore-UI)
agent: android-dev
subagent: true
---

Задача по Android-приложению RoadShield (зона `app/` и корневые Gradle-файлы): $ARGUMENTS

Если задача не указана — возьми ближайший незавершённый Android-пункт из `PROGRESS.md` (вехи 1.1–1.6) и выполни его.

Обязательно:

- Загрузи навыки `android-vpn-app`, `roadshield-project`, `roadshield-routing`, `roadshield-security`, `testing-quality-gates`.
- Следуй ТЗ: Kotlin, Compose + Material 3, Clean Architecture + MVVM, Hilt/Koin, `VpnService.prepare`, foreground service с уведомлением, `TileService`, `ConnectivityManager.NetworkCallback` + `NET_CAPABILITY_CAPTIVE_PORTAL`, per-app split через `addDisallowedApplication()`, `BiometricPrompt`, `POST_NOTIFICATIONS` для Android 13+, Keystore для секретов.
- UI — по §8 ТЗ (Dashboard, Маршрутизация, Каналы и Настройки), без телеметрии и рекламных SDK, строки в ресурсах, тёмная тема по умолчанию.
- Никакого Python, `TODO`/заглушек/моков в бизнес-логике, захардкоженных секретов. Не дублируй логику других модулей — используй их интерфейсы.
- После изменений: `.\gradlew.bat testDebugUnitTest assembleDebug` (или `./gradlew ...`). Если Android SDK/Gradle отсутствуют — не имитируй, верни точный `BLOCKED` и что установить (`scripts/setup-dev-env.ps1 -Install`).
- Верни: файлы, что сделано, результаты проверок, риски, следующий шаг.
