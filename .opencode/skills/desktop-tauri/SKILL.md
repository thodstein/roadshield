---
name: desktop-tauri
description: Windows-компаньон RoadShield Desktop (Этап 2): Tauri v2 (Rust + TypeScript/React или Svelte + Tailwind), sidecar sing-box.exe + wintun.dll, служба RoadShieldCoreService (Named Pipes), TUN RoadShield-TUN, Split Tunneling по process_name, fallback системный прокси, DPAPI/Windows Hello, mDNS/mTLS/Ed25519 синхронизация .rshield, трей, горячая клавиша, MSI/NSIS. Использовать при работе с desktop/.
---

# RoadShield Desktop — Windows-компаньон (ТЗ §11, Этап 2)

## Стек

- **Tauri v2**: Rust backend + TypeScript/React или Svelte + Tailwind CSS (WebView2), окно-виджет **420×680 px**, тёмная тема по умолчанию, единый визуальный язык с Android.
- **Ядро**: нативный `sing-box.exe` (форк с AmneziaWG) + `wintun.dll` как sidecar (`desktop/src-tauri/binaries/`), генератор JSON с `process_name` Split Tunneling и TUN-режимом.
- **Служба `RoadShieldCoreService`** (Rust, Windows Service): запуск TUN-интерфейса и управление маршрутами без повторных UAC; IPC через **Named Pipes** с проверкой прав.
- **Безопасность**: Windows Credential Manager / DPAPI (AES-256-GCM) для ключей/паролей; Windows Hello (`Windows.Security.Credentials.UI.UserConsentVerifier` через crate `windows`) для доступа к ключам/бэкапам.
- **Запрет Python**: сборка, упаковка MSI/NSIS, portable-архив и вспомогательные скрипты — только Cargo, Node.js/TypeScript, PowerShell.

## Структура `desktop/`

```
desktop/
├── src/                     # Frontend (TypeScript + React/Svelte + Tailwind)
├── src-tauri/
│   ├── src/
│   │   ├── singbox/         # процесс sing-box, генератор JSON, TUN/Proxy, wintun
│   │   ├── service/         # RoadShieldCoreService + Named Pipes IPC
│   │   ├── warp/            # WARP, сканер эндпоинтов на Rust (tokio)
│   │   ├── health/          # Светофор сервисов + Claude Safety Checker
│   │   ├── sync/            # mDNS discovery, mTLS сервер/клиент, .rshield
│   │   └── security/        # DPAPI / Credential Manager, Windows Hello
│   └── binaries/            # sing-box.exe и wintun.dll (sidecar)
└── scripts/                 # PowerShell-скрипты сборки/упаковки (без Python)
```

## Сетевой режим

- **TUN (wintun)**: адаптер `RoadShield-TUN`, DNS через fakeip или перехват DNS-запросов в sing-box (защита от утечек), автоочистка системных маршрутов при выходе/аварийном завершении процесса. Требует прав администратора → через службу `RoadShieldCoreService` (однократная установка/запуск, без повторных UAC).
- **Fallback без админа**: portable-версия работает как системный прокси Windows (`HKCU\...\Internet Settings`, см. `scripts/roadshield-windows-proxy.ps1`) + локальный SOCKS5/HTTP `127.0.0.1:10808`.
- **Каскад Failover** (паритет с Android): WARP + AmneziaWG (UDP, встроенный многопоточный сканер эндпоинтов) → личный Cloudflare Worker (VLESS + WebSocket + TLS 443) при блокировке UDP → Smart DNS (DoH) как резерв для AI-доменов → ручной узел (опционально). Тайминги: WARP ≤ 4 с, 3 резервных эндпоинта по 2 с, полный цикл ≤ 8 с.
- **Split Tunneling по процессам**: `process_name` в sing-box. «Умный режим»: целевые домены (Telegram, Gemini, Antigravity, ChatGPT, Claude) + явные процессы (`Telegram.exe`, процессы Google Antigravity, выбранные `.exe`). Исключения (Direct): локальные сети, `.ru/.рф/.su/.by`, российские банки/рабочие приложения (список процессов настраивается).
- **Паритет v1.2.1**: AI Geo-Leak Guard, Per-Service Outbound, Smart Quarantine 24 ч, Network-Aware Wi-Fi Profiles, Data Saver, IP & DNS Audit, Live Domain Sniffer, обновление `.srs` через туннель.

## Локальная Wi-Fi синхронизация с Android

- **Обнаружение**: mDNS/DNS-SD, сервис `_roadshield-sync._tcp.local.`; ПК и смартфон видят друг друга при открытии экрана синхронизации. Строго локальная сеть/точка доступа, без облака.
- **Сопряжение**: одноразовое подтверждение по QR-коду или 6-значному PIN; генерация взаимных сертификатов (**mTLS / Ed25519**), привязка доверенного устройства.
- **Транспорт**: прямое TCP/HTTPS поверх локального **TLS 1.3**; передача подписанного зашифрованного контейнера **`.rshield` (PBKDF2 + AES-256-GCM)**, единый формат с Android (`:core-storage`).
- **Что синхронизируется** (двусторонний merge по timestamp): ключи/параметры WARP + быстрые эндпоинты + пресет AmneziaWG; настройки Worker (Host, UUID, ProxyIP) и Smart DNS; пользовательские домены/правила; ручной узел; Network-Aware Profiles, Per-Service Outbound.
- **Офлайн-перенос**: импорт/экспорт `.rshield` через USB/флешку.

## UI и системная интеграция

- **Трей**: сворачивание, иконка со статусом (серый — отключено, зелёный — подключено, жёлтый — переподключение/предупреждение по Claude, красный — ошибка), контекстное меню: «Подключить/Отключить», «Починить связь», «Режим: Умный / Весь трафик», «Выход».
- **Окно 420×680**: кнопка подключения, активный канал и скорость, «Светофор сервисов» (5 индикаторов + Claude Safety), «Починить связь», вкладка «Синхронизация с телефоном».
- **Глобальная горячая клавиша** (настраиваемая, по умолчанию например `Ctrl+Alt+R`) — переключение VPN / вызов окна.
- **Автозапуск и сон**: обработка `PBT_APMRESUMEAUTOMATIC` (выход из сна/гибернации) → автопроверка и переподключение туннеля; смена Wi-Fi → восстановление без утечки DNS.
- **Упаковка**: MSI/NSIS-инсталлятор + portable-архив (Cargo/Node/PowerShell), без Python.

## Вехи

| Веха | Содержание                                                                                                                 | Проверка                       |
| ---- | -------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| 2.1  | Каркас Tauri v2, sidecar `sing-box.exe` + wintun, генератор с `process_name`, служба `RoadShieldCoreService` (Named Pipes) | `cargo check`, `npm run build` |
| 2.2  | WARP-сканер (tokio), Failover WARP → Worker → Smart DNS, «Светофор» + Claude Safety                                        | `cargo test`                   |
| 2.3  | mDNS + mTLS/Ed25519 `.rshield`, DPAPI + Windows Hello                                                                      | `cargo test`                   |
| 2.4  | UI, трей, горячая клавиша, выход из сна, MSI/NSIS + portable                                                               | сборка инсталлятора, DoD       |

## DoD Этапа 2

- Устанавливается на Windows 10/11 без ошибок, запускает `RoadShield-TUN` без повторных UAC.
- Antigravity, Telegram Desktop, ChatGPT, Gemini, Claude работают в «Умном режиме»; российские сайты и локальная сеть — напрямую.
- Синхронизация с Android по одному Wi-Fi переносит ключи WARP, настройки Worker и списки доменов за 1–2 с по зашифрованному каналу.
- После выхода из сна или смены Wi-Fi туннель восстанавливается автоматически без утечки DNS и ручного перезапуска.

## Проверки

`cargo check`, `cargo test` (в `desktop/src-tauri`), `npm run build` (фронтенд). Если Rust/MSVC/WebView2 не установлены — честный `BLOCKED` (что отсутствует, что установить через `scripts/setup-dev-env.ps1 -Install`), без имитации сборки. См. `docs/requirements/starter-prompt.txt` (промпт Этапа 2).
