# Приёмка mDNS-синхронизации на физическом Android (RoadShield 1.2.3+)

Статус на 2026-12-25: **BLOCKED (нет физического устройства)**. `adb devices` не показывает физический телефон; эмулятор AVD не заменяет проверку multicast `NsdManager` в реальной Wi-Fi-сети.

## Предусловия

- Физический Android 10+ (API 29+) с установленным подписанным `roadshield-release.apk` версии 1.2.3+ из GitHub Release.
- Windows 10/11 с portable-архивом RoadShield Desktop 1.2.3+ (или установленной службой) в той же Wi-Fi/LAN-подсети (без изоляции клиентов).
- `adb` и включённая отладка по USB; телефон не является эмулятором.

## Шаги

1. Проверить устройство и что это не эмулятор:
   ```powershell
   adb devices
   adb -s <serial> shell getprop ro.kernel.qemu   # ожидается 0
   adb -s <serial> shell getprop ro.build.version.sdk
   ```
   Если физического serial нет или `ro.kernel.qemu=1` — зафиксировать **BLOCKED (нет физического устройства)**, не подменять AVD.
2. Установить подписанный release APK и проверить версию:
   ```powershell
   adb -s <serial> install -r roadshield-release.apk
   adb -s <serial> shell dumpsys package com.roadshield.app | Select-String 'versionCode=|versionName='
   ```
3. Запустить portable Desktop, вкладка «Синхр.»: сохранить профиль, нажать «Ждать Windows (60 с)» (Desktop поднимет mDNS `_roadshield-sync._tcp.local` и приватный LAN bind).
4. На Android: «Настройки» → «Синхронизация с Windows по Wi-Fi» → «Найти (mDNS)». Ожидается обнаружение Desktop **без ручного ввода IP**.
5. Ввести одноразовый PIN (скрыт по умолчанию, кнопка «Показать»; после попытки генерируется новый). Первая сессия — TOFU-пиннинг TLS-сертификата и Ed25519-пира; проверить, что записи применились в обе стороны и `sync-meta.json` обновился.
6. Повторить сессию: должна пройти с pinned-проверкой. На Android нажать «Забыть доверенное устройство» — новая сессия должна быть отклонена Desktop до передачи записей (`pinned certificate mismatch` / `pairing peer is not trusted`).
7. Проверить fallback с ручным IP Desktop (если mDNS в сети блокируется) и отсутствие утечек: в логах нет приватных ключей/паролей/PIN; PIN не возвращается в UI после завершения.

## Критерий PASS

- Android 10+ в реальной Wi-Fi-сети находит Windows Desktop через `_roadshield-sync._tcp.local` и завершает двусторонний sync без ручного IP.
- TOFU первого сопряжения, повторная pinned-сессия и отказ после «Забыть» подтверждены; после проверки временные данные/логи и тестовые записи удалены.
