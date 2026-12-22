---
name: roadshield-security
description: Безопасность и приватность RoadShield: Android Keystore AES-256-GCM, формат .rshield (PBKDF2 + AES-256-GCM), маскирование логов (≤ 500 строк), отсутствие секретов и телеметрии, AI Geo-Leak Guard, запрет dnsResolve в PAC, Keystore/DPAPI/Windows Hello, mTLS. Использовать при работе с core-storage, аудите безопасности и криптографией.
---

# Безопасность и приватность RoadShield (ТЗ §7, §11.3)

## Секреты

- Запрещены захардкоженные UUID, приватные ключи WARP, пароли, токены Cloudflare. В эталонах — только плейсхолдеры `<...>`.
- В коде/конфигах-шаблонах — плейсхолдеры; в рантайме:
  - Android: `Android Keystore` (AES-256-GCM) через `:core-storage` (`SecretStore`);
  - Windows: DPAPI / Windows Credential Manager; доступ к ключам/бэкапам — Windows Hello (`UserConsentVerifier`);
  - Worker: `env.UUID` через `wrangler secret put UUID`, **никогда** в `wrangler.toml [vars]` или репозитории;
  - Cloudflare: OAuth (`wrangler login`) или ограниченный API Token `Edit Cloudflare Workers`; **никогда Global API Key**; в приложение токены Cloudflare не вводятся.
- Пароль раздачи прокси генерируется случайно (`SecureRandom`), показывается по запросу, не логируется; при выключении VPN порты закрываются.
- Секреты не попадают в логи, исключения, `README`, `SavedStateHandle`, UI-логи, crash-сообщения.

## Криптография

- **Android Keystore**: AES-256-GCM, случайный IV 12 байт (не переиспользовать), аутентификационный тег; корректная обработка `KeyStoreException`/`AEADBadTagException` без утечки открытого текста.
- **`.rshield`** (единый кроссплатформенный контейнер Android ↔ Windows): пароль пользователя → **PBKDF2-HMAC-SHA256** (случайная соль ≥ 16 байт, достаточное число итераций, параметры хранятся в заголовке) → **AES-256-GCM** (nonce, ciphertext, tag); заголовок с версией и метаданными (timestamp, схема). Валидация при импорте, обнаружение подмены/повреждения, двусторонний merge по timestamp. Пароль не хранится в открытом виде.
- **X25519** для WARP (ключи — в защищённом хранилище), `reserved` = 3 байта из `client_id`.
- **mTLS/Ed25519** для синхронизации с Windows: взаимные сертификаты, TLS 1.3, сопряжение QR/6-значный PIN, привязка доверенного устройства.
- Сравнение секретов/UUID/токенов — по возможности без timing-утечек (constant-time); не писать самодельную криптографию, только проверенные примитивы платформы/стандартных библиотек.

## Логи

- Кольцевой буфер в памяти **≤ 500 строк**; при копировании/сохранении — автоматическое маскирование приватных ключей, UUID, паролей, токенов, query-параметров с секретами.
- Никаких секретов в сообщениях об ошибках; логи ядра маскируются фильтром.
- Не использовать `print()`/`println()` в production-коде.

## Утечки трафика и DNS

- sing-box: `protocol: dns` → `hijack-dns`; AI/Telegram-домены → `dns-proxy` (detour `primary-auto-out`), `.ru`/остальное → `dns-direct`, bootstrap `77.88.8.8` → `direct-out`; `dns-block` для рекламы; `store_fakeip: false`.
- AI Geo-Leak Guard: при обрыве/переключении блокируются только AI-домены (`ai-leak-guard-block` / `block`-outbound), а не весь интернет; в PAC — fail-closed: для AI и Telegram доменов запрещён `DIRECT`-fallback; **`dnsResolve` в PAC не использовать** (только `isPlainHostName`, `dnsDomainIs`, `isInNet`).
- YouTube — только `warp-amnezia-out`/`direct-out`, никогда Worker.
- Проверка утечек: IP & DNS Audit (реальный IP, выходной IP туннеля, фактический DNS-резолвер).

## Сеть и серверы

- Worker: валидация UUID и границ VLESS-заголовка, UDP только порт 53 (DoH `1.1.1.1`), fallback ProxyIP, обычный HTTP не раскрывает прокси (`Service status: OK`), сокеты закрываются.
- Mixed inbound `0.0.0.0:10808` — **обязательно** с логином/паролем; PAC-сервер `:10809` — только `/proxy.pac`, защита от path traversal, без лишних методов, закрывается при выключении VPN.
- `wrangler.toml` не содержит UUID; секреты не в `[vars]`.
- Desktop: Named Pipes с проверкой прав, mDNS не раскрывает секреты, сертификаты mTLS проверяются.

## Приватность

- Никакой телеметрии, аналитики, рекламных SDK, облачных аккаунтов. Local-First: всё локально, синхронизация только по локальной Wi-Fi.
- Минимизация разрешений Android; `POST_NOTIFICATIONS` и биометрия — с понятным объяснением; исключение из оптимизации батареи — только по согласию.
- Никаких сторонних сетевых вызовов, кроме необходимых: Cloudflare Client API (WARP), Worker, DoH, проверки Светофора, загрузка `.srs` через туннель.

## Чек-лист аудита (для `security-reviewer`)

- [ ] Нет захардкоженных секретов/UUID/ ключей в коде и конфигах; `UUID` не в `wrangler.toml [vars]`.
- [ ] `node scripts/vpn-gates.mjs` — 0 ошибок (включая проверку секретов и Python/TODO).
- [ ] `vpn_check_pac` — нет `dnsResolve`, AI/Telegram fail-closed.
- [ ] `vpn_validate_singbox` — DNS без утечек, AI Guard, YouTube без Worker.
- [ ] Keystore/`.rshield`/DPAPI: случайные IV/соли, целостность, нет секретов в логах/исключениях.
- [ ] Раздача прокси защищена авторизацией, пароль случайный, порты закрываются.
- [ ] Нет телеметрии/рекламных зависимостей.
- [ ] Worker не деплоится без явной просьбы; токены Cloudflare не в репозитории.
