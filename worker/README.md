# RoadShield Cloudflare Worker (VLESS over WebSocket)

Резервный узел RoadShield: обычный HTTP-запрос возвращает `200 "Service status: OK"` (без раскрытия прокси), `Upgrade: websocket` обслуживает VLESS over WebSocket + TLS. UDP разрешён только для DNS (порт 53) через DoH `https://1.1.1.1/dns-query`; при обрыве/пустом ответе TCP — fallback на ProxyIP (`?proxyip=host:port` или `[vars] PROXY_IP`).

## Тесты и локальные проверки

Требуется Node.js 24+ (тесты используют встроенный `node:test` и type stripping, внешних тестовых зависимостей нет).

```powershell
cd worker
npm install
npm test            # unit-тесты протокола и зеркала (worker/test/vless.test.mjs, worker/test/mirror.test.mjs)
npm run typecheck   # tsc --noEmit, 0 ошибок

# Проверка сборки без публикации (выходной каталог вне репозитория)
npx wrangler deploy --dry-run --outdir "$env:TEMP\roadshield-worker-dryrun"
Remove-Item -Recurse -Force "$env:TEMP\roadshield-worker-dryrun"
```

Тесты покрывают: UUID (нормализация, формат, constant-time сравнение), `parseVlessHeader` (IPv4/domain/IPv6, TCP/UDP, версия 0, порт 1..65535, границы буфера, лимит домена 253), `parseProxyTarget` (`host`, `host:port`, `[ipv6]`, `[ipv6]:port`, отклонение некорректных портов/пустого host), выбор fallback ProxyIP и base64url early data (до 2048 байт, заголовок до 4096 символов).

Локальный запуск: `npx wrangler dev --local` (обычный GET → `Service status: OK`, WebSocket — VLESS-клиентом).

## Ручной деплой на Windows (PowerShell, OAuth)

```powershell
cd worker
npm install
npm run typecheck
npx wrangler login

# Личный UUID генерируется локально и сохраняется только как секрет Worker
$uuid = [guid]::NewGuid().ToString()
Write-Host "Ваш UUID: $uuid"
$uuid | npx wrangler secret put UUID

npm run deploy
```

`UUID` **никогда** не записывается в `wrangler.toml`, `[vars]` или код — только через `npx wrangler secret put UUID`. `wrangler.toml` хранит только `name`, `main`, `compatibility_date` и `[vars] PROXY_IP` (пусто/резервный ProxyIP). Флаг `nodejs_compat` не требуется (Worker использует только Web APIs и `cloudflare:sockets`) и удалён.

После деплоя Worker доступен по адресу `https://roadshield-relay.<ваш-поддомен>.workers.dev`. В приложение RoadShield вводятся только URL Worker и UUID.

## Деплой без браузера (агент / CI/CD)

Используйте ограниченный API Token, созданный из шаблона **Edit Cloudflare Workers** (не Global API Key), и Account ID в переменных окружения — не в репозитории:

```powershell
$env:CLOUDFLARE_API_TOKEN = "ваш_токен"
$env:CLOUDFLARE_ACCOUNT_ID = "ваш_account_id"
npm run deploy
```

Для GitHub Actions (workflow `Cloudflare Worker Deploy`, ручной запуск через Actions → Run workflow) требуются repository secrets:

- `CLOUDFLARE_API_TOKEN` — ограниченный токен **Edit Cloudflare Workers**;
- `CLOUDFLARE_ACCOUNT_ID` — ID аккаунта Cloudflare;
- `ROADSHIELD_WORKER_UUID` — UUID для `wrangler secret put UUID` (не хранится в репозитории).

## Зеркало автообновлений Android

Worker также отдаёт зеркало обновлений из KV namespace `RELEASES` (`binding = "RELEASES"` в `wrangler.toml`):

- `GET/HEAD /updates/latest.json` — манифест (`versionCode`, `versionName`, `apkUrl`, `sha256`, `sizeBytes`, `notes`, `publishedAt`), без изменений (`200`, `cache-control: no-store`);
- `GET/HEAD /updates/roadshield.apk` — APK (SHA-256 проверяется приложением перед установкой), поддержан HTTP Range:
  - без `Range` — как раньше: `GET` `200` потоком из KV (`type: "stream"`), `HEAD` `200` без тела (APK целиком не читается), оба ответа с `Accept-Ranges: bytes`;
  - `GET` с `Range: bytes=start-`, `bytes=start-end` (один диапазон, `0 <= start <= end`, `end` ограничивается `size-1`; также поддерживается suffix `bytes=-N` — последние `N` байт) — APK читается из KV как `arrayBuffer`, ответ `206 Partial Content` с `Content-Range: bytes start-end/size`, `Content-Length`, `Accept-Ranges: bytes`, `Content-Type: application/vnd.android.package-archive`, `Cache-Control: public, max-age=300`; тело — срез диапазона;
  - некорректный, множественный, слишком длинный (`> 128` символов), неудовлетворимый `Range` (`start >= size`, `end < start`, `bytes=-0`) или `Range` при пустом (0 байт) APK — `416` с `Content-Range: bytes */<size>` и `Accept-Ranges: bytes`; `HEAD` игнорирует `Range` (RFC 9110) и возвращает `200` без тела; `POST` → `405` `Allow: GET, HEAD`.

Workflow `RoadShield Release` после публикации GitHub Release автоматически загружает APK и `latest.json` в KV. Кнопка «Автообновление» в Android-приложении обращается к этому зеркалу.

## Совместимость с клиентом (sing-box)

- URL: `https://<WORKER_DOMAIN>`
- Transport: WebSocket, путь `/?ed=2048&proxyip=<CLEAN_PROXY_IP>:443`, заголовок `Host: <WORKER_DOMAIN>`
- Early data: `max_early_data: 2048`, `early_data_header_name: "Sec-WebSocket-Protocol"`
- TLS включён, SNI = домен Worker, uTLS `chrome`

Лимит бесплатного тарифа — 100 000 запросов в сутки; YouTube через Worker не маршрутизируется.
