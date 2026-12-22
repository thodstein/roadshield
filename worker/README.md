# RoadShield Cloudflare Worker (VLESS over WebSocket)

## Быстрый деплой на Windows (PowerShell)

```powershell
npm install
npm run typecheck
npx wrangler login

# Генерация личного UUID и запись в секреты Cloudflare
$uuid = [guid]::NewGuid().ToString()
Write-Host "Ваш UUID: $uuid"
$uuid | npx wrangler secret put UUID

# Деплой
npm run deploy
```

Если деплой выполняется без браузера (например, через AI-агента или CI/CD), вместо `npx wrangler login` используйте **API Token** с шаблоном прав `Edit Cloudflare Workers`:

```powershell
$env:CLOUDFLARE_API_TOKEN = "ваш_api_token"
```
