# RoadShield Clean Update Mirror Worker

Отдельный Cloudflare Worker **только** для раздачи `/updates/latest.json` и `/updates/roadshield.apk` (с поддержкой HTTP Range `206`). Не содержит кода VLESS/WebSocket/`cloudflare:sockets`, поэтому не попадает под edge-фильтр `error code: 1101` на `workers.dev`.

## Деплой

```powershell
cd scripts\update-mirror-worker
npx wrangler deploy
```

После деплоя проверьте:

```powershell
Invoke-WebRequest https://roadshield-updates.<subdomain>.workers.dev/health -UseBasicParsing
```

`worker/wrangler.toml` при этом остаётся нетронутым.
