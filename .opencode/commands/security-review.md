---
description: Аудит безопасности и утечек RoadShield (read-only): секреты, криптография, DNS/IP-утечки, AI Guard, PAC, Worker, Keystore/DPAPI
agent: security-reviewer
subagent: true
---

Проведи аудит безопасности RoadShield (только чтение, без правок файлов). Фокус (если указан): $ARGUMENTS

1. Загрузи навыки `roadshield-security`, `roadshield-routing`, `proxy-pac-windows`; прочитай `AGENTS.md`, `docs/AGENTS-MEMORY.md`, ТЗ §5/§7/§11.3 и эталоны.
2. Проверь по коду и конфигам:
   - секреты: захардкоженные UUID/ключи/пароли/токены, `UUID` в `worker/wrangler.toml [vars]`, секреты в логах/README, Global API Key;
   - криптография: Keystore AES-256-GCM (случайный IV), `.rshield` PBKDF2 + AES-256-GCM (соль, итерации, целостность, версия), X25519, сравнение без timing-утечек, отсутствие самодельной криптографии;
   - утечки: DNS-правила `sing-box` (`hijack-dns`, `dns-proxy` для AI/Telegram, `dns-direct` для `.ru`, `dns-bootstrap` 77.88.8.8), `proxy.pac` без `dnsResolve` и fail-closed для AI/Telegram, `ai-leak-guard-block`, YouTube без Worker, запрет DIRECT-fallback для Claude/OpenAI/Google AI при обрыве;
   - Worker: валидация VLESS-заголовка и границ, UUID только из `env.UUID`, UDP только DNS:53, DoH `1.1.1.1`, fallback ProxyIP, отсутствие утечки деталей в обычном HTTP-ответе;
   - раздача прокси: авторизация mixed inbound `0.0.0.0:10808`, случайный пароль, PAC-сервер без path traversal, закрытие портов при выключении VPN;
   - приватность: нет телеметрии/аналитики/рекламных SDK, маскирование логов (≤ 500 строк), минимизация разрешений, биометрия по согласию;
   - Desktop: DPAPI/Credential Manager, Windows Hello, mTLS, права Named Pipes.
3. При необходимости запусти `node scripts/vpn-gates.mjs`, `vpn_check_pac`, `vpn_validate_singbox` и поиск секретов/паттернов.
4. Отчёт: находки по критичности (Critical/High/Medium/Low/Info) с `file:line`, сценарием/доказательством и конкретной рекомендацией; отдельно — что проверено и чисто. Не меняй файлы, не делай `git commit`/`git push`.
