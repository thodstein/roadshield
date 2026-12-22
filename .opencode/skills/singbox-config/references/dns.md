# DNS эталонного конфига RoadShield v1.2.1

## Серверы

| tag             | address                                  | detour / resolver                                                 | Назначение                               |
| --------------- | ---------------------------------------- | ----------------------------------------------------------------- | ---------------------------------------- |
| `dns-proxy`     | `https://1.1.1.1/dns-query`              | `address_resolver: "dns-bootstrap"`, `detour: "primary-auto-out"` | AI и Telegram-домены (через туннель)     |
| `dns-direct`    | `https://77.88.8.8/dns-query`            | `address_resolver: "dns-bootstrap"`, `detour: "direct-out"`       | `.ru` и всё остальное (финальный сервер) |
| `dns-smart-ai`  | `https://<SMART_DNS_DOH_HOST>/dns-query` | `address_resolver: "dns-bootstrap"`, `detour: "direct-out"`       | Резервный Smart DNS (DoH) для AI-доменов |
| `dns-bootstrap` | `77.88.8.8`                              | `detour: "direct-out"`                                            | Bootstrap-резолвер                       |
| `dns-block`     | `rcode://success`                        | —                                                                 | Блокировка рекламы/трекеров (Data Saver) |

Общие поля: `strategy: "prefer_ipv4"`, `independent_cache: true`, `final: "dns-direct"`.

## Правила (порядок)

1. `{ "outbound": "any", "server": "dns-bootstrap" }` — резолв адресов DoH-серверов через bootstrap.
2. `{ "rule_set": ["rs-ads-block"], "server": "dns-block", "disable_cache": true }` — блокировка рекламы/трекеров.
3. `{ "domain_suffix": [".ru", ".xn--p1ai", ".su", ".by"], "server": "dns-direct" }`.
4. AI/Telegram/YouTube-домены (полный список в эталоне) → `dns-proxy`.

Итог: `final: "dns-direct"`.

## Инварианты против утечек

- В `route.rules` обязательно `{ "protocol": "dns", "action": "hijack-dns" }` — DNS-запросы перехватываются sing-box и не уходят мимо туннеля.
- AI/Telegram-домены резолвятся только через `dns-proxy` (detour `primary-auto-out`), никогда через `dns-direct`.
- `.ru/.xn--p1ai/.su/.by` — через `dns-direct`.
- Smart DNS (`dns-smart-ai`) используется как резерв для AI-доменов (переключение группы anthropic/AI на Smart DNS), адрес DoH-хоста вводит пользователь/настройки — не хардкодить реальный хост.
- `store_fakeip: false` в `experimental.cache_file` (эталон не использует fakeip).
- При Data Saver добавляется `rs-ads-block` и `dns-block` (в эталоне уже присутствуют); фоновые проверки Светофора отключаются на уровне приложения, keepalive увеличиваются.
