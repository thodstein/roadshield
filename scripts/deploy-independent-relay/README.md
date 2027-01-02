# Независимые от Cloudflare каналы для RoadShield v1.4.0

Если Cloudflare Workers (`error code: 1101`) или WARP UDP 2408 нестабильны в поезде или мобильной сети, используйте один из трёх полностью независимых способов:

## 1. Бесплатный VLESS/WS релей на Deno Deploy (за 2 минуты)

1. Зарегистрируйтесь на [dash.deno.com](https://dash.deno.com) и создайте новый **Playground / Project**.
2. Вставьте содержимое `deno-vless.ts`.
3. В **Settings → Environment Variables** добавьте переменную `UUID` (сгенерируйте случайный UUIDv4 локально: `powershell -c "[guid]::NewGuid().ToString()"` или `uuidgen`).
4. После деплоя проверьте `https://<ваш-проект>.deno.dev/` → должно вернуть `RoadShield Deno Relay: OK`.
5. Импортируйте в RoadShield (вкладка **«Серверы»**):
   ```
   vless://<ВАШ_UUID>@<ваш-проект>.deno.dev:443?encryption=none&security=tls&sni=<ваш-проект>.deno.dev&type=ws&host=<ваш-проект>.deno.dev&path=/&fp=chrome#Deno-Relay
   ```

## 2. Собственный VPS с VLESS Reality (самый устойчивый к DPI/ТСПУ)

На любом зарубежном Ubuntu/Debian VPS (Нидерланды, Финляндия, Германия, Литва, Эстония) выполните:

```bash
sudo bash vps-reality-setup.sh www.microsoft.com 443 RoadShield-VPS
```

Скрипт установит `sing-box`, сгенерирует уникальные ключи и напечатает готовую ссылку `vless://...` — просто скопируйте её и нажмите **«Вставить из буфера»** в RoadShield.

## 3. SSH-туннель без установки ПО на сервер

RoadShield v1.4.0 поддерживает протокол `ssh://` нативно (Android и Windows Desktop):

```
ssh://<USER>:<PASS>@<SERVER_IP>:22#My-SSH-Tunnel
```

Также поддерживаются `socks5://[user:pass@]host:port#Name`, `https-proxy://user:pass@host:443#Name` и `vless://` с `type=httpupgrade`.

## 4. Hysteria2-сервер (UDP/443, Salamander obfs)

На чистом Ubuntu/Debian VPS:

```bash
sudo bash vps-hysteria2-setup.sh 443 RoadShield-Hy2
```

Скрипт ставит официальный `hysteria`, генерирует пароль и obfs-пароль, самоподписанный сертификат с SNI `www.bing.com`, включает маскарадинг и печатает готовый `hysteria2://...` URI (с `obfs=salamander`), который импортируется в RoadShield. В облачном файрволе нужно открыть **UDP/443**.

## 5. AmneziaWG-сервер (обфусцированный WireGuard)

```bash
sudo bash vps-amneziawg-setup.sh 51820 RoadShield-AWG
```

Скрипт ставит AmneziaWG из официального PPA, генерирует серверные/клиентские ключи, включает IP-forward/NAT и пресет `jc=4 jmin=40 jmax=80 s1=s2=0 h1..h4=1..4` (совпадает с инвариантами RoadShield), затем печатает `wireguard://...` URI и путь к клиентскому `.conf`. Откройте **UDP/51820** в security group.
