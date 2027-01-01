# RoadShield DNS candidates from DNSCrypt/dnscrypt-resolvers

Generated: 2027-01-01T06:40:14.481Z · source: `DNSCrypt/dnscrypt-resolvers` · probed: yes

| Protocol | Host | Path | Status | Latency | Detail |
|---|---|---|---:|---:|---|
| DOH | `freedns.controld.com` | `/uncensored` | OK | 127 ms | HTTP 200 |
| DOH | `freedns.controld.com` | `/p0` | OK | 127 ms | HTTP 200 |
| DOH | `freedns.controld.com` | `/family` | OK | 128 ms | HTTP 200 |
| DOH | `freedns.controld.com` | `/p3` | OK | 405 ms | HTTP 200 |
| DOH | `162.159.36.1` | `/dns-query` | OK | 407 ms | HTTP 200 |
| DOH | `1.0.0.2` | `/dns-query` | OK | 422 ms | HTTP 200 |
| DOH | `162.159.46.1` | `/dns-query` | OK | 444 ms | HTTP 200 |
| DOH | `1.0.0.1` | `/dns-query` | OK | 450 ms | HTTP 200 |
| DOH | `freedns.controld.com` | `/p1` | OK | 516 ms | HTTP 200 |
| DOH | `cloudflare-dns.com` | `/dns-query` | OK | 783 ms | HTTP 200 |
| DOH | `dns.cloudflare.com` | `/dns-query` | OK | 808 ms | HTTP 200 |
| DOH | `1.0.0.3` | `/dns-query` | OK | 859 ms | HTTP 200 |
| DOH | `1.12.12.12` | `/dns-query` | OK | 921 ms | HTTP 200 |
| DOH | `doh.tiarap.org` | `/dns-query` | OK | 1054 ms | HTTP 200 |
| DOH | `freedns.controld.com` | `/p2` | OK | 1402 ms | HTTP 200 |
| DOH | `120.53.53.53` | `/dns-query` | OK | 1837 ms | HTTP 200 |
| DOH | `doh.dns4all.eu` | `/dns-query` | FAIL | 294 ms | HTTP 505 |
| DOH | `doh.crypto.sx` | `/dns-query` | FAIL | 609 ms | HTTP 405 |
| DOH | `doh-ipv6.crypto.sx` | `/dns-query` | FAIL | 656 ms | HTTP 405 |
| DOH | `doh-de.blahdns.com` | `/dns-query` | FAIL | 920 ms | HTTP 403 |
| DOH | `dns.circl.lu` | `/dns-query` | FAIL | — | fetch failed |
| DOH | `[2606:4700:4700::1113]:443` | `/dns-query` | FAIL | — | timeout |
| DOH | `[2606:4700:4700::1003]:443` | `/dns-query` | FAIL | — | timeout |
| DOH | `[2606:4700:4700::1111]:443` | `/dns-query` | FAIL | — | timeout |
| DOH | `[2606:4700:4700::1001]:443` | `/dns-query` | FAIL | — | timeout |
| DOH | `[2606:4700:4700::1112]:443` | `/dns-query` | FAIL | — | timeout |
| DOH | `[2606:4700:4700::1002]:443` | `/dns-query` | FAIL | — | timeout |
| DOH | `ibksturm.synology.me` | `/dns-query` | FAIL | — | timeout |

> Add live OK rows to `RoadShieldDnsCatalog` (Kotlin) and `CLEAN_SMART_DNS_PRESETS` (Rust), then run
> `:core-network:test`, `cargo test`, and verify the generated config with `sing-box check`.
