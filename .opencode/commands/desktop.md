---
description: Задача по Windows-компаньону RoadShield (desktop/, Tauri v2, Rust, TypeScript): TUN, служба, WARP, синхронизация, UI
agent: desktop-dev
subagent: true
---

Задача по Windows-компаньону RoadShield (зона `desktop/`): $ARGUMENTS

Если задача не указана — возьми ближайшую незавершённую веху этапа 2 (2.1–2.4) из `PROGRESS.md`.

Обязательно:

- Загрузи навыки `desktop-tauri`, `roadshield-routing`, `roadshield-security`, `testing-quality-gates`; прочитай ТЗ §11, эталонный JSON/PAC, `scripts/roadshield-windows-proxy.ps1` и `docs/requirements/starter-prompt.txt` (промпт Этапа 2).
- Вехи: 2.1 — каркас Tauri v2, sidecar `sing-box.exe` + `wintun.dll`, генератор с `process_name` Split Tunneling, служба `RoadShieldCoreService` (Named Pipes); 2.2 — WARP-сканер на Rust/tokio, Failover WARP → Worker → Smart DNS, «Светофор» + Claude Safety; 2.3 — mDNS `_roadshield-sync._tcp.local.`, сопряжение QR/6-значный PIN, mTLS/Ed25519, TLS 1.3, `.rshield` (PBKDF2 + AES-256-GCM), DPAPI/Credential Manager, Windows Hello; 2.4 — UI 420×680, трей, горячая клавиша (например Ctrl+Alt+R), `PBT_APMRESUMEAUTOMATIC`, MSI/NSIS + portable.
- Паритет с v1.2.1: AI Geo-Leak Guard, Per-Service Outbound, Smart Quarantine 24 ч, Network-Aware Wi-Fi Profiles, Data Saver, IP & DNS Audit, Live Domain Sniffer, обновление `.srs` через туннель, единый `.rshield` с Android.
- Никакого Python (только Cargo, Node.js/TypeScript, PowerShell). Никаких `TODO`/заглушек/моков в бизнес-логике, захардкоженных секретов.
- Проверки: `cargo check`, `cargo test`, `npm run build` (в соответствующих директориях). Если Rust/MSVC/WebView2 не установлены — честный `BLOCKED` с деталями и командами установки, без имитации сборки.
- Верни: файлы, результаты проверок, риски, следующий шаг.
