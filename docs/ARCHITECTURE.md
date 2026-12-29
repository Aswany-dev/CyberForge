# CyberForge Architecture (v2.0.0)

CyberForge v2.0.0 replaces the legacy Electron + Express runtime with a native **Rust + Tauri 2 + bundled SQLite + React 19 / TypeScript** desktop architecture.

## System Overview

```text
+----------------------------------------------------------------------+
|                apps/web (React 19 + TypeScript + Vite)               |
|  11 Views • Split Workspace • KaliTerminal • NetworkGraph • SOC      |
|  NexBankApp • VulnShopApp • Forensics • Academy • Mentor Drawer      |
|  Bundled offline fonts (@fontsource/*) • Original vector emblem      |
+----------------------------------+-----------------------------------+
                                   | Typed Tauri 2 invoke() IPC
                                   | + native Tauri event bus
                                   | (Browser preview fallback: /api/*)
+----------------------------------v-----------------------------------+
|                   src-tauri (Tauri 2 Native Shell)                   |
|  33 Strongly-Typed IPC Commands • Single-Instance Lock               |
|  Strict CSP • Least-Privilege ACL (zero shell/fs/http plugins)       |
|  Navigation Guard • Window State Persistence • Headless Smoke Runner |
+----------------------------------+-----------------------------------+
                                   | In-process Rust calls (Mutex state)
+----------------------------------v-----------------------------------+
|             crates/cyberforge-storage (SQLite + Runtime)             |
|  rusqlite (bundled SQLite, WAL, busy_timeout, schema_migrations)     |
|  Installed (%APPDATA%\CyberForge) & Portable (CyberForge-Data\) paths|
|  Corrupt-DB Backup Recovery • Rotating File Logger • WindowState     |
+----------------------------------+-----------------------------------+
                                   | Zero-I/O pure Rust API
+----------------------------------v-----------------------------------+
|               crates/cyberforge-core (Zero Host OS I/O)              |
|  CyberForgeEngine • Embedded Catalogs (include_str! data/*.json)     |
|   ├── Command Interpreter (lexer, pipes, redirects, 40+ commands)    |
|   ├── Virtual Filesystem (POSIX dirs/files, chmod/chown, MACB)       |
|   ├── Virtual Networking (4 ranges, CIDR, DNS, WHOIS, Firewall ACL)  |
|   ├── Service & App Simulators (HTTP, DNS, SSH, Wi-Fi, NexBank/Shop) |
|   ├── Database & Auth Simulators (SQLi/XSS vs parameterized mode)    |
|   ├── Vulnerability Engine (15 remediation handlers + live status)   |
|   ├── SIEM / SOC Engine (11 detection rules, alerts, attack chain)   |
|   ├── Missions, Academy & DFIR Forensics Engines                     |
|   └── Progression, Certificates & Safety-Guarded AI Mentor           |
+----------------------------------------------------------------------+
```

An optional companion binary, **`crates/cyberforge-server`** (lightweight Rust Axum server bound strictly to `127.0.0.1`), exposes the exact same `cyberforge-core` + `cyberforge-storage` engine over loopback HTTP + SSE for browser development preview and automated Playwright screenshot capture — **without** Express or Node.js.

## Why Rust + Tauri 2 Replaced Electron + Express

| Dimension | Legacy v1.1.0 (Electron + Express) | CyberForge v2.0.0 (Rust + Tauri 2) |
| --- | --- | --- |
| Desktop Runtime | Bundled Chromium + Node.js | Native OS WebView (WebView2 / WebKitGTK) |
| Backend Engine | Express HTTP server + pure TS loop | In-process Rust crate via typed IPC |
| Inter-Process Comms | Loopback HTTP JSON + SSE socket | Zero-network Tauri 2 `invoke()` + events |
| Persistence | `node:sqlite` (experimental warning) | Static `rusqlite` (`bundled` SQLite 3) |
| External Runtime Deps | Node.js / Express / esbuild / cors | Zero JS backend deps; single native binary |
| Simulation Isolation | Runtime JS import checks | Static Rust source audit + zero OS crates |

## State Consistency Guarantees

All subsystems operate on a single serializable `SimulationState` owned by `CyberForgeEngine`:

1. **Discovery Sync**: Running `nmap -sn 10.42.0.0/24` updates `host.discovered` and `discovered_hosts_by_env`, revealing nodes in **Network Explorer**, emitting a `HOST_SWEEP` event in **SOC**, advancing Mission objectives, and appending an **Attack Chain** stage.
2. **Firewall Coupling**: Adding or toggling a firewall ACL rule immediately changes `effective_port_state()` evaluated by `nmap`, `ssh`, and `ss`.
3. **Live Remediation Verification**: Patching `nb-v-sqli` flips `environments.nexbank.sqli_patched = true`, immediately switching both the **NexBank UI** and **`sqlmap`** from vulnerable concatenation to parameterized neutralization.
4. **Captured Traffic Bridge**: Every HTTP action triggered in NexBank, VulnShop, or CLI `curl` writes into `state.captured_traffic`, immediately visible in **`burpsuite --list`**, **`tcpdump -n`**, and **`wireshark`**.
5. **Defensive Telemetry**: Vulnerability scans, SSH probes, exposed debug routes, SQLi tests, and `rm /var/log/...` attempts trigger matching SIEM rules in `events.rs` unless disabled by the learner.

## SQLite Persistence Schema (v1.1.0 Compatible)

- `schema_migrations` — Versioned idempotent migrations applied safely on boot.
- `simulation_snapshots` — Full `SimulationState` JSON snapshot (`id = 'primary'`), 100% compatible with CyberForge v1.1.0 databases.
- `activity_log` — Mirrored chronological XP/activity records.
- `workspace_layouts` — Saved split-screen workspace presets.
- `forensic_reports` — Graded DFIR reports by case ID.
- `mission_reports` — Completed mission reports.
- `settings` — Theme, font, accessibility, and assistance settings.
