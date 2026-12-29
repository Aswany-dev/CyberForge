# CyberForge Architecture

## System Overview

```text
+----------------------------------------------------------------------+
|                apps/desktop (Electron 40 Desktop Shell)              |
|  Splash Screen • Window State • Hardened Session (CSP / Block Net)   |
|  Sandboxed Renderer (contextIsolation, no nodeIntegration)           |
|  Embedded Express Backend bound strictly to 127.0.0.1:<ephemeral>    |
|  Persistent User Data -> %APPDATA%\CyberForge\ (or CyberForge-Data)  |
+----------------------------------+-----------------------------------+
                                   | Local loopback HTTP + SSE
+----------------------------------v-----------------------------------+
|                          apps/web (React 19)                         |
|  11 Views • Split Workspace • KaliTerminal • NetworkGraph • SOC      |
|  NexBankApp • VulnShopApp • Forensics • Academy • Mentor Drawer      |
|  Bundled offline fonts (@fontsource/*) • Original brand icon         |
+----------------------------------+-----------------------------------+
                                   | REST /api/* + SSE /api/events
+----------------------------------v-----------------------------------+
|                     apps/server (Node 24/22 + Express)               |
|  StateManager • Express API Router • Static SPA Hosting              |
|  Loopback CORS & CSP headers (desktopMode)                           |
|  Persistence: node:sqlite (DatabaseSync, WAL, schema_migrations)     |
+----------------------------------+-----------------------------------+
                                   | In-process pure TS calls
+----------------------------------v-----------------------------------+
|                   packages/sim-core (Zero Host I/O)                  |
|  CyberForgeEngine                                                    |
|   ├── Command Interpreter (lexer, pipes, redirects, 40+ commands)    |
|   ├── Virtual Filesystem (POSIX dirs/files, chmod/chown, MACB)       |
|   ├── Virtual Networking (4 ranges, CIDR, DNS, WHOIS, Firewall ACL)  |
|   ├── Service Simulator (HTTP/S, DNS, SSH, Wireless AP survey)       |
|   ├── Application Simulator (NexBank & VulnShop state handlers)      |
|   ├── Database Simulator (SQLi vulnerable vs parameterized mode)     |
|   ├── Auth Simulator (synthetic logins, MFA, weak vs strong hashes)  |
|   ├── Vulnerability Engine (open/discovered/validated/remediated)    |
|   ├── Event & SIEM Engine (11 detection rules, alerts, attack chain) |
|   ├── Mission & Academy Engines (7 missions, 8 levels, 15 tools)     |
|   └── Forensics, Progression & AI Mentor Engines                     |
+----------------------------------------------------------------------+
```

## Desktop Runtime Packaging

- **`apps/desktop/scripts/build-electron.mjs`** bundles the Electron main process, `@cyberforge/server`, and `@cyberforge/sim-core` into `stage/dist-electron/main.cjs` using `esbuild` (keeping only `electron` and built-in `node:sqlite` external).
- Electron 40 ships an embedded Node.js runtime with native `node:sqlite` (`DatabaseSync`), eliminating native C++ addon builds and ABI mismatch issues.
- The compiled frontend (`apps/web/dist`) and icon assets ship in `extraResources` (`resources/web`, `resources/assets`).
- `stage/package.json` ships with zero runtime npm `dependencies` and zero `devDependencies`.

## State Consistency Guarantees

All subsystems mutate a single serializable `SimulationState` snapshot inside `CyberForgeEngine`:

1. **Discovery Sync**: Running `nmap -sn 10.42.0.0/24` updates `host.discovered` and `discoveredHostsByEnv`, immediately revealing nodes in **Network Explorer**, raising a `HOST_SWEEP` event in **SOC**, advancing Mission objectives, and appending a stage to the **Attack Chain**.
2. **Firewall Coupling**: Adding or toggling a firewall ACL rule immediately changes `effectivePortState()` used by subsequent `nmap`, `ssh`, and `ss` invocations.
3. **Live Remediation Verification**: Patching `nb-v-sqli` flips `environments.nexbank.sqliPatched = true`, instantly switching both the **NexBank UI** and **`sqlmap`** from vulnerable query concatenation to parameterized neutralization.
4. **Captured Traffic Bridge**: Every HTTP action triggered inside NexBank/VulnShop UI or CLI `curl` writes into `state.capturedTraffic`, making it immediately inspectable via **`burpsuite --list`**, **`tcpdump -n`**, and **`wireshark`**.
5. **Defensive Telemetry**: Vulnerability scans, failed SSH probes, exposed debug routes, SQLi tests, and `rm /var/log/...` attempts trigger matching rules in `EventEngine`, populating `socAlerts` unless disabled by the user in **SOC → Detection Rules**.

## Persistence Schema (SQLite)

- `schema_migrations` — Versioned idempotent migrations applied safely on boot without discarding existing user data.
- `simulation_snapshots` — Full versioned JSON state snapshot hydrated on boot.
- `activity_log` — Mirrored chronological XP/activity records.
- `workspace_layouts` — Saved split-screen workspace presets.
- `forensic_reports` — Graded DFIR reports by case ID.
- `mission_reports` — Completed penetration-testing mission reports.
- `settings` — User appearance, font, accessibility, and assistance settings.
