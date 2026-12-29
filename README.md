<div align="center">

<img src="docs/assets/banner.png" alt="CyberForge — Learn. Explore. Simulate. Secure." width="100%" />

<br />

# CyberForge

**Learn. Explore. Simulate. Secure.**

CyberForge is an interactive cybersecurity academy featuring a Kali Linux simulator, isolated virtual penetration-testing labs, network exploration, digital forensics, and hands-on defensive security training — packaged as a standalone offline Windows desktop application.

> Every host, `.sim` domain, credential, transaction, and packet trace runs strictly inside an offline, deterministic simulation. CyberForge **never** scans external networks, executes real shell commands, or accesses real-world targets.

<br />

[![Latest Release](https://img.shields.io/github/v/release/Aswany-dev/CyberForge?style=for-the-badge&color=00D6A3&label=Release)](https://github.com/Aswany-dev/CyberForge/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Aswany-dev/CyberForge/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/Aswany-dev/CyberForge/actions/workflows/ci.yml)
[![Windows Release](https://img.shields.io/github/actions/workflow/status/Aswany-dev/CyberForge/release.yml?style=for-the-badge&label=Windows%20Build)](https://github.com/Aswany-dev/CyberForge/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/github/license/Aswany-dev/CyberForge?style=for-the-badge&color=22B8FF)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?style=for-the-badge&logo=windows)](https://github.com/Aswany-dev/CyberForge/releases/latest)
[![Electron 40](https://img.shields.io/badge/Electron-40-47848F?style=for-the-badge&logo=electron&logoColor=white)](https://www.electronjs.org/)
[![React 19](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)

<br />

[**Download for Windows**](https://github.com/Aswany-dev/CyberForge/releases/latest) · [**View Source**](https://github.com/Aswany-dev/CyberForge) · [**Documentation**](docs/INSTALLATION.md) · [**Security Boundary**](docs/SECURITY_BOUNDARY.md)

<br />

<img src="docs/assets/demo.gif" alt="CyberForge live walkthrough: Dashboard, Kali + NexBank split workspace, Network Explorer, and SOC alerts" width="900" />

</div>

---

## Screenshots

Every screenshot below is captured directly from the running CyberForge application using fictional simulation data.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/01-dashboard.png" alt="CyberForge Command Overview Dashboard" />
      <br />
      <sub><b>1. Command Overview</b> — Continue Learning prompt, XP/level stats, active missions, 7-day activity chart, and recent achievements.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/02-learning-academy.png" alt="CyberForge Learning Academy" />
      <br />
      <sub><b>2. Learning Academy</b> — 8 curriculum levels, 24 guided lessons, diagrams, embedded terminal exercises, and knowledge checks.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/03-kali-terminal.png" alt="CyberForge Kali Linux Terminal Simulator" />
      <br />
      <sub><b>3. Kali Linux Terminal</b> — Dual synchronized terminals with 40+ simulated tools, multi-tab sessions, autocomplete, and live attack chain.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/04-split-workspace.png" alt="CyberForge Split-Screen Workspace" />
      <br />
      <sub><b>4. Interactive Split-Screen Workspace</b> — Resizable Kali + NexBank workspace with live SQLi testing and real-time attack progression.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/05-nexbank-lab.png" alt="CyberForge Virtual Cyber Ranges and NexBank Lab" />
      <br />
      <sub><b>5. NexBank & Virtual Cyber Ranges</b> — Switch across 4 isolated ranges, adjust difficulty presets, and remediate live findings.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/06-network-explorer.png" alt="CyberForge Network Explorer Topology" />
      <br />
      <sub><b>6. Network Explorer</b> — Interactive SVG topology updated live by discovery scans with device OS profiles, ports, and host logs.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/07-soc.png" alt="CyberForge Security Operations Center" />
      <br />
      <sub><b>7. Security Operations Center (SOC)</b> — Live SIEM telemetry, 11 toggleable detection rules, and alert triage with root-cause guidance.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/08-digital-forensics.png" alt="CyberForge Digital Forensics Lab" />
      <br />
      <sub><b>8. Digital Forensics (DFIR)</b> — Evidence collection, MACB timestamps, deterministic SHA-256/MD5 hashing, chain of custody, and reports.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/09-mission-interface.png" alt="CyberForge Cyber Missions Interface" />
      <br />
      <sub><b>9. Cyber Missions</b> — 7 end-to-end engagements with automated objective tracking, progressive hints, and scored recommendations.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/10-settings.png" alt="CyberForge Settings and Personalization" />
      <br />
      <sub><b>10. Application Settings</b> — Dark/Light themes, accessibility toggles, offline monospace fonts, assistance modes, and JSON export.</sub>
    </td>
  </tr>
</table>

---

## Feature Highlights

| Capability | What's Included |
| --- | --- |
| **Kali Linux Command Simulator** | 40+ simulated commands (`nmap`, `curl`, `dig`, `whois`, `sqlmap`, `gobuster`, `nikto`, `burpsuite`, `tcpdump`, `wireshark`, `john`, `hashcat`, `msfconsole`, `airodump-ng`, `ufw`, core POSIX tools) with pipes, redirects, Tab completion, history, and `[ISOLATION GUARD]`. |
| **Interactive Cybersecurity Academy** | 8 structured levels (24 lessons) from Linux & networking basics to web, database, password, and advanced defense, plus 15 dedicated Kali tool reference pages. |
| **Four Virtual Training Ranges** | **Meridian Tech Corp** (`10.42.0.0/24`), **NexBank Virtual Banking** (`10.88.0.0/24`), **Personal Device Environment** (`192.168.100.0/24`), and **VulnShop Web Lab** (`10.55.0.0/24`). |
| **Guided Cyber Missions** | 7 realistic engagements across reconnaissance, web security, banking assessments, password auditing, wireless survey, DFIR, and multi-host incident response. |
| **Split-Screen Workstation** | Resizable dual-pane layouts A–E (`Kali + Target`, `Kali + Network`, `Kali + NexBank`, `Red + Blue Team`, `Multi-Terminal`) with saved configs and live Attack Chain visualization. |
| **Network Topology Explorer** | Live SVG topology syncing directly with `nmap` discoveries, firewall ACL changes, and device inspector findings/remediation actions. |
| **Security Operations Center (SOC)** | Real-time event stream, 11 toggleable SIEM detection rules, alert triage queue, log explorer, and host monitoring correlated to terminal and web actions. |
| **Digital Forensics Lab** | Two full DFIR cases (`CF-DFIR-001`, `CF-DFIR-002`) with MACB metadata, deterministic SHA-256/MD5 hashing, chain of custody, timeline flagging, notes, and Markdown report export. |
| **Context-Aware Cybersecurity Mentor** | Built-in educational assistant synced with your active lesson, mission, range, and history — strictly refusing real-world attack requests. |
| **Progression & Achievements** | 10-category Skill Tree, 18 achievements, XP/levels, learning streaks, daily challenges, and downloadable SVG completion certificates. |

---

## Getting Started (Windows)

CyberForge is a standalone Windows desktop app — **no Node.js, npm, Python, or developer tools required**, and it runs completely **offline**.

1. Go to the [**latest GitHub Release**](https://github.com/Aswany-dev/CyberForge/releases/latest) and download **`CyberForge-Setup-1.1.0.exe`** (recommended).
   - *(Optional)* Download **`CyberForge-SHA256SUMS.txt`** to verify your download checksum.
   - *(Optional)* Download **`CyberForge-Portable-1.1.0.exe`** for a no-install standalone executable.
2. Run **`CyberForge-Setup-1.1.0.exe`**. It installs **per-user** (no administrator prompt required), lets you choose an install location, and creates Start Menu and optional Desktop shortcuts.
3. Launch **CyberForge** from the Start Menu or Desktop shortcut.

Your SQLite database, mission progress, settings, saved workspace layouts, and logs are persisted safely in `%APPDATA%\CyberForge\` (or `CyberForge-Data\` alongside the portable `.exe`). Updating or uninstalling CyberForge preserves your progress.

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for full details.

---

## Developer Setup

Want to build CyberForge from source or contribute?

### Prerequisites

- **Node.js** `>= 22.5.0` (Node 22+ includes built-in `node:sqlite`)
- **npm** `>= 10`

### Clone, Install & Verify

```bash
git clone https://github.com/Aswany-dev/CyberForge.git
cd CyberForge
npm ci
npm run version:check
npm run typecheck
npm test
```

### Build & Run

```bash
# Build all workspaces (sim-core, server, web)
npm run build

# Build and launch the Electron desktop workstation locally
npm run dev:desktop

# Or run the standalone Express + web server at http://127.0.0.1:8080
npm start

# Package Windows NSIS installer + Portable .exe (on Windows)
npm run pack:win

# Package Linux unpacked directory & run headless Electron smoke test
npm run pack:linux-dir
npm run test:desktop:smoke
```

For hot-reload web/server development:

```bash
npm run build --workspace=@cyberforge/sim-core
npm run dev:server   # Terminal 1: Express API on :8080
npm run dev:web      # Terminal 2: Vite UI on :5173 (proxies /api)
```

---

## Architecture

CyberForge uses an npm workspaces monorepo designed so the desktop shell wraps the existing web, backend, and pure simulation layers without duplicating logic:

```mermaid
flowchart TD
    Shell["Electron 40 Desktop Shell<br/>(Splash • Hardened Session • Strict CSP • Window State)"]
    UI["apps/web (React 19 + TypeScript + Vite)<br/>11 Views • Offline @fontsource Fonts"]
    API["apps/server (Express REST + SSE)<br/>Loopback Only: 127.0.0.1:&lt;ephemeral&gt;"]
    DB[("SQLite (node:sqlite)<br/>%APPDATA%\\CyberForge\\data\\cyberforge.db")]
    Core["packages/sim-core (Pure TypeScript)<br/>Zero Host I/O • 4 Ranges • 40+ Tools • SOC • DFIR"]

    Shell -->|"Sandboxed Renderer<br/>(contextIsolation, no nodeIntegration)"| UI
    Shell -->|"Lifecycle & Health Gate"| API
    UI -->|"Loopback HTTP /api/* + SSE"| API
    API -->|"In-process pure TS calls"| Core
    API -->|"WAL + Atomic Tx + Migrations"| DB
```

- **`apps/desktop`** — Electron 40 main process, frameless branded splash screen, rotating logger, hardened preload bridge, and `electron-builder` NSIS/Portable configuration.
- **`apps/web`** — React 19 UI with bundled offline fonts (`Inter`, `Space Grotesk`, `JetBrains Mono`, `Fira Code`, `IBM Plex Mono`) and original vector branding.
- **`apps/server`** — Express REST API and SSE event stream, restricted to `127.0.0.1` with strict CSP and CORS in desktop mode.
- **`packages/sim-core`** — Deterministic simulation engine with zero Node/DOM host I/O dependencies.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/TESTING.md](docs/TESTING.md) for deeper technical details.

---

## Security & Isolation

CyberForge is engineered as a **strict offline simulation**:

- **No real-world targets** — only synthetic `.sim` domains and designated offline ranges (`10.42.0.*`, `10.88.0.*`, `10.55.0.*`, `192.168.100.*`).
- **No external scanning or network access** — `[ISOLATION GUARD]` blocks real IPs/domains, and Electron blocks outbound non-loopback requests at the session layer.
- **No real credential collection** — all logins, accounts, transactions, and hashes are synthetic training fixtures.
- **No real shell execution** — simulated Kali commands are parsed and evaluated purely in TypeScript inside `packages/sim-core`.
- **No host filesystem exposure from simulation** — `isolation.test.ts` statically forbids `child_process`, `fs`, `net`, `http`, `dns`, `os`, `crypto`, `eval`, `new Function`, and `fetch` in `sim-core`.
- **Hardened desktop shell** — `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, strict CSP, loopback-only backend binding, and a minimal validated IPC surface.

Read the full security specification in [docs/SECURITY_BOUNDARY.md](docs/SECURITY_BOUNDARY.md).

---

## Roadmap

- [ ] Code-signed Windows installers (Authenticode) to eliminate SmartScreen warnings
- [ ] Optional in-app update notifications backed by GitHub Releases
- [ ] Additional DFIR forensic cases covering cloud IAM and container logs
- [ ] Custom user-authored lab scenarios & mission JSON import/export
- [ ] Linux AppImage and macOS DMG desktop packages

---

## Contributing

Contributions are welcome!

1. **Bug reports & feature requests**: Open an issue with your CyberForge version, OS, and reproduction steps (or clear feature motivation).
2. **Pull requests**:
   - Fork the repository and create a feature branch.
   - Keep `packages/sim-core` 100% free of host I/O imports.
   - Ensure `npm run version:check`, `npm run typecheck`, `npm test`, and `npm run build` all pass.
   - If you change user-facing workflows or versioning, update relevant docs and `CHANGELOG.md`.

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) and [docs/TESTING.md](docs/TESTING.md) before submitting a PR.

---

## License

Released under the [MIT License](LICENSE).
