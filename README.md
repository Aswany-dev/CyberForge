<div align="center">

<img src="docs/assets/banner.png" alt="CyberForge — Rust + Tauri 2 Isolated Offline Cyber Range" width="100%" />

<br /><br />

<img src="docs/assets/logo.svg" alt="CyberForge Logo" width="76" height="76" />

# CyberForge

**Learn · Explore · Simulate · Secure**

A native, offline, strictly isolated cybersecurity learning workstation powered by **Rust**, **Tauri 2**, **bundled SQLite**, and **React 19** — combining a structured academy, a simulated Kali Linux terminal, 4 interconnected cyber ranges, live SOC monitoring, and a digital forensics lab in a single lightweight desktop app.

<p>
  <a href="https://github.com/Aswany-dev/CyberForge/actions/workflows/ci.yml"><img src="https://github.com/Aswany-dev/CyberForge/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/Aswany-dev/CyberForge/releases/latest"><img src="https://img.shields.io/github/v/release/Aswany-dev/CyberForge?color=00d6a3&label=release" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Rust-2021_Edition-orange?logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/Tauri-2.x-24C8DB?logo=tauri&logoColor=white" alt="Tauri 2" />
  <img src="https://img.shields.io/badge/React_19-TypeScript-3178C6?logo=typescript&logoColor=white" alt="React 19 + TypeScript" />
  <img src="https://img.shields.io/badge/Platform-Windows_x64_%7C_Linux-0078D6" alt="Platform: Windows x64 | Linux" />
</p>

<p>
  <a href="#installation--download">Download</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#learning-modules">Modules</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#development-setup">Development</a> ·
  <a href="#security--simulation-isolation">Security</a>
</p>

</div>

---

## Live Preview

<div align="center">
  <img src="docs/assets/demo.gif" alt="CyberForge v2.0.0 Interactive Walkthrough" width="88%" />
</div>

---

## Screenshots

Every screenshot below is captured directly from the running **CyberForge v2.0.0** application with synthetic demo progress.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/01-dashboard.png" alt="CyberForge Main Dashboard" />
      <br /><strong>Main Dashboard</strong> — XP, streak, active missions, skill &amp; activity summary
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/03-kali-terminal.png" alt="CyberForge Multi-Terminal Kali Simulator" />
      <br /><strong>Kali Linux Terminal</strong> — Dual independent sessions, 49 simulated utilities &amp; live attack chain
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/04-split-workspace.png" alt="CyberForge Split-Screen Workspace" />
      <br /><strong>Split-Screen Workspace</strong> — Kali CLI paired live with NexBank &amp; Attack Progression
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/05-cyber-range.png" alt="CyberForge Virtual Cyber Range" />
      <br /><strong>Virtual Cyber Ranges</strong> — 4 isolated networks, difficulty presets &amp; live remediation matrix
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/06-network-explorer.png" alt="CyberForge Network Explorer" />
      <br /><strong>Network Explorer</strong> — Live topology synced with <code>nmap</code> sweeps &amp; firewall ACLs
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/07-soc.png" alt="CyberForge Security Operations Center" />
      <br /><strong>SOC Dashboard</strong> — 11 SIEM rules, alert triage queue &amp; threat investigation notes
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/08-digital-forensics.png" alt="CyberForge Digital Forensics Lab" />
      <br /><strong>Digital Forensics Lab</strong> — MACB metadata, SHA-256/MD5 hashing &amp; Chain of Custody
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/09-mission-interface.png" alt="CyberForge Cyber Missions" />
      <br /><strong>Cyber Missions</strong> — 7 scenario-driven assessments with live objective grading
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/02-learning-academy.png" alt="CyberForge Learning Academy" />
      <br /><strong>Learning Academy</strong> — 8 structured levels, 27 lessons &amp; 15 Kali tool guides
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/10-settings.png" alt="CyberForge Settings" />
      <br /><strong>Settings &amp; Personalization</strong> — Themes, terminal fonts, accessibility &amp; data export
    </td>
  </tr>
</table>

---

## Product Overview

**CyberForge** is an all-in-one cybersecurity training desktop application designed for students, educators, and self-taught security practitioners who want realistic hands-on practice **without** configuring virtual machines, Docker networks, external tools, or risking real systems.

In **v2.0.0**, CyberForge was modernized from Electron + Express to a **native Rust + Tauri 2 desktop architecture**. The simulation engine, virtual filesystem, command interpreter, cyber ranges, SIEM/SOC telemetry, digital forensics engine, and SQLite persistence all run natively in Rust inside a single lightweight binary — completely offline, with zero external runtime dependencies.

---

## Main Features

| Feature | Description |
| --- | --- |
| **Pure-Rust Simulation Engine** | `cyberforge-core` executes all 49 commands, VFS operations, virtual networking, SQL/HTTP/auth simulations, and mission grading in memory with zero host OS I/O. |
| **Interactive Split Workspace** | 5 resizable workspace layouts (A–E) pairing multiple independent Kali terminal sessions with Network Explorer, NexBank, VulnShop, and a live 6-stage Attack Chain visualizer. |
| **Unified Live State Sync** | An `nmap` sweep discovers hosts on the topology map, emits SIEM telemetry in the SOC, advances mission objectives, and updates the Attack Chain in real time. |
| **Live Remediation Loop** | Patching a finding (such as NexBank SQLi) immediately flips backend behavior from vulnerable concatenation to parameterized queries across both UI and simulated CLI tools. |
| **Offline Persistence & Portability** | WAL-mode bundled SQLite (`rusqlite`) with idempotent migrations, corrupt-DB backup recovery, v1.1.0 snapshot compatibility, and automatic Installed vs. Portable data folders. |
| **Context-Aware Offline Mentor** | Built-in guidance drawer that tracks your active range, lesson, mission, and recent commands while refusing real-world attack requests. |
| **Accessibility & Offline Fonts** | Dark/Light themes, high-contrast borders, reduced motion, 3 locally bundled monospace fonts (`JetBrains Mono`, `Fira Code`, `IBM Plex Mono`), keyboard shortcuts (`Ctrl+K`, `Ctrl+M`, `F11`). |

---

## Learning Modules

| Module | Scope | Highlights |
| --- | --- | --- |
| **Learning Academy** | **8 levels · 27 lessons · 15 Kali tool guides** | Linux Fundamentals (4), Networking Fundamentals (4), Kali Linux Tools (3), Reconnaissance (2), Web Application Security (4), Database Security (3), Password Security (3), Advanced Cybersecurity (4), embedded terminal exercises, and graded quizzes. |
| **Kali Linux Simulator** | **49 simulated commands** | POSIX navigation, pipes, redirects, `chmod`/`chown`/`find`/`grep`/`man`, `nmap`, `dig`, `whois`, `curl`, `ufw`, `ss`, `sqlmap`, `burpsuite`, `tcpdump`, `wireshark`, hash auditing, and safe simulated `msfconsole` — with Tab autocomplete and syntax hints. |
| **Virtual Cyber Ranges** | **4 ranges · 30 hosts · 23 vulnerabilities** | **Meridian Tech Corp** (`10.42.0.0/24`, 10 hosts), **NexBank Virtual Banking** (`10.88.0.0/24`, 9 hosts), **Personal Device Environment** (`192.168.100.0/24`, 7 hosts), and **VulnShop Web App Lab** (`10.55.0.0/24`, 4 hosts) — with 15 live remediation handlers and difficulty presets. |
| **Cyber Missions** | **7 end-to-end missions** | Scenario briefings, progressive hints, live objective verification, recommendation scoring, XP awards, and completion reports covering recon, web security, NexBank, passwords, wireless, forensics, and multi-host IR. |
| **Security Operations Center (SOC)** | **11 SIEM detection rules** | Live alert queue, severity triage (`new` / `investigating` / `resolved` / `false_positive`), detection rule toggling, log explorer, host monitoring, and captured HTTP traffic telemetry. |
| **Digital Forensics Lab (DFIR)** | **2 full cases** | `CF-DFIR-001` (Compromised Workstation `ws-alice`) and `CF-DFIR-002` (Multi-Host Incident Investigation) with deterministic SHA-256/MD5 hashing, MACB metadata, timeline reconstruction, Chain of Custody, and graded reports. |
| **Progression & Recognition** | **10 skill categories · 18 achievements** | XP progression curve, daily streak tracking, interactive Skill Tree, JSON progress export, and downloadable SVG completion certificates. |

---

## Architecture

CyberForge v2.0.0 separates the React UI, native Tauri 2 shell, SQLite storage layer, and zero-I/O Rust simulation engine across well-defined crate boundaries:

```mermaid
flowchart TD
    UI["apps/web (React 19 + TypeScript + Vite)<br/>11 Views · Split Workspace · Offline Fonts"]
    IPC["Tauri 2 Typed IPC (invoke + events)<br/>Zero Network · Strict Offline CSP"]
    Shell["src-tauri (Tauri 2 Native Shell)<br/>33 Typed Commands · Navigation Guard · Single-Instance Lock"]
    Storage["crates/cyberforge-storage<br/>Bundled rusqlite (WAL) · Paths · Rotating Logger · WindowState"]
    Core["crates/cyberforge-core (Zero Host OS I/O)<br/>49 Commands · VFS · 4 Ranges · 11 SIEM Rules · DFIR · Mentor"]
    Server["crates/cyberforge-server (Optional Dev/Preview)<br/>Loopback-Only Axum (127.0.0.1) + SSE"]

    UI <-->|"Desktop Mode"| IPC
    IPC <--> Shell
    Shell --> Storage
    Storage --> Core
    UI -.->|"Browser Preview Only"| Server
    Server -.-> Storage
```

### v1.1.0 (Electron + Express) vs. v2.0.0 (Rust + Tauri 2)

| Dimension | Legacy v1.1.0 (Electron + Express) | CyberForge v2.0.0 (Rust + Tauri 2) |
| --- | --- | --- |
| **Desktop Runtime** | Bundled Chromium + Node.js | Native OS WebView (WebView2 on Windows / WebKitGTK on Linux) |
| **Backend & Simulation** | Express HTTP server + TS engine | In-process pure-Rust engine (`cyberforge-core`) via typed IPC |
| **Database Engine** | `node:sqlite` (experimental) | Static bundled `rusqlite` (SQLite 3, WAL mode, zero DLL deps) |
| **Compiled Linux Binary** | Full Electron + Node bundle | **10.15 MiB** (`10,647,000` bytes via `tauri build --no-bundle`, embedded UI + fonts + SQLite) |
| **Headless Smoke Test** | Multi-second Node/Electron boot | **128 ms** cold pass (SQLite init + isolation + nmap + SQLi + patch) / **66 ms** persistence verify |
| **npm Dependency Footprint** | 609 lockfile entries (incl. Electron/Express) | **202 lockfile entries** (120 audited; 365 removed; zero backend JS deps) |
| **Isolation Enforcement** | Runtime JS import checks | Static Rust source audit prohibiting host I/O, network, process, and `unsafe` |

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Desktop Shell** | [Tauri 2](https://v2.tauri.app/) (`tauri` 2.13, `tauri-plugin-single-instance`), WebView2 / WebKitGTK |
| **Simulation Engine** | Rust (2021 edition), `serde`, `serde_json`, `regex`, `chrono`, `thiserror`, RustCrypto (`sha2`, `sha1`, `md-5`, `hex`) |
| **Persistence** | `rusqlite` 0.32 (`bundled` SQLite 3, WAL mode), `dirs` |
| **Frontend UI** | React 19, TypeScript 5.7, Vite, `lucide-react`, `@fontsource/*` (offline fonts) |
| **Preview Server** *(dev/media)* | `axum` 0.8, `tokio`, `tower-http` (loopback `127.0.0.1` only) |
| **Testing & CI** | Cargo test + Clippy (`-D warnings`), Vitest, Playwright (screenshots), GitHub Actions (Linux + Windows) |

---

## Installation & Download

End users do **not** need Rust, Node.js, npm, Python, or SQLite installed.

1. Visit the [**latest GitHub Release**](https://github.com/Aswany-dev/CyberForge/releases/latest).
2. Choose your Windows build:
   - **Recommended Installer**: `CyberForge-Setup-2.0.0.exe` — per-user NSIS installer (no admin prompt required), Start Menu & optional Desktop shortcuts, clean uninstall preserving your data, and embedded WebView2 bootstrapper fallback.
   - **Portable Executable**: `CyberForge-Portable-2.0.0.exe` — standalone zero-install execution; automatically stores data in `CyberForge-Data\` beside the executable.
3. *(Optional)* Verify your download checksum against `CyberForge-SHA256SUMS.txt`.

### Data Locations & v1.1.0 Upgrades

- **Installed mode (Windows)**: `%APPDATA%\CyberForge\` (`data\cyberforge.db`, `logs\cyberforge.log`, `window-state.json`)
- **Installed mode (Linux)**: `~/.config/CyberForge/`
- **Portable mode**: `CyberForge-Data\` beside the portable `.exe`
- **Upgrading from v1.1.0**: Existing SQLite `simulation_snapshots` databases are loaded automatically with zero progress loss.

See [INSTALLATION.md](INSTALLATION.md) for detailed installation options and environment variables.

---

## Getting Started (First 5 Minutes)

1. **Launch CyberForge** and complete the brief orientation on the **Command Overview** dashboard.
2. Open **Learning Academy** and work through **Level 1: Linux, Distributions & Kali Intro** using the embedded terminal.
3. Open **Kali Workspace**, select **Corporate (`10.42.0.0/24`)**, and run `nmap -sn 10.42.0.0/24` followed by `nmap -sV 10.42.0.20`.
4. Switch to **Network Explorer** to inspect newly discovered hosts, then check **Security Operations Center** to triage the SIEM alerts your scan generated.
5. Open **Workspace → C: Kali + NexBank**, test `' OR '1'='1` in transaction search, observe the simulated Attack Chain, and click **Remediate** in **Virtual Labs** to verify parameterized blocking.
6. Launch **Mission 1** or **Digital Forensics (`CF-DFIR-001`)** to practice end-to-end assessment and reporting.

> Use `Ctrl+K` for the Command Reference, `Ctrl+M` for the Cybersecurity Mentor, `Tab` for terminal autocomplete, and `F11` to toggle fullscreen.

---

## Development Setup

### Prerequisites

- **Rust** stable toolchain (`rustup`, 2021 edition) with `clippy`
- **Node.js** `>= 22.5.0` and **npm** `>= 10`
- **Linux system libraries** (for Tauri 2 / WebKitGTK):
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev patchelf libxdo-dev libssl-dev pkg-config
  ```
- **Windows**: Microsoft Edge WebView2 Runtime (preinstalled on Windows 10/11) and MSVC C++ Build Tools

### Common Commands

```bash
git clone https://github.com/Aswany-dev/CyberForge.git
cd CyberForge
npm ci

# Run frontend typecheck, Vitest, Rust workspace tests, and Clippy
npm run version:check
npm run typecheck
npm run test
cargo clippy --workspace --all-targets -- -D warnings

# Launch desktop app in dev mode (Vite + Tauri 2)
npm run dev:desktop

# Browser preview mode (loopback Rust Axum server on 127.0.0.1:8080)
npm run build:web
npm run dev:server

# Production builds
npm run build:web
npm run build:rust
npm run build:desktop
```

### Headless Smoke & Persistence Verification

```bash
TMP_DATA="$(mktemp -d)"
CYBERFORGE_SMOKE_TEST=1 CYBERFORGE_DATA_DIR="$TMP_DATA" ./target/release/CyberForge
CYBERFORGE_SMOKE_TEST=1 CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE=1 CYBERFORGE_DATA_DIR="$TMP_DATA" ./target/release/CyberForge
cat "$TMP_DATA/smoke-pass1.json" "$TMP_DATA/smoke-pass2.json"
rm -rf "$TMP_DATA"
```

Additional guides: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/TESTING.md](docs/TESTING.md)

---

## Project Structure

```text
CyberForge/
├── Cargo.toml                     # Rust workspace (LTO, opt-level="s", strip, abort)
├── package.json                   # Lean frontend + @tauri-apps/cli scripts (v2.0.0)
├── crates/
│   ├── cyberforge-core/           # Zero-I/O pure-Rust simulation engine
│   │   ├── data/                  # 8 compile-time embedded JSON catalogs
│   │   ├── src/                   # VFS, network, commands, SIEM, DFIR, missions, mentor
│   │   └── tests/                 # Isolation, commands, state consistency, missions, v1.1 compat
│   ├── cyberforge-storage/        # Bundled rusqlite DB, paths, rotating logger, window state
│   └── cyberforge-server/         # Optional loopback-only (127.0.0.1) Axum preview server
├── src-tauri/                     # Tauri 2 native desktop shell
│   ├── capabilities/default.json  # Least-privilege ACL (no shell, fs, or HTTP plugins)
│   ├── icons/ & nsis/             # Multi-res app icons & custom NSIS wizard bitmaps
│   ├── src/                       # 33 typed IPC commands, navigation guard, smoke runner
│   └── tauri.conf.json            # Strict offline CSP, publisher metadata, NSIS config
├── apps/
│   └── web/                       # React 19 + TypeScript + Vite frontend (11 views)
├── assets/                        # Master icon.svg, icon.png, icon.ico & PNG sizes
├── docs/                          # Architecture, dev, security, testing, screenshots & banners
├── scripts/                       # Brand generator, media capture, version check, Win verify
└── .github/workflows/             # Linux + Windows CI & tag-triggered release pipelines
```

---

## Security & Simulation Isolation

CyberForge is built strictly for **educational, authorized, offline learning**. It is **not** a real penetration-testing suite and never executes commands or network requests against the host OS or external systems.

- **Zero Host OS I/O in `cyberforge-core`**: No `std::fs`, `std::net`, `std::process`, `Command::new`, `tokio`, `reqwest`, or `unsafe` blocks. Enforced on every CI run by `crates/cyberforge-core/tests/isolation.rs`.
- **Runtime `[ISOLATION GUARD]`**: All simulated networking tools validate targets against synthetic `.sim` domains and RFC-1918 lab ranges — real-world IPs (such as `8.8.8.8`) and external domains are immediately blocked.
- **Least-Privilege Tauri 2 Capabilities**: `src-tauri/capabilities/default.json` grants zero shell, filesystem, or HTTP plugins to the WebView.
- **Runtime Navigation Guard & Strict CSP**: Non-local navigation (external URLs, `file://`) is blocked at runtime by the `navigation-guard` Tauri plugin, paired with a strict offline CSP (`connect-src 'self' ipc: http://ipc.localhost`).
- **Safe Web & Exploit Simulations**: XSS payloads are never rendered as raw HTML, SQL injection executes against an in-memory synthetic engine, and `msfconsole` contains zero real exploit payloads.

Read the full security model in [docs/SECURITY_BOUNDARY.md](docs/SECURITY_BOUNDARY.md).

---

## Roadmap

- [ ] Additional DFIR cases (cloud log triage & memory-artifact timelines)
- [ ] Custom scenario import/export for educators and classroom labs
- [ ] Optional macOS `.dmg` universal packaging workflow
- [ ] Code-signed Windows installers when signing certificates are available
- [ ] Expanded wireless & Active Directory attack-path simulations (100% synthetic)

---

## Contributing

Contributions that strengthen CyberForge's curriculum, simulation fidelity, accessibility, or Rust architecture are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request — in particular, **every change must preserve the zero-I/O simulation boundary**.

---

## License

Released under the [MIT License](LICENSE). Copyright © 2026 Aswany-dev.
