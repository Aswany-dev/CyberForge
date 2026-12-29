# CyberForge

**Learn. Explore. Simulate. Secure.**

CyberForge is a standalone, professional Cybersecurity Academy, Kali Linux command-line simulator, interactive virtual cyber range, Security Operations Center (SOC) lab, and digital forensics workspace.

Every host, network range (`.sim`), credential, transaction, and packet trace operates strictly inside an offline, deterministic simulation engine. CyberForge **never** scans external networks, executes real shell commands, accesses the host filesystem, or uses real personal data.

---

## Core Capabilities

- **Command Overview Dashboard** — Welcome hub with Continue Learning prompt, XP/level tracking, learning streak, lab success rate, active missions, 7-day activity chart, skill progression preview, recent achievements, and chronological activity timeline.
- **8-Level Learning Academy + 15 Kali Tool Pages** — Covers Linux Fundamentals, Networking, Kali Tools, Reconnaissance, Web Security, Database Security, Password Security, and Advanced Cybersecurity. Each lesson pairs explanations, SVG architecture diagrams, an embedded interactive terminal exercise, and a knowledge check quiz.
- **4 Virtual Cyber Ranges**
  - **Meridian Tech Corp** (`10.42.0.0/24`) — Corporate intranet, file server (anonymous FTP), domain controller, PostgreSQL database, employee workstations, and SIEM.
  - **NexBank Virtual Banking Environment** (`10.88.0.0/24`) — Public site, customer login, employee portal, JSON API, auth service, synthetic customer/transaction DBs, and NexSIEM with selectable `beginner`, `standard`, and `hardened` modes.
  - **Personal Device Environment** (`192.168.100.0/24`) — Home router, dual-band AP (`HomeNet-5G` WPA2, `HomeNet-Guest` OPEN, `Legacy-IoT` WEP + WPS), laptop, smartphone, camera (Telnet), and thermostat (MQTT).
  - **VulnShop Web Application Lab** (`10.55.0.0/24`) — Deliberately vulnerable storefront demonstrating SQLi, sandboxed XSS, CSRF, IDOR, missing security headers, and backup exposure.
- **Kali Linux Simulator** — 40+ simulated commands (`ip`, `ifconfig`, `ping`, `traceroute`, `netstat`, `ss`, `dig`, `nslookup`, `whois`, `curl`, `ssh`, `nmap`, `tcpdump`, `wireshark`, `gobuster`, `nikto`, `sqlmap`, `burpsuite`, `john`, `hashcat`, `msfconsole`, `airodump-ng`, `iwlist`, `pwd`, `ls`, `cd`, `mkdir`, `touch`, `cat`, `less`, `head`, `tail`, `echo`, `cp`, `mv`, `rm`, `grep`, `find`, `chmod`, `chown`, `ps`, `top`, `whoami`, `id`, `sudo`, `man`, `stat`, `sha256sum`, `md5sum`, `ufw`) with pipes, redirection, multi-tab sessions, Tab autocomplete, command history, inline syntax hints, and `[ISOLATION GUARD]` enforcement.
- **Interactive Split-Screen Workspace** — Resizable dual-pane layouts:
  - **A**: Kali + Target (VulnShop)
  - **B**: Kali + Network Topology
  - **C**: Kali + NexBank
  - **D**: Red Team + Blue Team (Live SOC)
  - **E**: Multi-Terminal
  - Save/restore workspace configurations and toggle the live Attack Chain Visualizer.
- **Network Explorer** — Interactive SVG topology updating live as hosts are discovered, with device inspector for OS profiles, ports, firewall effects, security findings, remediation triggers, and host-filtered logs.
- **Security Operations Center (SOC)** — Live telemetry feed, 11 toggleable detection rules, alert & incident queue triage with "why this is suspicious" analysis, log explorer, and host monitoring.
- **Digital Forensics Lab** — Two complete cases (`CF-DFIR-001` compromised workstation `ws-alice` and `CF-DFIR-002` multi-host breach) featuring MACB metadata, deterministic SHA-256/MD5 hashing, Chain of Custody tracking, timeline flagging, investigation notes, and graded Markdown incident reports.
- **AI Cybersecurity Mentor** — Context-aware educational assistant synced with active lesson, mission, environment, and command history, enforcing strict safety guardrails refusing real-world attack guidance.
- **Progression & Gamification** — 10-category interactive Skill Tree, 18 achievements, daily challenges, learning streaks, and downloadable SVG completion certificates.

---

## Quick Start

```bash
git clone https://github.com/Aswany-dev/CyberForge.git
cd CyberForge
npm install
npm run build
npm start
```

Then open `http://localhost:8080` in your browser.

For development with hot reload:

```bash
npm run build --workspace=@cyberforge/sim-core
npm run dev:server   # Terminal 1 (API on :8080)
npm run dev:web      # Terminal 2 (UI on :5173 proxying /api)
```

---

## Architecture

CyberForge is structured as an npm workspaces monorepo:

- `packages/sim-core` — Pure TypeScript deterministic simulation engine with **zero** host I/O, process, or network imports (enforced by automated tests).
- `apps/server` — Express REST API, Server-Sent Events (`/api/events`), and local SQLite persistence via Node.js 22 built-in `node:sqlite`.
- `apps/web` — React 19 + TypeScript + Vite frontend with a custom token-based CSS design system (Dark default, Light, High-Contrast, Reduced Motion).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SECURITY_BOUNDARY.md](docs/SECURITY_BOUNDARY.md), [docs/INSTALLATION.md](docs/INSTALLATION.md), [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md), and [docs/TESTING.md](docs/TESTING.md).

---

## Security & Isolation Guarantee

CyberForge enforces a strict boundary between the simulated virtual world and the host OS:

- Static tests scan every file in `packages/sim-core/src` to forbid `child_process`, `fs`, `net`, `dgram`, `http`, `https`, `dns`, `os`, `tls`, `crypto`, `eval`, `new Function`, and `fetch`.
- Runtime tests verify that commands targeting any non-`.sim` external domain or public IP are immediately refused by `[ISOLATION GUARD]`.
- Unencoded user input in web target demos (such as XSS practice in VulnShop) is never injected via raw HTML.

---

## License

MIT — see [LICENSE](LICENSE).
