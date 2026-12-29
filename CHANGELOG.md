# Changelog

All notable changes to CyberForge are documented in this file.

## [1.0.0] — 2026-12-29

### Added
- **Standalone Product Architecture**: Brand-new monorepo (`@cyberforge/sim-core`, `@cyberforge/server`, `@cyberforge/web`) with zero external host I/O in the simulation core.
- **Original Visual Identity & Design System**: Dark cybersecurity palette (`#090D14`, `#101722`, `#172130`, `#00D6A3`, `#4388FF`, `#FFB547`, `#FF5364`) with Light theme, High-Contrast borders, Reduced Motion, and selectable monospace terminal fonts.
- **Kali Linux Simulator**: 40+ simulated utilities covering Linux, Networking, Assessment, Web Security, Password Auditing, Wireless Security, Safe `msfconsole`, and Forensics with pipes, redirects, multi-tab sessions, Tab autocomplete, syntax hints, and `[ISOLATION GUARD]`.
- **4 Interactive Virtual Cyber Ranges**: Meridian Tech Corp (`10.42.0.0/24`), NexBank Virtual Banking (`10.88.0.0/24`), Personal Device Environment (`192.168.100.0/24`), and VulnShop Web App Lab (`10.55.0.0/24`) with live firewall ACL rules and remediation patching.
- **8-Level Learning Academy**: 24 interactive lessons with SVG diagrams, embedded terminal exercises, knowledge check quizzes, and 15 dedicated Kali Tool pages.
- **7 Interactive Cyber Missions**: Automated objective evaluation, progressive hints, recommendation scoring, and completion reports.
- **Flagship Split-Screen Workspace**: Resizable dual-pane layouts A–E (`Kali + Target`, `Kali + Network`, `Kali + NexBank`, `Red + Blue Team`, `Multi-Terminal`), save/restore configs, and live Attack Chain Visualizer.
- **Network Explorer, SOC & Digital Forensics Lab**: Live SVG topology with device inspector, 11 SIEM detection rules, alert triage workflow, and 2 DFIR cases (`CF-DFIR-001`, `CF-DFIR-002`) with SHA-256/MD5 hashing, Chain of Custody, timeline analysis, and Markdown report export.
- **AI Cybersecurity Mentor & Gamification**: Context-aware mentor with safety boundary refusals, 10-category Skill Tree, 18 achievements, daily challenges, and downloadable SVG completion certificates.
- **SQLite Persistence & Real-Time Sync**: Built-in Node.js 22 `node:sqlite` database and Server-Sent Events stream.
- **CI/CD Workflows**: GitHub Actions CI (`ci.yml`) and tag-triggered Release workflow (`release.yml`).
