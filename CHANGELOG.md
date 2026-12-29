# Changelog

All notable changes to CyberForge are documented in this file.

## [1.1.0] — 2026-12-29

### Added
- **Standalone Windows Desktop Application (`@cyberforge/desktop`)**: Electron 40 shell embedding the existing Express server and `sim-core` engine with zero external browser, terminal, or runtime prerequisites.
- **Windows Installer & Portable Executable**: Per-user NSIS installer (`CyberForge-Setup-1.1.0.exe`, no admin required, custom install directory, Start Menu & Desktop shortcuts, clean uninstall preserving user data) and standalone portable executable (`CyberForge-Portable-1.1.0.exe`).
- **Original Brand Identity & Installer Artwork**: Custom geometric shield + network + forge vector emblem (`assets/icon.svg`), multi-resolution Windows `.ico`, PNG sizes (`16`–`1024`), favicons, and custom NSIS wizard sidebar/header bitmaps.
- **Branded Splash Screen & Desktop Hardening**: Frameless startup splash with loading progress and error recovery, strict CSP, `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, minimal validated IPC bridge, loopback-only (`127.0.0.1`) ephemeral port binding, and external request/navigation blocking.
- **Offline Typography**: Bundled Inter, Space Grotesk, JetBrains Mono, Fira Code, and IBM Plex Mono locally via `@fontsource/*` so the desktop app works 100% offline with zero external CDN requests.
- **Hardened SQLite Persistence & Logging**: WAL mode, `busy_timeout`, idempotent `schema_migrations`, integrity verification with corrupt-DB backup protection, rotating logs, and persistent data stored in `%APPDATA%\CyberForge` (or `CyberForge-Data` in portable mode).
- **Automated Windows CI/CD & Release Pipeline**: GitHub Actions workflows build, silently install, smoke-test (startup, `node:sqlite`, UI mount, `[ISOLATION GUARD]`, restart persistence, clean uninstall, zero orphan processes), checksum, and publish Windows release assets.
- **Product Media & Redesigned README**: Real application screenshots, animated demo GIF, product banner, GitHub social preview, and streamlined user/developer documentation.

### Changed
- **Unified Versioning**: Synchronized `1.1.0` across all workspaces and `CYBERFORGE_VERSION` in `@cyberforge/sim-core`, enforced by `scripts/check-version.mjs`.
- **Desktop Workstation Settings Panel**: Settings now shows read-only version, runtime mode, isolation status, and local data directory when running inside the desktop shell.

### Fixed
- **CI Typecheck Ordering**: Built `@cyberforge/sim-core` (and `@cyberforge/server`) before running dependent workspace TypeScript checks, fixing the v1.0.0 `TS2307` CI failure.

## [1.0.0] — 2026-12-29

### Added
- **Standalone Product Architecture**: Monorepo (`@cyberforge/sim-core`, `@cyberforge/server`, `@cyberforge/web`) with zero external host I/O in the simulation core.
- **Original Visual Identity & Design System**: Dark cybersecurity palette (`#090D14`, `#101722`, `#172130`, `#00D6A3`, `#4388FF`, `#FFB547`, `#FF5364`) with Light theme, High-Contrast borders, Reduced Motion, and selectable monospace terminal fonts.
- **Kali Linux Simulator**: 40+ simulated utilities covering Linux, Networking, Assessment, Web Security, Password Auditing, Wireless Security, safe `msfconsole`, and Forensics with pipes, redirects, multi-tab sessions, Tab autocomplete, syntax hints, and `[ISOLATION GUARD]`.
- **4 Interactive Virtual Cyber Ranges**: Meridian Tech Corp (`10.42.0.0/24`), NexBank Virtual Banking (`10.88.0.0/24`), Personal Device Environment (`192.168.100.0/24`), and VulnShop Web App Lab (`10.55.0.0/24`) with live firewall ACL rules and remediation patching.
- **8-Level Learning Academy**: 24 interactive lessons with SVG diagrams, embedded terminal exercises, knowledge check quizzes, and 15 dedicated Kali Tool pages.
- **7 Interactive Cyber Missions**: Automated objective evaluation, progressive hints, recommendation scoring, and completion reports.
- **Flagship Split-Screen Workspace**: Resizable dual-pane layouts A–E (`Kali + Target`, `Kali + Network`, `Kali + NexBank`, `Red + Blue Team`, `Multi-Terminal`), save/restore configs, and live Attack Chain Visualizer.
- **Network Explorer, SOC & Digital Forensics Lab**: Live SVG topology with device inspector, 11 SIEM detection rules, alert triage workflow, and 2 DFIR cases (`CF-DFIR-001`, `CF-DFIR-002`) with SHA-256/MD5 hashing, Chain of Custody, timeline analysis, and Markdown report export.
- **AI Cybersecurity Mentor & Gamification**: Context-aware mentor with safety boundary refusals, 10-category Skill Tree, 18 achievements, daily challenges, and downloadable SVG completion certificates.
- **SQLite Persistence & Real-Time Sync**: Built-in Node.js 22 `node:sqlite` database and Server-Sent Events stream.
- **CI/CD Workflows**: GitHub Actions CI (`ci.yml`) and tag-triggered Release workflow (`release.yml`).
