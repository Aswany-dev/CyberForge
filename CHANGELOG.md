# Changelog

All notable changes to CyberForge are documented in this file.

## [2.0.0] — 2026-12-29

### Added
- **Rust Simulation Engine (`crates/cyberforge-core`)**: Complete pure-Rust port of the CyberForge simulation engine with zero host OS I/O, compile-time embedded JSON catalogs (`include_str!`), deterministic SHA-256/SHA-1/MD5 hashing (RustCrypto), 40+ simulated Kali/POSIX commands, 4 virtual cyber ranges, firewall ACL engine, NexBank/VulnShop simulators, 11 SIEM detection rules, 7 Cyber Missions, 2 DFIR cases, XP/Skill Tree/Certificates, and safety-guarded Cybersecurity Mentor.
- **Native Tauri 2 Desktop Shell (`src-tauri`)**: Replaced Electron with Tauri 2 using native WebView2 (Windows) / WebKitGTK (Linux), 33 strongly-typed IPC commands (`invoke()`), native event bus, strict offline CSP, least-privilege capability ACL (zero shell/fs/HTTP plugins), single-instance lock, navigation guard, display-clamped window state persistence, and built-in headless smoke-test runner (`CYBERFORGE_SMOKE_TEST=1`).
- **Rust SQLite Persistence (`crates/cyberforge-storage`)**: Bundled `rusqlite` (`sqlite3` compiled statically — zero DLL dependencies), WAL mode, `busy_timeout`, idempotent `schema_migrations`, 100% backward compatibility with v1.1.0 SQLite snapshots, corrupt-DB `.bak` recovery, rotating file logger, and automatic installed/portable/override data directories.
- **Rust Loopback Companion Server (`crates/cyberforge-server`)**: Lightweight Axum server bound strictly to `127.0.0.1` replacing Node.js/Express for browser preview and automated screenshot capture.
- **Upgraded CyberForge Brand Identity**: Refined master vector shield + bevel + clean terminal prompt emblem (`assets/icon.svg`), multi-resolution Windows `.ico`, full Tauri 2 icon suite, custom NSIS sidebar/header bitmaps, and refreshed banner/social preview art.
- **Comprehensive Rust & Frontend Test Suites**: Added static zero-I/O audit, runtime `[ISOLATION GUARD]` checks, host-filesystem probe, full 7-mission playthrough, v1.1.0 snapshot deserialization test, SQLite persistence/recovery tests, Axum restart tests, Tauri navigation-guard tests, and Vitest dual-transport tests.
- **Redesigned Documentation & Root Guides**: Complete 18-section `README.md`, root `INSTALLATION.md`, root `CONTRIBUTING.md`, fresh real application screenshots (all 10 views), updated architecture/security/testing docs, and refreshed CI/CD pipelines.

### Changed
- **Removed Electron & Express**: Deleted legacy `apps/desktop`, `apps/server`, and `packages/sim-core` after full Rust + Tauri 2 parity verification; lean `package.json` now contains only `apps/web` and `@tauri-apps/cli`.
- **Dual Frontend Transport (`apps/web/src/api.ts`)**: Automatically uses Tauri 2 `invoke()` and native events inside the desktop app, with seamless loopback HTTP/SSE fallback in browser preview mode.
- **Unified Versioning**: Synchronized `2.0.0` across `package.json`, `apps/web/package.json`, `Cargo.toml`, `src-tauri/tauri.conf.json`, and `crates/cyberforge-core/src/lib.rs`, enforced by `scripts/check-version.mjs`.
- **UI Polish**: Pill-backed Network Explorer edge labels with zero node overlap, centered non-overlapping toast bar, automatic `Kali-2` session creation in Multi-Terminal layout, and client-side Blob JSON progress export.

### Fixed
- **Flag Substring Matching**: Fixed `has_flag` in command parser so `-sV` does not match `-sn` ping-only mode during `nmap` port scans.
- **SVG Filter Clipping**: Switched icon blur filter to padded `userSpaceOnUse` bounds for smooth glow edges at all icon sizes.

---

## [1.1.0] — 2026-12-29

### Added
- **Standalone Windows Desktop Application (`@cyberforge/desktop`)**: Electron 40 shell embedding the existing Express server and `sim-core` engine with zero external browser, terminal, or runtime prerequisites.
- **Windows Installer & Portable Executable**: Per-user NSIS installer (`CyberForge-Setup-1.1.0.exe`, no admin required, custom install directory, Start Menu & Desktop shortcuts, clean uninstall preserving user data) and standalone portable executable (`CyberForge-Portable-1.1.0.exe`).
- **Original Brand Identity & Installer Artwork**: Custom geometric shield + network + forge vector emblem (`assets/icon.svg`), multi-resolution Windows `.ico`, PNG sizes (`16`–`1024`), favicons, and custom NSIS wizard sidebar/header bitmaps.
- **Branded Splash Screen & Desktop Hardening**: Frameless startup splash with loading progress and error recovery, strict CSP, `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, minimal validated IPC bridge, loopback-only (`127.0.0.1`) ephemeral port binding, and external request/navigation blocking.
- **Offline Typography**: Bundled Inter, Space Grotesk, JetBrains Mono, Fira Code, and IBM Plex Mono locally via `@fontsource/*` so the desktop app works 100% offline with zero external CDN requests.
- **Hardened SQLite Persistence & Logging**: WAL mode, `busy_timeout`, idempotent `schema_migrations`, integrity verification with corrupt-DB backup protection, rotating logs, and persistent data stored in `%APPDATA%\CyberForge` (or `CyberForge-Data` in portable mode).
- **Automated Windows CI/CD & Release Pipeline**: GitHub Actions workflows build, silently install, smoke-test, checksum, and publish Windows release assets.
- **Product Media & Redesigned README**: Real application screenshots, animated demo GIF, product banner, GitHub social preview, and streamlined user/developer documentation.

### Changed
- **Unified Versioning**: Synchronized `1.1.0` across all workspaces and `CYBERFORGE_VERSION` in `@cyberforge/sim-core`, enforced by `scripts/check-version.mjs`.
- **Desktop Workstation Settings Panel**: Settings now shows read-only version, runtime mode, isolation status, and local data directory when running inside the desktop shell.

### Fixed
- **CI Typecheck Ordering**: Built `@cyberforge/sim-core` (and `@cyberforge/server`) before running dependent workspace TypeScript checks, fixing the v1.0.0 `TS2307` CI failure.

---

## [1.0.0] — 2026-12-29

### Added
- **Standalone Product Architecture**: Monorepo (`@cyberforge/sim-core`, `@cyberforge/server`, `@cyberforge/web`) with zero external host I/O in the simulation core.
- **Original Visual Identity & Design System**: Dark cybersecurity palette with Light theme, High-Contrast borders, Reduced Motion, and selectable monospace terminal fonts.
- **Kali Linux Simulator**: 40+ simulated utilities covering Linux, Networking, Assessment, Web Security, Password Auditing, Wireless Security, safe `msfconsole`, and Forensics with pipes, redirects, multi-tab sessions, Tab autocomplete, syntax hints, and `[ISOLATION GUARD]`.
- **4 Interactive Virtual Cyber Ranges**: Meridian Tech Corp (`10.42.0.0/24`), NexBank Virtual Banking (`10.88.0.0/24`), Personal Device Environment (`192.168.100.0/24`), and VulnShop Web App Lab (`10.55.0.0/24`).
- **8-Level Learning Academy**: 24 interactive lessons with SVG diagrams, embedded terminal exercises, knowledge check quizzes, and 15 dedicated Kali Tool pages.
- **7 Interactive Cyber Missions**: Automated objective evaluation, progressive hints, recommendation scoring, and completion reports.
- **Flagship Split-Screen Workspace**: Resizable dual-pane layouts A–E, save/restore configs, and live Attack Chain Visualizer.
- **Network Explorer, SOC & Digital Forensics Lab**: Live SVG topology with device inspector, 11 SIEM detection rules, alert triage workflow, and 2 DFIR cases (`CF-DFIR-001`, `CF-DFIR-002`).
- **AI Cybersecurity Mentor & Gamification**: Context-aware mentor with safety boundary refusals, 10-category Skill Tree, 18 achievements, daily challenges, and downloadable SVG completion certificates.
- **SQLite Persistence & Real-Time Sync**: Initial Node.js 22 `node:sqlite` database and Server-Sent Events stream.
- **CI/CD Workflows**: Initial GitHub Actions CI and tag-triggered Release workflow.
