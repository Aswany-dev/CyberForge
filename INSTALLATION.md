# CyberForge Installation Guide

CyberForge v2.0.0 is a native, offline cybersecurity learning workstation built with **Rust**, **Tauri 2**, **bundled SQLite**, and **React 19**. End users do **not** need Rust, Node.js, npm, Python, or external database software installed.

## Windows (Recommended)

1. Open the [**latest GitHub Release**](https://github.com/Aswany-dev/CyberForge/releases/latest).
2. Download **`CyberForge-Setup-2.0.0.exe`** (per-user NSIS installer — no administrator prompt required).
   - *(Optional)* Verify integrity against **`CyberForge-SHA256SUMS.txt`**.
   - *(Optional)* Download **`CyberForge-Portable-2.0.0.exe`** for zero-install standalone execution.
3. Run **`CyberForge-Setup-2.0.0.exe`**, choose your install folder, and launch **CyberForge** from the Start Menu or Desktop shortcut.

> Windows 10/11 includes the WebView2 runtime by default. If a minimal Windows installation lacks WebView2, the NSIS setup embeds the official bootstrapper.

### Data Storage & Upgrades

All simulation state, SQLite database records, mission progress, forensic reports, saved workspace layouts, window bounds, and logs are persisted outside the install folder:

- **Installed mode**: `%APPDATA%\CyberForge\`
  - `data\cyberforge.db` (WAL-mode SQLite database)
  - `logs\cyberforge.log` (rotating diagnostic log)
  - `window-state.json`
- **Portable mode**: `CyberForge-Data\` created right next to `CyberForge-Portable-2.0.0.exe` (falls back to `%APPDATA%\CyberForge\` if the directory is read-only).

Upgrading from CyberForge v1.1.0 to v2.0.0 automatically reads existing SQLite `simulation_snapshots` rows with zero progress loss. Uninstalling cleanly removes application binaries while preserving your learning database.

---

## Building From Source (Linux / Windows)

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for full developer prerequisites and build commands.

Quick start:

```bash
git clone https://github.com/Aswany-dev/CyberForge.git
cd CyberForge
npm ci
npm run build:web
npx tauri build
```

For browser-only preview mode backed by the lightweight Rust loopback server (`127.0.0.1:8080`):

```bash
cargo build --release -p cyberforge-server
./target/release/cyberforge-server
```

### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `CYBERFORGE_DATA_DIR` | `%APPDATA%\CyberForge` (Win) / XDG config (Linux) | Overrides the desktop data directory |
| `PORT` | `8080` | Loopback HTTP port for `cyberforge-server` preview mode |
| `CYBERFORGE_DB_PATH` | `./data/cyberforge.db` | SQLite file path for `cyberforge-server` |
| `CYBERFORGE_WEB_DIR` | `apps/web/dist` | Compiled frontend directory served by `cyberforge-server` |
