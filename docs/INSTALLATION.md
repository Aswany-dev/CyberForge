# Installation

## Windows Desktop Application (Recommended)

CyberForge is distributed as a standalone Windows x64 desktop application. You do **not** need Node.js, npm, Python, Rust, or any developer tools installed, and CyberForge works fully offline.

### Installer (`CyberForge-Setup-1.1.0.exe`)

1. Download `CyberForge-Setup-1.1.0.exe` from the [latest GitHub Release](https://github.com/Aswany-dev/CyberForge/releases/latest).
2. *(Optional)* Verify the file checksum against `CyberForge-SHA256SUMS.txt`.
3. Run the installer. It installs **per-user** by default (no administrator privileges required), lets you choose an installation directory, and creates Start Menu and optional Desktop shortcuts.
4. Launch **CyberForge** from the Start Menu or Desktop shortcut.

Your SQLite database, learning progress, settings, saved workspace layouts, and logs are stored safely in:

```text
%APPDATA%\CyberForge\
├── data\cyberforge.db
├── logs\cyberforge.log
└── window-state.json
```

Updating or uninstalling CyberForge preserves `%APPDATA%\CyberForge\` so your progress is never erased.

### Portable Build (`CyberForge-Portable-1.1.0.exe`)

Download `CyberForge-Portable-1.1.0.exe` and run it directly from any writable folder. When launched from a writable directory, CyberForge stores its database, logs, and settings in a sibling `CyberForge-Data\` folder.

---

## Local Source / Web Mode (Developers)

### Prerequisites

- **Node.js** `>= 22.5.0` (includes built-in `node:sqlite`)
- **npm** `>= 10`

```bash
git clone https://github.com/Aswany-dev/CyberForge.git
cd CyberForge
npm ci
npm run build
npm start
```

Open `http://127.0.0.1:8080`.

### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | HTTP server port (desktop mode binds an OS-assigned ephemeral port on `127.0.0.1`) |
| `CYBERFORGE_DB_PATH` | `./data/cyberforge.db` | Local SQLite database path (server mode) |
| `CYBERFORGE_DATA_DIR` | `%APPDATA%\CyberForge` | Overrides the desktop data directory |
| `K_SERVICE` | *(unset)* | When set in container server mode, binds `0.0.0.0` instead of `127.0.0.1` |
