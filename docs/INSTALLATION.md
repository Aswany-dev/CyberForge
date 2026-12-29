# Installation

## Prerequisites

- **Node.js** `>= 22.5.0` (Node 22 includes built-in `node:sqlite`, requiring zero native compilation tools)
- **npm** `>= 10`
- Modern desktop browser (Chromium, Firefox, Safari, or Edge)

## Standard Local Setup

```bash
git clone https://github.com/Aswany-dev/CyberForge.git
cd CyberForge
npm install
npm run build
npm start
```

Open `http://localhost:8080`.

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | HTTP server port |
| `CYBERFORGE_DB_PATH` | `./data/cyberforge.db` | Local SQLite database file path |
| `K_SERVICE` | *(unset)* | When set, binds `0.0.0.0` instead of `127.0.0.1` |
