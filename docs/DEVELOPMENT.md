# Development Guide

## Workspace Structure

```text
CyberForge/
├── Cargo.toml                  # Rust workspace (edition 2021, v2.0.0)
├── crates/
│   ├── cyberforge-core/        # Pure, zero-I/O Rust simulation engine + embedded JSON catalogs
│   ├── cyberforge-storage/     # Bundled rusqlite DB, paths, corrupt-DB recovery, logger, StateManager
│   └── cyberforge-server/      # Lightweight loopback Axum server (preview & screenshot capture)
├── src-tauri/                  # Tauri 2 native desktop shell, 33 IPC commands, NSIS & icon assets
├── apps/
│   └── web/                    # React 19 + TypeScript + Vite UI (11 views, offline @fontsource fonts)
├── assets/                     # Master vector icon (icon.svg), 1024px PNG, multi-res ICO
├── scripts/                    # Version check, brand asset generator, media capture, Windows verification
├── docs/                       # Documentation, screenshots, banners, demo GIF
└── .github/workflows/          # Automated Linux & Windows CI/CD pipelines
```

## Common Commands

| Command | Description |
| --- | --- |
| `npm run version:check` | Verify `2.0.0` matches across `package.json`, `apps/web/package.json`, `Cargo.toml`, `src-tauri/tauri.conf.json`, and `crates/cyberforge-core/src/lib.rs` |
| `npm run typecheck` | Run strict TypeScript checking across `apps/web` |
| `npm run test:web` | Run Vitest frontend tests (dual Tauri IPC + HTTP fallback) |
| `cargo test --workspace` | Run all Rust unit & integration tests (isolation, commands, state consistency, 7 missions, forensics, persistence, Axum server, Tauri guards) |
| `cargo clippy --workspace --all-targets -- -D warnings` | Lint all Rust crates with warnings treated as errors |
| `npm run build:web` | Build production frontend bundle (`apps/web/dist`) |
| `cargo build --release --workspace` | Compile release binaries (`CyberForge`, `cyberforge-server`) |
| `npm run dev:desktop` | Launch Tauri 2 dev workstation with Vite hot reload |
| `npm run build:desktop` | Build native Tauri 2 installer/bundle for current OS |
| `npm run dev:server` | Run optional Rust Axum loopback server on `127.0.0.1:8080` |

## Brand Assets & Screenshots

- `python3 scripts/generate-brand-assets.py` — Regenerates `assets/`, `src-tauri/icons/`, `src-tauri/nsis/` BMPs, `apps/web/public/favicon.*`, and `docs/assets/logo.*` from `assets/icon.svg`.
- `python3 scripts/capture-media.py` — Launches `target/release/cyberforge-server` against a temporary seeded SQLite database and captures real screenshots (`docs/screenshots/*.png`), `docs/assets/demo.gif`, `banner.png`, and `social-preview.png`.

## Extending CyberForge

- **Add a Simulated Command**: Append metadata to `crates/cyberforge-core/data/commands.json`, implement execution in `crates/cyberforge-core/src/commands/`, and add assertions in `crates/cyberforge-core/tests/commands.rs`.
- **Add a Mission**: Append a `MissionDefinition` to `crates/cyberforge-core/data/missions.json`, add evaluators in `crates/cyberforge-core/src/missions.rs`, and extend `crates/cyberforge-core/tests/missions.rs`.
- **Add an Academy Lesson**: Append a `Lesson` to `crates/cyberforge-core/data/curriculum.json` with sections, optional diagram spec, command exercise regex, and quiz questions.
