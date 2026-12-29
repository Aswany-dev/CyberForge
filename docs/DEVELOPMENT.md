# Development Guide

## Workspace Structure

```text
CyberForge/
├── assets/               # Master vector icon (icon.svg), 1024px PNG, multi-res ICO
├── packages/
│   └── sim-core/         # Pure TS simulation engine, curriculum, missions, forensics
├── apps/
│   ├── server/           # Express REST API, SSE stream, node:sqlite persistence
│   ├── web/              # React 19 + TypeScript + Vite UI (11 views, offline fonts)
│   └── desktop/          # Electron 40 shell, splash screen, electron-builder config
├── scripts/              # Version check, brand asset generator, media capture, Windows verification
├── docs/                 # Documentation, screenshots, banners, demo GIF
└── .github/workflows/    # Automated CI and Windows release pipelines
```

## Common Commands

- `npm run version:check` — Verify all workspace manifests and `CYBERFORGE_VERSION` match
- `npm run typecheck` — Build dependent workspace declarations and run strict TypeScript checks across all packages
- `npm test` — Run all Vitest unit, integration, desktop, mission, and isolation tests
- `npm run build` — Compile `sim-core`, `server`, and Vite production frontend bundle
- `npm run build:desktop` — Bundle Electron main/preload and prepare clean `apps/desktop/stage`
- `npm run dev:desktop` — Build and launch the Electron desktop workstation locally
- `npm run pack:linux-dir` — Package unpacked Linux Electron directory for local verification
- `npm run test:desktop:smoke` — Run automated headless Electron smoke tests (Pass 1 + Pass 2 persistence)
- `npm run pack:win` — Package Windows NSIS installer and Portable `.exe` (run on Windows or Windows CI)
- `npm start` — Run the standalone Express server serving `/api/*` and `apps/web/dist`

## Brand Assets & Media

- `python3 scripts/generate-brand-assets.py` — Regenerates PNG icon sizes, multi-res `icon.ico`, web favicons, `docs/assets/logo.*`, and Windows NSIS sidebar/header BMPs from `assets/icon.svg`.
- `python3 scripts/capture-media.py` — Captures real application screenshots (`docs/screenshots/*.png`), animated demo GIF (`docs/assets/demo.gif`), `banner.png`, and `social-preview.png` against a temporary seeded database.

## Extending CyberForge

- **Add a Simulated Command**: Document it in `packages/sim-core/src/commands/catalog.ts`, implement execution inside `linux.ts`, `network.ts`, `assessment.ts`, or `webAndPassword.ts`, and add test assertions in `commands.test.ts`.
- **Add a Mission**: Append a `MissionDefinition` in `packages/sim-core/src/missions/catalog.ts`, wire objective evaluators in `missionEngine.ts`, and add an end-to-end playthrough check in `missions.test.ts`.
- **Add an Academy Lesson**: Append a `Lesson` inside `packages/sim-core/src/academy/curriculum.ts` with sections, optional SVG diagram spec, command exercise regex, and quiz questions.
