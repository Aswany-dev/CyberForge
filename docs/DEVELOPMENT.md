# Development Guide

## Workspace Structure

```
CyberForge/
├── packages/
│   └── sim-core/     # Pure TS simulation engine, curriculum, missions, forensics
├── apps/
│   ├── server/       # Express REST API, SSE stream, node:sqlite persistence
│   └── web/          # React 19 + TypeScript + Vite UI (11 views)
├── docs/             # Architecture, installation, testing, security docs
└── .github/workflows # CI and release pipelines
```

## Common Commands

- `npm run typecheck` — Strict TypeScript checking across all workspaces
- `npm test` — Run all Vitest unit, integration, mission, and isolation tests
- `npm run build` — Compile `sim-core`, `server`, and Vite production frontend bundle
- `npm start` — Run the production Express server serving both `/api/*` and `apps/web/dist`

## Extending CyberForge

- **Add a Simulated Command**: Document it in `packages/sim-core/src/commands/catalog.ts`, implement execution inside `linux.ts`, `network.ts`, `assessment.ts`, or `webAndPassword.ts`, and add test assertions in `commands.test.ts`.
- **Add a Mission**: Append a `MissionDefinition` in `packages/sim-core/src/missions/catalog.ts`, wire objective evaluators in `missionEngine.ts`, and add an end-to-end playthrough check in `missions.test.ts`.
- **Add an Academy Lesson**: Append a `Lesson` inside `packages/sim-core/src/academy/curriculum.ts` with sections, optional SVG diagram spec, command exercise regex, and quiz questions.
