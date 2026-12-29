# Testing Documentation

Run the complete test suite:

```bash
npm run version:check
npm run typecheck
npm test
```

## Automated Test Suites

### `packages/sim-core`
- `src/__tests__/isolation.test.ts` — Static import audit enforcing zero host I/O/process/network modules and runtime `[ISOLATION GUARD]` checks blocking external domains/IPs.
- `src/__tests__/commands.test.ts` — Tests Linux utilities, pipes, redirects, `chmod`/`chown`, `find`/`grep`, `man`, deterministic NIST/RFC SHA-256 & MD5 vectors, autocomplete, syntax hints, and `msfconsole`.
- `src/__tests__/state-consistency.test.ts` — Verifies live cross-subsystem coupling (`nmap` → Network Explorer/SOC/Attack Chain, firewall ACLs → port filtering, NexBank SQLi → patch → blocked, UI traffic → `burpsuite`/`tcpdump`, `john` hash resistance).
- `src/__tests__/missions.test.ts` — Automated end-to-end playthrough confirming all 7 missions reach 100% completion and generate reports + certificates.
- `src/__tests__/forensics-mentor.test.ts` — Chain of Custody integrity, report grading, AI Mentor contextual help & safety refusals, Academy quizzes, and Skill Tree updates.

### `apps/server`
- `src/__tests__/server.test.ts` — Integration test spinning up Express against an isolated temporary SQLite database, exercising health, terminal execution, NexBank SQLi + remediation, and server restart persistence.

### `apps/desktop`
- `src/__tests__/desktop.test.ts` — Verifies data directory resolution (installed/portable/override), corrupt SQLite backup protection, strict CSP/navigation/request blocking, minimal IPC allowlist, display-clamped window state sanitization, and embedded `127.0.0.1` backend lifecycle + persistence.
- `scripts/run-smoke-test.mjs` — Launches the packaged Electron binary headless across two restarts (`Pass 1` and `Pass 2`) to confirm splash/boot, `node:sqlite`, UI mount, preload isolation, `[ISOLATION GUARD]`, `nmap`, NexBank SQLi + remediation, and SQLite persistence.

### Windows CI Installer Verification (`scripts/verify-windows-build.ps1`)
Executed automatically on GitHub Actions `windows-latest`:
1. Validates `CyberForge-Setup-<version>.exe` and `CyberForge-Portable-<version>.exe`.
2. Silently installs the NSIS installer into a test folder (`/S /D=C:\cf-install-test`).
3. Runs Pass 1 & Pass 2 smoke tests verifying SQLite persistence outside the install directory and zero orphaned `CyberForge` processes.
4. Silently uninstalls and confirms the app binary is removed while the user SQLite database is preserved.
5. Runs Pass 1 & Pass 2 smoke tests against the Portable `.exe`.
