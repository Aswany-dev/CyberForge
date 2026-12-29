# Testing Documentation

Run the full verification suite:

```bash
npm run version:check
npm run typecheck
npm run test:web
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Automated Test Suites

### `crates/cyberforge-core` (Rust Simulation Engine)
- `tests/isolation.rs` — Static audit forbidding host I/O, process, network, async runtime, HTTP client, and `unsafe` blocks; runtime `[ISOLATION GUARD]` checks across 11 external targets; host-filesystem non-interference probe.
- `tests/commands.rs` — Linux utilities, pipes, redirects, octal & symbolic `chmod`, `chown`, `cp`/`mv`/`stat`/`head`/`tail`/`find`/`grep`, `man`, NIST/RFC SHA-256/SHA-1/MD5 test vectors, autocomplete, syntax hints, and safe `msfconsole`.
- `tests/state_consistency.rs` — Cross-subsystem coupling (`nmap` → Network Explorer/SOC/Attack Chain, firewall ACLs → `filtered` ports, NexBank SQLi → patch → blocked, UI traffic → `burpsuite`/`tcpdump`, `john` hash resistance, VulnShop XSS & difficulty presets).
- `tests/missions.rs` — Complete end-to-end playthrough of all 7 Cyber Missions verifying 100% completion, scores `>= 80`, and `cert-master` certificate issuance.
- `tests/forensics_mentor.rs` — Chain of Custody integrity, report grading, AI Mentor contextual guidance & safety refusals, Academy quizzes, Skill Tree, and **v1.1.0 SQLite snapshot JSON backward compatibility**.

### `crates/cyberforge-storage` (SQLite & Desktop Paths)
- `tests/persistence.rs` — WAL-mode SQLite persistence across reopen, integrity verification, v1.1.0 snapshot row compatibility, corrupt-DB `.bak` recovery, installed/portable/override path resolution, and display-clamped window state sanitization.

### `crates/cyberforge-server` (Loopback Companion Server)
- `tests/server.rs` — Spins up Axum on `127.0.0.1:0` against a temporary SQLite DB, testing `/api/health`, `[ISOLATION GUARD]`, NexBank SQLi + remediation, and persistence across full server restart.

### `src-tauri` (Desktop Shell)
- Unit tests in `src/lib.rs` validating `is_allowed_navigation_url()` origin restrictions.
- Built-in headless smoke test mode (`CYBERFORGE_SMOKE_TEST=1` and `CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE=1`) executed against the compiled release binary in both Linux CI and Windows CI.

### `apps/web` (React 19 Frontend)
- `src/__tests__/api.test.ts` — Verifies every frontend API call routes through Tauri 2 `invoke()` when `__TAURI_INTERNALS__` is present, and verifies HTTP `/api/*` fallback + structured error handling in browser preview mode.

### Windows CI Installer Verification (`scripts/verify-windows-build.ps1`)
Executed automatically on GitHub Actions `windows-latest`:
1. Validates `CyberForge-Setup-<version>.exe` and `CyberForge-Portable-<version>.exe`.
2. Silently installs the NSIS setup (`/S /D=C:\cf-install-test`).
3. Runs Pass 1 & Pass 2 smoke tests confirming SQLite creation outside the install dir, restart persistence, and zero orphaned `CyberForge` processes.
4. Silently uninstalls (`uninstall.exe /S`) and verifies binaries are removed while the user SQLite database is preserved.
5. Runs Pass 1 & Pass 2 smoke tests against `CyberForge-Portable-<version>.exe` verifying automatic sibling `CyberForge-Data\` persistence.
