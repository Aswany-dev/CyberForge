# Contributing to CyberForge

Thank you for contributing to CyberForge — an open-source, strictly isolated cybersecurity learning desktop application powered by **Rust**, **Tauri 2**, **SQLite**, and **React 19 + TypeScript**.

## Security Boundary (Non-Negotiable)

Every contribution **must** preserve CyberForge's offline simulation guarantee:

- `crates/cyberforge-core` must contain **zero** host OS I/O (`std::fs`, `std::net`, `std::process`, `Command::new`, `tokio`, `reqwest`, or `unsafe` blocks). This is statically enforced on every CI run by `crates/cyberforge-core/tests/isolation.rs`.
- Simulated tools must reject real-world IP addresses and external domains using `[ISOLATION GUARD]` (`is_simulated_target()`).
- Never add real exploit payloads, real network scanners, credential collectors, or uncontrolled shell execution.
- Keep `src-tauri/capabilities/default.json` least-privilege (no shell, fs, or HTTP Tauri plugins).

## Development Setup

### Prerequisites

- **Rust** stable toolchain (`rustup`, edition 2021)
- **Node.js** `>= 22.5.0` and **npm** `>= 10`
- **Linux**: `libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev patchelf libxdo-dev libssl-dev pkg-config`
- **Windows**: Microsoft Edge WebView2 Runtime (preinstalled on Windows 10/11) and MSVC C++ Build Tools

### Common Workflow

```bash
git clone https://github.com/Aswany-dev/CyberForge.git
cd CyberForge
npm ci
npm run version:check
npm run typecheck
npm run test:web
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
npm run build:web
```

## Where to Contribute

| Area | Location |
| --- | --- |
| Simulated commands (`nmap`, `curl`, POSIX, `msfconsole`, etc.) | `crates/cyberforge-core/src/commands/` |
| Virtual cyber ranges, hosts, vulnerabilities, hashes | `crates/cyberforge-core/data/*.json` & `src/network.rs` |
| Academy curriculum, lessons, quizzes & tool guides | `crates/cyberforge-core/data/curriculum.json` & `kali_tools.json` |
| Cyber missions & objective evaluators | `crates/cyberforge-core/data/missions.json` & `src/missions.rs` |
| SOC detection rules & telemetry pipeline | `crates/cyberforge-core/src/events.rs` |
| Digital Forensics (DFIR) cases & Chain of Custody | `crates/cyberforge-core/data/forensic_cases.json` & `src/forensics.rs` |
| SQLite persistence & desktop path handling | `crates/cyberforge-storage/src/` |
| Tauri 2 native desktop shell & IPC commands | `src-tauri/src/` |
| React 19 UI components, views & offline styles | `apps/web/src/` |

## Pull Request Checklist

1. Create a focused feature branch off `main`.
2. Add unit/integration tests for any new Rust or frontend behavior.
3. Run all verification commands above and confirm they pass with zero warnings.
4. Keep version references synchronized via `npm run version:check`.
5. Update documentation (`README.md`, `docs/`, `CHANGELOG.md`) when changing user-facing behavior.
