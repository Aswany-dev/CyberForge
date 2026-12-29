# Security & Isolation Boundary

CyberForge is an educational cybersecurity simulator engineered with strict, layered isolation guarantees. Moving the backend core and desktop shell to **Rust + Tauri 2** strengthens these boundaries by eliminating Node.js/Express attack surface and enforcing zero-I/O guarantees inside `cyberforge-core`.

## Enforced Prohibitions

CyberForge **never**:
- Scans real IP addresses or external networks
- Connects to real banking infrastructure or external websites during labs
- Collects real passwords or personal information
- Executes host OS shell commands (`std::process::Command`, `exec`, `spawn`)
- Reads or writes arbitrary host files from simulated commands
- Ships malware, stealth persistence, or real exploit payloads

## Layered Enforcement

1. **Zero-I/O Pure Rust Core (`crates/cyberforge-core`)**
   - Uses only pure in-memory crates (`serde`, `serde_json`, `regex`, `chrono`, `sha2`, `sha1`, `md-5`, `hex`, `thiserror`) — no `tokio`, `reqwest`, or `rusqlite`.
   - Statically audited on every CI run by `crates/cyberforge-core/tests/isolation.rs`, which fails if any source file contains `std::process`, `Command::new`, `std::net`, `TcpStream`, `UdpSocket`, `std::fs`, `OpenOptions`, `tokio::`, `reqwest`, or `unsafe {`.
   - Includes a runtime host-filesystem probe test verifying that simulated `touch`, `echo >`, and `rm` against `/tmp/...` never touch the real OS.

2. **Runtime `[ISOLATION GUARD]`**
   - `is_simulated_target()` allows only synthetic `.sim` domains and designated offline virtual ranges (`10.42.0.*`, `10.88.0.*`, `10.55.0.*`, `192.168.100.*`, `127.0.0.*`, `localhost`).
   - All network, assessment, web, and `msfconsole` commands reject external addresses with an educational refusal banner.

3. **Hardened Tauri 2 Desktop Shell (`src-tauri`)**
   - Zero loopback HTTP server is needed in desktop mode — frontend communicates over typed in-process Tauri 2 `invoke()` commands.
   - Least-privilege capability ACL (`src-tauri/capabilities/default.json`) grants only window fullscreen and event permissions — **zero** shell, filesystem, or HTTP plugins are installed or permitted.
   - Strict Content Security Policy: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`.
   - `is_allowed_navigation_url()` restricts navigation strictly to local Tauri origins (`tauri://localhost`, `http(s)://tauri.localhost`).
   - Single-instance lock prevents concurrent database writers.

4. **Safe Browser Rendering & Bundled Offline Assets**
   - Simulated XSS payloads in VulnShop never execute raw HTML (`dangerouslySetInnerHTML` is unused); CyberForge renders a safe sandbox warning card instead.
   - All fonts (`Inter`, `Space Grotesk`, `JetBrains Mono`, `Fira Code`, `IBM Plex Mono`) are bundled locally via `@fontsource/*` with zero external CDN requests.

5. **Loopback Companion Server (`crates/cyberforge-server`)**
   - Used only for browser preview and automated media capture; binds strictly to `127.0.0.1` (never `0.0.0.0`) with `nosniff`, `DENY`, and `no-referrer` response headers.

6. **Deterministic Cryptography & Synthetic Data**
   - SHA-256, SHA-1, and MD5 digests are computed using audited RustCrypto crates (`sha2`, `sha1`, `md-5`).
   - All accounts, balances, merchants, and credentials are synthetic training fixtures.
