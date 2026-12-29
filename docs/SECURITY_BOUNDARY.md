# Security & Isolation Boundary

CyberForge is an educational simulator engineered with mandatory isolation guarantees. Packaging CyberForge as a Windows desktop application preserves and reinforces these boundaries.

## Enforced Prohibitions

CyberForge **never**:
- Scans real IP addresses or external networks
- Connects to real banking infrastructure or external websites during labs
- Collects real passwords or personal information
- Executes arbitrary shell commands (`child_process`, `exec`, `spawn`)
- Reads or writes arbitrary host files from the simulation engine
- Implements malware, stealth persistence, or real exploits

## Layered Enforcement

1. **Pure TypeScript Core (`packages/sim-core`)**
   - Configured with `"types": []` in `tsconfig.json` (neither `@types/node` nor `DOM` types are available to `src/`).
   - Verified on every test run by `packages/sim-core/src/__tests__/isolation.test.ts`, which statically forbids imports of `child_process`, `fs`, `net`, `dgram`, `http`, `https`, `dns`, `os`, `tls`, `crypto`, `eval`, `new Function`, and `fetch`.

2. **Runtime `[ISOLATION GUARD]`**
   - `isSimulatedTarget()` allows only synthetic `.sim` domains and designated offline virtual ranges (`10.42.0.*`, `10.88.0.*`, `10.55.0.*`, `192.168.100.*`, `127.0.0.*`, `localhost`).
   - All network and web commands reject external addresses with an educational refusal banner.

3. **Desktop Shell Hardening (`apps/desktop`)**
   - Embedded Express backend binds strictly to `127.0.0.1` on an OS-assigned ephemeral port — never `0.0.0.0`.
   - `contextIsolation: true`, `nodeIntegration: false`, and `sandbox: true` on all renderer windows.
   - Strict Content Security Policy (`default-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'`) with zero external CDN fonts or scripts.
   - Electron session `onBeforeRequest` blocks all outbound non-loopback network requests; `setWindowOpenHandler`, `will-navigate`, and `will-attach-webview` deny external navigation and popups.
   - All browser permission requests (camera, microphone, geolocation, notifications) are denied by default.
   - Minimal preload IPC surface (`cyberforgeDesktop`) exposes only read-only metadata, fullscreen toggle, and startup error retry/quit actions — zero shell execution or filesystem APIs.

4. **Safe Browser Rendering**
   - Simulated XSS payloads in VulnShop never execute via raw HTML injection (`dangerouslySetInnerHTML` is unused); instead, CyberForge displays a safe sandbox warning card explaining the payload.

5. **Safe Cryptography & Synthetic Data**
   - Deterministic SHA-256, SHA-1, and MD5 helpers are implemented in pure TypeScript (`src/utils/hash.ts`).
   - All accounts, balances, merchants, and hashes use clearly labeled synthetic fixtures.
