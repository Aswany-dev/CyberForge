#!/usr/bin/env python3
"""Capture real CyberForge screenshots, animated demo GIF, README banner, and GitHub social preview."""

import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from PIL import Image
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
SCREENSHOTS_DIR = ROOT / "docs" / "screenshots"
ASSETS_DIR = ROOT / "docs" / "assets"
ICON_SVG = (ROOT / "assets" / "icon.svg").read_text(encoding="utf-8")


def api_post(base_url: str, path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_for_server(base_url: str, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{base_url}/api/health", timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception as e:
            last_err = e
            time.sleep(0.25)
    raise RuntimeError(f"Server did not become healthy at {base_url}: {last_err}")


def seed_realistic_demo_data(base_url: str) -> None:
    """Seed fictional, realistic learning progress via real CyberForge REST APIs."""
    # Personalize learner profile
    api_post(base_url, "/api/settings", {"learnerName": "Jordan Vance", "theme": "dark"})

    # Complete initial academy lessons for realistic progression
    for lesson_id in ["l1-1", "l1-2", "l2-1"]:
        try:
            api_post(base_url, f"/api/academy/lesson/{lesson_id}/complete")
        except Exception:
            pass

    # Start mission 1 and run realistic simulated recon commands
    api_post(base_url, "/api/missions/m1-network-assessment/start")
    for cmd in [
        "whoami",
        "ip addr",
        "nmap -sn 10.42.0.0/24",
        "nmap -sV 10.42.0.10",
        "dig intranet.meridian.sim",
    ]:
        api_post(base_url, "/api/terminal/exec", {"command": cmd})

    # Switch to NexBank, run simulated recon and trigger realistic SOC alerts
    api_post(base_url, "/api/environments/switch", {"envId": "nexbank"})
    for cmd in [
        "nmap -sn 10.88.0.0/24",
        "nmap -sV 10.88.0.10",
        "curl http://web.nexbank.sim/api/status",
    ]:
        api_post(base_url, "/api/terminal/exec", {"command": cmd})

    # Trigger NexBank simulated SQLi event so NexBank and SOC both show rich realistic state
    api_post(
        base_url,
        "/api/webapp/nexbank/action",
        {"action": "search_transactions", "payload": {"query": "' OR '1'='1"}},
    )

    # Trigger corporate lab back as default for rich Overview/Network Explorer
    api_post(base_url, "/api/environments/switch", {"envId": "corporate"})

    # Save a workspace preset
    api_post(
        base_url,
        "/api/workspaces/save",
        {
            "name": "NexBank Red + Blue",
            "preset": "kali-nexbank",
            "envId": "nexbank",
            "splitRatio": 50,
            "showAttackChain": True,
        },
    )

    # Collect & hash forensic evidence in case-ws-alice
    for ev_id in ["ev-auth", "ev-cron"]:
        try:
            api_post(base_url, "/api/forensics/case-ws-alice/collect", {"evidenceId": ev_id, "note": "Preserved via read-only forensic image"})
            api_post(base_url, "/api/forensics/case-ws-alice/hash", {"evidenceId": ev_id})
        except Exception:
            pass
    try:
        api_post(
            base_url,
            "/api/forensics/case-ws-alice/notes",
            {"notes": "Identified suspicious /tmp/.sync_agent cron entry referencing 10.42.0.20 staging drop after SSH brute-force sequence."},
        )
    except Exception:
        pass


def wait_ui_ready(page) -> None:
    page.wait_for_selector("#nav-overview", timeout=20000)
    page.evaluate("() => document.fonts.ready")
    page.wait_for_timeout(450)


def capture_screenshots_and_gif(base_url: str) -> None:
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    gif_frames: list[Image.Image] = []

    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
        page = context.new_page()
        page.goto(base_url, wait_until="networkidle")
        wait_ui_ready(page)

        def snap_gif() -> None:
            tmp_buf = Path(tempfile.gettempdir()) / "cf_gif_frame.png"
            page.screenshot(path=str(tmp_buf))
            im = Image.open(tmp_buf).convert("RGB").resize((960, 600), Image.Resampling.LANCZOS)
            gif_frames.append(im)

        # 1. Main Dashboard
        page.screenshot(path=str(SCREENSHOTS_DIR / "01-dashboard.png"))
        snap_gif()

        # 2. Learning Academy (scroll lesson pane to top for crisp title + diagram)
        page.click("#nav-academy")
        page.wait_for_timeout(450)
        page.evaluate("""() => {
          document.querySelectorAll('.page-scroll, .card').forEach(el => { el.scrollTop = 0; });
        }""")
        page.wait_for_timeout(250)
        page.screenshot(path=str(SCREENSHOTS_DIR / "02-learning-academy.png"))

        # 3. Kali Linux Terminal (switch to NexBank, wait for toast to clear)
        page.click("#nav-workspace")
        page.wait_for_timeout(350)
        page.select_option("#range-selector", "nexbank")
        page.click("#layout-multi-terminal")
        # Wait for toast banner to fade out cleanly
        page.wait_for_timeout(3900)
        # Click new tab '+' button inside right terminal pane if available so sessions are distinct
        term_inputs = page.locator("input[placeholder*='command'], input.terminal-input, .kali-terminal input")
        if term_inputs.count() >= 1:
            term_inputs.first.fill("ufw status")
            term_inputs.first.press("Enter")
            page.wait_for_timeout(350)
        page.screenshot(path=str(SCREENSHOTS_DIR / "03-kali-terminal.png"))

        # 4. Interactive Split-Screen Workspace (Kali + NexBank + Attack Chain)
        page.click("#layout-kali-nexbank")
        page.wait_for_timeout(450)
        nb_search = page.locator("input[placeholder*='merchant'], input[placeholder*='SQL']").first
        if nb_search.count() > 0:
            nb_search.fill("' OR '1'='1")
            search_btn = page.locator("button:has-text('Search')").first
            if search_btn.count() > 0:
                search_btn.click()
                page.wait_for_timeout(450)
        snap_gif()
        term_input = page.locator("input[placeholder*='command'], input.terminal-input, .kali-terminal input").first
        if term_input.count() > 0:
            term_input.fill("nmap -sV 10.88.0.10")
            term_input.press("Enter")
            page.wait_for_timeout(550)
        page.screenshot(path=str(SCREENSHOTS_DIR / "04-split-workspace.png"))
        snap_gif()

        # 5. NexBank Virtual Banking Lab (Virtual Labs page with NexBank selected)
        page.click("#nav-labs")
        page.wait_for_timeout(450)
        nb_btn = page.locator("button:has-text('NexBank')").first
        if nb_btn.count() > 0:
            nb_btn.click()
            page.wait_for_timeout(450)
        page.screenshot(path=str(SCREENSHOTS_DIR / "05-nexbank-lab.png"))

        # 6. Network Explorer (switch back to Corporate & wait for toast to clear)
        page.select_option("#range-selector", "corporate")
        page.click("#nav-network")
        page.wait_for_timeout(4000)
        page.screenshot(path=str(SCREENSHOTS_DIR / "06-network-explorer.png"))
        snap_gif()

        # 7. Security Operations Center (SOC)
        page.click("#nav-soc")
        page.wait_for_timeout(500)
        page.screenshot(path=str(SCREENSHOTS_DIR / "07-soc.png"))
        snap_gif()

        # 8. Digital Forensics (compute hashes & collect real evidence via UI)
        page.click("#nav-forensics")
        page.wait_for_timeout(450)
        compute_btn = page.locator("button:has-text('Compute Hashes')").first
        if compute_btn.count() > 0:
            compute_btn.click()
            page.wait_for_timeout(300)
        collect_btn = page.locator("button:has-text('Collect Evidence')").first
        if collect_btn.count() > 0:
            collect_btn.click()
            page.wait_for_timeout(300)
        page.wait_for_timeout(3800)
        page.screenshot(path=str(SCREENSHOTS_DIR / "08-digital-forensics.png"))

        # 9. Mission Interface
        page.click("#nav-missions")
        page.wait_for_timeout(450)
        page.screenshot(path=str(SCREENSHOTS_DIR / "09-mission-interface.png"))

        # 10. Application Settings
        page.click("#nav-settings")
        page.wait_for_timeout(450)
        page.screenshot(path=str(SCREENSHOTS_DIR / "10-settings.png"))

        # Duplicate final frame gently for pause
        browser.close()

    # Save optimized animated GIF using adaptive 128-color palette
    if gif_frames:
        # Add clean hold durations per frame (ms)
        durations = [1600, 1400, 1800, 1600, 2000]
        while len(durations) < len(gif_frames):
            durations.append(1600)
        palette_frames = [
            f.quantize(colors=128, method=Image.Quantize.MEDIANCUT)
            for f in gif_frames
        ]
        gif_path = ASSETS_DIR / "demo.gif"
        palette_frames[0].save(
            gif_path,
            format="GIF",
            save_all=True,
            append_images=palette_frames[1:],
            duration=durations[: len(palette_frames)],
            loop=0,
            optimize=True,
        )
        print(f"Saved {gif_path.relative_to(ROOT)} ({gif_path.stat().st_size:,} bytes, {len(palette_frames)} frames)")


def render_brand_banners() -> None:
    """Render docs/assets/banner.png (1280x420) and docs/assets/social-preview.png (1280x640)."""
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    def banner_html(width: int, height: int, is_social: bool) -> str:
        logo_size = 152 if not is_social else 192
        title_size = 70 if not is_social else 84
        tag_size = 24 if not is_social else 28
        desc = (
            "Interactive cybersecurity academy, Kali Linux simulator, isolated virtual cyber ranges, SOC lab &amp; digital forensics — standalone for Windows."
        )
        desc_block = f'<p class="desc">{desc}</p>' if is_social else ""
        return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8" />
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: {width}px;
    height: {height}px;
    overflow: hidden;
    background: #070b11;
    color: #eaf0f8;
    font-family: "Inter", "Segoe UI", system-ui, sans-serif;
  }}
  .canvas {{
    position: relative;
    width: 100%;
    height: 100%;
    display: flex;
    align-items: center;
    justify-content: center;
    background:
      radial-gradient(circle at 22% 38%, rgba(0, 214, 163, 0.16), transparent 46%),
      radial-gradient(circle at 82% 72%, rgba(34, 184, 255, 0.14), transparent 44%),
      linear-gradient(135deg, #0a1019 0%, #090d14 55%, #070b11 100%);
    padding: 48px 72px;
  }}
  .grid {{
    position: absolute;
    inset: 0;
    background-image:
      linear-gradient(rgba(34, 184, 255, 0.05) 1px, transparent 1px),
      linear-gradient(90deg, rgba(0, 214, 163, 0.05) 1px, transparent 1px);
    background-size: 48px 48px;
    mask-image: radial-gradient(circle at 50% 50%, black 30%, transparent 92%);
  }}
  .accent-top {{
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 4px;
    background: linear-gradient(90deg, #00d6a3 0%, #22b8ff 55%, #4388ff 100%);
  }}
  .net-svg {{
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    opacity: 0.42;
  }}
  .content {{
    position: relative;
    z-index: 2;
    display: flex;
    align-items: center;
    gap: {44 if not is_social else 52}px;
    max-width: 1080px;
  }}
  .logo-wrap {{
    width: {logo_size}px;
    height: {logo_size}px;
    flex-shrink: 0;
    filter: drop-shadow(0 18px 42px rgba(0, 214, 163, 0.25));
  }}
  .logo-wrap svg {{
    width: 100%;
    height: 100%;
    display: block;
  }}
  .text {{
    display: flex;
    flex-direction: column;
    gap: 12px;
  }}
  .eyebrow {{
    display: inline-flex;
    align-self: flex-start;
    padding: 5px 14px;
    border-radius: 999px;
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #00d6a3;
    background: rgba(0, 214, 163, 0.11);
    border: 1px solid rgba(0, 214, 163, 0.32);
  }}
  h1 {{
    font-size: {title_size}px;
    font-weight: 800;
    line-height: 1.02;
    letter-spacing: -0.03em;
    background: linear-gradient(90deg, #f4f8fd 0%, #dce7f5 65%, #00e8b3 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
  }}
  .tagline {{
    font-size: {tag_size}px;
    font-weight: 500;
    color: #8ea3bd;
    letter-spacing: 0.04em;
  }}
  .tagline span {{
    color: #00d6a3;
    margin: 0 8px;
  }}
  .desc {{
    margin-top: 6px;
    max-width: 660px;
    font-size: 18px;
    line-height: 1.5;
    color: #7e90a8;
  }}
  .pills {{
    display: flex;
    gap: 10px;
    margin-top: 6px;
  }}
  .pill {{
    padding: 5px 12px;
    border-radius: 6px;
    font-size: 13px;
    font-weight: 500;
    color: #c7d4e5;
    background: rgba(23, 33, 48, 0.85);
    border: 1px solid rgba(137, 150, 168, 0.22);
  }}
</style>
</head>
<body>
  <div class="canvas">
    <div class="accent-top"></div>
    <div class="grid"></div>
    <svg class="net-svg" viewBox="0 0 {width} {height}" fill="none">
      <g stroke="#22B8FF" stroke-width="1.2" stroke-opacity="0.35">
        <line x1="70" y1="80" x2="210" y2="140" />
        <line x1="210" y1="140" x2="120" y2="300" />
        <line x1="1060" y1="75" x2="1190" y2="165" />
        <line x1="1190" y1="165" x2="1085" y2="310" />
        <line x1="1085" y1="310" x2="1220" y2="{height - 70}" />
      </g>
      <g fill="#00D6A3">
        <circle cx="70" cy="80" r="4" />
        <circle cx="210" cy="140" r="3.5" fill="#22B8FF" />
        <circle cx="120" cy="300" r="4" />
        <circle cx="1060" cy="75" r="4" fill="#22B8FF" />
        <circle cx="1190" cy="165" r="4.5" />
        <circle cx="1085" cy="310" r="3.5" fill="#22B8FF" />
        <circle cx="1220" cy="{height - 70}" r="4" />
      </g>
    </svg>
    <div class="content">
      <div class="logo-wrap">{ICON_SVG}</div>
      <div class="text">
        <div class="eyebrow">Strict Offline Simulation · Windows Desktop</div>
        <h1>CyberForge</h1>
        <div class="tagline">Learn<span>·</span>Explore<span>·</span>Simulate<span>·</span>Secure</div>
        {desc_block}
        <div class="pills">
          <div class="pill">Kali Simulator</div>
          <div class="pill">4 Cyber Ranges</div>
          <div class="pill">SOC Defense</div>
          <div class="pill">Digital Forensics</div>
        </div>
      </div>
    </div>
  </div>
</body>
</html>"""

    with sync_playwright() as p:
        browser = p.chromium.launch()
        for filename, w, h, is_social in [
            ("banner.png", 1280, 420, False),
            ("social-preview.png", 1280, 640, True),
        ]:
            page = browser.new_page(viewport={"width": w, "height": h}, device_scale_factor=1)
            page.set_content(banner_html(w, h, is_social), wait_until="load")
            out = ASSETS_DIR / filename
            page.screenshot(path=str(out))
            print(f"Saved {out.relative_to(ROOT)} ({out.stat().st_size:,} bytes)")
        browser.close()


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="cf-media-"))
    db_path = tmp_dir / "cyberforge-demo.db"
    port = 18947
    base_url = f"http://127.0.0.1:{port}"
    env = {
        **os.environ,
        "PORT": str(port),
        "CYBERFORGE_DB_PATH": str(db_path),
    }

    print(f"Starting CyberForge server on {base_url} with temp DB {db_path}...")
    proc = subprocess.Popen(
        ["node", "apps/server/dist/index.js"],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_server(base_url, timeout=30.0)
        print("Seeding realistic fictional demo simulation state...")
        seed_realistic_demo_data(base_url)
        print("Capturing 10 real screenshots and demo GIF...")
        capture_screenshots_and_gif(base_url)
        print("Rendering product banner and GitHub social preview...")
        render_brand_banners()
        print("Media capture complete!")
    except Exception:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            print("SERVER STDOUT:", out.decode("utf-8", "replace"))
            print("SERVER STDERR:", err.decode("utf-8", "replace"))
        else:
            print("SERVER STILL RUNNING; poll() is None")
        raise
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
