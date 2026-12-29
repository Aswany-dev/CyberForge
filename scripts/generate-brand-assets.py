#!/usr/bin/env python3
"""Render CyberForge brand icon PNGs, multi-res ICO, Tauri 2 icons, and NSIS installer BMPs from assets/icon.svg."""

from pathlib import Path
import shutil
from PIL import Image, ImageDraw, ImageFont
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
SVG_PATH = ROOT / "assets" / "icon.svg"
ICON_PNG = ROOT / "assets" / "icon.png"
ICON_ICO = ROOT / "assets" / "icon.ico"
ICONS_DIR = ROOT / "assets" / "icons"
TAURI_ICONS = ROOT / "src-tauri" / "icons"
TAURI_NSIS = ROOT / "src-tauri" / "nsis"
WEB_PUBLIC = ROOT / "apps" / "web" / "public"
DOCS_ASSETS = ROOT / "docs" / "assets"

PNG_SIZES = [16, 24, 32, 48, 64, 128, 256, 512]
ICO_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
SQUARE_SIZES = [30, 44, 71, 89, 107, 142, 150, 284, 310]


def render_svg_to_png(svg_content: str, size: int, out_path: Path) -> None:
    html = f"""<!doctype html>
<html>
<head>
<meta charset="utf-8" />
<style>
  html, body {{
    margin: 0;
    padding: 0;
    width: {size}px;
    height: {size}px;
    background: transparent;
    overflow: hidden;
  }}
  svg {{
    width: {size}px;
    height: {size}px;
    display: block;
  }}
</style>
</head>
<body>{svg_content}</body>
</html>"""
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": size, "height": size}, device_scale_factor=1)
        page.set_content(html, wait_until="load")
        page.screenshot(path=str(out_path), omit_background=True)
        browser.close()


def make_installer_sidebar(icon_img: Image.Image, out_path: Path) -> None:
    """Create 164x314 24-bit uncompressed RGB BMP for Windows NSIS wizard sidebar."""
    w, h = 164, 314
    img = Image.new("RGB", (w, h), (9, 13, 20))
    draw = ImageDraw.Draw(img)

    for y in range(h):
        t = y / (h - 1)
        r = int(9 + (16 - 9) * (1 - abs(t - 0.35)))
        g = int(13 + (30 - 13) * (1 - abs(t - 0.35)))
        b = int(20 + (46 - 20) * (1 - abs(t - 0.35)))
        draw.line([(0, y), (w, y)], fill=(r, g, b))

    grid_color = (16, 30, 44)
    for x in range(20, w, 28):
        draw.line([(x, 0), (x, h)], fill=grid_color, width=1)
    for y in range(22, h, 28):
        draw.line([(0, y), (w, y)], fill=grid_color, width=1)

    for y in range(h):
        t = y / (h - 1)
        r = int(0 + 34 * t)
        g = int(214 + (184 - 214) * t)
        b = int(163 + (255 - 163) * t)
        draw.point((w - 1, y), fill=(r, g, b))
        draw.point((w - 2, y), fill=(r // 2, g // 2, b // 2))

    logo = icon_img.resize((96, 96), Image.Resampling.LANCZOS)
    img.paste(logo, ((w - 96) // 2, 46), logo)

    nodes = [(26, 250), (66, 282), (104, 246), (138, 276), (84, 298)]
    edges = [(0, 1), (1, 2), (2, 3), (1, 4), (4, 3)]
    for a, b in edges:
        draw.line([nodes[a], nodes[b]], fill=(28, 72, 98), width=1)
    for nx, ny in nodes:
        draw.ellipse([nx - 3, ny - 3, nx + 3, ny + 3], fill=(0, 214, 163))

    draw.rectangle([28, 212, 136, 214], fill=(0, 214, 163))
    draw.rectangle([28, 212, 74, 214], fill=(34, 184, 255))

    try:
        font_title = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 16)
        font_sub = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 8)
    except OSError:
        font_title = ImageFont.load_default()
        font_sub = ImageFont.load_default()

    draw.text((w // 2, 166), "CyberForge", fill=(234, 240, 248), font=font_title, anchor="mm")
    draw.text((w // 2, 190), "RUST-POWERED CYBER RANGE", fill=(137, 150, 168), font=font_sub, anchor="mm")

    img.convert("RGB").save(out_path, format="BMP")


def make_installer_header(icon_img: Image.Image, out_path: Path) -> None:
    """Create 150x57 24-bit uncompressed RGB BMP for Windows NSIS wizard header."""
    w, h = 150, 57
    img = Image.new("RGB", (w, h), (9, 13, 20))
    draw = ImageDraw.Draw(img)

    for x in range(w):
        t = x / (w - 1)
        r = int(9 + 10 * t)
        g = int(13 + 18 * t)
        b = int(20 + 28 * t)
        draw.line([(x, 0), (x, h)], fill=(r, g, b))

    for x in range(w):
        t = x / (w - 1)
        r = int(0 + 34 * t)
        g = int(214 + (184 - 214) * t)
        b = int(163 + (255 - 163) * t)
        draw.point((x, h - 1), fill=(r, g, b))
        draw.point((x, h - 2), fill=(r // 2, g // 2, b // 2))

    logo = icon_img.resize((42, 42), Image.Resampling.LANCZOS)
    img.paste(logo, (w - 50, (h - 42) // 2), logo)

    try:
        font_title = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 12)
        font_sub = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 8)
    except OSError:
        font_title = ImageFont.load_default()
        font_sub = ImageFont.load_default()

    draw.text((12, 22), "CyberForge", fill=(234, 240, 248), font=font_title, anchor="lm")
    draw.text((12, 38), "Tauri 2 Setup", fill=(0, 214, 163), font=font_sub, anchor="lm")

    img.convert("RGB").save(out_path, format="BMP")


def main() -> None:
    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    TAURI_ICONS.mkdir(parents=True, exist_ok=True)
    TAURI_NSIS.mkdir(parents=True, exist_ok=True)
    WEB_PUBLIC.mkdir(parents=True, exist_ok=True)
    DOCS_ASSETS.mkdir(parents=True, exist_ok=True)

    svg_content = SVG_PATH.read_text(encoding="utf-8")
    render_svg_to_png(svg_content, 1024, ICON_PNG)
    master = Image.open(ICON_PNG).convert("RGBA")

    for s in PNG_SIZES:
        master.resize((s, s), Image.Resampling.LANCZOS).save(ICONS_DIR / f"{s}x{s}.png", format="PNG")

    master.save(ICON_ICO, format="ICO", sizes=ICO_SIZES)

    # Tauri 2 required icon bundle
    master.resize((32, 32), Image.Resampling.LANCZOS).save(TAURI_ICONS / "32x32.png", format="PNG")
    master.resize((128, 128), Image.Resampling.LANCZOS).save(TAURI_ICONS / "128x128.png", format="PNG")
    master.resize((256, 256), Image.Resampling.LANCZOS).save(TAURI_ICONS / "128x128@2x.png", format="PNG")
    master.save(TAURI_ICONS / "icon.png", format="PNG")
    shutil.copy2(ICON_ICO, TAURI_ICONS / "icon.ico")
    master.resize((50, 50), Image.Resampling.LANCZOS).save(TAURI_ICONS / "StoreLogo.png", format="PNG")
    for s in SQUARE_SIZES:
        master.resize((s, s), Image.Resampling.LANCZOS).save(TAURI_ICONS / f"Square{s}x{s}Logo.png", format="PNG")

    # Web favicons & docs logo
    shutil.copy2(SVG_PATH, WEB_PUBLIC / "favicon.svg")
    shutil.copy2(ICON_ICO, WEB_PUBLIC / "favicon.ico")
    shutil.copy2(SVG_PATH, DOCS_ASSETS / "logo.svg")
    master.resize((256, 256), Image.Resampling.LANCZOS).save(DOCS_ASSETS / "logo.png", format="PNG")

    # NSIS installer branding bitmaps
    make_installer_sidebar(master, TAURI_NSIS / "installerSidebar.bmp")
    make_installer_header(master, TAURI_NSIS / "installerHeader.bmp")

    print("Generated CyberForge v2.0.0 brand and Tauri 2 assets:")
    for p in [
        ICON_PNG,
        ICON_ICO,
        TAURI_ICONS / "icon.ico",
        TAURI_ICONS / "icon.png",
        TAURI_ICONS / "128x128@2x.png",
        TAURI_NSIS / "installerSidebar.bmp",
        TAURI_NSIS / "installerHeader.bmp",
        WEB_PUBLIC / "favicon.svg",
        WEB_PUBLIC / "favicon.ico",
        DOCS_ASSETS / "logo.svg",
        DOCS_ASSETS / "logo.png",
    ]:
        print(f"  - {p.relative_to(ROOT)} ({p.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
