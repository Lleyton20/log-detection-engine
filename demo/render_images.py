#!/usr/bin/env python3
"""Render the README images from the real project output.

Generates:
    images/demo-output.png   - terminal-style rendering of the actual
                               output of demo/run_demo.py
    images/architecture.png  - data-flow diagram of the engine

Run after the demo works:

    python demo/render_images.py
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = Path(__file__).resolve().parent.parent
IMAGES_DIR = REPO_ROOT / "images"

FONT_DIR = Path("/usr/share/fonts/truetype/dejavu")
MONO = FONT_DIR / "DejaVuSansMono.ttf"
MONO_BOLD = FONT_DIR / "DejaVuSansMono-Bold.ttf"
SANS = FONT_DIR / "DejaVuSans.ttf"
SANS_BOLD = FONT_DIR / "DejaVuSans-Bold.ttf"


def _font(path: Path, size: int) -> ImageFont.FreeTypeFont:
    if path.exists():
        return ImageFont.truetype(str(path), size)
    return ImageFont.load_default()


def capture_demo_output() -> str:
    """Run demo/run_demo.py in-process and capture everything it prints."""
    spec = importlib.util.spec_from_file_location(
        "run_demo", REPO_ROOT / "demo" / "run_demo.py"
    )
    module = importlib.util.module_from_spec(spec)
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        spec.loader.exec_module(module)
        module.main()
    return buffer.getvalue()


# --- Terminal screenshot -----------------------------------------------------

BG = (13, 17, 23)
TITLE_BAR = (33, 38, 45)
TEXT = (214, 222, 235)
DIM = (139, 148, 158)
CYAN = (126, 224, 255)
RED = (255, 107, 107)
ORANGE = (255, 169, 77)
YELLOW = (255, 212, 59)
GREEN = (105, 219, 124)


def _line_color(line: str) -> tuple:
    if "CRITICAL" in line:
        return RED
    if " HIGH " in line or line.rstrip().endswith("HIGH"):
        return ORANGE
    if "MEDIUM" in line:
        return YELLOW
    if line.startswith("=") or line.startswith("STEP") or line.startswith("-"):
        return CYAN
    if line.startswith("Detection Summary") or line.startswith("LOG DETECTION"):
        return CYAN
    if "alerts fired" in line or "Alerts generated" in line:
        return GREEN
    return TEXT


def render_terminal(text: str, out_path: Path) -> None:
    font = _font(MONO, 15)
    font_bold = _font(MONO_BOLD, 15)
    title_font = _font(MONO, 14)

    lines = text.rstrip("\n").split("\n")
    line_height = 21
    pad_x, pad_top, pad_bottom = 26, 58, 24
    probe = ImageDraw.Draw(Image.new("RGB", (10, 10)))
    text_width = max(probe.textlength(line, font=font) for line in lines)
    width = int(text_width) + pad_x * 2
    height = pad_top + line_height * len(lines) + pad_bottom

    image = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(image)
    draw.rectangle([0, 0, width, 40], fill=TITLE_BAR)
    for i, color in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        cx = 22 + i * 22
        draw.ellipse([cx - 6, 14, cx + 6, 26], fill=color)
    draw.text((100, 13), "python demo/run_demo.py", font=title_font, fill=DIM)

    y = pad_top
    for line in lines:
        color = _line_color(line)
        use_font = font_bold if color in (CYAN, GREEN) else font
        draw.text((pad_x, y), line, font=use_font, fill=color)
        y += line_height

    image.save(out_path)
    print(f"Wrote {out_path} ({width}x{height})")


# --- Architecture diagram ------------------------------------------------------

ARCH_BG = (247, 249, 252)
BOX_FILL = (255, 255, 255)
BOX_BORDER = (51, 102, 178)
BOX_TITLE = (27, 43, 66)
BOX_SUB = (90, 104, 122)
ARROW = (51, 102, 178)
ACCENT_FILL = (232, 240, 251)
OUTPUT_FILL = (234, 248, 238)
OUTPUT_BORDER = (46, 139, 87)


def _box(draw, xy, title, subtitle, fill=BOX_FILL, border=BOX_BORDER):
    draw.rounded_rectangle(xy, radius=12, fill=fill, outline=border, width=2)
    x0, y0, x1, y1 = xy
    title_font = _font(SANS_BOLD, 19)
    sub_font = _font(SANS, 14)
    tw = draw.textlength(title, font=title_font)
    draw.text(((x0 + x1 - tw) / 2, y0 + 14), title, font=title_font, fill=BOX_TITLE)
    sw = draw.textlength(subtitle, font=sub_font)
    draw.text(((x0 + x1 - sw) / 2, y0 + 42), subtitle, font=sub_font, fill=BOX_SUB)


def _arrow(draw, start, end, color=ARROW):
    draw.line([start, end], fill=color, width=3)
    ex, ey = end
    sx, _ = start
    direction = 1 if ex >= sx else -1
    draw.polygon(
        [(ex, ey), (ex - 10 * direction, ey - 6), (ex - 10 * direction, ey + 6)],
        fill=color,
    )


def _arrow_up(draw, x, y_bottom, y_top, color=ARROW):
    draw.line([(x, y_bottom), (x, y_top)], fill=color, width=3)
    draw.polygon([(x, y_top), (x - 6, y_top + 10), (x + 6, y_top + 10)], fill=color)


def render_architecture(out_path: Path) -> None:
    width, height = 1560, 640
    image = Image.new("RGB", (width, height), ARCH_BG)
    draw = ImageDraw.Draw(image)

    title_font = _font(SANS_BOLD, 30)
    title = "Log Detection Engine - Architecture"
    tw = draw.textlength(title, font=title_font)
    draw.text(((width - tw) / 2, 26), title, font=title_font, fill=BOX_TITLE)

    mid_y0, mid_y1 = 150, 240
    _box(draw, (40, mid_y0, 300, mid_y1), "auth.log", "syslog SSH / sudo events")
    _box(draw, (390, mid_y0, 650, mid_y1), "Parser", "parser.py - regex extraction")
    _box(draw, (740, mid_y0, 1060, mid_y1), "Detection Engine",
         "detectors.py - stateful streaming rules")
    _arrow(draw, (300, 195), (390, 195))
    _arrow(draw, (650, 195), (740, 195))
    _arrow(draw, (1060, 175), (1150, 175))
    _arrow(draw, (1060, 215), (1150, 275))

    _box(draw, (1150, 130, 1520, 220), "alerts.jsonl",
         "one JSON object per alert", fill=OUTPUT_FILL, border=OUTPUT_BORDER)
    _box(draw, (1150, 250, 1520, 340), "Summary report",
         "counts by severity / technique / rule",
         fill=OUTPUT_FILL, border=OUTPUT_BORDER)

    _box(draw, (740, 400, 1060, 490), "rules/*.yaml",
         "6 rules - thresholds, windows, severity",
         fill=ACCENT_FILL)
    _arrow_up(draw, 900, 400, 240)
    label_font = _font(SANS, 14)
    label = "parameters + MITRE ATT&CK mapping"
    lw = draw.textlength(label, font=label_font)
    draw.text((900 - lw / 2, 310), label, font=label_font, fill=BOX_SUB)

    _box(draw, (40, 400, 300, 490), "Log generator",
         "generator.py - synthetic demo log", fill=ACCENT_FILL)
    gen_label = "demo data (benign + attacks)"
    glw = draw.textlength(gen_label, font=label_font)
    draw.text((170 - glw / 2, 310), gen_label, font=label_font, fill=BOX_SUB)
    _arrow_up(draw, 170, 400, 240)

    image.save(out_path)
    print(f"Wrote {out_path} ({width}x{height})")


def main() -> int:
    IMAGES_DIR.mkdir(parents=True, exist_ok=True)
    text = capture_demo_output()
    render_terminal(text, IMAGES_DIR / "demo-output.png")
    render_architecture(IMAGES_DIR / "architecture.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
