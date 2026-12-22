"""Brand theme shared by the web UI, the dashboard's print view and the Excel workbook.

Copied from DDF-Scan (ddf_paw/reports/theme.py) so the two apps look like one family. The palette,
type and shapes come from the Mars Petcare brand page (https://www.mars.com/our-brands/petcare):

* colours: the site's ``--ssa-color-palette-*`` custom properties (values below, unchanged);
* type: MarsCentra is a licensed font that cannot be embedded, so every output uses the site's own
  fallback, Arial (the browser, the print view and Excel);
* shapes: white space, Mars Blue headings, 8 px cards and 20 px pill buttons.

Every colour and font is defined here once: templates, the stylesheet (through /api/theme.css) and the
Excel writer read these tokens and nothing else. The logo is the Mars master logo (``brand/mars-logo.svg``);
``MI_REPORT_LOGO`` (or DDF-Scan's ``DDF_REPORT_LOGO``) may name a PNG or JPEG to use instead.
"""

from __future__ import annotations

import io
import os
import re
from functools import lru_cache
from pathlib import Path

from mi_scan import APP_NAME, APP_TAGLINE

BRAND_DIR = Path(__file__).parent / "brand"
LOGO_SVG = BRAND_DIR / "mars-logo.svg"
LOGO_ASPECT = 138 / 40  # width / height of the logo's view box

ORG_NAME = "Mars Petcare"
REPORT_NAME = f"{APP_NAME} · {APP_TAGLINE}"
FILE_PREFIX = "MI-Migration-Scan"

# Brand palette: the --ssa-color-palette-* values from mars.com.
PALETTE = {
    "mars_blue": "#0000A0",
    "mars_green": "#00D7B9",
    "mars_yellow": "#FFDC00",
    "zesty_orange": "#FF8200",
    "spicy_red": "#FF3C14",
    "sky_blue": "#00DCFA",
    "mars_petcare": "#FF1414",
    "mars_edge": "#0099FF",
    "mars_wrigley": "#E6A000",
    "mars_food": "#61A020",
    "fresh_green": "#A6DB00",
    "deep_purple": "#9600FF",
    "electric_pink": "#FF32A0",
    "dark_grey": "#3C3C3C",
    "light_gray": "#A3A3A3",
    "background_gray": "#F4F4F4",
    "white": "#FFFFFF",
}

# Semantic tokens. Greys not in the palette are derived from it (marked "derived") so body text stays readable.
TOKENS = {
    "primary": PALETTE["mars_blue"],          # headings, table headers, top bar
    "accent": PALETTE["mars_petcare"],        # the Petcare segment colour: accent bar, Confidential
    "text": PALETTE["dark_grey"],             # body text
    "text_muted": "#6B6B6B",                  # derived: secondary text (5.3:1 on white)
    "surface": PALETTE["white"],
    "panel": PALETTE["background_gray"],      # cards and KPI tiles
    "rule": "#DBDBDB",                        # the site's divider grey
    "grid": "#E6E6E6",                        # derived: chart gridlines
    "zebra": "#F9F9F9",                       # derived: alternate table rows
    "on_primary": PALETTE["white"],
    "on_primary_muted": "#C9C9EE",            # derived: labels on Mars Blue
    "track": "#E1E1F3",                       # derived: meter track, a light step of Mars Blue
    "input": "#0000FF",                       # derived: blue text marks cells meant to be edited (Excel)
    "input_fill": "#FFF6BF",                  # derived: Mars Yellow tint behind editable cells (Excel)
}

# Status and effort use DDF-Scan's severity scale (red, orange, Mars Yellow, Mars Edge blue). Colour is never
# the only signal: every badge, cell and chart mark also carries its text label, so it reads in greyscale.
STATUS_ORDER = ("Needs change", "Partially migrated", "Migrated")
STATUS_KEYS = {"Needs change": "needs", "Partially migrated": "partial", "Migrated": "migrated"}
STATUS_COLORS = {
    "Needs change": PALETTE["mars_petcare"],
    "Partially migrated": PALETTE["zesty_orange"],
    "Migrated": PALETTE["mars_edge"],
}
EFFORT_ORDER = ("Small", "Medium", "Large")
EFFORT_COLORS = {
    "Large": PALETTE["zesty_orange"],
    "Medium": PALETTE["mars_yellow"],
    "Small": PALETTE["mars_edge"],
}
TINT = 0.25  # share of the colour in a light badge or cell fill; text on it stays dark grey


def tint(color: str, share: float = TINT) -> str:
    """The colour mixed with white: a light fill that keeps dark text readable."""
    r, g, b = (int(color[i:i + 2], 16) for i in (1, 3, 5))
    mix = [round(255 * (1 - share) + c * share) for c in (r, g, b)]
    return "#" + "".join(f"{c:02X}" for c in mix)


def xl(color: str) -> str:
    """A theme colour in openpyxl's ARGB form ("#0000A0" -> "FF0000A0")."""
    return "FF" + color.lstrip("#").upper()


FONTS = {
    "brand": "MarsCentra",                    # what mars.com uses (licensed, not embeddable)
    "excel": "Arial",                         # closest web-safe face
    "web": "Arial, Helvetica, sans-serif",
    "web_brand": '"MarsCentra", Arial, Helvetica, sans-serif',
    "mono": 'Consolas, "Cascadia Mono", "Liberation Mono", monospace',
}
RADIUS = {"card": 8, "pill": 20}  # px, as on mars.com and in DDF-Scan


def css() -> str:
    """The theme as CSS custom properties (served as /api/theme.css, like DDF-Scan's /api/reports/theme.css)."""
    lines = [":root {"]
    for name, value in PALETTE.items():
        lines.append(f"  --mp-{name.replace('_', '-')}: {value};")
    for name, value in TOKENS.items():
        lines.append(f"  --mp-{name.replace('_', '-')}: {value};")
    for label, value in STATUS_COLORS.items():
        key = STATUS_KEYS[label]
        lines.append(f"  --mp-status-{key}: {value};")
        lines.append(f"  --mp-status-{key}-tint: {tint(value)};")
    for label, value in EFFORT_COLORS.items():
        lines.append(f"  --mp-effort-{label.lower()}: {value};")
        lines.append(f"  --mp-effort-{label.lower()}-tint: {tint(value)};")
    lines.append(f"  --mp-font: {FONTS['web']};")
    lines.append(f"  --mp-font-brand: {FONTS['web_brand']};")
    lines.append(f"  --mp-font-mono: {FONTS['mono']};")
    lines.append(f"  --mp-radius-card: {RADIUS['card']}px;")
    lines.append(f"  --mp-radius-pill: {RADIUS['pill']}px;")
    lines.append("}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------------------- logo

def custom_logo() -> Path | None:
    """A PNG or JPEG named by MI_REPORT_LOGO (or DDF_REPORT_LOGO), if set."""
    raw = (os.environ.get("MI_REPORT_LOGO") or os.environ.get("DDF_REPORT_LOGO") or "").strip()
    if not raw:
        return None
    path = Path(raw)
    if path.suffix.lower() not in (".png", ".jpg", ".jpeg") or not path.is_file():
        raise ValueError("MI_REPORT_LOGO must name an existing .png, .jpg or .jpeg file")
    return path


def logo_bytes() -> tuple[bytes, str]:
    """The logo file served to the browser, with its media type."""
    path = custom_logo()
    if path is not None:
        return path.read_bytes(), "image/png" if path.suffix.lower() == ".png" else "image/jpeg"
    return LOGO_SVG.read_bytes(), "image/svg+xml"


def logo_aspect() -> float:
    path = custom_logo()
    if path is None:
        return LOGO_ASPECT
    from PIL import Image

    with Image.open(path) as im:
        return im.width / max(1, im.height)


_TOKEN = re.compile(r"[MmLlHhVvCcSsQqTtZz]|[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?")
_ARGS = {"M": 2, "L": 2, "H": 1, "V": 1, "C": 6, "S": 4, "Q": 4, "T": 2, "Z": 0}


def parse_path(d: str) -> list[list[tuple]]:
    """SVG path data to absolute subpaths of ("M", x, y), ("L", x, y), ("C", x1, y1, x2, y2, x, y).

    Supports every command except arcs; quadratic curves are raised to cubics. (From DDF-Scan.)
    """
    tokens = _TOKEN.findall(d)
    subpaths: list[list[tuple]] = []
    cur: list[tuple] = []
    x = y = sx = sy = 0.0
    last_c2 = last_q = None
    cmd = None
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.isalpha():
            cmd = tok
            i += 1
            if cmd in "Zz":
                if cur:
                    cur.append(("Z",))
                x, y = sx, sy
                last_c2 = last_q = None
                continue
        elif cmd is None:
            raise ValueError("path data must start with a command")
        up = cmd.upper()
        if up == "A" or up not in _ARGS:
            raise ValueError(f"unsupported path command {cmd!r}")
        n = _ARGS[up]
        vals = [float(v) for v in tokens[i:i + n]]
        if len(vals) < n:
            raise ValueError("truncated path data")
        i += n
        rel = cmd.islower()
        ox, oy = (x, y) if rel else (0.0, 0.0)
        if up == "M":
            x, y = vals[0] + ox, vals[1] + oy
            if cur:
                subpaths.append(cur)
            cur = [("M", x, y)]
            sx, sy = x, y
            cmd = "l" if rel else "L"
            last_c2 = last_q = None
        elif up in "LHV":
            if up == "L":
                x, y = vals[0] + ox, vals[1] + oy
            elif up == "H":
                x = vals[0] + (x if rel else 0.0)
            else:
                y = vals[0] + (y if rel else 0.0)
            cur.append(("L", x, y))
            last_c2 = last_q = None
        elif up in "CS":
            if up == "C":
                x1, y1, x2, y2, ex, ey = vals[0] + ox, vals[1] + oy, vals[2] + ox, vals[3] + oy, vals[4] + ox, vals[5] + oy
            else:
                x1, y1 = (2 * x - last_c2[0], 2 * y - last_c2[1]) if last_c2 else (x, y)
                x2, y2, ex, ey = vals[0] + ox, vals[1] + oy, vals[2] + ox, vals[3] + oy
            cur.append(("C", x1, y1, x2, y2, ex, ey))
            last_c2, last_q = (x2, y2), None
            x, y = ex, ey
        else:  # Q / T
            if up == "Q":
                qx, qy, ex, ey = vals[0] + ox, vals[1] + oy, vals[2] + ox, vals[3] + oy
            else:
                qx, qy = (2 * x - last_q[0], 2 * y - last_q[1]) if last_q else (x, y)
                ex, ey = vals[0] + ox, vals[1] + oy
            cur.append(("C", x + 2 / 3 * (qx - x), y + 2 / 3 * (qy - y), ex + 2 / 3 * (qx - ex), ey + 2 / 3 * (qy - ey), ex, ey))
            last_q, last_c2 = (qx, qy), None
            x, y = ex, ey
    if cur:
        subpaths.append(cur)
    return subpaths


@lru_cache(maxsize=1)
def logo_paths() -> tuple[str, list[list[tuple]]]:
    """Fill colour and subpaths of the bundled logo, in its 138 x 40 view box."""
    text = LOGO_SVG.read_text(encoding="utf-8")
    fill = re.search(r'fill="(#[0-9A-Fa-f]{6})"', text)
    d = re.search(r'\sd="([^"]+)"', text)
    if not d:
        raise ValueError("logo SVG has no path")
    return (fill.group(1) if fill else TOKENS["primary"]), parse_path(d.group(1))


def _flatten(sub: list[tuple], scale: float, steps: int = 12) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    x = y = 0.0
    for seg in sub:
        if seg[0] in ("M", "L"):
            x, y = seg[1], seg[2]
            pts.append((x * scale, y * scale))
        elif seg[0] == "C":
            x1, y1, x2, y2, ex, ey = seg[1:]
            for k in range(1, steps + 1):
                t = k / steps
                u = 1 - t
                px = u * u * u * x + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * ex
                py = u * u * u * y + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * ey
                pts.append((px * scale, py * scale))
            x, y = ex, ey
    return pts


def logo_png() -> bytes:
    """The logo as a transparent PNG (Excel cannot take SVG through openpyxl)."""
    path = custom_logo()
    if path is not None:
        from PIL import Image

        with Image.open(path) as im:
            buf = io.BytesIO()
            im.convert("RGBA").save(buf, "PNG")
            return buf.getvalue()
    return _bundled_logo_png()


@lru_cache(maxsize=1)
def _bundled_logo_png() -> bytes:
    from PIL import Image, ImageChops, ImageDraw

    fill, subpaths = logo_paths()
    out_scale, ss = 4, 4  # 552 x 160 px, drawn at 4x and reduced for smooth edges
    scale = out_scale * ss
    size = (round(138 * scale), round(40 * scale))
    mask = Image.new("1", size, 0)
    for sub in subpaths:  # even-odd fill: XOR each closed subpath into the mask
        layer = Image.new("1", size, 0)
        pts = _flatten(sub, scale)
        if len(pts) >= 3:
            ImageDraw.Draw(layer).polygon(pts, fill=1)
        mask = ImageChops.logical_xor(mask, layer)
    alpha = mask.convert("L").resize((size[0] // ss, size[1] // ss), Image.LANCZOS)
    rgb = tuple(int(fill[i:i + 2], 16) for i in (1, 3, 5))
    img = Image.new("RGBA", alpha.size, rgb + (0,))
    img.putalpha(alpha)
    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    return buf.getvalue()
