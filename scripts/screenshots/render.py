#!/usr/bin/env python3
"""Render a parsed cell grid to a PNG that looks like a terminal screenshot."""
import os

from PIL import Image, ImageDraw, ImageFont

# Crisp HiDPI cell geometry with a clean base-colored outer margin.
CW, CH = 18, 32
PAD_X, PAD_Y = 24, 20

# Primary terminal font: Iosevka Nerd Font Mono (covers nearly every icon the
# TUI uses). Search order: explicit env override, per-user install, system install.
_FONT_DIRS = [
    os.environ.get("TEMPER_SHOT_FONT_DIR", ""),
    os.path.expanduser("~/.local/share/fonts/Iosevka"),
    "/usr/share/fonts/truetype/iosevka",
    "/usr/local/share/fonts/iosevka",
]
PRIMARY = None
for _d in _FONT_DIRS:
    if _d and os.path.exists(os.path.join(_d, "IosevkaNerdFontMono-Regular.ttf")):
        PRIMARY = (os.path.join(_d, "IosevkaNerdFontMono-Regular.ttf"),
                   os.path.join(_d, "IosevkaNerdFontMono-Bold.ttf"))
        break
if PRIMARY is None:
    raise SystemExit("IosevkaNerdFontMono-Regular.ttf not found - set TEMPER_SHOT_FONT_DIR")

# Fallback fonts for the few glyphs the primary font lacks (e.g. '✎').
_FALLBACK_CANDIDATES = [
    "/usr/share/fonts/gdouros-symbola/Symbola.ttf",
    "/usr/share/fonts/truetype/symbola/Symbola.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
]
FALLBACKS = [p for p in _FALLBACK_CANDIDATES if os.path.exists(p)]

# box drawing geometry: arms (left, right, up, down). Strokes are 2px wide,
# centered in the cell, so every frame, table divider and tree connector stays
# pixel-aligned at any cell size.
ARMS = {
    "─": (1, 1, 0, 0), "│": (0, 0, 1, 1),
    "┌": (0, 1, 0, 1), "┐": (1, 0, 0, 1), "└": (0, 1, 1, 0), "┘": (1, 0, 1, 0),
    "├": (0, 1, 1, 1), "┤": (1, 0, 1, 1), "┬": (1, 1, 0, 1), "┴": (1, 1, 1, 0),
    "┼": (1, 1, 1, 1),
}

H_MID = (CH - 2) // 2
V_MID = (CW - 2) // 2
BAR_W = max(3, CW // 4)
TRACK_W = max(2, CW // 8)


def pick_size(regular, target_w=CW, max_h=CH):
    best = 10
    for size in range(10, CH + 4):
        f = ImageFont.truetype(regular, size)
        adv = f.getlength("M")
        asc, desc = f.getmetrics()
        if adv <= target_w and asc + desc <= max_h + 2:
            best = size
    return best


class Renderer:
    def __init__(self, size=None):
        self.size = size or pick_size(PRIMARY[0])
        self.font = ImageFont.truetype(PRIMARY[0], self.size)
        self.bold = ImageFont.truetype(PRIMARY[1], self.size)
        self.fallbacks = [ImageFont.truetype(p, self.size) for p in FALLBACKS]
        asc, desc = self.font.getmetrics()
        self.ascent, self.descent = asc, desc
        block = asc + desc
        self.top = max(0, (CH - block) // 2)
        self.baseline = self.top + asc
        self._notdef = self._render(self.font, "\U0010FFFF")
        self._notdef_bold = self._render(self.bold, "\U0010FFFF")
        self._fallback_notdef = [self._render(f, "\U0010FFFF") for f in self.fallbacks]
        self._cache = {}

    @staticmethod
    def _render(font, ch):
        img = Image.new("L", (CW, CH), 0)
        ImageDraw.Draw(img).text((0, 0), ch, font=font, fill=255)
        return img.tobytes()

    def _provider(self, ch, bold=False):
        """Return the font that actually has a glyph for `ch`, or None."""
        key = ("provider", ch, bold)
        if key in self._cache:
            return self._cache[key]
        primary = self.bold if bold else self.font
        notdef = self._notdef_bold if bold else self._notdef
        chosen = None
        if self._render(primary, ch) != notdef:
            chosen = primary
        else:
            for f, fallback_notdef in zip(self.fallbacks, self._fallback_notdef):
                if self._render(f, ch) != fallback_notdef:
                    chosen = f
                    break
        self._cache[key] = chosen
        return chosen

    def font_for(self, ch, bold=False):
        key = ("font", ch, bold)
        if key in self._cache:
            return self._cache[key]
        chosen = self._provider(ch, bold)
        if chosen is None:
            chosen = self.bold if bold else self.font
        self._cache[key] = chosen
        return chosen

    @staticmethod
    def _draw_arms(d, x, y, ch, fg):
        left, right, up, down = ARMS[ch]
        if left or right:
            if left and right:
                x0, x1 = x, x + CW - 1
            elif right:
                x0, x1 = x + V_MID, x + CW - 1
            else:
                x0, x1 = x, x + V_MID + 1
            d.rectangle([x0, y + H_MID, x1, y + H_MID + 1], fill=fg)
        if up or down:
            if up and down:
                y0, y1 = y, y + CH - 1
            elif down:
                y0, y1 = y + H_MID, y + CH - 1
            else:
                y0, y1 = y, y + H_MID + 1
            d.rectangle([x + V_MID, y0, x + V_MID + 1, y1], fill=fg)

    @staticmethod
    def _draw_user(d, x, y, width, fg):
        """Clean monochrome bust silhouette for `👤` when no font has it."""
        cx = x + width / 2
        head_r = min(CH * 0.16, width * 0.16)
        head_cy = y + CH * 0.30
        d.ellipse([cx - head_r, head_cy - head_r, cx + head_r, head_cy + head_r], fill=fg)
        body_rx = width * 0.31
        body_top = y + CH * 0.52
        body_bottom = y + CH - 4
        d.ellipse([cx - body_rx, body_top, cx + body_rx, body_bottom], fill=fg)

    def _draw_glyph(self, d, x, y, ch, fg, bold, cells_span):
        font = self._provider(ch, bold)
        if font is None:
            if ch == "👤":
                self._draw_user(d, x, y, cells_span * CW, fg)
                return
            font = self.bold if bold else self.font
        adv = font.getlength(ch)
        gx = x + (cells_span * CW - adv) / 2
        d.text((gx, y + self.baseline), ch, font=font, fill=fg, anchor="ls")

    def draw(self, rows, base_bg, cols=125):
        width = cols * CW + 2 * PAD_X
        height = len(rows) * CH + 2 * PAD_Y
        img = Image.new("RGB", (width, height), base_bg)
        d = ImageDraw.Draw(img)
        for r, row in enumerate(rows):
            y = PAD_Y + r * CH
            for c, (ch, fg, bg, bold) in enumerate(row):
                x = PAD_X + c * CW
                if bg != base_bg:
                    d.rectangle([x, y, x + CW - 1, y + CH - 1], fill=bg)
                if not ch.strip():
                    continue
                if ch in ARMS:
                    self._draw_arms(d, x, y, ch, fg)
                    continue
                if ch == "█":
                    d.rectangle([x, y, x + CW - 1, y + CH - 1], fill=fg)
                    continue
                if ch == "▎":
                    d.rectangle([x, y, x + BAR_W - 1, y + CH - 1], fill=fg)
                    continue
                if ch == "░":
                    tx0 = x + (CW - TRACK_W) // 2
                    d.rectangle([tx0, y, tx0 + TRACK_W - 1, y + CH - 1], fill=fg)
                    continue
                if ch == "·":
                    radius = max(1, min(CW, CH) // 12)
                    cx = x + CW // 2
                    cy = y + CH // 2
                    d.ellipse([cx - radius, cy - radius, cx + radius, cy + radius], fill=fg)
                    continue
                span = 2 if c + 1 < len(row) and row[c + 1][0] == "" else 1
                self._draw_glyph(d, x, y, ch, fg, bold, span)
        return img
