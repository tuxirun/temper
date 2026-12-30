#!/usr/bin/env python3
"""Render a parsed cell grid to a PNG that looks like a terminal screenshot."""
import os

from PIL import Image, ImageDraw, ImageFont

# Crisp HiDPI cell geometry with a clean base-colored outer margin.
CH = 30
PAD_X, PAD_Y = 20, 16


def _font_dirs(family, user_dir):
    return [
        os.environ.get("TEMPER_SHOT_FONT_DIR", ""),
        os.path.expanduser(f"~/.local/share/fonts/{user_dir}"),
        f"/usr/share/fonts/truetype/{family}",
        f"/usr/local/share/fonts/{family}",
    ]


def _find_primary():
    """Prefer JetBrainsMono Nerd Font Mono, falling back to Iosevka.

    The TUI uses Nerd Font icons; JetBrains Mono's natural glyph metrics give a
    wider, widescreen terminal feel while Iosevka stays as a local fallback.
    """
    families = [
        ("JetBrainsMonoNerdFontMono", "JetBrainsMono", _font_dirs("jetbrains-mono", "JetBrainsMono")),
        ("IosevkaNerdFontMono", "Iosevka", _font_dirs("iosevka", "Iosevka")),
    ]
    for base, _user_dir, dirs in families:
        for d in dirs:
            if not d:
                continue
            regular = os.path.join(d, f"{base}-Regular.ttf")
            bold = os.path.join(d, f"{base}-Bold.ttf")
            if os.path.exists(regular):
                if not os.path.exists(bold):
                    bold = regular
                return (regular, bold)
    return None


PRIMARY = _find_primary()
if PRIMARY is None:
    raise SystemExit(
        "JetBrainsMonoNerdFontMono-Regular.ttf not found - set TEMPER_SHOT_FONT_DIR"
    )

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


def pick_size(regular, target_w=None, max_h=CH):
    """Largest point size whose line box fits `max_h` and optional `target_w`."""
    best = 8
    for size in range(8, CH + 4):
        f = ImageFont.truetype(regular, size)
        asc, desc = f.getmetrics()
        if asc + desc > max_h:
            continue
        if target_w is not None and f.getlength("M") > target_w:
            continue
        best = size
    return best


class Renderer:
    def __init__(self, size=None):
        self.ch = CH
        self.size = size or pick_size(PRIMARY[0], max_h=CH - 4)
        self.font = ImageFont.truetype(PRIMARY[0], self.size)
        self.bold = ImageFont.truetype(PRIMARY[1], self.size)
        # Derive the cell width straight from the primary font's advance so
        # letter spacing stays natural and is never horizontally stretched.
        self.cw = max(10, int(round(self.font.getlength("M"))))
        self.fallbacks = [
            ImageFont.truetype(p, pick_size(p, target_w=self.cw, max_h=CH - 4))
            for p in FALLBACKS
        ]
        asc, desc = self.font.getmetrics()
        self.ascent, self.descent = asc, desc
        block = asc + desc
        self.top = max(0, (self.ch - block) // 2)
        self.baseline = self.top + asc  # vertically centers the line box in CH
        # Box-drawing geometry derived from the cell size.
        self.v_mid = (self.cw - 2) // 2
        self.bar_w = max(3, self.cw // 4)
        self.track_w = max(2, self.cw // 8)
        # Vertical glyph bounds match `[` / `]` so blocks and meters sit
        # crisply inside the cell instead of bleeding edge to edge.
        _gx0, gy0, _gx1, gy1 = self.font.getbbox("[", anchor="ls")
        self.glyph_top = max(0, int(round(self.baseline + gy0)))
        self.glyph_bottom = min(self.ch - 1, int(round(self.baseline + gy1)))
        # Horizontal strokes align with the vertical midpoint of `[` so card
        # titles sit dead-center on their border strokes.
        mid = self.baseline + (gy0 + gy1) / 2.0
        self.h_mid = max(0, min(self.ch - 2, int(round(mid - 0.5))))
        self._cache = {}
        self._notdef = self._render(self.font, "\U0010FFFF")
        self._notdef_bold = self._render(self.bold, "\U0010FFFF")
        self._fallback_notdef = [self._render(f, "\U0010FFFF") for f in self.fallbacks]

    def _render(self, font, ch):
        img = Image.new("L", (self.cw, self.ch), 0)
        ImageDraw.Draw(img).text((0, 0), ch, font=font, fill=255)
        return img.tobytes()

    def _scaled_font(self, path, size):
        """Return `font(path, size)` cached by `(path, size)`."""
        key = ("scaled", path, size)
        font = self._cache.get(key)
        if font is None:
            font = ImageFont.truetype(path, size)
            self._cache[key] = font
        return font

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

    def _draw_arms(self, d, x, y, ch, fg):
        left, right, up, down = ARMS[ch]
        if left or right:
            if left and right:
                x0, x1 = x, x + self.cw - 1
            elif right:
                x0, x1 = x + self.v_mid, x + self.cw - 1
            else:
                x0, x1 = x, x + self.v_mid + 1
            d.rectangle([x0, y + self.h_mid, x1, y + self.h_mid + 1], fill=fg)
        if up or down:
            if up and down:
                y0, y1 = y, y + self.ch - 1
            elif down:
                y0, y1 = y + self.h_mid, y + self.ch - 1
            else:
                y0, y1 = y, y + self.h_mid + 1
            d.rectangle([x + self.v_mid, y0, x + self.v_mid + 1, y1], fill=fg)

    def _draw_user(self, d, x, y, width, fg):
        """Flat-bottomed monochrome bust silhouette clipped to its cell span."""
        cx = x + width / 2
        head_r = min(self.ch * 0.17, width * 0.18)
        head_cy = y + self.ch * 0.30
        d.ellipse([cx - head_r, head_cy - head_r, cx + head_r, head_cy + head_r], fill=fg)
        body_rx = width * 0.31
        body_top = y + self.ch * 0.54
        body_bottom = y + self.glyph_bottom
        if body_bottom <= body_top:
            body_bottom = body_top + 1
        x0 = max(x, cx - body_rx)
        x1 = min(x + width - 1, cx + body_rx)
        radius = max(1, int(min((x1 - x0) / 2, (body_bottom - body_top) / 2)))
        d.rounded_rectangle(
            [x0, body_top, x1, body_bottom],
            radius=radius,
            corners=(True, True, False, False),
            fill=fg,
        )

    def _draw_glyph(self, d, x, y, ch, fg, bold, cells_span):
        font = self._provider(ch, bold)
        if font is None:
            if ch == "👤":
                self._draw_user(d, x, y, cells_span * self.cw, fg)
                return
            font = self.bold if bold else self.font
        span_w = cells_span * self.cw
        # Shrink any glyph that would overflow its cell span so fallback
        # symbols (●, ◉, ↑, ↓) never collide with neighbouring characters.
        try:
            bbox = font.getbbox(ch, anchor="ls")
            box_w = max(font.getlength(ch), bbox[2] - bbox[0])
        except Exception:
            box_w = font.getlength(ch)
        if box_w > span_w and font.size > 6:
            new_size = max(6, int(font.size * (span_w / float(box_w))))
            font = self._scaled_font(font.path, new_size)
        adv = font.getlength(ch)
        gx = x + (span_w - adv) / 2
        d.text((gx, y + self.baseline), ch, font=font, fill=fg, anchor="ls")

    def draw(self, rows, base_bg, cols=150):
        width = cols * self.cw + 2 * PAD_X
        height = len(rows) * self.ch + 2 * PAD_Y
        img = Image.new("RGB", (width, height), base_bg)
        d = ImageDraw.Draw(img)
        # Pass 1: every cell background first, so a highlighted cell can never
        # slice into a glyph or box arm drawn by its neighbour.
        for r, row in enumerate(rows):
            y = PAD_Y + r * self.ch
            for c, (_ch, _fg, bg, _bold) in enumerate(row):
                if bg != base_bg:
                    x = PAD_X + c * self.cw
                    d.rectangle([x, y, x + self.cw - 1, y + self.ch - 1], fill=bg)
        # Pass 2: box-drawing arms, block primitives and glyphs on top.
        for r, row in enumerate(rows):
            y = PAD_Y + r * self.ch
            for c, (ch, fg, _bg, bold) in enumerate(row):
                if not ch.strip():
                    continue
                x = PAD_X + c * self.cw
                if ch in ARMS:
                    self._draw_arms(d, x, y, ch, fg)
                    continue
                if ch == "█":
                    d.rectangle(
                        [x, y + self.glyph_top, x + self.cw - 1, y + self.glyph_bottom],
                        fill=fg,
                    )
                    continue
                if ch == "▎":
                    d.rectangle([x, y, x + self.bar_w - 1, y + self.ch - 1], fill=fg)
                    continue
                if ch == "░":
                    tx0 = x + (self.cw - self.track_w) // 2
                    d.rectangle(
                        [tx0, y + self.glyph_top, tx0 + self.track_w - 1, y + self.glyph_bottom],
                        fill=fg,
                    )
                    continue
                if ch == "·":
                    radius = max(1, min(self.cw, self.ch) // 12)
                    cx = x + self.cw // 2
                    cy = y + (self.glyph_top + self.glyph_bottom) // 2
                    d.ellipse([cx - radius, cy - radius, cx + radius, cy + radius], fill=fg)
                    continue
                span = 2 if c + 1 < len(row) and row[c + 1][0] == "" else 1
                self._draw_glyph(d, x, y, ch, fg, bold, span)
        return img
