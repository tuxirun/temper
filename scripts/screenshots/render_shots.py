#!/usr/bin/env python3
"""Render the captured TUI screens into docs/screenshots/*.png.

Every machine-specific value (hostname, address, hardware, sizes...) is
replaced with a fixed demo value, so the committed screenshots are identical
no matter which machine (or CI runner) produced them and never leak the real
host's details.

Nothing here depends on a fixed row/column: cards are located by their box
borders and fields by their labels, so a wrapped distro name or a differently
sized terminal on a CI runner cannot break the sanitizer.
"""
import argparse
import os
import re
import socket
import sys

from ansi import parse, resolve_defaults
from render import Renderer

W = 150
ROWS = 40

# fixed demo machine
DEMO = {
    "os": "Fedora Linux 41",
    "os_short": "Fedora 41",
    "host": "vps-01",
    "tz": "Europe/Rome",
    "cpu": "AMD EPYC 7B12 64-Core Processor",
    "cores": 4,
    "arch": "amd64 (x86_64)",
    "kernel": "6.11.4-201.fc41.x86_64",
    "ip": "192.0.2.10",
    "ram": "3.0 GiB / 8.0 GiB",
    "swap": "512 MiB / 4.0 GiB",
    "disk": "18.4 GiB / 50.0 GiB",
    "ram_short": "3.0/8.0G",
    "disk_short": "18/50G",
    "uptime": "4d 6h 12m",
    "load": "0.42 / 0.31 / 0.18",
    "cpu_pct": 0.12,
    "ram_pct": 0.38,
    "swap_pct": 0.125,
    "disk_pct": 0.37,
}

# anything here may never survive into a committed screenshot
FORBIDDEN = ["Tehran", "192.168", "Ryzen", "9900X", "fc45", "Fedora 45", "30.2",
             "929", "832", "825", "12.3", "11.5", "5.5 GiB", "• pc", "hostname pc",
             "fv-az", "runner", "azure", "runnervm", "Ubuntu ", "Ubuntu 24"]
_hostname = socket.gethostname()
if _hostname and _hostname != DEMO["host"]:
    FORBIDDEN.append(_hostname)

# semantic palette (kept in sync with src/tui/theme.rs)
BG = (11, 17, 28)
FG = (226, 232, 240)
MUTED = (148, 163, 184)
BORDER = (51, 65, 85)
GREEN = (74, 222, 128)
AMBER = (250, 204, 21)
RED = (248, 113, 113)
BLUE = (56, 189, 248)
IPV4 = (244, 114, 182)

OS_LABELS = ["Distro", "Kernel", "Architecture", "CPU", "Virtualization",
             "Hostname", "Uptime", "Load average", "Timezone"]


def text_of(row):
    return "".join(c[0] for c in row)


def bg_at(rows, y, x):
    row = rows[y]
    if 0 <= x < len(row):
        return row[x][2]
    return row[0][2] if row else BG


def find_card(rows, title):
    """Locate a titled card by its top border and matching bottom border.

    Returns (top_y, bottom_y, left_x, right_x) or None.
    """
    pat = re.compile(r"┌[─ ]*" + re.escape(title))
    for y, row in enumerate(rows):
        s = text_of(row)
        m = pat.search(s)
        if not m:
            continue
        left_x = m.start()
        right_x = s.find("┐", m.end())
        if right_x < 0:
            continue
        for by in range(y + 1, len(rows)):
            line = text_of(rows[by])
            if left_x < len(line) and line[left_x] == "└":
                rx = line.find("┘", left_x)
                if rx >= 0:
                    return (y, by, left_x, rx)
    return None


def set_interior(rows, y, left, right, cells):
    """Write cells across the card interior, leaving the side borders intact."""
    row = rows[y]
    for i, cell in enumerate(cells):
        c = left + 1 + i
        if c < right and c < len(row):
            row[c] = cell


def clear_interior(rows, y, left, right, bg):
    row = rows[y]
    for c in range(left + 1, right):
        if c < len(row):
            row[c] = (" ", row[c][1], bg, False)


def fill_interior(rows, y, left, right, cells, bg):
    """Pad or trim `cells` to the card interior width and write them."""
    width = right - left - 1
    cells = list(cells[:width])
    while len(cells) < width:
        cells.append((" ", FG, bg, False))
    set_interior(rows, y, left, right, cells)


def replace_span(rows, r, start, end, repl, color=None, align="left"):
    """Replace cells [start, end) of row r, keeping the chrome around them."""
    row = rows[r]
    new_start = end - len(repl) if align == "right" else start
    span_lo = min(start, new_start)
    span_hi = max(end, new_start + len(repl))
    bg = row[start][2]
    fg_first = row[start][1]
    for c in range(span_lo, span_hi):
        if c < len(row):
            row[c] = (" ", fg_first, bg, False)
    for i, ch in enumerate(repl):
        c = new_start + i
        if c < len(row):
            fg = color or row[min(c, end - 1)][1]
            if fg == bg:
                fg = fg_first
            row[c] = (ch, fg, bg, False)


def _truncate_spans(value_spans, limit):
    out = []
    left = limit
    for text, fg, bold in value_spans:
        if left <= 0:
            break
        chunk = text[:left]
        out.append((chunk, fg, bold))
        left -= len(chunk)
    return out


def make_styled_label_line(width, label, value_spans, bg, label_color=MUTED):
    """Build a right-aligned `Label ──── value` row with multi-span values.

    `value_spans` is a list of `(text, fg, bold)` tuples. The `─` leader uses
    `BORDER`, matching `widgets::value_line` / `widgets::styled_value_lines`;
    when a value is too long for a leader it collapses onto `Label value`
    instead of dropping characters. One column is reserved on each side so the
    content never touches the card border, matching the TUI's own padding.
    """
    inner = max(1, width - 2)
    label_w = len(label)
    value_text = "".join(t for t, _, _ in value_spans)
    val_w = len(value_text)
    body = []
    if label_w + 3 + val_w <= inner:
        fill = inner - label_w - val_w - 2
        body += [(ch, label_color, False) for ch in label]
        body += [(" ", BORDER, False)]
        body += [("─", BORDER, False)] * fill
        body += [(" ", BORDER, False)]
        body += [(ch, fg, bold) for t, fg, bold in value_spans for ch in t]
    else:
        avail = max(0, inner - label_w - 1)
        spans = _truncate_spans(value_spans, avail)
        body += [(ch, label_color, False) for ch in label]
        body += [(" ", BORDER, False)]
        body += [(ch, fg, bold) for t, fg, bold in spans for ch in t]
    body_cells = [(ch, fg, bg, bold) for ch, fg, bold in body[:inner]]
    while len(body_cells) < inner:
        body_cells.append((" ", label_color, bg, False))
    cells = [(" ", label_color, bg, False)] + body_cells + [(" ", label_color, bg, False)]
    while len(cells) < width:
        cells.append((" ", label_color, bg, False))
    return cells[:width]


def make_label_line(width, label, value, label_color, value_color, bg, align="right"):
    """Compatibility wrapper for a single-span label line."""
    return make_styled_label_line(width, label, [(value, value_color, False)], bg, label_color)


def os_value(label):
    return {
        "Distro": f"{DEMO['os']}  (rhel, dnf)",
        "Kernel": DEMO["kernel"],
        "Architecture": DEMO["arch"],
        "CPU": f"{DEMO['cpu']}  ({DEMO['cores']} cores)",
        "Virtualization": "none",
        "Hostname": DEMO["host"],
        "Uptime": DEMO["uptime"],
        "Load average": DEMO["load"],
        "Timezone": f"{DEMO['tz']}  |  NTP: synchronized",
    }[label]


def sanitize_os_card(rows, card):
    top, bottom, left, right = card
    width = right - left - 1
    y = top + 1
    for label in OS_LABELS:
        if y >= bottom:
            break
        bg = bg_at(rows, y, left + 1)
        cells = make_styled_label_line(width, label, [(os_value(label), FG, False)], bg)
        set_interior(rows, y, left, right, cells)
        y += 1
    # Clear any leftover rows (wrapped continuations, spacers) so CI captures
    # never leave blank gaps between the rewritten OS/Hardware entries.
    while y < bottom:
        bg = bg_at(rows, y, left + 1)
        clear_interior(rows, y, left, right, bg)
        y += 1


def sanitize_resources_card(rows, card):
    top, bottom, left, right = card
    width = right - left - 1
    specs = [
        ("RAM", "ram", "ram_pct", BLUE, RED),
        ("Swap / ZRAM", "swap", "swap_pct", GREEN, AMBER),
        ("Disk /", "disk", "disk_pct", BLUE, RED),
    ]
    for label, value_key, pct_key, low_color, high_color in specs:
        label_y = None
        for y in range(top + 1, bottom):
            interior = text_of(rows[y])[left + 1:right].strip()
            if interior == label or interior.startswith(label + " "):
                label_y = y
                break
        if label_y is None:
            continue
        bg = bg_at(rows, label_y, left + 1)
        title = f"{label}  {DEMO[value_key]}"
        title_cells = [(" ", FG, bg, False)]
        title_cells += [(ch, FG, bg, True) for ch in title]
        fill_interior(rows, label_y, left, right, title_cells, bg)

        meter_y = label_y + 1
        if meter_y >= bottom:
            continue
        meter_bg = bg_at(rows, meter_y, left + 1)
        frac = DEMO[pct_key]
        color = high_color if frac >= 0.85 else low_color
        suffix = f" {round(frac * 100):>3}%"
        meter_w = max(4, width - 4 - len(suffix))
        filled = round(frac * meter_w)
        if frac > 0 and filled == 0:
            filled = 1
        filled = min(filled, meter_w)
        meter_cells = [(" ", FG, meter_bg, False), ("[", MUTED, meter_bg, False)]
        for i in range(meter_w):
            if i < filled:
                meter_cells.append(("█", color, meter_bg, False))
            else:
                meter_cells.append(("·", MUTED, meter_bg, False))
        meter_cells.append(("]", MUTED, meter_bg, False))
        meter_cells += [(ch, color, meter_bg, False) for ch in suffix]
        fill_interior(rows, meter_y, left, right, meter_cells, meter_bg)


def sanitize_status_card(rows, card):
    top, bottom, left, right = card
    width = right - left - 1
    specs = [
        (("Firewall",), "Firewall",
         [("ACTIVE", GREEN, True), (" (firewalld, 6 rules)", MUTED, False)]),
        (("SSH",), "SSH",
         [("port 2222", BLUE, True), (" │ ", MUTED, False),
          ("key-only", GREEN, True), (" │ ", MUTED, False),
          ("root: no", GREEN, True)]),
        (("Fail2ban",), "Fail2ban", [("active", GREEN, True)]),
        # The demo machine is Fedora (SELinux); normalize captured AppArmor /
        # generic MAC rows from CI hosts to the same SELinux status row.
        (("SELinux", "SELinux/MAC", "AppArmor", "MAC"), "SELinux",
         [("Enforcing (targeted)", GREEN, True)]),
        (("Services",), "Services", [("all healthy", GREEN, True)]),
        (("Reboot",), "Reboot", [("up to date", GREEN, True)]),
        (("Primary IP",), "Primary IP", [(DEMO["ip"], IPV4, False)]),
    ]
    for labels, label, spans in specs:
        for y in range(top + 1, bottom):
            interior = text_of(rows[y])[left + 1:right].strip()
            if any(interior == l or interior.startswith(l + " ") for l in labels):
                bg = bg_at(rows, y, left + 1)
                cells = make_styled_label_line(width, label, spans, bg)
                set_interior(rows, y, left, right, cells)
                break


def find_telemetry_row(rows):
    for y, row in enumerate(rows):
        s = text_of(row)
        if "CPU [" in s and "RAM [" in s:
            return y
    return None


def level_style(frac):
    """Match `metrics::level` / `widgets::level_style`: >85 error, >=70 warn."""
    if frac > 0.85:
        return RED, True
    if frac >= 0.70:
        return AMBER, True
    return GREEN, True


def _telemetry_meter_cells(label, frac, suffix, bg):
    color, bold = level_style(frac)
    cells = [(ch, color, bg, bold) for ch in f"{label} "]
    cells.append(("[", MUTED, bg, False))
    width = 6
    filled = round(frac * width)
    if frac > 0 and filled == 0:
        filled = 1
    filled = min(filled, width)
    for i in range(width):
        if i < filled:
            cells.append(("█", color, bg, bold))
        else:
            cells.append(("·", MUTED, bg, False))
    cells.append(("]", MUTED, bg, False))
    cells += [(ch, color, bg, bold) for ch in suffix]
    return cells


def build_telemetry_content(width, bg):
    """Rebuild the htop-style telemetry strip to match `render_telemetry`."""
    right_text = f"{DEMO['os_short']} • {DEMO['host']}"
    right_w = len(right_text)
    budget = width - (right_w + 2)
    sep = [(ch, MUTED, bg, False) for ch in " │ "]
    segs = [
        _telemetry_meter_cells(
            "CPU", DEMO["cpu_pct"], f" {round(DEMO['cpu_pct'] * 100)}%", bg),
        _telemetry_meter_cells(
            "RAM", DEMO["ram_pct"],
            f" {DEMO['ram_short']} {round(DEMO['ram_pct'] * 100)}%", bg),
        _telemetry_meter_cells(
            "Disk", DEMO["disk_pct"],
            f" {DEMO['disk_short']} {round(DEMO['disk_pct'] * 100)}%", bg),
    ]
    load_seg = [(ch, MUTED, bg, False) for ch in f"Load {DEMO['load'].split(' / ')[0]}"]
    net_seg = [(ch, MUTED, bg, False) for ch in "↓2.4K ↑860"]
    cells = []
    used = 0

    def push(seg):
        nonlocal used
        if cells:
            if used + len(sep) + len(seg) > budget:
                return False
            cells.extend(sep)
            used += len(sep)
        elif len(seg) > budget:
            return False
        cells.extend(seg)
        used += len(seg)
        return True

    for seg in segs:
        push(seg)
    if used + len(sep) + len(load_seg) + len(sep) + len(net_seg) <= budget:
        push(load_seg)
        push(net_seg)
    elif not push(net_seg):
        push(load_seg)
    if right_w > 0 and used < width:
        pad = max(0, width - used - right_w)
        cells += [(" ", FG, bg, False)] * pad
        cells += [(ch, MUTED, bg, False) for ch in right_text]
    if len(cells) < width:
        cells += [(" ", FG, bg, False)] * (width - len(cells))
    return cells[:width]


_UPDATE_PILL_RE = re.compile(r"\[[↑^] v[^\]]*\]")
_USER_BADGE_RE = re.compile(r"(👤 |user: )(\S+)")


def sanitize_header(rows):
    """Normalize any leaked sudo user in the header Target User badge to root.

    The TUI runs under `sudo`, so an unsanitized environment can render
    `👤 runner`, `👤 ubuntu`, `user: alice`, ... in the top bar. Any update pill
    (`[↑ v0.7.0]` / ASCII `[^ v0.7.0]`) before the badge is stripped, and the
    badge is right-aligned against the end of the username span as bold AMBER
    `root`, preserving the row's exact width and the spacing before About.
    """
    for y in range(min(5, len(rows))):
        row = rows[y]
        cells = []
        for idx, cell in enumerate(row):
            if cell[0] == "":
                continue  # continuation cell of a wide glyph
            cells.append((idx, cell))
        text = "".join(cell[0] for _, cell in cells)
        m = _USER_BADGE_RE.search(text)
        if not m:
            continue
        badge_start = m.start(1)
        user_end = m.end(2)
        # Strip any update pill sitting before the user badge.
        pill = None
        for pm in _UPDATE_PILL_RE.finditer(text, 0, badge_start):
            pill = pm
        if pill is not None:
            for pos in range(pill.start(), pill.end()):
                col, cell = cells[pos]
                row[col] = (" ", cell[1], cell[2], False)
        badge = m.group(1) + "root"
        end = user_end
        # Borrow trailing padding cells when the username (or marker, for
        # `user: `) is shorter than the replacement badge so root always fits.
        extra = len(badge) - (end - badge_start)
        pos = end
        while extra > 0 and pos < len(cells) and cells[pos][1][0] == " ":
            end += 1
            pos += 1
            extra -= 1
        start = max(badge_start, end - len(badge))
        for pos in range(badge_start, end):
            col, cell = cells[pos]
            if pos < start:
                row[col] = (" ", cell[1], cell[2], False)
            else:
                k = pos - start
                ch = badge[k] if k < len(badge) else " "
                row[col] = (ch, AMBER, cell[2], True)
        break


def sanitize_sidebar_mac_label(rows):
    """Normalize an `AppArmor` sidebar label to the same-width `SELinux `.

    CI runs on Ubuntu hosts where the MAC section is `AppArmor`; the demo
    machine is Fedora with SELinux, so the sidebar label matches it exactly
    without changing the cell count or styling.
    """
    for row in rows:
        cells = [(idx, cell) for idx, cell in enumerate(row) if cell[0] != ""]
        text = "".join(cell[0] for _, cell in cells)
        start = 0
        while True:
            idx = text.find("AppArmor", start)
            if idx < 0:
                break
            for k, ch in enumerate("SELinux "):
                col, cell = cells[idx + k]
                row[col] = (ch, cell[1], cell[2], cell[3])
            start = idx + len("AppArmor")


def sanitize_common(rows):
    """Rules shared by every screen (header badge and telemetry strip).

    The telemetry strip is rebuilt from scratch between its outer borders, so
    a missing `Load` segment or any other live host layout can never leak
    private data or break the layout.
    """
    sanitize_header(rows)
    sanitize_sidebar_mac_label(rows)
    y = find_telemetry_row(rows)
    if y is None:
        return
    row = rows[y]
    s = text_of(row)
    seps = [i for i, ch in enumerate(s) if ch == "│"]
    if len(seps) < 2:
        return
    left, right = seps[0], seps[-1]
    span = right - left - 1
    if span < 4:
        return
    bg = bg_at(rows, y, left + 1)
    inner = span - 2  # one cell of block padding on each side
    content = build_telemetry_content(inner, bg)
    cells = [(" ", FG, bg, False)] + content + [(" ", FG, bg, False)]
    cells = cells[:span]
    while len(cells) < span:
        cells.append((" ", FG, bg, False))
    for i, cell in enumerate(cells):
        col = left + 1 + i
        if col < len(row):
            row[col] = cell


def sanitize_dashboard(rows):
    for title, fn in (("OS & Hardware", sanitize_os_card),
                      ("Resources", sanitize_resources_card),
                      ("Server Status", sanitize_status_card)):
        card = find_card(rows, title)
        if card is None:
            raise SystemExit(f"dashboard: card {title!r} not found")
        fn(rows, card)
    sanitize_common(rows)


def rewrite_label_value(rows, y, label, value, right=None):
    """Rewrite a `Label ──── value │` row, preserving the leader and border.

    The value is right-aligned against the border, one column inside it. A
    longer demo value eats into the leader; a shorter one extends it, exactly
    like the TUI's own right alignment. Leaders use `BORDER` and every
    replacement character uses `FG`.
    """
    row = rows[y]
    s = text_of(row)
    m = re.search(re.escape(label) + r" ", s)
    if not m:
        return False
    border = right if right is not None else s.rfind("│")
    if border < 0:
        border = len(s)
    end = border - 1  # last content column is end - 1, border-1 stays blank
    zone_start = m.end()
    if zone_start >= end:
        return False
    bg = row[zone_start][2]
    value = value[: max(0, end - zone_start - 2)]
    value_start = max(zone_start + 1, end - len(value))
    for c in range(zone_start, end):
        row[c] = ("─", BORDER, bg, False)
    row[value_start - 1] = (" ", BORDER, bg, False)
    for i, ch in enumerate(value):
        c = value_start + i
        if c < end:
            row[c] = (ch, FG, bg, False)
    return True


def sanitize_setup(rows):
    modules = find_card(rows, "Modules")
    if modules is None:
        raise SystemExit("setup: Modules card not found")
    top, bottom, left, right = modules

    for y in range(top, bottom + 1):
        s = text_of(rows[y])
        m = re.search(r"Modules \(\d+/\d+\)", s)
        if m:
            replace_span(rows, y, m.start(), m.end(), "Modules (7/9)")
            break

    marks = [" "] + ["✓"] * 7 + [" "]
    idx = 0
    for y in range(top + 1, bottom):
        interior = text_of(rows[y])[left + 1:right]
        for m in re.finditer(r"\[[ ✓]\]", interior):
            if idx >= len(marks):
                break
            c = left + 1 + m.start() + 1
            if c < len(rows[y]):
                mark = marks[idx]
                fg = GREEN if mark == "✓" else MUTED
                rows[y][c] = (mark, fg, rows[y][c][2], False)
                for bc in (c - 1, c + 1):
                    if bc < len(rows[y]):
                        rows[y][bc] = (rows[y][bc][0], fg, rows[y][bc][2], False)
            idx += 1
        if idx >= len(marks):
            break

    settings = find_card(rows, "System settings") or find_card(rows, "Settings")
    right_bound = settings[3] if settings else None
    for label, value in (("Timezone", DEMO["tz"]),
                         ("Hostname", DEMO["host"]),
                         ("Locale", "en_GB.UTF-8")):
        for y in range(len(rows)):
            if rewrite_label_value(rows, y, label, value, right_bound):
                break

    sanitize_common(rows)


def check(rows, name):
    joined = "\n".join(text_of(r) for r in rows)
    left = [w for w in FORBIDDEN if w in joined]
    if left:
        raise SystemExit(f"{name}: private data left in output: {left}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cap-dir", default="target/shots/cap")
    ap.add_argument("--out-dir", default="docs/screenshots")
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    for name, fn in (("dashboard", sanitize_dashboard), ("setup", sanitize_setup)):
        path = os.path.join(args.cap_dir, f"{name}.ansi")
        with open(path, encoding="utf-8") as f:
            rows = resolve_defaults(parse(f.read()), W)[:ROWS]
        fn(rows)
        check(rows, name)
        img = Renderer().draw(rows, rows[0][0][2], cols=W)
        out = os.path.join(args.out_dir, f"{'system' if name == 'dashboard' else name}.png")
        img.save(out, optimize=True)
        print("wrote", out, img.size)


if __name__ == "__main__":
    main()
