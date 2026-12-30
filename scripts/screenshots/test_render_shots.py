#!/usr/bin/env python3
"""Unit tests for the screenshot sanitizer (render_shots.py).

The tests build synthetic dashboard/setup captures that mimic the CI
ubuntu-latest and Fedora/RHEL hosts, so the sanitizer is verified without a
live TUI, Pillow, or the JetBrains Mono font.
"""
import importlib.util
import os
import re
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

# render_shots imports Renderer from render.py; render.py needs Pillow and the
# JetBrains Mono font at import time. Stub it so these sanitizer tests are
# pure-python; the two-pass renderer test loads the real module separately.
if "render" not in sys.modules:
    stub = types.ModuleType("render")
    stub.Renderer = object
    sys.modules["render"] = stub

import render_shots as rs  # noqa: E402

W = rs.W
ROWS = rs.ROWS
FG = rs.FG
BG = rs.BG


def to_rows(lines):
    out = []
    for line in lines:
        cells = [(ch, FG, BG, False) for ch in line[:W]]
        cells += [(" ", FG, BG, False)] * (W - len(cells))
        out.append(cells)
    while len(out) < ROWS:
        out.append([(" ", FG, BG, False)] * W)
    return out[:ROWS]


def blank_lines():
    return [" " * W for _ in range(ROWS)]


def write(lines, y, x, text):
    line = lines[y]
    lines[y] = line[:x] + text[: W - x] + line[x + len(text):]


def cells_with_indices(row):
    indices = []
    chars = []
    for i, cell in enumerate(row):
        if cell[0] == "":
            continue
        indices.append(i)
        chars.append(cell[0])
    return "".join(chars), indices


def box_top(title, width):
    inner = width - 2
    body = f" {title} "
    return "┌" + (body + "─" * max(0, inner - len(body)))[:inner] + "┐"


def box_bottom(width):
    return "└" + "─" * (width - 2) + "┘"


def card_row(width, content):
    inner = width - 2
    return "│" + content[:inner].ljust(inner) + "│"


def telemetry_line(v):
    pieces = [
        f" CPU [█···] {v['cpu_pct']}%",
        f" RAM [██···] {v['ram_short']} {v['ram_pct']}%",
        f" Disk [████·] {v['disk_short']} {v['disk_pct']}%",
        f" Load {v['load0']}",
        f" ↓1 ↑1 {v['os_host']}",
    ]
    widths = [17, 29, 29, 11, W - 6 - (17 + 29 + 29 + 11)]
    segs = [p[:w].ljust(w) for p, w in zip(pieces, widths)]
    line = "│" + "│".join(segs) + "│"
    assert len(line) == W, len(line)
    return line


def telemetry_line_no_load(os_host):
    """Telemetry row with 5 total `│` separators (Load omitted)."""
    pieces = [
        " CPU [█·····] 44%",
        " RAM [██····] 820M/15.6G 5%",
        " Disk [████·] 44.5/72.4G 62%",
        f" ↓1 ↑1 {os_host}",
    ]
    widths = [17, 29, 29, W - 5 - (17 + 29 + 29)]
    segs = [p[:w].ljust(w) for p, w in zip(pieces, widths)]
    line = "│" + "│".join(segs) + "│"
    assert len(line) == W, len(line)
    assert line.count("│") == 5, line.count("│")
    return line


V_UBUNTU = {
    "os_line1": "Ubuntu 24.04.3 LTS (noble)",
    "os_line2": "(debian, apt)",
    "kernel": "6.8.0-1018-azure",
    "arch": "x86_64",
    "cpu_line1": "AMD EPYC",
    "cpu_line2": "9B14 96-Core Processor",
    "virt": "kvm",
    "hostname": "fv-az999-12",
    "uptime": "0d 0h 4m",
    "load_avg": "1.23 / 0.98 / 0.71",
    "tz": "Etc/UTC",
    "ram": "1.9 GiB / 15.6 GiB",
    "swap": "--",
    "disk": "44.5 GiB / 72.4 GiB",
    "ram_short": "820M/15.6G",
    "disk_short": "44.5/72.4G",
    "cpu_pct": "44",
    "ram_pct": "5",
    "disk_pct": "62",
    "load0": "1.23",
    "os_host": "Ubuntu 24.04 • fv-az999-12",
    "firewall": "INACTIVE (ufw)",
    "ssh": "port 22 │ password │ root: yes",
    "fail2ban": "inactive",
    "mac_label": "AppArmor",
    "mac": "active (2 enforced)",
    "services": "3 failed",
    "reboot": "reboot required",
    "ip": "10.1.2.3",
    "settings_tz": "Etc/UTC",
    "settings_host": "fv-az999-12",
    "settings_locale": "C.UTF-8",
    "checks": ["✓", " ", "✓", "✓", " ", "✓", "✓", " ", "✓"],
}

V_ROCKY = {
    "os_line1": "Rocky Linux 9.4 (Blue Onyx)",
    "os_line2": "(rhel, dnf)",
    "kernel": "5.14.0-427.el9.x86_64",
    "arch": "x86_64",
    "cpu_line1": "AMD EPYC",
    "cpu_line2": "7B12 64-Core Processor",
    "virt": "none",
    "hostname": "ci runner 07",
    "uptime": "12d 3h 5m",
    "load_avg": "0.10 / 0.20 / 0.30",
    "tz": "America/Denver",
    "ram": "1.2 GiB / 4.0 GiB",
    "swap": "0.2 GiB / 1.0 GiB",
    "disk": "20.1 GiB / 60.0 GiB",
    "ram_short": "1.2/4.0G",
    "disk_short": "20.1/60.0G",
    "cpu_pct": "3",
    "ram_pct": "30",
    "disk_pct": "34",
    "load0": "0.10",
    "os_host": "Rocky Linux 9 • host",
    "firewall": "ACTIVE (firewalld, 6 rules)",
    "ssh": "port 2222 │ key-only │ root: no",
    "fail2ban": "active",
    "mac_label": "SELinux",
    "mac": "Permissive",
    "services": "all healthy",
    "reboot": "up to date",
    "ip": "203.0.113.9",
    "settings_tz": "America/Denver",
    "settings_host": "ci runner 07",
    "settings_locale": "",
    "checks": ["✓", "✓", "✓", "✓", "✓", "✓", "✓", "✓", "✓"],
}


def res_row(label, value, width=61):
    inner = width - 2
    body = f" {label}"
    gap = max(1, inner - len(body) - len(value) - 1)
    return card_row(width, body + " " * gap + value)


def build_dashboard(v):
    lines = blank_lines()
    write(lines, 3, 25, box_top("OS & Hardware", 62))
    write(lines, 3, 88, box_top("Resources", 61))
    os_rows = [
        f" Distro ──────── {v['os_line1']}",
        f" {v['os_line2']}",
        f" Kernel ────────────── {v['kernel']}",
        f" Architecture ─────────────── {v['arch']}",
        f" CPU ── {v['cpu_line1']}",
        f" {v['cpu_line2']}",
        f" Virtualization ──────────── {v['virt']}",
        f" Hostname ───────────────── {v['hostname']}",
        f" Uptime ─────────────────── {v['uptime']}",
        f" Load average ───────────── {v['load_avg']}",
        f" Timezone ───────────────── {v['tz']}",
    ]
    for i, content in enumerate(os_rows):
        write(lines, 4 + i, 25, card_row(62, content))

    resources = [
        res_row("RAM", v["ram"]),
        card_row(61, " [" + "█" * 6 + "·" * 18 + f"] {v['ram_pct']}%"),
        card_row(61, " "),
        res_row("Swap / ZRAM", v["swap"]),
        card_row(61, " [" + "·" * 24 + "] --"),
        card_row(61, " "),
        res_row("Disk /", v["disk"]),
        card_row(61, " [" + "█" * 10 + "·" * 14 + f"] {v['disk_pct']}%"),
    ]
    for i, content in enumerate(resources):
        write(lines, 4 + i, 88, content)

    write(lines, 16, 25, box_bottom(62))
    write(lines, 16, 88, box_bottom(61))

    write(lines, 18, 25, box_top("Server Status", 124))
    status_rows = [
        f" Firewall ─────────────────────────────────────────────────────── {v['firewall']}",
        f" SSH ──────────────────────────────────────────────────── {v['ssh']}",
        f" Fail2ban ─────────────────────────────────────────────────────── {v['fail2ban']}",
        f" {v['mac_label']} ─────────────────────────────────────────────────────── {v['mac']}",
        f" Services ─────────────────────────────────────────────────────── {v['services']}",
        f" Reboot ────────────────────────────────────────────────────────── {v['reboot']}",
        f" Primary IP ─────────────────────────────────────────────────────── {v['ip']}",
    ]
    for i, content in enumerate(status_rows):
        write(lines, 19 + i, 25, card_row(124, content))
    write(lines, 26, 25, box_bottom(124))
    write(lines, 34, 0, telemetry_line(v))
    return to_rows(lines)


def settings_row(label, value):
    inner = 92 - 2
    prefix = f" ├─ {label} "
    if value:
        fill = max(1, inner - len(prefix) - len(value) - 1)
        body = prefix + "─" * fill + " " + value
    else:
        body = prefix + "─" * max(1, inner - len(prefix) - 2) + " "
    return body[:inner].ljust(inner)


def build_setup(v):
    lines = blank_lines()
    write(lines, 3, 25, box_top("Modules (7/9)", 28))
    items = ["proxy", "system", "packages", "memory", "tuned",
             "systemd", "ssh", "security", "containers"]
    for i, (item, mark) in enumerate(zip(items, v["checks"])):
        write(lines, 4 + i, 25, card_row(28, f" [{mark}] {item}"))
    write(lines, 17, 25, card_row(28, " [a] All [n] None"))
    write(lines, 18, 25, box_bottom(28))

    write(lines, 3, 56, box_top("System settings", 92))
    write(lines, 9, 56, card_row(92, settings_row("Timezone", v["settings_tz"])))
    write(lines, 11, 56, card_row(92, settings_row("Hostname", v["settings_host"])))
    write(lines, 12, 56, card_row(92, settings_row("Locale", v["settings_locale"])))
    write(lines, 18, 56, box_bottom(92))
    write(lines, 30, 0, telemetry_line(v))
    return to_rows(lines)


def joined(rows):
    return "\n".join(rs.text_of(r) for r in rows)


class SanitizerTests(unittest.TestCase):
    def assert_demo_dashboard(self, rows):
        rs.check(rows, "dashboard")
        text = joined(rows)
        self.assertIn("Fedora Linux 41", text)
        self.assertIn("amd64 (x86_64)", text)
        self.assertIn("AMD EPYC 7B12 64-Core Processor  (4 cores)", text)
        self.assertIn("vps-01", text)
        self.assertIn("Europe/Rome  |  NTP: synchronized", text)
        self.assertIn("3.0 GiB / 8.0 GiB", text)
        self.assertIn("512 MiB / 4.0 GiB", text)
        self.assertIn("18.4 GiB / 50.0 GiB", text)
        self.assertIn("ACTIVE (firewalld, 6 rules)", text)
        self.assertNotIn("ACTIVE (ufw", text)
        self.assertIn("port 2222 │ key-only │ root: no", text)
        self.assertIn("SELinux", text)
        self.assertIn("Enforcing (targeted)", text)
        self.assertNotIn("AppArmor", text)
        self.assertIn("192.0.2.10", text)
        self.assertIn("Fedora 41 • vps-01", text)
        self.assertIn("3.0/8.0G", text)
        self.assertIn("18/50G", text)
        # Every meter's trailing percentage sits right next to `]`.
        for y in range(ROWS):
            s = rs.text_of(rows[y])
            for m in re.finditer(r"\]\s+(\d+%)", s):
                self.assertTrue(m.group(0).startswith("] "))
        # The old host data is gone.
        for bad in ("Ubuntu 24", "fv-az", "Rocky Linux", "820M", "44.5/72.4G",
                    "1.9 GiB / 15.6 GiB", "44.5 GiB / 50.0 GiB"):
            self.assertNotIn(bad, text)

    def test_ubuntu_dashboard(self):
        rows = build_dashboard(V_UBUNTU)
        rs.sanitize_dashboard(rows)
        self.assert_demo_dashboard(rows)
        # The wrapped Distro / CPU continuation rows were cleared.
        text = joined(rows)
        self.assertNotIn("(debian, apt)", text)
        self.assertNotIn("9B14 96-Core Processor", text)
        # Unconfigured swap `--` was replaced, and its meter got a percentage.
        self.assertNotIn("Swap / ZRAM                 --", text)
        # All 9 OS_LABELS are rendered consecutively with no blank gaps.
        card = rs.find_card(rows, "OS & Hardware")
        self.assertIsNotNone(card)
        top, bottom, left, right = card
        interior = [rs.text_of(rows[y])[left + 1:right].strip()
                    for y in range(top + 1, bottom)]
        first = next(i for i, line in enumerate(interior) if line)
        for offset, label in enumerate(rs.OS_LABELS):
            line = interior[first + offset]
            self.assertTrue(line == label or line.startswith(label + " "),
                            f"row {first + offset}: {line!r} not {label!r}")

    def test_rocky_dashboard(self):
        rows = build_dashboard(V_ROCKY)
        rs.sanitize_dashboard(rows)
        self.assert_demo_dashboard(rows)
        self.assertNotIn("ci runner 07", joined(rows))
        self.assertNotIn("Rocky Linux 9", joined(rows))

    def test_seven_row_server_status_normalizes_apparmor_to_selinux(self):
        rows = build_dashboard(V_UBUNTU)
        card = rs.find_card(rows, "Server Status")
        self.assertIsNotNone(card)
        top, bottom, left, right = card
        labels = []
        for y in range(top + 1, bottom):
            interior = rs.text_of(rows[y])[left + 1:right].strip()
            if interior:
                labels.append(interior.split()[0])
        self.assertEqual(len(labels), 7, labels)
        self.assertIn("AppArmor", labels)
        rs.sanitize_dashboard(rows)
        status_line = next(
            rs.text_of(r) for r in rows if "SELinux" in rs.text_of(r)
            and "Enforcing (targeted)" in rs.text_of(r)
        )
        self.assertIn("SELinux", status_line)
        self.assertIn("Enforcing (targeted)", status_line)
        self.assertNotIn("AppArmor", joined(rows))

    def test_semantic_styles_and_meters_match_tui(self):
        rows = build_dashboard(V_UBUNTU)
        rs.sanitize_dashboard(rows)

        # Firewall: BORDER leader, bold GREEN ACTIVE, muted suffix.
        fw_y = next(
            y for y in range(ROWS)
            if "ACTIVE (firewalld, 6 rules)" in rs.text_of(rows[y])
        )
        fw = rows[fw_y]
        fw_text = rs.text_of(rows[fw_y])
        start = fw_text.index("ACTIVE")
        for i, ch in enumerate("ACTIVE"):
            cell = fw[start + i]
            self.assertEqual(cell[0], ch)
            self.assertEqual(cell[1], rs.GREEN)
            self.assertTrue(cell[3])
        suffix = " (firewalld, 6 rules)"
        for i, ch in enumerate(suffix):
            cell = fw[start + len("ACTIVE") + i]
            self.assertEqual(cell[0], ch)
            self.assertEqual(cell[1], rs.MUTED)
            self.assertFalse(cell[3])
        leaders = [cell for cell in fw[25:start] if cell[0] == "─"]
        self.assertTrue(leaders)
        for cell in leaders:
            self.assertEqual(cell[1], rs.BORDER)

        # Primary IP is magenta IPv4.
        ip_y = next(y for y in range(ROWS) if "192.0.2.10" in rs.text_of(rows[y]))
        ip_text = rs.text_of(rows[ip_y])
        ip_start = ip_text.index("192.0.2.10")
        for i in range(len("192.0.2.10")):
            self.assertEqual(rows[ip_y][ip_start + i][1], rs.IPV4)

        # Resource meters: 1-cell left padding, colored fills.
        card = rs.find_card(rows, "Resources")
        self.assertIsNotNone(card)
        left, right = card[2], card[3]
        ram_y = next(y for y in range(ROWS) if "RAM  3.0 GiB / 8.0 GiB" in rs.text_of(rows[y]))
        swap_y = next(y for y in range(ROWS)
                      if "Swap / ZRAM  512 MiB / 4.0 GiB" in rs.text_of(rows[y]))
        disk_y = next(y for y in range(ROWS) if "Disk /  18.4 GiB / 50.0 GiB" in rs.text_of(rows[y]))
        for y, color in ((ram_y, rs.BLUE), (swap_y, rs.GREEN), (disk_y, rs.BLUE)):
            meter = rows[y + 1]
            self.assertEqual(meter[left + 1][0], " ")
            self.assertEqual(meter[left + 2][0], "[")
            filled = [cell for cell in meter[left + 2:right] if cell[0] == "█"]
            self.assertTrue(filled)
            for cell in filled:
                self.assertEqual(cell[1], color)
            # Titles are bold FG, left-aligned one cell inside the border.
            title = rows[y]
            label_pos = next(i for i in range(left + 1, right)
                             if title[i][0] not in (" ", "│"))
            self.assertEqual(title[left + 1][0], " ")
            self.assertEqual(title[label_pos][1], FG)
            self.assertTrue(title[label_pos][3])

    def test_ubuntu_setup(self):
        rows = build_setup(V_UBUNTU)
        rs.sanitize_setup(rows)
        rs.check(rows, "setup")
        text = joined(rows)
        self.assertIn("Modules (7/9)", text)
        self.assertIn("Europe/Rome", text)
        self.assertIn("en_GB.UTF-8", text)
        self.assertNotIn("fv-az", text)
        self.assertNotIn("Etc/UTC", text)
        self.assertNotIn("C.UTF-8", text)
        self.assertIn("Fedora 41 • vps-01", text)

        marks = []
        for y in range(4, 13):
            marks += re.findall(r"\[([ ✓])\]", rs.text_of(rows[y]))
        self.assertEqual(marks, [" ", "✓", "✓", "✓", "✓", "✓", "✓", "✓", " "])

        for y in (9, 11, 12):
            line = rs.text_of(rows[y])
            self.assertEqual(line[147], "│")
            self.assertIn("─", line)
        self.assertIn("Europe/Rome", rs.text_of(rows[9]))
        self.assertIn("vps-01", rs.text_of(rows[11]))
        self.assertIn("en_GB.UTF-8", rs.text_of(rows[12]))

    def test_setup_leader_and_value_styles(self):
        rows = build_setup(V_UBUNTU)
        rs.sanitize_setup(rows)
        tz_line = rs.text_of(rows[9])
        start = tz_line.index("Europe/Rome")
        for i in range(len("Europe/Rome")):
            cell = rows[9][start + i]
            self.assertEqual(cell[0], "Europe/Rome"[i])
            self.assertEqual(cell[1], rs.FG)
        leaders = [cell for cell in rows[9][start - 10:start] if cell[0] == "─"]
        self.assertTrue(leaders)
        for cell in leaders:
            self.assertEqual(cell[1], rs.BORDER)
        # Module checkmarks: GREEN checked, MUTED unchecked.
        row4 = rs.text_of(rows[4])
        row5 = rs.text_of(rows[5])
        row12 = rs.text_of(rows[12])
        m4 = re.search(r"\[([ ✓])\]", row4)
        m5 = re.search(r"\[([ ✓])\]", row5)
        m12 = re.search(r"\[([ ✓])\]", row12)
        self.assertEqual(rows[4][m4.start() + 1][0], " ")
        self.assertEqual(rows[4][m4.start() + 1][1], rs.MUTED)
        self.assertEqual(rows[5][m5.start() + 1][0], "✓")
        self.assertEqual(rows[5][m5.start() + 1][1], rs.GREEN)
        self.assertEqual(rows[12][m12.start() + 1][0], " ")
        self.assertEqual(rows[12][m12.start() + 1][1], rs.MUTED)

    def test_rocky_setup(self):
        rows = build_setup(V_ROCKY)
        rs.sanitize_setup(rows)
        rs.check(rows, "setup")
        text = joined(rows)
        self.assertNotIn("Rocky Linux 9", text)
        self.assertNotIn("ci runner 07", text)
        self.assertNotIn("America/Denver", text)
        self.assertIn("Europe/Rome", text)
        self.assertIn("vps-01", text)
        self.assertIn("en_GB.UTF-8", text)
        marks = []
        for y in range(4, 13):
            marks += re.findall(r"\[([ ✓])\]", rs.text_of(rows[y]))
        self.assertEqual(marks, [" ", "✓", "✓", "✓", "✓", "✓", "✓", "✓", " "])
        # Empty Locale value still gets replaced, keeping the right border.
        self.assertEqual(rs.text_of(rows[12])[147], "│")

    def test_header_runner_badge_is_sanitized_preserving_width(self):
        lines = blank_lines()
        write(lines, 1, 0, "│ ◆ temper v0.6.0-pre.22  SECURITY › SELinux        👤 runner  [i] About │")
        rows = to_rows(lines)
        before = rs.text_of(rows[1])
        rs.sanitize_common(rows)
        rs.check(rows, "dashboard")
        after = rs.text_of(rows[1])
        self.assertEqual(len(before), len(after))
        self.assertNotIn("runner", after)
        self.assertIn("👤 root  [i] About", after)
        self.assertEqual(
            after.index("👤 root") + len("👤 root"),
            before.index("runner") + len("runner"),
        )

        lines = blank_lines()
        write(lines, 1, 0, "│ temper  SYSTEM › Containers           user: runner  [i] About │")
        rows = to_rows(lines)
        before = rs.text_of(rows[1])
        rs.sanitize_common(rows)
        rs.check(rows, "dashboard")
        after = rs.text_of(rows[1])
        self.assertEqual(len(before), len(after))
        self.assertNotIn("runner", after)
        self.assertIn("user: root  [i] About", after)
        self.assertEqual(
            after.index("user: root") + len("user: root"),
            before.index("runner") + len("runner"),
        )

    def test_header_strips_update_pill_before_right_aligned_root(self):
        cases = [
            ("[↑ v0.7.0]", "👤 "),
            ("[^ v0.7.0]", "user: "),
        ]
        for pill, marker in cases:
            lines = blank_lines()
            write(
                lines, 1, 0,
                f"│ ◆ temper v0.6.0-pre.22  SECURITY › SELinux   {pill} {marker}runner  [i] About │",
            )
            rows = to_rows(lines)
            before = rs.text_of(rows[1])
            rs.sanitize_common(rows)
            rs.check(rows, "dashboard")
            after = rs.text_of(rows[1])
            self.assertEqual(len(before), len(after))
            self.assertNotIn(pill, after)
            self.assertNotIn("[↑", after)
            self.assertNotIn("[^", after)
            self.assertNotIn("runner", after)
            self.assertIn(marker + "root  [i] About", after)
            self.assertEqual(
                after.index(marker + "root") + len(marker + "root"),
                before.index("runner") + len("runner"),
            )

    def test_header_any_leaked_username_is_normalized_to_bold_amber_root(self):
        cases = [
            ("│ ◆ temper v0.6.0-pre.22  SECURITY › SELinux        👤 ubuntu-ci  [i] About │",
             "👤 ", "ubuntu-ci"),
            ("│ temper  SYSTEM › Containers           user: alice  [i] About │",
             "user: ", "alice"),
        ]
        for line_text, marker, username in cases:
            lines = blank_lines()
            write(lines, 1, 0, line_text)
            rows = to_rows(lines)
            before = rs.text_of(rows[1])
            rs.sanitize_common(rows)
            rs.check(rows, "dashboard")
            after = rs.text_of(rows[1])
            self.assertEqual(len(before), len(after))
            self.assertNotIn(username, after)
            self.assertIn(marker + "root", after)
            text, indices = cells_with_indices(rows[1])
            root_at = text.index(marker + "root") + len(marker)
            for k, ch in enumerate("root"):
                cell = rows[1][indices[root_at + k]]
                self.assertEqual(cell[0], ch)
                self.assertEqual(cell[1], rs.AMBER)
                self.assertTrue(cell[3])

    def test_sanitize_common_finds_telemetry_dynamically(self):
        lines = blank_lines()
        write(lines, 27, 0, telemetry_line(V_UBUNTU))
        rows = to_rows(lines)
        rs.sanitize_common(rows)
        rs.check(rows, "common")
        line = rs.text_of(rows[27])
        self.assertIn("CPU [", line)
        self.assertIn("3.0/8.0G", line)
        self.assertIn("18/50G", line)
        self.assertIn("Fedora 41 • vps-01", line)
        self.assertNotIn("Ubuntu 24", line)
        self.assertNotIn("fv-az", line)
        self.assertNotIn("820M", line)
        self.assertNotIn("44.5/72.4G", line)
        # Untouched neighboring rows stay blank.
        self.assertEqual(rs.text_of(rows[26]).strip(), "")

    def test_telemetry_without_load_is_rebuilt_regardless_of_separator_count(self):
        for os_host in ("Ubuntu 24.04 • runnervmee2he", "Ubuntu 26.04 • runnervmee2he"):
            lines = blank_lines()
            write(lines, 34, 0, telemetry_line_no_load(os_host))
            rows = to_rows(lines)
            rs.sanitize_common(rows)
            rs.check(rows, "telemetry")
            line = rs.text_of(rows[34])
            self.assertEqual(len(line), W)
            self.assertEqual(line[0], "│")
            self.assertEqual(line[-1], "│")
            self.assertIn("CPU [", line)
            self.assertIn("Fedora 41 • vps-01", line)
            self.assertNotIn("Ubuntu ", line)
            self.assertNotIn("runnervmee2he", line)
            self.assertNotIn("runnervm", line)

    def test_sanitize_common_normalizes_apparmor_sidebar_label(self):
        lines = blank_lines()
        write(lines, 7, 0, "│   └─ AppArmor            │")
        rows = to_rows(lines)
        before = rs.text_of(rows[7])
        idx = before.index("AppArmor")
        for k in range(len("AppArmor")):
            rows[7][idx + k] = (rows[7][idx + k][0], rs.GREEN, BG, True)
        rs.sanitize_common(rows)
        after = rs.text_of(rows[7])
        self.assertEqual(len(before), len(after))
        self.assertEqual(after[idx:idx + len("SELinux ")], "SELinux ")
        self.assertNotIn("AppArmor", joined(rows))
        for k in range(len("AppArmor")):
            cell = rows[7][idx + k]
            self.assertEqual(cell[1], rs.GREEN)
            self.assertEqual(cell[2], BG)
            self.assertTrue(cell[3])

    def test_renderer_two_pass_background_does_not_overwrite_wide_glyph(self):
        path = os.path.join(HERE, "render.py")
        try:
            spec = importlib.util.spec_from_file_location("temper_render", path)
            rmod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(rmod)
            renderer = rmod.Renderer()
        except Exception as exc:  # Pillow or JetBrains Mono unavailable
            self.skipTest(f"render.py unavailable: {exc}")
        base_bg = (11, 17, 28)
        select_bg = (37, 99, 235)
        fg = (226, 232, 240)
        rows = [[
            ("👤", fg, base_bg, False),
            ("", fg, select_bg, False),
        ]]
        img = renderer.draw(rows, base_bg, cols=2)
        x0 = rmod.PAD_X + renderer.cw
        y0 = rmod.PAD_Y
        # The wide glyph drawn from column 0 spills into column 1; the
        # SELECT_BG background of column 1 must be painted first so it never
        # slices that glyph in half.
        ink_found = any(
            img.getpixel((xx, yy)) not in (select_bg, base_bg)
            for yy in range(y0, y0 + renderer.ch)
            for xx in range(x0, x0 + renderer.cw)
        )
        self.assertTrue(ink_found, "SELECT_BG cell overwrote the glyph from the previous cell")
        bg_found = any(
            img.getpixel((xx, yy)) == select_bg
            for yy in range(y0, y0 + renderer.ch)
            for xx in range(x0, x0 + renderer.cw)
        )
        self.assertTrue(bg_found, "SELECT_BG background missing in the second cell")


if __name__ == "__main__":
    unittest.main()
