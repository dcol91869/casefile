"""Render the casefile banner (1280x640 GitHub social-preview size, saved at 2x).

    python docs/assets/make_banner.py   # needs: pip install cairosvg
"""

from pathlib import Path

import cairosvg

W, H = 1280, 640
BG, INK, MUTED, GRID, CARD = "#0B111F", "#E9EDF5", "#8B95AA", "#19212F", "#111A2C"
RED, AMBER, TEAL, BLUE, VIOLET, GREEN = "#F87171", "#F5B942", "#2DD4BF", "#60A5FA", "#A78BFA", "#4ADE80"
OUT = Path(__file__).parent
MONO, SANS = "DejaVu Sans Mono", "Inter"

s: list[str] = []
a = s.append
a(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">')
a('<defs><radialGradient id="g" cx="74%" cy="46%" r="62%"><stop offset="0" stop-color="#18243F"/>'
  f'<stop offset="1" stop-color="{BG}"/></radialGradient></defs>')
a(f'<rect width="{W}" height="{H}" fill="url(#g)"/>')
for x in range(20, W, 32):
    for y in range(20, H, 32):
        a(f'<circle cx="{x}" cy="{y}" r="1" fill="{GRID}"/>')

# ---- mark: case folder with a timeline inside
mx, my = 80, 160
a(f'<g transform="translate({mx},{my})">'
  f'<path d="M0 10 h24 l8 -10 h44 v66 h-76 z" fill="none" stroke="{INK}" stroke-width="5" stroke-linejoin="round"/>'
  f'<line x1="14" y1="24" x2="14" y2="56" stroke="{MUTED}" stroke-width="3"/>'
  f'<circle cx="14" cy="26" r="5" fill="{RED}"/><circle cx="14" cy="40" r="5" fill="{AMBER}"/>'
  f'<circle cx="14" cy="54" r="5" fill="{TEAL}"/>'
  f'<rect x="26" y="23" width="36" height="5" rx="2.5" fill="{MUTED}"/>'
  f'<rect x="26" y="37" width="28" height="5" rx="2.5" fill="{MUTED}"/>'
  f'<rect x="26" y="51" width="32" height="5" rx="2.5" fill="{MUTED}"/></g>')
a(f'<text x="80" y="{my + 150}" font-family="Inter Display" font-weight="800" font-size="84" fill="{INK}" '
  f'letter-spacing="-2">casefile</text>')
a(f'<text x="80" y="{my + 198}" font-family="{SANS}" font-weight="500" font-size="27" fill="{MUTED}">'
  f'AI incident investigation</text>')
a(f'<text x="80" y="{my + 232}" font-family="{SANS}" font-weight="500" font-size="27" fill="{MUTED}">'
  f'where every claim cites its evidence</text>')
chips = ["Read-only tools", "MITRE ATT&amp;CK", "Chain of custody", "Injection-aware"]
x, y = 80, my + 294
for c in chips:
    w = len(c.replace("&amp;", "&")) * 9.6 + 34
    if x + w > 590:
        x, y = 80, y + 46
    a(f'<rect x="{x}" y="{y - 24}" width="{w}" height="34" rx="17" fill="{CARD}" stroke="#27324A"/>')
    a(f'<text x="{x + 15}" y="{y - 1}" font-family="{SANS}" font-weight="600" font-size="16" fill="#C9D1E3">{c}</text>')
    x += w + 10

# ---- right: investigation timeline across two hosts
cx = 690
a(f'<rect x="{cx - 20}" y="70" width="580" height="490" rx="16" fill="{CARD}" stroke="#25304A"/>')
a(f'<text x="{cx + 6}" y="96" font-family="{MONO}" font-size="14" fill="{MUTED}">CASE EDR-55120 · timeline (UTC)</text>')
a(f'<rect x="{cx + 380}" y="78" width="160" height="28" rx="14" fill="none" stroke="{GREEN}" stroke-width="2"/>')
a(f'<text x="{cx + 460}" y="97" text-anchor="middle" font-family="{SANS}" font-weight="700" font-size="13" '
  f'fill="{GREEN}">✓ 11/11 grounded</text>')

rows = [
    ("09:12", "T1566.001", "Phishing attachment", "E00438", RED, "WS-JCHEN-07"),
    ("09:15", "T1059.001", "Encoded PowerShell", "E00440", AMBER, None),
    ("09:17", "T1071.001", "C2 beacon · 60 s", "25 events", VIOLET, None),
    ("09:40", "T1003.001", "LSASS access", "E00471", RED, None),
    ("09:52", "T1021.001", "RDP · adm.svc_backup", "E00472", BLUE, "FS-01"),
    ("10:05", "T1560.001", "Archive finance share", "E00473", AMBER, None),
    ("10:18", "T1567.002", "2.31 GB exfiltrated", "E00475", RED, None),
]
y0, step = 140, 52
line_x = cx + 96
a(f'<line x1="{line_x}" y1="{y0 - 10}" x2="{line_x}" y2="{y0 + step * (len(rows) - 1) + 10}" '
  f'stroke="#33405C" stroke-width="3"/>')
for i, (t, tid, what, ev, col, host) in enumerate(rows):
    y = y0 + i * step
    if host:
        a(f'<text x="{cx + 6}" y="{y - 22 if i else y - 20}" font-family="{MONO}" font-size="11" fill="{TEAL}" '
          f'letter-spacing="1">{host}</text>')
    a(f'<text x="{cx + 6}" y="{y + 5}" font-family="{MONO}" font-size="14" fill="{MUTED}">{t}</text>')
    a(f'<circle cx="{line_x}" cy="{y}" r="8" fill="{BG}" stroke="{col}" stroke-width="3"/>')
    a(f'<text x="{line_x + 22}" y="{y - 3}" font-family="{SANS}" font-weight="600" font-size="16" fill="{INK}">{what}</text>')
    a(f'<text x="{line_x + 22}" y="{y + 15}" font-family="{MONO}" font-size="12" fill="{MUTED}">{tid}</text>')
    ew = len(ev) * 7.4 + 20
    a(f'<rect x="{cx + 540 - ew}" y="{y - 13}" width="{ew}" height="24" rx="6" fill="#0B1322" stroke="#2B3854"/>')
    a(f'<text x="{cx + 540 - ew / 2}" y="{y + 4}" text-anchor="middle" font-family="{MONO}" font-size="12" '
      f'fill="#B7C1D6">{ev}</text>')
# excluded lead
ey = y0 + len(rows) * step + 18
a(f'<line x1="{cx}" y1="{ey - 22}" x2="{cx + 540}" y2="{ey - 22}" stroke="#25304A"/>')
a(f'<text x="{cx + 6}" y="{ey + 6}" font-family="{MONO}" font-size="12" fill="{MUTED}">EXCLUDED</text>')
a(f'<text x="{line_x + 22}" y="{ey + 6}" font-family="{SANS}" font-size="15" fill="{MUTED}">'
  f'IT admin encoded PowerShell</text>')
a(f'<line x1="{line_x + 20}" y1="{ey + 1}" x2="{line_x + 238}" y2="{ey + 1}" stroke="{MUTED}" stroke-width="1.5"/>')
a(f'<text x="{cx + 540}" y="{ey + 6}" text-anchor="end" font-family="{MONO}" font-size="12" fill="{MUTED}">'
  f'no link to case</text>')
a("</svg>")

svg = "\n".join(s)
(OUT / "casefile-banner.svg").write_text(svg)
cairosvg.svg2png(bytestring=svg.encode(), write_to=str(OUT / "casefile-banner.png"), output_width=W * 2,
                 output_height=H * 2)
