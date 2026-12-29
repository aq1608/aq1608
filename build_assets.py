"""Rebuilds assets/*.svg. Edit the text below, then run: python build_assets.py
Lettering is converted to outlines because GitHub blocks web fonts in README images."""
import math, struct
from pathlib import Path

OUT = Path(__file__).parent / "assets"
FONTS = Path(__file__).parent / "fonts"  # from Google Fonts

# ---------- editable text ----------
NAME = "Pearlyn"
TOPICS = "RED TEAMING / AGENTIC AI"
HEADLINE = ("PROBE.", "BREAK.")
ACCENT_WORD = "Strengthen."
INTRO = f"I\u2019m {NAME}. I test how software and AI agents can be attacked, and build tools to defend them."
EMAIL = "pearlynowyanzhen@gmail.com"  # also in the README contact link
ABOUT = "I approach security from the attacker\u2019s side, with a focus on AI agents."
HACKATHON = "Kiroween 2026 \u2013 Atlantis: Lost Souls, a first-person horror game playable in the browser."
PROJECTS = [  # file, title, category, colour, art, description (about 3 lines fit)
    ("soc", "Multi-Agent SOC", "Agentic AI", "blueprint", "graph", "Red-teams a chain of AI security agents with prompt injection, then blocks the attack by tracking where evidence came from. Team project."),
    ("vulnflow", "VulnFlow", "Red team", "signal", "window", "Scans web apps for flaws such as XSS and SQL injection using a real browser, with optional AI analysis of the results. Team project."),
    ("labkit", "Labkit", "Red team", "data", "window", "Runs and organises enumeration for penetration-testing labs, from network scans to Active Directory, and compiles notes into a report."),
    ("forensics", "Blockchain Forensics", "Security", "signal", "radar", "Flags suspected Bitcoin money laundering, traces where the funds went, and explains each finding in a report. Team project."),
    # Not shown at the moment:
    # ("atlantis", "Atlantis: Lost Souls", "Games", "data", "window", "A first-person horror game you can play in the browser, built with a Godot addon that recreates PlayStation 1 graphics. Made for Kiroween 2026."),
    # ("kfc", "KFC: Keep Finding Chickens", "CTF", "signal", "window", "A capture-the-flag platform with 20 challenges across eight categories, including web, pwn, crypto and reversing."),
]
# ---------- design colours ----------
C = dict(paper="#100e18", panel="#181522", ink="#f5efff", muted="#c5bad3",
         blueprint="#c6a4ff", signal="#ff819d", data="#91c4ff", rule="#514461")
GLOW = dict(signal=("#40172e", "#17111e"), blueprint=("#342767", "#141323"), data=("#152f61", "#101625"))


class Font:
    """Minimal TrueType outline reader."""
    def __init__(self, file):
        d = self.d = (FONTS / file).read_bytes()
        self.t = {d[o:o+4].decode(): struct.unpack(">I", d[o+8:o+12])[0]
                  for o in range(12, 12 + 16 * self.u(4), 16)}
        self.upm = self.u(self.t["head"] + 18)
        self.long = self.u(self.t["head"] + 50)
        self.nh = self.u(self.t["hhea"] + 34)
        c = self.t["cmap"]
        subs = [c + struct.unpack(">I", d[c+8+8*i:c+12+8*i])[0] for i in range(self.u(c + 2))]
        s = next(x for x in subs if self.u(x) == 4)
        n = self.u(s + 6) // 2
        self.map = {}
        for i in range(n):
            end, start = self.u(s+14+2*i), self.u(s+16+2*n+2*i)
            delta, rp = self.u(s+16+4*n+2*i), s+16+6*n+2*i
            ro = self.u(rp)
            for ch in range(start, end + 1):
                g = self.u(rp + ro + 2*(ch-start)) if ro else ch
                self.map[ch] = (g + delta) & 0xFFFF if g or not ro else 0

    def u(self, o): return struct.unpack(">H", self.d[o:o+2])[0]
    def s(self, o): return struct.unpack(">h", self.d[o:o+2])[0]
    def adv(self, g): return self.u(self.t["hmtx"] + 4 * min(g, self.nh - 1))

    def contours(self, g):
        l = self.t["loca"]
        a, b = ((struct.unpack(">II", self.d[l+4*g:l+4*g+8])) if self.long
                else (2*self.u(l+2*g), 2*self.u(l+2*g+2)))
        if a == b: return []
        p = self.t["glyf"] + a
        nc = self.s(p); p += 10
        if nc < 0:
            out = []
            while True:
                fl, sub = self.u(p), self.u(p+2); p += 4
                if fl & 1: dx, dy = self.s(p), self.s(p+2); p += 4
                else: dx, dy = struct.unpack(">bb", self.d[p:p+2]); p += 2
                m = [1, 0, 0, 1]
                f = lambda o: self.s(o) / 16384
                if fl & 8: m = [f(p), 0, 0, f(p)]; p += 2
                elif fl & 64: m = [f(p), 0, 0, f(p+2)]; p += 4
                elif fl & 128: m = [f(p), f(p+2), f(p+4), f(p+6)]; p += 8
                out += [[(x*m[0]+y*m[2]+dx, x*m[1]+y*m[3]+dy, on) for x, y, on in c] for c in self.contours(sub)]
                if not fl & 32: return out
        ends = [self.u(p+2*i) for i in range(nc)]; p += 2*nc
        p += 2 + self.u(p)
        flags = []
        while len(flags) <= ends[-1]:
            f = self.d[p]; p += 1; flags.append(f)
            if f & 8: flags += [f] * self.d[p]; p += 1
        axes = []
        for short, same in ((2, 16), (4, 32)):
            v, vals = 0, []
            for f in flags:
                if f & short: v += self.d[p] if f & same else -self.d[p]; p += 1
                elif not f & same: v += self.s(p); p += 2
                vals.append(v)
            axes.append(vals)
        pts = [(x, y, f & 1) for x, y, f in zip(*axes, flags)]
        return [pts[i:j+1] for i, j in zip([0] + [e+1 for e in ends], ends)]

    def width(self, text, size, track=0):
        return sum(self.adv(self.map.get(ord(c), 0)) * size/self.upm + track*size for c in text)

    def path(self, text, x, y, size, track=0):
        k, out = size / self.upm, []
        for ch in text:
            g = self.map.get(ord(ch), 0)
            for c in self.contours(g):
                q = [(x + a*k, y - b*k, on) for a, b, on in c]
                mid = lambda a, b: ((a[0]+b[0])/2, (a[1]+b[1])/2, 1)
                i = next((i for i, v in enumerate(q) if v[2]), None)
                q = q[i:] + q[:i] if i is not None else [mid(q[-1], q[0])] + q
                s = f"M{q[0][0]:.1f} {q[0][1]:.1f}"
                q.append(q[0]); n = 1
                while n < len(q):
                    a = q[n]
                    if a[2]: s += f"L{a[0]:.1f} {a[1]:.1f}"; n += 1
                    else:
                        b = q[n+1]; e = b if b[2] else mid(a, b)
                        s += f"Q{a[0]:.1f} {a[1]:.1f} {e[0]:.1f} {e[1]:.1f}"; n += 2 if b[2] else 1
                out.append(s + "Z")
            x += self.adv(g) * k + track * size
        return "".join(out)


DISPLAY, ACCENT = Font("BarlowCondensed-Bold.ttf"), Font("PlayfairDisplay-SemiBoldItalic.ttf")
SANS, SANSB, MONO = Font("Geist-Regular.ttf"), Font("Geist-SemiBold.ttf"), Font("GeistMono-Medium.ttf")


def text(f, s, x, y, size, fill, track=0): return f'<path fill="{fill}" d="{f.path(s, x, y, size, track)}"/>'

def wrap(f, s, size, width, track=0):
    lines = [""]
    for w in s.split():
        t = (lines[-1] + " " + w).strip()
        if f.width(t, size, track) <= width: lines[-1] = t
        else: lines.append(w)
    return lines

def para(f, s, x, y, size, lead, width, fill, track=0):
    return "".join(text(f, l, x, y + i*lead, size, fill, track) for i, l in enumerate(wrap(f, s, size, width, track)))

def dotted(s, x, y, size):  # heading with the pink full stop
    return text(DISPLAY, s, x, y, size, C["ink"], -.015) + text(DISPLAY, ".", x + DISPLAY.width(s, size, -.015), y, size, C["signal"])

def icon(d, x, y, size, col): return f'<path transform="translate({x} {y}) scale({size/24})" d="{d}" fill="none" stroke="{col}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>'
MARK, ARROW = "m7 7-5 5 5 5m10-10 5 5-5 5m-3-13-4 16", "M6 18 18 6M8 6h10v10"

def save(name, w, h, label, body, bg="paper"):
    label = label.replace("&", "&amp;")
    (OUT / f"{name}.svg").write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img"><title>{label}</title>'
        f'<rect x=".5" y=".5" width="{w-1}" height="{h-1}" rx="12" fill="{C[bg]}" stroke="{C["rule"]}"/>{body}</svg>', encoding="utf-8")

def orbit(x, y, size):
    loops = "".join(f'<ellipse cx="170" cy="170" rx="{123+9*math.sin(a*2):.2f}" ry="{39+17*math.sin(a*2+.45):.2f}" transform="rotate({math.degrees(a):.2f} 170 170)"/>'
                    for a in (i*math.pi/27 for i in range(27)))
    return f'''<defs><linearGradient id="o" x1="15" y1="285" x2="313" y2="45" gradientUnits="userSpaceOnUse"><stop stop-color="#ff679f"/><stop offset=".48" stop-color="#ab64ff"/><stop offset="1" stop-color="#57adff"/></linearGradient><radialGradient id="g"><stop stop-color="#5e2194" stop-opacity=".33"/><stop offset=".68" stop-color="#5e2194" stop-opacity="0"/></radialGradient></defs>
<g transform="translate({x} {y}) scale({size/340})" fill="none"><circle cx="170" cy="170" r="290" fill="url(#g)"/><g stroke="{C['blueprint']}" stroke-width=".65" opacity=".42"><circle cx="170" cy="170" r="152" stroke-dasharray="2 5"/><circle cx="170" cy="170" r="141"/><path d="M170 18v304M18 170h304M62 62l216 216m0-216L62 278" stroke-dasharray="3 7"/></g><g stroke="url(#o)" stroke-width=".95">{loops}</g><path stroke="{C['blueprint']}" stroke-width="1.2" d="M170 3v12m-6-6h12m-6 316v12m-6-6h12M3 170h12m-6-6v12m316-6h12m-6-6v12"/><circle cx="170" cy="170" r="3" fill="#f5ddff"/><circle cx="64" cy="276" r="3" fill="#ff769a"/><circle cx="277" cy="64" r="3" fill="#75b6ff"/></g>'''

def art(kind, col):
    dots = lambda pts: "".join(f'<circle cx="{x}" cy="{y}" r="{r}" fill="{col}"/>' for x, y, r in pts)
    if kind == "radar":
        return f'<g opacity=".36"><circle cx="160" cy="84" r="62"/><circle cx="160" cy="84" r="46"/><circle cx="160" cy="84" r="30"/><path d="M160 10v148M85 84h150m-127-52 104 104m0-104L108 136" stroke-dasharray="3 5"/></g><path d="M160 84V22a62 62 0 0 1 58 39l-58 23Z" fill="{col}" fill-opacity=".18"/><path d="M30 100h45l12-14 9 11 13-37 13 56 13-25h19l10-13 12 22h33l9-11 12 11h60" stroke-linejoin="round"/>' + dots([(195,52,4),(122,116,3)])
    if kind == "graph":
        return f'<g stroke-opacity=".6"><path d="m160 18 87 34v65l-87 34-87-34V52l87-34Zm0 0v133m87-99L73 117m0-65 174 65M73 52l87 31 87-31M73 117l87-34 87 34"/><path d="m160 47 48 19v36l-48 19-48-19V66l48-19Z" fill="{col}" fill-opacity=".12"/></g>' + dots([(160,18,4),(247,52,4),(247,117,4),(160,151,4),(73,117,4),(73,52,4),(160,83,8),(112,66,4),(208,102,4)])
    return f'<rect x="54" y="22" width="212" height="124" rx="10" fill="#111a2e"/><path d="M54 47h212" opacity=".5"/><path d="M86 71l-10 8 10 8m16-16 10 8-10 8m-6-11-4 7" stroke-linecap="round" stroke-linejoin="round"/><path d="M127 74h83m-83 10h51m-95 21h114m-114 12h72m9 0h51" opacity=".55" stroke-width="3" stroke-linecap="round"/><path d="M207 105h22m-43-21h44" stroke="#ff86aa" stroke-width="3" stroke-linecap="round"/>' + dots([(73,34,2.5),(84,34,2.5),(95,34,2.5)])

def hero(name, w, h, x, big, acc, y, body, bw, orb):
    grad = f'<defs><linearGradient id="t" gradientUnits="userSpaceOnUse" x1="{x}" y1="0" x2="{x+ACCENT.width(ACCENT_WORD, acc, -.065):.0f}" y2="0"><stop stop-color="#ff83a9"/><stop offset=".5" stop-color="#c292ff"/><stop offset="1" stop-color="#79b4ff"/></linearGradient></defs>'
    b = icon(MARK, x, 26, 22, C["blueprint"]) + text(SANSB, NAME, x+32, 43, 17, C["ink"], -.02) + text(SANSB, ".", x+32+SANSB.width(NAME, 17, -.02), 43, 17, C["blueprint"])
    b += f'<path d="M0 74.5h{w}" stroke="{C["rule"]}"/>' + orbit(*orb) + grad
    b += f'<circle cx="{x+4}" cy="{y-5}" r="4" fill="{C["signal"]}"/>' + text(MONO, TOPICS, x+20, y, 15, C["blueprint"], .12)
    y += big*.72 + 30
    for line in HEADLINE if w < 600 else (" ".join(HEADLINE),):
        b += text(DISPLAY, line, x-3, y, big, C["ink"], -.025); y += big*.86
    y += acc*.86 - big*.86 + 14
    b += text(ACCENT, ACCENT_WORD, x, y, acc, "url(#t)", -.065)
    b += para(SANS, INTRO, x, y+58, body, body*1.6, bw, C["muted"])
    save(name, w, h, " ".join(HEADLINE).title() + " " + ACCENT_WORD, b)

OUT.mkdir(exist_ok=True)
hero("hero", 846, 448, 40, 100, 82, 128, 17, 430, (548, 126, 262))
hero("hero-mobile", 410, 840, 24, 122, 74, 112, 17, 362, (75, 552, 260))

def heading(name, eyebrow, title, w=846):
    save(name, w, 144, title, text(MONO, eyebrow, 40 if w > 600 else 24, 42, 15, C["data"], .12) + dotted(title.upper(), 38 if w > 600 else 22, 112, 66 if w > 600 else 47))
heading("projects", "01 / PROJECT LAB", "Selected projects")
heading("projects-mobile", "01 / PROJECT LAB", "Selected projects", 410)

for f, title, cat, col, kind, desc in PROJECTS:
    c, (g1, g2) = C[col], GLOW[col]
    size = min(32, 32 * 318 / DISPLAY.width(title.upper(), 32, .01))
    tag = MONO.width(cat.upper(), 12, .04)
    b = f'''<defs><clipPath id="c"><path d="M1 241V12.500A11.500 11.500 0 0 1 12.500 1h385A11.500 11.500 0 0 1 409 12.500V241Z"/></clipPath><radialGradient id="g"><stop stop-color="{g1}"/><stop offset="1" stop-color="{g2}"/></radialGradient><pattern id="p" width="15" height="15" patternUnits="userSpaceOnUse"><circle cx="7.500" cy="7.500" r=".8" fill="{c}"/></pattern></defs><g clip-path="url(#c)"><path fill="url(#g)" d="M0 0h410v241H0z"/><path fill="url(#p)" opacity=".2" d="M0 0h410v241H0z"/></g><g transform="translate(37 32) scale(1.05)" fill="none" stroke="{c}" stroke-width="1.5">{art(kind, c)}</g>'''
    b += f'<rect x="12.500" y="12.500" width="{tag+16:.1f}" height="24" rx="4" fill="{C["paper"]}" stroke="{C["rule"]}"/>' + text(MONO, cat.upper(), 20.5, 29, 12, C["ink"], .04)
    b += f'<path d="M0 241.500h410" stroke="{C["rule"]}"/>' + text(DISPLAY, title.upper(), 16, 285, size, C["ink"], .01)
    b += f'<circle cx="376" cy="274" r="17.500" fill="none" stroke="{C["rule"]}"/>' + icon(ARROW, 367.5, 265.5, 17, C["blueprint"])
    b += para(SANS, desc, 16, 317, 15, 23, 378, C["muted"])
    save(f"project-{f}", 410, 386, f"{title} ({cat})", b, "panel")

for name, w, x in (("hackathon", 846, 40), ("hackathon-mobile", 410, 24)):
    n = len(wrap(SANS, HACKATHON, 17, w-2*x-30))
    save(name, w, 74 + n*27, "Hackathon", text(MONO, "HACKATHON", x, 42, 15, C["data"], .12)
         + para(SANS, HACKATHON, x, 74, 17, 27, w-2*x-30, C["ink"]) + icon(ARROW, w-x-17, 28, 17, C["blueprint"]))
for name, w, x, size in (("about", 846, 40, 54), ("about-mobile", 410, 24, 41)):
    h = round(78 + size*.5 + (len(wrap(DISPLAY, ABOUT, size, w-2*x, -.015)) - 1)*size*1.08 + 36)
    save(name, w, h, "About me", icon(MARK, x, 26, 20, C["data"]) + text(MONO, "02 / ABOUT ME", x+32, 42, 15, C["data"], .12)
         + para(DISPLAY, ABOUT, x, 78+size*.5, size, size*1.08, w-2*x, C["ink"], -.015), "panel")
for name, w, x, size in (("contact", 846, 40, 32), ("contact-mobile", 410, 24, 21)):
    end = SANSB.width(EMAIL, size)
    save(name, w, 126, "Contact", text(MONO, "03 / CONTACT", x, 42, 15, C["data"], .12) + text(SANSB, EMAIL, x, 86, size, C["ink"])
         + icon(ARROW, x+end+8, 86-size*.75, size*.85, C["blueprint"]) + f'<path d="M{x} 98.500h{end+8+size*.85:.0f}" stroke="{C["blueprint"]}"/>')
