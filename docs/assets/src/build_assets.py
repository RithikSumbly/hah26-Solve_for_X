#!/usr/bin/env python3
"""Builds the README's animated SVGs in docs/assets/ from BRAND.md: the palette tokens, the three brand faces
(read from site/public/fonts and outlined, because an SVG shown as an image on GitHub cannot load web fonts),
and the antibody geometry the site itself uses (site/src/gl/antibody-geom.ts, ported below).

Animation is SMIL only (GitHub shows SVGs as images: no scripts run). Every duration sits on the brand's
90 BPM grid (one beat = 2/3 s); transitions use the brand ease-out, cubic-bezier(0.22, 1, 0.36, 1).

Run from anywhere:  python3 docs/assets/src/build_assets.py [--out DIR]
Needs fontTools and brotli (pip install fonttools brotli).
"""
import argparse
import math
import os
import random
import re
import sys

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("MITHRIDATE_ROOT") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FONTS = os.path.join(ROOT, "site", "public", "fonts")

# BRAND.md section 2. One accent, one meaning: gold is ours, cyan is only ever the attack.
P0, P1, P2 = "#140B10", "#1E1017", "#2A1520"
IVORY, PEARL, BLUSH = "#F2EAE3", "#EADFD8", "#C98E8B"
GOLD, GOLDHI, CYAN = "#E8B04B", "#F7D88F", "#5FE0D6"

BEAT = 60 / 90          # BRAND.md section 4: events quantised to a 90 BPM grid
EASE = "0.22 1 0.36 1"  # the one ease-out
DRIFT = "0.45 0 0.55 1"  # viscous in-out for drifting (zero speed at each keyframe, nothing snaps)
LIN = "0 0 1 1"


def mix(a, b, t):
    a, b = a.lstrip("#"), b.lstrip("#")
    ca = [int(a[i:i + 2], 16) for i in (0, 2, 4)]
    cb = [int(b[i:i + 2], 16) for i in (0, 2, 4)]
    return "#" + "".join(f"{round(x + (y - x) * t):02X}" for x, y in zip(ca, cb))


def n(v, p=1):
    s = f"{v:.{p}f}"
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def secs(t):
    return n(t, 3) + "s"


# ----------------------------------------------------------------------------------------------- type
class Face:
    """A static instance of a brand variable font, with outlines, advances and GPOS pair kerning."""

    def __init__(self, file, axes, key):
        font = TTFont(os.path.join(FONTS, file))
        self.font = instancer.instantiateVariableFont(font, axes)
        self.key = key
        self.upm = self.font["head"].unitsPerEm
        self.cmap = self.font.getBestCmap()
        self.gs = self.font.getGlyphSet()
        self.adv = {g: m[0] for g, m in self.font["hmtx"].metrics.items()}
        self._paths = {}
        self._kc = {}
        self._subs = self._kern_subtables()

    def _kern_subtables(self):
        if "GPOS" not in self.font:
            return []
        gpos = self.font["GPOS"].table
        idx = set()
        for fr in gpos.FeatureList.FeatureRecord:
            if fr.FeatureTag == "kern":
                idx.update(fr.Feature.LookupListIndex)
        subs = []
        for li in sorted(idx):
            lk = gpos.LookupList.Lookup[li]
            for st in lk.SubTable:
                if lk.LookupType == 9:
                    if st.ExtensionLookupType != 2:
                        continue
                    st = st.ExtSubTable
                elif lk.LookupType != 2:
                    continue
                xa = lambda v: (getattr(v, "XAdvance", 0) or 0) if v is not None else 0
                if st.Format == 1:
                    cov = {g: i for i, g in enumerate(st.Coverage.glyphs)}
                    sets = [{r.SecondGlyph: xa(r.Value1) for r in ps.PairValueRecord} for ps in st.PairSet]
                    subs.append((1, cov, sets))
                elif st.Format == 2:
                    cov = set(st.Coverage.glyphs)
                    c1 = st.ClassDef1.classDefs if st.ClassDef1 else {}
                    c2 = st.ClassDef2.classDefs if st.ClassDef2 else {}
                    mat = [[xa(r2.Value1) for r2 in r1.Class2Record] for r1 in st.Class1Record]
                    subs.append((2, cov, c1, c2, mat))
        return subs

    def kern(self, a, b):
        k = (a, b)
        if k not in self._kc:
            v = 0
            for s in self._subs:
                if s[0] == 1:
                    i = s[1].get(a)
                    if i is not None and b in s[2][i]:
                        v = s[2][i][b]
                        break
                elif a in s[1]:
                    v = s[4][s[2].get(a, 0)][s[3].get(b, 0)]
                    break
            self._kc[k] = v
        return self._kc[k]

    def path(self, g):
        if g not in self._paths:
            pen = SVGPathPen(self.gs, ntos=lambda v: str(int(round(v))))
            self.gs[g].draw(pen)
            self._paths[g] = pen.getCommands()
        return self._paths[g]

    def layout(self, text, tracking=0.0):
        out, x, prev = [], 0, None
        for ch in text:
            g = self.cmap.get(ord(ch))
            if g is None:
                raise SystemExit(f"{self.key}: no glyph for {ch!r} in {text!r}")
            if prev is not None:
                x += self.kern(prev, g)
            out.append((g, x))
            x += self.adv[g] + tracking * self.upm
            prev = g
        if text:
            x -= tracking * self.upm
        return out, x

    def width(self, text, size, tracking=0.0):
        return self.layout(text, tracking)[1] * size / self.upm


FACES = {}


def faces():
    if not FACES:
        # Newsreader at display optical size (BRAND.md: statements, display); Hanken Grotesk for labels;
        # Martian Mono, condensed as on the site, for numbers, hashes and paths.
        FACES["display"] = Face("newsreader-latin.woff2", {"wght": 380, "opsz": 72}, "n")
        FACES["serif"] = Face("newsreader-latin.woff2", {"wght": 420, "opsz": 30}, "s")
        FACES["label"] = Face("hanken-grotesk-latin.woff2", {"wght": 560}, "h")
        FACES["body"] = Face("hanken-grotesk-latin.woff2", {"wght": 420}, "b")
        FACES["mono"] = Face("martian-mono-latin.woff2", {"wght": 380, "wdth": 85}, "m")
    return FACES


# ----------------------------------------------------------------------------------------------- doc
class Doc:
    def __init__(self, w, h, title, desc):
        self.w, self.h, self.title, self.desc = w, h, title, desc
        self.defs, self.body, self.glyphs = [], [], {}

    def glyph(self, face, g):
        gid = face.key + re.sub(r"[^A-Za-z0-9]", "_", g)
        if gid not in self.glyphs:
            self.glyphs[gid] = face.path(g)
        return gid

    def text(self, face, s, x, y, size, fill=IVORY, anchor="start", opacity=None, tracking=0.0, extra=""):
        glyphs, wu = face.layout(s, tracking)
        k = size / face.upm
        if anchor == "middle":
            x -= wu * k / 2
        elif anchor == "end":
            x -= wu * k
        uses = "".join(f'<use xlink:href="#{self.glyph(face, g)}" x="{int(round(gx))}"/>' for g, gx in glyphs if face.path(g))
        op = f' opacity="{n(opacity, 2)}"' if opacity is not None else ""
        return f'<g transform="translate({n(x)} {n(y)}) scale({n(k, 5)} {n(-k, 5)})" fill="{fill}"{op}{extra}>{uses}</g>'

    def runs(self, parts, x, y, size, anchor="start", extra=""):
        """Mixed-face line: parts = [(face, text, fill, opacity)]."""
        widths = [f.width(t, size) for f, t, _, _ in parts]
        total = sum(widths)
        if anchor == "middle":
            x -= total / 2
        elif anchor == "end":
            x -= total
        out = []
        for (f, t, fill, op), w in zip(parts, widths):
            out.append(self.text(f, t, x, y, size, fill=fill, opacity=op))
            x += w
        return f"<g{extra}>" + "".join(out) + "</g>"

    def svg(self):
        glyph_defs = "".join(f'<path id="{gid}" d="{d}"/>' for gid, d in self.glyphs.items())
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" '
            f'viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}" role="img" aria-labelledby="title desc">'
            f'<title id="title">{esc(self.title)}</title><desc id="desc">{esc(self.desc)}</desc>'
            f'<defs>{"".join(self.defs)}{glyph_defs}</defs>{"".join(self.body)}</svg>\n'
        )


# ------------------------------------------------------------------------------------------- shapes
def catmull(points, closed=True, tension=1.0):
    """Smooth path through points (cubic Bezier from Catmull-Rom)."""
    P = points
    m = len(P)
    segs = []
    rng = range(m) if closed else range(m - 1)
    for i in rng:
        p0 = P[(i - 1) % m] if closed or i > 0 else P[i]
        p1 = P[i]
        p2 = P[(i + 1) % m]
        p3 = P[(i + 2) % m] if closed or i + 2 < m else P[(i + 1) % m]
        c1 = (p1[0] + (p2[0] - p0[0]) / 6 * tension, p1[1] + (p2[1] - p0[1]) / 6 * tension)
        c2 = (p2[0] - (p3[0] - p1[0]) / 6 * tension, p2[1] - (p3[1] - p1[1]) / 6 * tension)
        segs.append((p1, c1, c2, p2))
    return segs


def segs_d(segs, closed=True, p=1):
    d = f"M{n(segs[0][0][0], p)} {n(segs[0][0][1], p)}"
    for _, c1, c2, b in segs:
        d += f"C{n(c1[0], p)} {n(c1[1], p)} {n(c2[0], p)} {n(c2[1], p)} {n(b[0], p)} {n(b[1], p)}"
    return d + ("Z" if closed else "")


def blob_pts(cx, cy, rx, ry, k, jitter, rng, rot=0.0):
    pts = []
    for i in range(k):
        a = rot + 2 * math.pi * i / k
        r = 1 + jitter * (rng.random() * 2 - 1)
        pts.append((cx + math.cos(a) * rx * r, cy + math.sin(a) * ry * r))
    return pts


def blob(cx, cy, rx, ry, k, jitter, rng, rot=0.0):
    return segs_d(catmull(blob_pts(cx, cy, rx, ry, k, jitter, rng, rot)))


def bez_point(s, t):
    a, c1, c2, b = s
    u = 1 - t
    return (u ** 3 * a[0] + 3 * u * u * t * c1[0] + 3 * u * t * t * c2[0] + t ** 3 * b[0],
            u ** 3 * a[1] + 3 * u * u * t * c1[1] + 3 * u * t * t * c2[1] + t ** 3 * b[1])


def seg_len(s, steps=60):
    L, prev = 0.0, s[0]
    for i in range(1, steps + 1):
        p = bez_point(s, i / steps)
        L += math.hypot(p[0] - prev[0], p[1] - prev[1])
        prev = p
    return L


def anim(attr, values, dur, key_times=None, splines=None, extra=""):
    """SMIL animate with spline easing; values joined by ';'."""
    vals = ";".join(values)
    kt = f' keyTimes="{";".join(n(k, 4) for k in key_times)}"' if key_times else ""
    if splines is None:
        splines = [DRIFT] * (len(values) - 1)
    ks = f' calcMode="spline" keySplines="{";".join(splines)}"'
    return f'<animate attributeName="{attr}" values="{vals}" dur="{secs(dur)}"{kt}{ks} repeatCount="indefinite"{extra}/>'


def anim_t(kind, values, dur, key_times=None, splines=None, additive=False):
    vals = ";".join(values)
    kt = f' keyTimes="{";".join(n(k, 4) for k in key_times)}"' if key_times else ""
    if splines is None:
        splines = [DRIFT] * (len(values) - 1)
    ks = f' calcMode="spline" keySplines="{";".join(splines)}"'
    add = ' additive="sum"' if additive else ""
    return f'<animateTransform attributeName="transform" type="{kind}" values="{vals}" dur="{secs(dur)}"{kt}{ks}{add} repeatCount="indefinite"/>'


def timeline(points, dur):
    """points: [(t_seconds, value_str, spline_into_this_point)] sorted, first at t=0, last at t=dur.
    Returns (values, keyTimes, splines)."""
    vals = [p[1] for p in points]
    kts = [min(1.0, max(0.0, p[0] / dur)) for p in points]
    spl = [p[2] if len(p) > 2 and p[2] else DRIFT for p in points[1:]]
    return vals, kts, spl


def tl_anim(attr, points, dur, extra=""):
    v, k, s = timeline(points, dur)
    return anim(attr, v, dur, k, s, extra)


def tl_anim_t(kind, points, dur, additive=False):
    v, k, s = timeline(points, dur)
    return anim_t(kind, v, dur, k, s, additive)


# ------------------------------------------------------------------------------------------ the world
def ground(doc, rx=20, seed=1, blobs=5, cycle=24.0):
    """Plasma ground: deepest fluid, a few slow depth currents, a vignette into the deepest plasma."""
    W, H = doc.w, doc.h
    rng = random.Random(seed)
    doc.defs.append(f'<clipPath id="frame"><rect width="{W}" height="{H}" rx="{rx}"/></clipPath>')
    doc.defs.append(
        '<radialGradient id="depth" cx="0.5" cy="0.5" r="0.5">'
        f'<stop offset="0" stop-color="{P2}" stop-opacity="0.9"/>'
        f'<stop offset="0.55" stop-color="{P1}" stop-opacity="0.55"/>'
        f'<stop offset="1" stop-color="{P1}" stop-opacity="0"/></radialGradient>')
    doc.defs.append(
        '<radialGradient id="vignette" cx="0.5" cy="0.46" r="0.75">'
        f'<stop offset="0.55" stop-color="{P0}" stop-opacity="0"/>'
        f'<stop offset="1" stop-color="{P0}" stop-opacity="0.85"/></radialGradient>')
    out = [f'<rect width="{W}" height="{H}" rx="{rx}" fill="{P0}"/>', '<g clip-path="url(#frame)">']
    for i in range(blobs):
        cx = W * (0.1 + 0.8 * rng.random())
        cy = H * (0.15 + 0.7 * rng.random())
        rx_ = W * (0.16 + 0.14 * rng.random())
        ry_ = H * (0.28 + 0.25 * rng.random())
        shapes = [blob(cx, cy, rx_, ry_, 6, 0.22, rng, rng.random()) for _ in range(3)]
        vals = shapes + [shapes[0]]
        out.append(f'<path d="{shapes[0]}" fill="url(#depth)" opacity="{n(0.5 + 0.4 * rng.random(), 2)}">'
                   + anim("d", vals, cycle * (1 + i % 2), [0, 0.33, 0.67, 1]) + "</path>")
    return out


def vignette(doc):
    return f'<rect width="{doc.w}" height="{doc.h}" fill="url(#vignette)"/>'


def close_ground(out, doc, with_vignette=True):
    if with_vignette:
        out.append(vignette(doc))
    out.append("</g>")
    return out


def cell_defs(doc):
    doc.defs.append(
        '<radialGradient id="cellBody" cx="0.36" cy="0.32" r="0.74">'
        f'<stop offset="0" stop-color="{PEARL}" stop-opacity="0.9"/>'
        f'<stop offset="0.45" stop-color="{PEARL}" stop-opacity="0.62"/>'
        f'<stop offset="0.82" stop-color="{mix(PEARL, BLUSH, 0.35)}" stop-opacity="0.36"/>'
        f'<stop offset="1" stop-color="{BLUSH}" stop-opacity="0.52"/></radialGradient>')
    doc.defs.append(
        '<radialGradient id="nucleus" cx="0.5" cy="0.5" r="0.5">'
        f'<stop offset="0" stop-color="{BLUSH}" stop-opacity="0.95"/>'
        f'<stop offset="0.55" stop-color="{BLUSH}" stop-opacity="0.5"/>'
        f'<stop offset="1" stop-color="{BLUSH}" stop-opacity="0"/></radialGradient>')


def cell(cx, cy, r, rng, depth=0.0, drift=None, wobble=8.0, opacity=1.0):
    """A pearl cell: self, one normal process. Milky membrane, blush nucleus, a soft lustre.
    drift: (values, keyTimes, splines, dur) for a translate animation, or None."""
    a = (0.98 - depth * 0.34) * opacity
    shapes = [blob(0, 0, r, r * (0.92 + 0.12 * rng.random()), 7, 0.07, rng, rng.random() * 6) for _ in range(3)]
    nuc = (r * (0.18 * (rng.random() - 0.5)), r * (0.18 * (rng.random() - 0.5)))
    rim_w = max(0.8, r * 0.06) * (1 - depth * 0.5)
    inner = (
        f'<path d="{shapes[0]}" fill="url(#cellBody)" stroke="{PEARL}" stroke-opacity="{n(0.7 - depth * 0.3, 2)}" stroke-width="{n(rim_w, 2)}">'
        + anim("d", shapes + [shapes[0]], wobble * BEAT * 1.5, [0, 0.33, 0.67, 1]) + "</path>"
        f'<circle cx="{n(nuc[0])}" cy="{n(nuc[1])}" r="{n(r * 0.42)}" fill="url(#nucleus)"/>'
        f'<ellipse cx="{n(-r * 0.36)}" cy="{n(-r * 0.4)}" rx="{n(r * 0.2)}" ry="{n(r * 0.12)}" fill="{IVORY}" opacity="{n(0.7 * (1 - depth * 0.6), 2)}" transform="rotate(-28 {n(-r * 0.36)} {n(-r * 0.4)})"/>'
    )
    if drift:
        v, k, s, dur = drift
        inner = f'<g>{anim_t("translate", v, dur, k, s)}{inner}</g>'
    return f'<g transform="translate({n(cx)} {n(cy)})" opacity="{n(a, 2)}">{inner}</g>'


def drift_track(rng, amp, dur, hold=None, steps=4):
    """A slow closed wander for a cell, optionally holding still for one beat at `hold` seconds."""
    pts = [(0.0, 0.0)]
    for _ in range(steps - 1):
        pts.append(((rng.random() * 2 - 1) * amp, (rng.random() * 2 - 1) * amp * 0.8))
    pts.append((0.0, 0.0))
    times = [dur * i / steps for i in range(steps + 1)]
    if hold is not None:
        # insert a still beat: same position at hold and hold + BEAT
        def at(t):
            for i in range(steps):
                if times[i] <= t <= times[i + 1]:
                    u = (t - times[i]) / (times[i + 1] - times[i])
                    e = u * u * (3 - 2 * u)
                    return (pts[i][0] + (pts[i + 1][0] - pts[i][0]) * e, pts[i][1] + (pts[i + 1][1] - pts[i][1]) * e)
            return pts[-1]
        p = at(hold)
        tp = sorted([(t, q) for t, q in zip(times, pts) if not (hold - 0.05 <= t <= hold + BEAT + 0.05)] + [(hold, p), (hold + BEAT, p)])
        times, pts = [t for t, _ in tp], [q for _, q in tp]
    vals = [f"{n(x)} {n(y)}" for x, y in pts]
    kts = [t / dur for t in times]
    spl = []
    for i in range(1, len(pts)):
        spl.append(LIN if pts[i] == pts[i - 1] else DRIFT)
    return vals, kts, spl, dur


def attack_path(R, knobs=6, phase=0.3, samples=96):
    pts = []
    for i in range(samples):
        a = 2 * math.pi * i / samples
        k = max(0.0, math.cos(knobs * a + phase)) ** 10
        r = R * (1 + 0.022 * math.sin(4 * a) + 0.2 * k)
        pts.append((math.cos(a) * r, math.sin(a) * r))
    return "M" + "L".join(f"{n(x)} {n(y)}" for x, y in pts) + "Z"


def attack_defs(doc):
    doc.defs.append(
        '<radialGradient id="coldCore" cx="0.5" cy="0.5" r="0.5">'
        f'<stop offset="0" stop-color="{CYAN}" stop-opacity="0.42"/>'
        f'<stop offset="0.7" stop-color="{CYAN}" stop-opacity="0.14"/>'
        f'<stop offset="1" stop-color="{CYAN}" stop-opacity="0.22"/></radialGradient>')
    doc.defs.append(
        '<radialGradient id="coldHalo" cx="0.5" cy="0.5" r="0.5">'
        f'<stop offset="0.55" stop-color="{CYAN}" stop-opacity="0.16"/>'
        f'<stop offset="1" stop-color="{CYAN}" stop-opacity="0"/></radialGradient>')
    doc.defs.append(
        '<radialGradient id="pearlCore" cx="0.5" cy="0.5" r="0.5">'
        f'<stop offset="0" stop-color="{PEARL}" stop-opacity="0.88"/>'
        f'<stop offset="0.7" stop-color="{PEARL}" stop-opacity="0.55"/>'
        f'<stop offset="1" stop-color="{BLUSH}" stop-opacity="0.45"/></radialGradient>')


def antigen(R, pearl_points=None, T=None, knobs=6, phase=0.4, halo=True, base_pearl=0.0):
    """The attack and its pearl twin, cross-faded: a caught attack is cyan fading to pearl inside gold.
    pearl_points: timeline of the pearl amount (strings "0".."1"); None draws it still at base_pearl."""
    d = attack_path(R, knobs, phase)
    sw = n(max(1.2, R * 0.075), 2)
    if pearl_points:
        cold_pts = [(t, n(1 - float(v), 3), s) for t, v, s in pearl_points]
        a_cold, a_pearl = tl_anim("opacity", cold_pts, T), tl_anim("opacity", pearl_points, T)
    else:
        a_cold = a_pearl = ""
    h = f'<circle r="{n(R * 1.75)}" fill="url(#coldHalo)"/>' if halo else ""
    return (
        f'<g opacity="{n(1 - base_pearl, 2)}">{a_cold}{h}'
        f'<path d="{d}" fill="url(#coldCore)" stroke="{CYAN}" stroke-width="{sw}" stroke-linejoin="round"/></g>'
        f'<g opacity="{n(base_pearl, 2)}">{a_pearl}'
        f'<path d="{d}" fill="url(#pearlCore)" stroke="{PEARL}" stroke-width="{sw}" stroke-linejoin="round"/></g>'
        f'<circle cx="{n(-R * 0.3)}" cy="{n(-R * 0.34)}" r="{n(R * 0.13)}" fill="{IVORY}" opacity="0.4"/>'
    )


# ------------------------------------------------------------------------------------- the antibody
ARM = math.radians(40)
HEAVY = re.compile(r"^(image|originalfilename|product|company|description|fileversion|hashes|imphash)", re.I)
LIGHT = re.compile(r"^(parent)", re.I)


def hash01(s):
    h = 2166136261
    for ch in str(s):
        h ^= ord(ch)
        h = (h * 16777619) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0x5BD1E995) & 0xFFFFFFFF
    h ^= h >> 15
    return h / 4294967296


def rot(v, a):
    c, s = math.cos(a), math.sin(a)
    return (v[0] * c - v[1] * s, v[0] * s + v[1] * c)


def layout_y(conditions, seed="mithridate"):
    """Port of layoutY() in site/src/gl/antibody-geom.ts: an IgG Y (local units, y up, hinge at origin)."""
    domains, strands, loops = [], [], []
    for f in ({"y": -0.2, "x": 0.07, "ra": 0.118, "rs": 0.079, "tilt": 0.12, "stage": 0.0},
              {"y": -0.418, "x": 0.064, "ra": 0.11, "rs": 0.076, "tilt": 0.03, "stage": 0.0}):
        for side in (-1, 1):
            axis = rot((0, 1), -side * f["tilt"])
            domains.append({"c": (side * f["x"], f["y"]), "a": axis, "ra": f["ra"], "rs": f["rs"], "chain": 0, "stage": f["stage"]})
    arms = []
    for side in (-1, 1):
        a = (side * math.sin(ARM), math.cos(ARM))
        s = (side * math.cos(ARM), -math.sin(ARM))
        arms.append((a, s, side))
        for along, stage in ((0.2, 0.25), (0.415, 0.5)):
            for chain in (0, 1):
                off = (-1 if chain == 0 else 1) * 0.067
                c = (a[0] * along + s[0] * off, a[1] * along + s[1] * off)
                domains.append({"c": c, "a": a, "ra": 0.118, "rs": 0.079, "chain": chain, "stage": stage})
        strands.append({"a": (side * 0.012, -0.02), "b": (a[0] * 0.15 - s[0] * 0.067, a[1] * 0.15 - s[1] * 0.067), "r": 0.036, "stage": 0.18})
    strands.append({"a": (0, -0.115), "b": (0, -0.01), "r": 0.05, "stage": 0.12})

    def nl(x, s_, S):
        return min(1, math.log1p(max(0, x) / s_) / math.log1p(S / s_))

    placed = []
    for i, c in enumerate(conditions[:8]):
        chain = 0 if HEAVY.search(c[0]) else 1 if LIGHT.search(c[0]) else 2
        placed.append((c, i, chain))
    order = {0: 0, 2: 1, 1: 2}
    placed.sort(key=lambda p: (order[p[2]], p[1]))
    N = max(1, len(placed))
    for a, s, side in arms:
        for k, (c, i, chain) in enumerate(placed):
            across = 0 if N == 1 else -1 + (2 * k) / (N - 1)
            spread = min(0.105, 0.05 + N * 0.012)
            ln = nl(len(c[2]), 3, 48)
            r = 0.024 + 0.03 * ln
            lean = across * (0.42 + N * 0.03) + (hash01(seed + c[2]) - 0.5) * 0.18
            d = rot(a, -side * lean)
            base = (a[0] * 0.52 + s[0] * across * spread, a[1] * 0.52 + s[1] * across * spread)
            mod = c[1].lower()
            op = 0.0 if re.search("re|regex", mod) else 0.16 if "contains" in mod else 0.3 if re.search("startswith|endswith", mod) else 0.0
            loops.append({"c": (base[0] + d[0] * r * 0.92, base[1] + d[1] * r * 0.92), "r": r, "t": 0.0115 + 0.003 * ln, "dir": d, "open": op, "side": side})
    tip_r = (arms[1][0][0] * 0.6, arms[1][0][1] * 0.6)
    tip_l = (arms[0][0][0] * 0.6, arms[0][0][1] * 0.6)
    return {"domains": domains, "strands": strands, "loops": loops, "tipR": tip_r, "tipL": tip_l}


def arc_d(cx, cy, r, a0, a1):
    x0, y0 = cx + r * math.cos(a0), cy + r * math.sin(a0)
    x1, y1 = cx + r * math.cos(a1), cy + r * math.sin(a1)
    large = 1 if (a1 - a0) % (2 * math.pi) > math.pi else 0
    return f"M{n(x0)} {n(y0)}A{n(r)} {n(r)} 0 {large} 1 {n(x1)} {n(y1)}"


def antibody_defs(doc, gid="honey", cx=0, cy=0, r=200):
    doc.defs.append(
        f'<radialGradient id="{gid}" gradientUnits="userSpaceOnUse" cx="{n(cx)}" cy="{n(cy)}" r="{n(r)}">'
        f'<stop offset="0" stop-color="{GOLDHI}"/><stop offset="0.55" stop-color="{GOLD}"/>'
        f'<stop offset="1" stop-color="{mix(GOLD, P0, 0.1)}"/></radialGradient>')


def antibody(geo, S, fill_anim="", loop_anim="", gid="honey", knock=P1, outline_w=None):
    """Draws a layout_y() geometry at scale S (px per unit), hinge at 0,0, screen y down.
    Unbound it is a gold outline of the whole Y (domains merged, creases faint); bound it fills with honey
    (fill_anim animates the honey layer's opacity). Loops at the tips are the paratopes: the rule's conditions."""
    def P(p):
        return (p[0] * S, -p[1] * S)

    w = outline_w or max(1.4, S * 0.009)
    ells, hl = [], []
    for d in geo["domains"]:
        c = P(d["c"])
        ang = math.degrees(math.atan2(-d["a"][1], d["a"][0]))
        rx, ry = d["ra"] * S, d["rs"] * S
        t = f' transform="rotate({n(ang)} {n(c[0])} {n(c[1])})"'
        ells.append(f'cx="{n(c[0])}" cy="{n(c[1])}" rx="{n(rx)}" ry="{n(ry)}"{t}')
        hx, hy = c[0] - rx * 0.26, c[1] - ry * 0.4
        hl.append(f'<ellipse cx="{n(hx)}" cy="{n(hy)}" rx="{n(rx * 0.5)}" ry="{n(ry * 0.18)}"{t}/>')
    strands = []
    for st in geo["strands"]:
        a, b = P(st["a"]), P(st["b"])
        strands.append((f"M{n(a[0])} {n(a[1])}L{n(b[0])} {n(b[1])}", st["r"] * 2 * S))

    def shapes(extra_w):
        e = "".join(f"<ellipse {x}/>" for x in ells)
        st = "".join(f'<path d="{d}" stroke-width="{n(sw + extra_w)}"/>' for d, sw in strands)
        return e, st

    e_out, st_out = shapes(2 * w)
    e_in, st_in = shapes(0)
    loops = []
    for lp in geo["loops"]:
        c = P(lp["c"])
        r = lp["r"] * S
        dang = math.atan2(-lp["dir"][1], lp["dir"][0])
        gap = lp["open"] * math.pi
        sw = n(lp["t"] * 2 * S)
        if gap < 0.01:
            loops.append(f'<circle cx="{n(c[0])}" cy="{n(c[1])}" r="{n(r)}" stroke-width="{sw}"/>')
        else:
            loops.append(f'<path d="{arc_d(c[0], c[1], r, dang + gap, dang - gap + 2 * math.pi)}" stroke-width="{sw}"/>')
    return (
        # the silhouette: every domain and hinge stroked wide in gold, then knocked out inside
        f'<g fill="{GOLD}" stroke="{GOLD}" stroke-width="{n(2 * w, 2)}" stroke-linecap="round">{e_out}{st_out}</g>'
        f'<g fill="{knock}" stroke="{knock}" stroke-linecap="round"><g stroke="none">{e_in}</g>{st_in}</g>'
        # honey: the bound antibody
        f'<g opacity="1">{fill_anim}'
        f'<g fill="url(#{gid})" stroke="url(#{gid})" stroke-linecap="round"><g stroke="none">{e_in}</g>{st_in}</g>'
        f'<g fill="{GOLDHI}" opacity="0.24">' + "".join(hl) + "</g></g>"
        # creases keep the structure readable in both states
        f'<g fill="none" stroke="{GOLDHI}" stroke-opacity="0.32" stroke-width="{n(max(0.8, w * 0.6), 2)}">{e_in}</g>'
        f'<g fill="none" stroke="{GOLDHI}" stroke-linecap="round">{loop_anim}' + "".join(loops) + "</g>"
    )


def mark_paths(size=64):
    """markSvg() geometry from site/src/gl/antibody-geom.ts: stem, two arms at 40 degrees, two soft loops."""
    s = size
    cx, top, hinge, bottom = s / 2, s * 0.16, s * 0.52, s * 0.9
    ax, ay = math.sin(ARM), math.cos(ARM)
    L = (hinge - top) / ay
    tl = (cx - ax * L * 0.8, hinge - ay * L * 0.8)
    tr = (cx + ax * L * 0.8, hinge - ay * L * 0.8)
    lr, sw = s * 0.085, s * 0.085
    stem = f"M{n(cx, 2)} {n(bottom, 2)}L{n(cx, 2)} {n(hinge, 2)}M{n(cx, 2)} {n(hinge, 2)}L{n(tl[0], 2)} {n(tl[1], 2)}M{n(cx, 2)} {n(hinge, 2)}L{n(tr[0], 2)} {n(tr[1], 2)}"
    loops = [(tl[0] - ax * lr, tl[1] - ay * lr), (tr[0] + ax * lr, tr[1] - ay * lr)]
    return stem, loops, lr, sw


def streamlines(doc, rng, count, cycle, hold=None, y0=0.1, y1=0.9, op=0.07):
    """Faint currents in the plasma: long soft streaks carried along gentle curves."""
    W, H = doc.w, doc.h
    out = []
    for i in range(count):
        y = H * (y0 + (y1 - y0) * (i + rng.random() * 0.6) / count)
        pts = [(-40, y + rng.uniform(-30, 30))]
        for j in range(1, 5):
            pts.append((W * j / 4 + rng.uniform(-60, 60), y + rng.uniform(-45, 45)))
        pts[-1] = (W + 40, pts[-1][1])
        d = segs_d(catmull(pts, closed=False), closed=False)
        dash, gap = rng.randint(70, 130), rng.randint(180, 320)
        period = dash + gap
        travel = period * 2
        if hold is None:
            a = anim("stroke-dashoffset", ["0", str(-travel)], cycle, [0, 1], [LIN])
        else:
            h0, h1 = hold / cycle, (hold + BEAT) / cycle
            moving = 1 - (h1 - h0)
            at = -travel * h0 / moving
            a = anim("stroke-dashoffset", ["0", n(at), n(at), str(-travel)], cycle, [0, h0, h1, 1], [LIN, LIN, LIN])
        out.append(f'<path d="{d}" fill="none" stroke="{PEARL}" stroke-opacity="{n(op * (0.6 + 0.8 * rng.random()), 3)}" '
                   f'stroke-width="{n(1 + rng.random() * 1.2, 2)}" stroke-linecap="round" stroke-dasharray="{dash} {gap}">{a}</path>')
    return out


# ----------------------------------------------------------------------------------------- banner
def banner():
    """Frame zero is the story, because thumbnails and social previews show only frame zero: the gold antibody
    already holds the cold cyan body among pearl cells. The cycle then plays it out (the cyan fades to pearl inside
    the gold, the body is cleared, the antibody relaxes to an outline, a new cyan body drifts in) and binds again on
    beat 14, with the one ripple, so the last frame is the first."""
    F = faces()
    W, H = 1280, 420
    T = 18 * BEAT                       # 12 s
    B = BEAT
    tb = 14 * B                         # the bind (9.33 s); bound and cyan from here, through the loop point, to beat 3
    doc = Doc(W, H, "Mithridate",
              "Mithridate. In warm plasma among pearl cells of normal activity, a gold antibody holds a cold cyan foreign "
              "body at the tip of one arm. The cyan fades to pearl inside the gold and the body is cleared; the antibody "
              "relaxes to an outline, a new cyan body drifts in, and the gold closes on it again with one ripple.")
    rng = random.Random(29)
    cell_defs(doc)
    attack_defs(doc)
    hx, hy, S = 878, 284, 220           # the antibody: hinge position and scale (px per unit)
    antibody_defs(doc, "honey", hx - 60, hy - 120, 270)
    out = ground(doc, rx=20, seed=4, blobs=5, cycle=2 * T)
    out += streamlines(doc, rng, 5, T, hold=tb, op=0.06)

    geo = layout_y([("CommandLine", "contains", "urlcache"), ("CommandLine", "contains", "certutil")])
    dirx, diry = math.sin(ARM), -math.cos(ARM)
    R = 30
    along = 0.6 * S + R * 0.95          # held against the paratope loops of the right arm
    ax_, ay_ = hx + dirx * along, hy + diry * along

    # pearl cells: self, around the complex as well as across the field, none touching the wordmark or the arms
    spots = [(1196, 66, 15, 0.1), (1236, 214, 21, 0.0), (1158, 336, 18, 0.12), (1230, 382, 11, 0.4), (1080, 386, 13, 0.3),
             (1100, 236, 12, 0.2), (1052, 300, 9, 0.5), (1136, 140, 10, 0.45), (712, 110, 13, 0.25), (706, 352, 16, 0.15),
             (772, 300, 10, 0.5), (640, 60, 9, 0.6), (556, 372, 11, 0.5), (430, 62, 12, 0.55), (330, 366, 8, 0.65),
             (214, 68, 10, 0.6), (118, 350, 14, 0.45), (46, 118, 9, 0.7), (1270, 118, 8, 0.6), (980, 386, 9, 0.6)]
    for x, y, r, dep in spots:
        out.append(cell(x, y, r, rng, depth=dep, drift=drift_track(rng, 9 + r * 0.45, T, hold=tb)))

    # the one loud moment: at the bind a ripple travels out through the plasma; it is gone before the loop point
    rip_pts = [(0, "24", None), (tb, "24", LIN), (tb + 3 * B, "560", EASE), (T, "560", LIN)]
    rip_op = [(0, "0", None), (tb - 0.01, "0", LIN), (tb, "0.34", LIN), (tb + 3 * B, "0", EASE), (T, "0", LIN)]
    out.append(f'<circle cx="{n(ax_)}" cy="{n(ay_)}" r="24" fill="none" stroke="{PEARL}" stroke-width="2" stroke-opacity="0">'
               + tl_anim("r", rip_pts, T) + tl_anim("stroke-opacity", rip_op, T) + "</circle>")

    # the complex sways as one body, a little, and holds still for the bind beat
    sway = [(0, f"0 {hx} {hy}", None), (tb, f"-1.2 {hx} {hy}", DRIFT), (tb + B, f"-1.2 {hx} {hy}", LIN), (T, f"0 {hx} {hy}", DRIFT)]
    out.append(f'<g>{tl_anim_t("rotate", sway, T)}')

    # the antibody: honey while it holds the body; it relaxes to a gold outline once the body is cleared
    fill_pts = [(0, "1", None), (6.5 * B, "1", LIN), (9 * B, "0", DRIFT), (tb, "0", LIN), (tb + B, "1", EASE), (T, "1", LIN)]
    loop_pts = [(0, "1", None), (6.5 * B, "1", LIN), (9 * B, "0.55", DRIFT), (tb, "0.55", LIN), (tb + 0.5 * B, "1", EASE), (T, "1", LIN)]
    out.append(f'<g transform="translate({hx} {hy})">'
               + antibody(geo, S, fill_anim=tl_anim("opacity", fill_pts, T), loop_anim=tl_anim("opacity", loop_pts, T)) + "</g>")

    # the attack: held and cyan at frame zero; fades to pearl inside the gold, is cleared, and a new one drifts in
    jump = 9 * B                        # the cleared body is invisible here, so it moves off-screen unseen
    start = (W + 80, ay_ - 64)
    off = f"{n(start[0] - ax_)} {n(start[1] - ay_)}"
    move = [(0, "0 0", None), (jump, "0 0", LIN), (jump + 0.01, off, LIN), (tb, "0 0", EASE), (T, "0 0", LIN)]
    pearl = [(0, "0", None), (3 * B, "0", LIN), (5 * B, "1", EASE), (jump, "1", LIN), (jump + 0.01, "0", LIN), (T, "0", LIN)]
    gone = [(0, "1", None), (6 * B, "1", LIN), (jump, "0", DRIFT), (jump + 0.01, "1", LIN), (T, "1", LIN)]
    grow = [(0, "1", None), (6 * B, "1", LIN), (jump, "1.16", DRIFT), (jump + 0.01, "1", LIN), (T, "1", LIN)]
    ring_r = [(0, n(R * 1.34), None), (jump, n(R * 1.34), LIN), (jump + 0.01, n(R * 1.95), LIN), (tb, n(R * 1.95), LIN),
              (tb + B, n(R * 1.34), EASE), (T, n(R * 1.34), LIN)]
    ring_o = [(0, "0.95", None), (jump, "0.95", LIN), (jump + 0.01, "0", LIN), (tb, "0", LIN), (tb + B, "0.95", EASE), (T, "0.95", LIN)]
    out.append(
        f'<g transform="translate({n(ax_)} {n(ay_)})"><g>{tl_anim_t("translate", move, T)}'
        f'<g>{tl_anim("opacity", gone, T)}<g>{tl_anim_t("scale", grow, T)}'
        + antigen(R, pearl, T)
        + f'<circle r="{n(R * 1.34)}" fill="none" stroke="{GOLD}" stroke-width="3.4" opacity="0.95">'
        + tl_anim("r", ring_r, T) + tl_anim("opacity", ring_o, T) + "</circle>"
        + "</g></g></g></g>")
    out.append("</g>")

    out = close_ground(out, doc)
    # the wordmark, outlined from Newsreader at display optical size; the bound complex is the larger mass
    out.append(doc.text(F["display"], "Mithridate", 84, 246, 118, fill=IVORY, tracking=-0.012))
    doc.body = out
    return doc



def y_icon(size, outline=1.0, outline_anim="", color=GOLD, color_anim="", knock=P1):
    """The mark as a small antibody (same geometry as the favicon). outline 1: a gold outline (a candidate,
    or pending); 0: filled (bound). color_anim may animate `color` (gold to pearl when a candidate dissolves)."""
    stem, loops, lr, sw = mark_paths(64)
    k = size / 64
    lw = sw * 0.62
    rings = "".join(f'<circle cx="{n(c[0], 2)}" cy="{n(c[1], 2)}" r="{n(lr, 2)}" fill="none" stroke="currentColor" stroke-width="{n(lw, 2)}"/>' for c in loops)
    return (f'<g color="{color}">{color_anim}<g transform="scale({n(k, 4)}) translate(-32 -31.4)">'
            f'<path d="{stem}" fill="none" stroke="currentColor" stroke-width="{n(sw, 2)}" stroke-linecap="round"/>'
            f'<g opacity="{n(outline, 2)}">{outline_anim}<path d="{stem}" fill="none" stroke="{knock}" stroke-width="{n(sw * 0.44, 2)}" stroke-linecap="round"/></g>'
            f'{rings}</g></g>')


def y_loops(size):
    """Centres of the two paratope loops of y_icon(size), relative to its centre."""
    _, loops, lr, _ = mark_paths(64)
    k = size / 64
    return [((c[0] - 32) * k, (c[1] - 31.4) * k) for c in loops], lr * k


def drop_defs(doc):
    doc.defs.append(
        '<radialGradient id="dropG" cx="0.36" cy="0.34" r="0.7">'
        f'<stop offset="0" stop-color="{GOLDHI}"/><stop offset="0.6" stop-color="{GOLD}"/>'
        f'<stop offset="1" stop-color="{mix(GOLD, P0, 0.25)}"/></radialGradient>')


def at(x, y, inner, extra=""):
    return f'<g transform="translate({n(x)} {n(y)})"{extra}>{inner}</g>'


def loop_diagram():
    F = faces()
    W, H = 1280, 760
    B = BEAT
    T = 36 * B                                   # 24 s: nine stations, four beats each
    doc = Doc(W, H, "The immune loop",
              "A gold dose travels a vessel through the plasma and stops at nine stations. Detect: an event no existing rule "
              "catches. Antigen: what makes it foreign. Breed: candidate rules bud. Self: a candidate that fires on normal "
              "activity dissolves. Doses: variants of the attack. Winner: measured on held-out data, it binds the attack. "
              "Certificate: the measurements, signed. Rings: shadow, canary, enforce. Memory: released rules watch every new "
              "event. Pearl cells are normal activity, cyan is the attack, gold is a Mithridate defence.")
    rng = random.Random(11)
    cell_defs(doc)
    attack_defs(doc)
    drop_defs(doc)
    out = ground(doc, rx=20, seed=9, blobs=6, cycle=T)
    out.append(vignette(doc))

    wp = [(176, 266), (408, 238), (640, 270), (872, 240), (1100, 268), (1206, 330), (1194, 466), (1060, 532),
          (820, 506), (580, 536), (340, 508), (146, 474), (96, 364)]
    st_wp = [0, 1, 2, 3, 4, 7, 8, 9, 10]
    segs = catmull(wp, closed=True)
    vessel = segs_d(segs)
    lens = [seg_len(sg) for sg in segs]
    total = sum(lens)
    cum = [sum(lens[:i]) / total for i in range(len(wp))]
    fr = [cum[i] for i in st_wp]
    t_of = [k * 4 * B for k in range(9)]            # arrival at each station
    tb = t_of[5] + B                                # the bind, at the winner
    hold = tb

    doc.defs.append(f'<path id="vessel" d="{vessel}"/>')
    # the vessel: membrane, wall, lumen, and the plasma flowing through it
    out.append(f'<use xlink:href="#vessel" fill="none" stroke="{BLUSH}" stroke-opacity="0.22" stroke-width="31"/>')
    out.append(f'<use xlink:href="#vessel" fill="none" stroke="{P2}" stroke-width="28"/>')
    out.append(f'<use xlink:href="#vessel" fill="none" stroke="{mix(P1, P2, 0.35)}" stroke-width="14"/>')
    period = 27
    travel = period * 26
    h0, h1 = hold / T, (hold + B) / T
    a = -travel * h0 / (1 - (h1 - h0))
    out.append(f'<use xlink:href="#vessel" fill="none" stroke="{PEARL}" stroke-opacity="0.32" stroke-width="3.4" stroke-linecap="round" stroke-dasharray="0.1 26.9">'
               + anim("stroke-dashoffset", ["0", n(a), n(a), str(-travel)], T, [0, h0, h1, 1], [LIN, LIN, LIN]) + "</use>")

    # self: the organisation's normal activity drifts inside the loop
    for x, y, r, dep in [(296, 330, 15, 0.15), (428, 394, 11, 0.4), (556, 330, 17, 0.05), (706, 386, 12, 0.35), (816, 326, 10, 0.55),
                         (934, 384, 16, 0.1), (1044, 334, 11, 0.45), (250, 414, 9, 0.6), (1112, 414, 10, 0.55), (652, 302, 8, 0.65),
                         (370, 300, 7, 0.7), (990, 296, 8, 0.7)]:
        out.append(cell(x, y, r, rng, depth=dep, drift=drift_track(rng, 9 + r * 0.4, T, hold=hold, steps=6)))

    # station chambers on the vessel
    pts = [segs[i][0] for i in st_wp]
    for k, (sx, sy) in enumerate(pts):
        lit = [(0, "0.25", None), (t_of[k], "0.25", LIN), (t_of[k] + 0.5 * B, "0.9", EASE), (t_of[k] + 3 * B, "0.9", LIN),
               (t_of[k] + 4 * B, "0.25", DRIFT), (T, "0.25", LIN)]
        out.append(f'<circle cx="{n(sx)}" cy="{n(sy)}" r="17" fill="{P1}" stroke="{BLUSH}" stroke-width="1.4" stroke-opacity="0.25">'
                   + tl_anim("stroke-opacity", lit, T) + "</circle>")

    # ---- the nine stations: one short label each; what each station does is in the README's prose
    top = [(pts[k][0], 168) for k in range(5)]
    bot = [(pts[k][0], 608) for k in range(5, 9)]
    vis = top + bot
    names = ["Detect", "Antigen", "Breed", "Self", "Doses", "Winner", "Certificate", "Rings", "Memory"]
    for k, label in enumerate(names):
        sx, sy = pts[k]
        out.append(doc.text(F["label"], label, sx, 92 if k < 5 else 708, 27, fill=IVORY, anchor="middle"))
    reset0, reset1 = T - 1.5 * B, T

    # 1 detect: the cold body arrives and the cells part around it
    vx, vy = vis[0]
    t0 = t_of[0]
    for cx, cy, r, dx, dy in [(-38, 10, 11, -7, 3), (30, -22, 9, 6, -4), (40, 16, 8, 7, 4)]:
        mv = timeline([(0, "0 0", None), (t0 + 0.5 * B, "0 0", LIN), (t0 + 2.5 * B, f"{dx} {dy}", EASE), (reset0, f"{dx} {dy}", LIN), (reset1, "0 0", DRIFT)], T)
        out.append(cell(vx + cx, vy + cy, r, rng, depth=0.1, drift=(*mv, T)))
    mv = [(0, "-58 -34", None), (t0 + 2.5 * B, "0 0", EASE), (T, "0 0", LIN)]
    op = [(0, "0", None), (t0 + 1 * B, "1", EASE), (reset0, "1", LIN), (reset1, "0", DRIFT)]
    out.append(at(vx + 2, vy + 4, f"<g>{tl_anim_t('translate', mv, T)}<g>{tl_anim('opacity', op, T)}{antigen(13)}</g></g>"))

    # 2 antigen: atoms lift out of the body
    vx, vy = vis[1]
    t0 = t_of[1]
    body_x = vx - 26
    out.append(at(body_x, vy, antigen(13, halo=False)))
    for j, ang in enumerate((-38, 0, 38)):
        ra = math.radians(ang)
        sx0, sy0 = math.cos(ra) * 15, math.sin(ra) * 15
        sx1, sy1 = math.cos(ra) * 44, math.sin(ra) * 44
        mv = [(0, f"{n(sx0)} {n(sy0)}", None), (t0 + j * 0.5 * B, f"{n(sx0)} {n(sy0)}", LIN),
              (t0 + j * 0.5 * B + 1.2 * B, f"{n(sx1)} {n(sy1)}", EASE), (reset0, f"{n(sx1)} {n(sy1)}", LIN), (reset1, f"{n(sx0)} {n(sy0)}", DRIFT)]
        aop = [(0, "0", None), (t0 + j * 0.5 * B, "0", LIN), (t0 + j * 0.5 * B + 0.6 * B, "1", EASE), (reset0, "1", LIN), (reset1, "0", DRIFT)]
        out.append(at(body_x, vy, f'<g transform="translate({n(sx1)} {n(sy1)})">{tl_anim_t("translate", mv, T)}{tl_anim("opacity", aop, T)}'
                   f'<rect x="-7" y="-2.6" width="14" height="5.2" rx="2.6" fill="{CYAN}" fill-opacity="0.22" stroke="{CYAN}" stroke-width="1.3" transform="rotate({ang})"/></g>'))

    # 3 breed: candidates bud
    vx, vy = vis[2]
    t0 = t_of[2]
    for j, (cx, cy, rr) in enumerate([(-66, 14, -16), (-22, -6, -5), (22, -6, 5), (66, 14, 16)]):
        tj = t0 + j * 0.5 * B
        sc = [(0, "0.2", None), (tj, "0.2", LIN), (tj + B, "1", EASE), (reset0, "1", LIN), (reset1, "0.2", DRIFT)]
        op = [(0, "0", None), (tj, "0", LIN), (tj + 0.6 * B, "1", EASE), (reset0, "1", LIN), (reset1, "0", DRIFT)]
        out.append(at(vx + cx, vy + cy, f'<g transform="rotate({rr})"><g>{tl_anim_t("scale", sc, T)}<g>{tl_anim("opacity", op, T)}{y_icon(42)}</g></g></g>'))

    # 4 negative selection: one candidate fires on self and dissolves into the plasma
    vx, vy = vis[3]
    t0 = t_of[3]
    out.append(cell(vx + 52, vy + 10, 17, rng, depth=0.0))
    out.append(at(vx - 62, vy + 8, f'<g transform="rotate(-12)">{y_icon(42)}</g>'))
    out.append(at(vx - 22, vy - 12, f'<g transform="rotate(-4)">{y_icon(42)}</g>'))
    mv = [(0, "0 0", None), (t0 + 0.5 * B, "0 0", LIN), (t0 + 1.5 * B, "9 2", EASE), (reset0, "9 2", LIN), (reset0 + 0.01, "0 0", LIN), (T, "0 0", LIN)]
    col = [(0, GOLD, None), (t0 + 1.5 * B, GOLD, LIN), (t0 + 2 * B, PEARL, EASE), (reset0, PEARL, LIN), (reset0 + 0.01, GOLD, LIN), (T, GOLD, LIN)]
    op = [(0, "1", None), (t0 + 2 * B, "1", LIN), (t0 + 3.5 * B, "0", DRIFT), (reset0, "0", LIN), (reset1, "1", DRIFT)]
    sc = [(0, "1", None), (t0 + 2 * B, "1", LIN), (t0 + 3.5 * B, "1.3", DRIFT), (reset0, "1.3", LIN), (reset0 + 0.01, "1", LIN), (T, "1", LIN)]
    out.append(at(vx + 16, vy + 8, f'<g>{tl_anim_t("translate", mv, T)}<g transform="rotate(14)"><g>{tl_anim_t("scale", sc, T)}'
                f'<g>{tl_anim("opacity", op, T)}{y_icon(42, color_anim=tl_anim("color", col, T))}</g></g></g></g>'))

    # 5 doses: drops of the attack's variants; most are caught, one slips past
    vx, vy = vis[4]
    t0 = t_of[4]
    yA, yB = (vx - 32, vy + 16), (vx + 32, vy + 10)
    out.append(at(*yA, y_icon(44)))
    out.append(at(*yB, y_icon(44)))
    (lA, rA), lr_ = y_loops(44)
    targets = [(yA[0] + lA[0], yA[1] + lA[1], True), (yB[0] + rA[0], yB[1] + rA[1], True), (vx + 1, vy - 2, False), (yA[0] + rA[0], yA[1] + rA[1], True)]
    for j, (tx, ty, caught) in enumerate(targets):
        tj = t0 + j * 0.62 * B
        fall = 0.5 * B
        if caught:
            mv = [(0, "0 -46", None), (tj, "0 -46", LIN), (tj + fall, "0 -7", "0.5 0 0.9 0.6"), (T, "0 -7", LIN)]
            pearl = [(0, "0", None), (tj + fall, "0", LIN), (tj + fall + 0.5 * B, "1", EASE), (T, "1", LIN)]
            op = [(0, "0", None), (tj, "0", LIN), (tj + 0.2 * B, "1", LIN), (tj + fall + 1.2 * B, "1", LIN), (tj + fall + 2.2 * B, "0", DRIFT), (T, "0", LIN)]
            ring = (f'<circle r="7.6" fill="none" stroke="{GOLD}" stroke-width="1.6" opacity="0">'
                    + tl_anim("opacity", [(0, "0", None), (tj + fall, "0", LIN), (tj + fall + 0.4 * B, "1", EASE), (T, "1", LIN)], T) + "</circle>")
        else:
            mv = [(0, "0 -46", None), (tj, "0 -46", LIN), (tj + 1.6 * B, "0 58", "0.4 0 0.6 1"), (T, "0 58", LIN)]
            pearl = None
            op = [(0, "0", None), (tj, "0", LIN), (tj + 0.2 * B, "1", LIN), (tj + 1.0 * B, "1", LIN), (tj + 1.6 * B, "0", LIN), (T, "0", LIN)]
            ring = ""
        body = antigen(4.8, pearl, T, knobs=5, phase=0.2 * j, halo=False) if pearl else antigen(4.8, knobs=5, phase=0.2 * j, halo=False)
        out.append(at(tx, ty, f'<g opacity="0">{tl_anim("opacity", op, T)}<g>{tl_anim_t("translate", mv, T)}{body}{ring}</g></g>'))

    # 6 winner: the bind. Gold closes on cyan, one ripple travels out, everything else holds for a beat
    vx, vy = vis[5]
    t0 = t_of[5]
    size = 84
    (lW, rW), lrW = y_loops(size)
    Rw = 13
    ex, ey = rW[0] + math.sin(ARM) * (lrW + Rw + 4), rW[1] - math.cos(ARM) * (lrW + Rw + 4)
    out.append(f'<circle cx="{n(vx + ex)}" cy="{n(vy + ey)}" r="8" fill="none" stroke="{PEARL}" stroke-width="1.6" stroke-opacity="0">'
               + tl_anim("r", [(0, "8", None), (tb, "8", LIN), (tb + 3 * B, "230", EASE), (T, "230", LIN)], T)
               + tl_anim("stroke-opacity", [(0, "0", None), (tb - 0.01, "0", LIN), (tb, "0.4", LIN), (tb + 3 * B, "0", EASE), (T, "0", LIN)], T) + "</circle>")
    fill = [(0, "1", None), (tb, "1", LIN), (tb + 0.5 * B, "0", EASE), (reset0, "0", LIN), (reset1, "1", DRIFT)]
    out.append(at(vx, vy, y_icon(size, outline=0.0, outline_anim=tl_anim("opacity", fill, T))))
    mv = [(0, "44 -40", None), (t0, "44 -40", LIN), (tb, "0 0", EASE), (T, "0 0", LIN)]
    op = [(0, "0", None), (t0, "0", LIN), (t0 + 0.5 * B, "1", EASE), (reset0, "1", LIN), (reset1, "0", DRIFT)]
    pearl = [(0, "0", None), (tb, "0", LIN), (tb + 1.5 * B, "1", EASE), (T, "1", LIN)]
    ring_r = [(0, n(Rw * 2), None), (tb, n(Rw * 2), LIN), (tb + B, n(Rw * 1.4), EASE), (T, n(Rw * 1.4), LIN)]
    ring_o = [(0, "0", None), (tb, "0", LIN), (tb + B, "1", EASE), (T, "1", LIN)]
    out.append(at(vx + ex, vy + ey, f'<g>{tl_anim_t("translate", mv, T)}<g>{tl_anim("opacity", op, T)}{antigen(Rw, pearl, T)}'
                  f'<circle r="{n(Rw * 1.4)}" fill="none" stroke="{GOLD}" stroke-width="2.4">{tl_anim("r", ring_r, T)}{tl_anim("opacity", ring_o, T)}</circle></g></g>'))

    # 7 certificate: an ampoule fills with honey and is sealed
    vx, vy = vis[6]
    t0 = t_of[6]
    amp = ("M-15 6C-15 -3 -9 -6 -5 -8L-5 -15C-9 -17 -10 -22 -9 -27C-8 -34 8 -34 9 -27C10 -22 9 -17 5 -15L5 -8"
           "C9 -6 15 -3 15 6L15 30C15 36 11 39 6 39L-6 39C-11 39 -15 36 -15 30Z")
    doc.defs.append(f'<clipPath id="ampClip"><path d="{amp}"/></clipPath>')
    rise = [(0, "0 0", None), (t0 + 0.5 * B, "0 0", LIN), (t0 + 2 * B, "0 -27", EASE), (reset0, "0 -27", LIN), (reset1, "0 0", DRIFT)]
    seal = [(0, "15", None), (t0 + 2 * B, "15", LIN), (t0 + 2.8 * B, "0", EASE), (reset0, "0", LIN), (reset1, "15", DRIFT)]
    out.append(at(vx, vy,
                  f'<path d="{amp}" fill="{P1}"/>'
                  f'<g clip-path="url(#ampClip)"><rect x="-16" y="40" width="32" height="60" fill="url(#dropG)" opacity="0.92" transform="translate(0 -27)">{tl_anim_t("translate", rise, T)}</rect></g>'
                  f'<path d="{amp}" fill="none" stroke="{IVORY}" stroke-opacity="0.85" stroke-width="1.6" stroke-linejoin="round"/>'
                  f'<path d="M-8 -11.5L8 -11.5" stroke="{GOLD}" stroke-width="3.2" stroke-linecap="round" stroke-dasharray="16" stroke-dashoffset="0">{tl_anim("stroke-dashoffset", seal, T)}</path>'
                  f'<path d="M-9 -2C-9 -5 -6 -6 -4 -7" fill="none" stroke="{IVORY}" stroke-opacity="0.45" stroke-width="1.4" stroke-linecap="round"/>'))

    # 8 rings: shadow, canary, then enforce, which waits for a human
    vx, vy = vis[7]
    t0 = t_of[7]
    for j, r in enumerate((15, 27, 39)):
        tj = t0 + j * B
        lit = [(0, "0.2", None), (tj, "0.2", LIN), (tj + 0.5 * B, "0.8", EASE), (reset0, "0.8", LIN), (reset1, "0.2", DRIFT)]
        if j < 2:
            out.append(f'<circle cx="{n(vx)}" cy="{n(vy)}" r="{r}" fill="none" stroke="{PEARL}" stroke-width="1.4" stroke-opacity="0.8">{tl_anim("stroke-opacity", lit, T)}</circle>')
        else:
            col = [(0, PEARL, None), (tj, PEARL, LIN), (tj + 0.5 * B, GOLD, EASE), (reset0, GOLD, LIN), (reset1, PEARL, DRIFT)]
            wid = [(0, "1.4", None), (tj + B, "1.4", LIN), (tj + 1.5 * B, "4.2", EASE), (reset0, "4.2", LIN), (reset1, "1.4", DRIFT)]
            out.append(f'<circle cx="{n(vx)}" cy="{n(vy)}" r="{r}" fill="none" stroke="{GOLD}" stroke-width="4.2" stroke-opacity="0.8">'
                       f'{tl_anim("stroke-opacity", lit, T)}{tl_anim("stroke", col, T)}{tl_anim("stroke-width", wid, T)}</circle>')
    out.append(at(vx, vy, y_icon(24, outline=0.0)))

    # 9 memory: bound antibodies rest along the vessel wall; each cycle one more arrives and the row moves on
    vx, vy = vis[8]
    t0 = t_of[8]
    out.append(f'<path d="M{n(vx - 90)} {n(vy + 40)}Q{n(vx)} {n(vy + 56)} {n(vx + 90)} {n(vy + 40)}" fill="none" stroke="{P2}" stroke-width="12" stroke-linecap="round"/>')
    out.append(f'<path d="M{n(vx - 90)} {n(vy + 34)}Q{n(vx)} {n(vy + 50)} {n(vx + 90)} {n(vy + 34)}" fill="none" stroke="{BLUSH}" stroke-opacity="0.45" stroke-width="1.4" stroke-linecap="round"/>')
    slots = [-57, -19, 19, 57]

    def resting(x):
        (l_, r_), lr2 = y_loops(32)
        return at(x, 12 + (x / 86) ** 2 * 10, y_icon(32, outline=0.0)
                  + f'<circle cx="{n(r_[0] + 4.5)}" cy="{n(r_[1] - 4.5)}" r="4.2" fill="{PEARL}" opacity="0.85"/>')

    slide = [(0, "0 0", None), (2 * B, "0 0", LIN), (4 * B, "-38 0", EASE), (T, "-38 0", LIN)]
    first_op = [(0, "1", None), (2 * B, "1", LIN), (3.5 * B, "0", DRIFT), (T, "0", LIN)]
    row = (f'<g>{tl_anim("opacity", first_op, T)}{resting(slots[0])}</g>' + "".join(resting(x) for x in slots[1:]))
    out.append(at(vx, vy, f'<g>{tl_anim_t("translate", slide, T)}{row}</g>'))
    arr = [(0, "40 -60", None), (t0, "40 -60", LIN), (t0 + 2 * B, "0 0", EASE), (T, "0 0", LIN)]
    arr_op = [(0, "0", None), (t0, "0", LIN), (t0 + 0.6 * B, "1", EASE), (T, "1", LIN)]
    out.append(at(vx, vy, f'<g>{tl_anim_t("translate", arr, T)}<g>{tl_anim("opacity", arr_op, T)}{resting(slots[3])}</g></g>'))

    # the dose: a drop of gold that carries the response around the loop, holding at each station
    kt, kp, ks = [0.0], [0.0], []
    for k in range(9):
        dep = t_of[k] + 2.5 * B
        nxt = t_of[k + 1] if k < 8 else T
        kt += [dep / T, nxt / T]
        kp += [fr[k], fr[k + 1] if k < 8 else 1.0]
        ks += [LIN, DRIFT]
    out.append(f'<g opacity="0">{anim("opacity", ["1", "1"], T, [0, 1], [LIN])}<circle r="7.5" fill="url(#dropG)"/><circle cx="-2.4" cy="-2.6" r="1.9" fill="{IVORY}" opacity="0.55"/>'
               f'<animateMotion dur="{secs(T)}" repeatCount="indefinite" calcMode="spline" '
               f'keyTimes="{";".join(n(x, 4) for x in kt)}" keyPoints="{";".join(n(x, 4) for x in kp)}" keySplines="{";".join(ks)}">'
               f'<mpath xlink:href="#vessel"/></animateMotion></g>')

    # legend: what the three colours mean
    items = [("cell", "your normal activity"), ("attack", "the attack"), ("gold", "a Mithridate defence")]
    size = 19
    gaps = 46
    icon_w = 30
    widths = [icon_w + 10 + F["body"].width(t, size) for _, t in items]
    x = W / 2 - (sum(widths) + gaps * (len(items) - 1)) / 2
    ly = 464
    for (kind, t), w_ in zip(items, widths):
        if kind == "cell":
            out.append(cell(x + 12, ly - 6, 10, rng, depth=0.0))
        elif kind == "attack":
            out.append(at(x + 12, ly - 6, antigen(9.5, halo=False)))
        else:
            out.append(at(x + 12, ly - 7, y_icon(30, outline=0.0)))
        out.append(doc.text(F["body"], t, x + icon_w + 8, ly, size, fill=IVORY, opacity=0.78))
        x += w_ + gaps

    out = close_ground(out, doc, with_vignette=False)
    doc.body = out
    return doc


def flow(path_d, color, op, width, dash, gap, cycle, reverse=False, cap="round"):
    period = dash + gap
    travel = period * max(1, round(cycle * 22 / period))
    end = str(travel) if reverse else str(-travel)
    return (f'<path d="{path_d}" fill="none" stroke="{color}" stroke-opacity="{n(op, 2)}" stroke-width="{n(width, 2)}" '
            f'stroke-linecap="{cap}" stroke-dasharray="{n(dash, 2)} {n(gap, 2)}">'
            + anim("stroke-dashoffset", ["0", end], cycle, [0, 1], [LIN]) + "</path>")


def vessel_band(d, width=22, lumen=10):
    return (f'<path d="{d}" fill="none" stroke="{BLUSH}" stroke-opacity="0.2" stroke-width="{width + 3}" stroke-linecap="round"/>'
            f'<path d="{d}" fill="none" stroke="{P2}" stroke-width="{width}" stroke-linecap="round"/>'
            f'<path d="{d}" fill="none" stroke="{mix(P1, P2, 0.35)}" stroke-width="{lumen}" stroke-linecap="round"/>')


def traveller(path_d, inner, cycle, t_start, t_end, fade=0.3):
    """Something carried along a path once per cycle, between t_start and t_end (seconds)."""
    k0, k1 = t_start / cycle, t_end / cycle
    op = [(0, "0", None), (t_start, "0", LIN), (t_start + fade, "1", EASE), (t_end - fade, "1", LIN), (t_end, "0", LIN), (cycle, "0", LIN)]
    return (f'<g opacity="0">{tl_anim("opacity", op, cycle)}<g>{inner}'
            f'<animateMotion dur="{secs(cycle)}" repeatCount="indefinite" calcMode="spline" keyTimes="0;{n(k0, 4)};{n(k1, 4)};1" '
            f'keyPoints="0;0;1;1" keySplines="{LIN};{DRIFT};{LIN}" path="{path_d}"/></g></g>')


def corpus_numbers():
    """The four data numbers, read from the corpus manifest so the diagram never disagrees with the data."""
    import json
    with open(os.path.join(ROOT, "data", "corpus", "manifest.json"), encoding="utf-8") as f:
        m = json.load(f)
    t = m["totals"]
    return {"train": t["benign_train"], "holdout": t["benign_holdout"], "attacks": t["attack_events"],
            "techniques": len(t["attack_techniques"]), "rules": m["rules"]["count"]}


def architecture():
    F = faces()
    W, H = 1280, 760
    B = BEAT
    T = 18 * B                                   # 12 s
    c = corpus_numbers()
    doc = Doc(W, H, "One engine, two runtimes",
              "Architecture. Telemetry, Windows process creation events from Sysmon (EID 1), flows into two runtimes that "
              "share one TypeScript engine (engine/src). The browser runtime is the hosted demo: the engine runs in a Web "
              "Worker and certificates are checked in the page. The service runtime is Fastify with SQLite, worker threads, "
              "role keys, signed approvals and a live event stream. Below, the data: "
              f"{c['train']:,} benign events as self, {c['holdout']:,} benign events held out, {c['attacks']:,} attack events "
              f"across {c['techniques']} techniques, and {c['rules']:,} SigmaHQ rules. A parity harness checks the engine's "
              "matches against pySigma; a hash-chained ledger records every step.")
    rng = random.Random(5)
    cell_defs(doc)
    attack_defs(doc)
    drop_defs(doc)
    out = ground(doc, rx=20, seed=21, blobs=6, cycle=2 * T)
    out.append(vignette(doc))

    # telemetry arrives along the top vessel and branches into both runtimes
    top_d = "M-20 128C240 92 420 104 640 118C860 132 1040 100 1300 118"
    br_l = "M330 108C340 150 348 182 352 222"
    br_r = "M950 112C944 150 936 182 930 222"
    for d in (top_d, br_l, br_r):
        out.append(vessel_band(d))
    out.append(flow(top_d, PEARL, 0.34, 3.2, 0.1, 25.9, T))
    out.append(flow(br_l, PEARL, 0.34, 3.2, 0.1, 21.9, T))
    out.append(flow(br_r, PEARL, 0.34, 3.2, 0.1, 21.9, T))
    out.append(doc.text(F["label"], "Telemetry", 640, 66, 27, anchor="middle"))

    # two runtimes: two membranes around one nucleus
    doc.defs.append(
        '<radialGradient id="membrane" cx="0.5" cy="0.42" r="0.62">'
        f'<stop offset="0" stop-color="{P2}" stop-opacity="0.62"/><stop offset="1" stop-color="{P2}" stop-opacity="0.3"/></radialGradient>')
    for cx in (390, 890):
        shapes = [blob(cx, 382, 304, 172, 9, 0.07, rng, 0.3) for _ in range(3)]
        out.append(f'<path d="{shapes[0]}" fill="url(#membrane)" stroke="{BLUSH}" stroke-opacity="0.45" stroke-width="1.6">'
                   + anim("d", shapes + [shapes[0]], 2 * T, [0, 0.33, 0.67, 1]) + "</path>")

    # the shared nucleus: one engine
    nuc = [blob(640, 380, 126, 112, 8, 0.06, rng, 0.1) for _ in range(3)]
    doc.defs.append(
        '<radialGradient id="nuc" cx="0.45" cy="0.4" r="0.65">'
        f'<stop offset="0" stop-color="{mix(P2, BLUSH, 0.12)}"/><stop offset="1" stop-color="{P1}"/></radialGradient>')
    out.append(f'<path d="{nuc[0]}" fill="url(#nuc)" stroke="{BLUSH}" stroke-opacity="0.6" stroke-width="2">'
               + anim("d", nuc + [nuc[0]], 2 * T, [0, 0.33, 0.67, 1]) + "</path>")
    out.append(doc.text(F["serif"], "One engine", 640, 350, 32, anchor="middle"))
    out.append(at(640, 404, y_icon(52, outline=0.0)))

    # the two runtimes, one word each; what runs inside them is in the README's prose
    out.append(doc.text(F["serif"], "Browser", 300, 394, 40, anchor="middle"))
    out.append(doc.text(F["serif"], "Service", 980, 394, 40, anchor="middle"))

    # the attack arrives in both: a recorded incident or a visitor's own dose in the browser, ingest in the service
    cold = antigen(9, halo=False)
    out.append(traveller(top_d, cold, T, 0.4, 3.0))
    out.append(traveller(br_l, cold, T, 3.0, 4.4))
    out.append(traveller("M1300 118C1040 100 980 104 950 112", cold, T, 6.4, 8.2))
    out.append(traveller(br_r, cold, T, 8.2, 9.6))

    # gold leaves the nucleus for each runtime: a rule with its certificate
    gold = y_icon(20, outline=0.0)
    out.append(traveller("M560 398C520 410 470 420 420 424", gold, T, 4.6, 6.0))
    out.append(traveller("M720 398C760 410 790 420 812 424", gold, T, 9.8, 11.2))

    # data below, flowing up into the engine
    res_d = blob(640, 642, 334, 70, 10, 0.05, rng, 0.3)
    out.append(f'<path d="{res_d}" fill="{P2}" fill-opacity="0.7" stroke="{BLUSH}" stroke-opacity="0.38" stroke-width="1.6"/>')
    up = "M640 576C636 540 644 520 640 492"
    out.append(vessel_band(up, 18, 8))
    out.append(flow(up, PEARL, 0.4, 3, 0.1, 15.9, T))
    out.append(doc.text(F["serif"], "Data", 352, 650, 32))
    M, Bd = F["mono"], F["body"]
    rows = [[(M, f"{c['train']:,}", IVORY, 0.85), (Bd, " benign events, self", IVORY, 0.72)],
            [(M, f"{c['holdout']:,}", IVORY, 0.85), (Bd, " benign events, held out", IVORY, 0.72)],
            [(M, f"{c['attacks']:,}", IVORY, 0.85), (Bd, f" attack events, {c['techniques']} techniques", IVORY, 0.72)],
            [(M, f"{c['rules']:,}", IVORY, 0.85), (Bd, " SigmaHQ rules, DRL 1.1", IVORY, 0.72)]]
    out.append(doc.runs(rows[0], 438, 628, 17))
    out.append(doc.runs(rows[1], 438, 658, 17))
    out.append(doc.runs(rows[2], 690, 628, 17))
    out.append(doc.runs(rows[3], 690, 658, 17))

    # parity harness: checks every match the engine makes against pySigma on the same events
    ph = blob(154, 654, 106, 58, 7, 0.06, rng, 0.4)
    out.append(f'<path d="{ph}" fill="{P2}" fill-opacity="0.7" stroke="{BLUSH}" stroke-opacity="0.38" stroke-width="1.6"/>')
    probe = "M246 624C340 588 476 520 560 446"
    out.append(f'<path d="{probe}" fill="none" stroke="{IVORY}" stroke-opacity="0.16" stroke-width="1.4"/>')
    out.append(flow(probe, IVORY, 0.5, 1.6, 6, 10, T, reverse=False, cap="butt"))
    out.append(doc.text(F["label"], "Parity harness", 154, 662, 21, anchor="middle"))

    # ledger: every step chained, certificates signed
    beads = [(1006 + i * 38, 640 - math.sin(i / 5 * math.pi) * 10) for i in range(6)]
    link = "M" + "L".join(f"{n(x)} {n(y)}" for x, y in beads)
    out.append(f'<path d="{link}" fill="none" stroke="{IVORY}" stroke-opacity="0.35" stroke-width="1.4"/>')
    for i, (x, y) in enumerate(beads):
        out.append(f'<circle cx="{n(x)}" cy="{n(y)}" r="9" fill="{P2}" stroke="{IVORY}" stroke-opacity="0.6" stroke-width="1.4"/>')
        if i < 5:
            out.append(f'<circle cx="{n(x)}" cy="{n(y)}" r="3.2" fill="{GOLD}" opacity="0.85"/>')
    lx, ly = beads[-1]
    seal = [(0, "0", None), (11.2, "0", LIN), (11.6, "1", EASE), (T, "1", LIN)]
    out.append(f'<circle cx="{n(lx)}" cy="{n(ly)}" r="3.2" fill="{GOLD}" opacity="0">{tl_anim("opacity", seal, T)}</circle>')
    down = "M1010 532C1030 570 1040 600 1006 632"
    out.append(vessel_band(down, 16, 7))
    out.append(flow(down, PEARL, 0.35, 3, 0.1, 15.9, T))
    out.append(traveller(down, gold, T, 10.0, 11.4))
    out.append(doc.text(F["label"], "Ledger", 1100, 694, 21, anchor="middle"))

    out = close_ground(out, doc, with_vignette=False)
    doc.body = out
    return doc


def mark():
    """The gold Y: markSvg() geometry (site/src/gl/antibody-geom.ts, the favicon) at 256 px. Light catches along
    the honey now and then; a still image is the plain mark."""
    size = 256
    doc = Doc(size, size, "Mithridate", "The Mithridate mark: a single gold Y whose arms end in two soft loops.")
    stem, loops, lr, sw = mark_paths(size)
    T = 12 * BEAT                                # 8 s
    cx, top, hinge, bottom = size / 2, size * 0.16, size * 0.52, size * 0.9
    ax, ay = math.sin(ARM), math.cos(ARM)
    L = (hinge - top) / ay
    tl = (cx - ax * L * 0.8, hinge - ay * L * 0.8)
    tr = (cx + ax * L * 0.8, hinge - ay * L * 0.8)
    out = [f'<path d="{stem}" fill="none" stroke="{GOLD}" stroke-width="{n(sw, 2)}" stroke-linecap="round"/>']
    for c in loops:
        out.append(f'<circle cx="{n(c[0], 2)}" cy="{n(c[1], 2)}" r="{n(lr, 2)}" fill="none" stroke="{GOLD}" stroke-width="{n(sw * 0.62, 2)}"/>')
    # the glint: a short run of gold highlight travelling up the stem and out along each arm, then resting
    for (ex, ey), delay in ((tl, 0.0), (tr, 0.25 * BEAT)):
        d = f"M{n(cx, 2)} {n(bottom, 2)}L{n(cx, 2)} {n(hinge, 2)}L{n(ex, 2)} {n(ey, 2)}"
        length = (bottom - hinge) + math.hypot(ex - cx, ey - hinge)
        run = 34
        start, end = n(run, 1), n(-length, 1)
        pts = [(0, start, None), (delay + 0.01, start, LIN), (delay + 4 * BEAT, end, DRIFT), (T, end, LIN)]
        out.append(f'<path d="{d}" fill="none" stroke="{GOLDHI}" stroke-opacity="0.75" stroke-width="{n(sw * 0.42, 2)}" '
                   f'stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="{run} {n(length + run + 10, 1)}" stroke-dashoffset="{end}">'
                   + tl_anim("stroke-dashoffset", pts, T) + "</path>")
    doc.body = out
    return doc

def write(doc, out_dir, name):
    path = os.path.join(out_dir, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc.svg())
    return path, os.path.getsize(path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "assets"))
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    jobs = {"banner": banner, "loop": loop_diagram, "architecture": architecture, "mark": mark}
    for name, fn in jobs.items():
        if a.only and name not in a.only.split(","):
            continue
        p, size = write(fn(), a.out, f"{name}.svg")
        print(f"{p}  {size / 1024:.1f} KB")


if __name__ == "__main__":
    main()
