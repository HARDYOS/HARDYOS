#!/usr/bin/env python3
"""Generates the HardlineOS brand SVGs (option A, geometric monogram).

Usage: gen.py <fonts-dir> <out-dir>
Text is outlined to paths with fontTools so the files need no fonts.
"""
import os
import sys

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

FONTS, OUT = sys.argv[1], sys.argv[2]
CHAKRA = os.path.join(FONTS, "chakra-petch-latin-700-normal.woff")
JBM = os.path.join(FONTS, "jetbrains-mono-latin-500-normal.woff")

CYAN, VIOLET, INK = "#00F0FF", "#8B5CFF", "#05070F"


def fmt(v):
    s = f"{v:.2f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


class Font:
    def __init__(self, path):
        self.f = TTFont(path)
        self.upm = self.f["head"].unitsPerEm
        self.cmap = self.f.getBestCmap()
        self.gs = self.f.getGlyphSet()
        self.hmtx = self.f["hmtx"]
        os2 = self.f["OS/2"]
        self.cap = getattr(os2, "sCapHeight", 0) or int(self.upm * 0.7)

    def run(self, text, size, x, baseline, spacing_em=0.0, extra_before=None):
        """Outlines text; returns (path d, end x). CSS letter-spacing is
        added after every character, as browsers do."""
        s = size / self.upm
        d = []
        for i, ch in enumerate(text):
            if extra_before and i in extra_before:
                x += extra_before[i] * size
            g = self.cmap[ord(ch)]
            pen = SVGPathPen(self.gs, ntos=fmt)
            self.gs[g].draw(TransformPen(pen, (s, 0, 0, -s, x, baseline)))
            d.append(pen.getCommands())
            x += self.hmtx[g][0] * s + spacing_em * size
        return "".join(d), x

    def width(self, text, size, spacing_em=0.0):
        s = size / self.upm
        return sum(self.hmtx[self.cmap[ord(c)]][0] * s + spacing_em * size for c in text)


chakra, jbm = Font(CHAKRA), Font(JBM)

# ---- the mark (from the design canvas, symbols mA and mAs) -------------------

def mark_defs(p):
    return (
        f'<linearGradient id="{p}a" gradientUnits="userSpaceOnUse" x1="72" y1="44" x2="440" y2="468">'
        f'<stop offset="0" stop-color="{CYAN}"/><stop offset="1" stop-color="{VIOLET}"/></linearGradient>'
        f'<linearGradient id="{p}h" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="512" y2="0">'
        f'<stop offset="0" stop-color="{CYAN}"/><stop offset="1" stop-color="{VIOLET}"/></linearGradient>'
    )


def glow_def(p):
    return (
        f'<filter id="{p}g" x="-20%" y="-20%" width="140%" height="140%">'
        '<feGaussianBlur stdDeviation="7" result="b"/>'
        '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>'
    )


def mark_body(p):
    """Full mark mA in its 512x512 space."""
    a, h, g = f"url(#{p}a)", f"url(#{p}h)", f"url(#{p}g)"
    return (
        f'<polygon points="256,44 440,150 440,362 256,468 72,362 72,150" fill="#080C1A" stroke="{a}" stroke-width="12" stroke-linejoin="round" filter="{g}"/>'
        f'<polygon points="256,80 409,168 409,344 256,432 103,344 103,168" fill="none" stroke="{a}" stroke-opacity=".28" stroke-width="3"/>'
        f'<g filter="{g}">'
        f'<polygon points="168,172 190,150 222,150 222,362 168,362" fill="{a}"/>'
        f'<polygon points="290,150 322,150 344,172 344,362 290,362" fill="{a}"/>'
        f'<rect x="222" y="240" width="68" height="32" fill="{h}"/>'
        f'<rect x="28" y="251" width="140" height="10" rx="5" fill="{h}"/>'
        f'<rect x="344" y="251" width="140" height="10" rx="5" fill="{h}"/>'
        '<rect x="28" y="254.5" width="456" height="3" fill="#FFF" opacity=".9"/>'
        f'<polygon points="22,240 38,256 22,272 6,256" fill="{CYAN}"/>'
        f'<polygon points="490,240 506,256 490,272 474,256" fill="{VIOLET}"/>'
        "</g>"
    )


def mark_small_body(p):
    a, h = f"url(#{p}a)", f"url(#{p}h)"
    return (
        f'<polygon points="256,40 444,148 444,364 256,472 68,364 68,148" fill="#080C1A" stroke="{a}" stroke-width="34" stroke-linejoin="round"/>'
        f'<rect x="160" y="146" width="70" height="220" fill="{a}"/>'
        f'<rect x="282" y="146" width="70" height="220" fill="{a}"/>'
        f'<rect x="24" y="234" width="464" height="44" fill="{h}"/>'
    )


def svg(vb, w, h, body, title):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{vb}" width="{fmt(w)}" height="{fmt(h)}" role="img">'
        f"<title>{title}</title>{body}</svg>\n"
    )


def tile(p, size, radius):
    """The app icon's rounded tile: CSS linear-gradient(160deg, #111A38, #05070F)
    with a 1 px cyan border at 25 % (scaled from the 180 px canvas tile)."""
    import math

    a = math.radians(160)
    dx, dy = math.sin(a), -math.cos(a)
    half = (abs(size * dx) + abs(size * dy)) / 2
    c = size / 2
    bw = size / 180
    defs = (
        f'<linearGradient id="{p}t" gradientUnits="userSpaceOnUse" x1="{fmt(c - dx * half)}" y1="{fmt(c - dy * half)}" '
        f'x2="{fmt(c + dx * half)}" y2="{fmt(c + dy * half)}"><stop offset="0" stop-color="#111A38"/>'
        f'<stop offset="1" stop-color="{INK}"/></linearGradient>'
    )
    body = (
        f'<rect width="{size}" height="{size}" rx="{fmt(radius)}" fill="url(#{p}t)"/>'
        f'<rect x="{fmt(bw / 2)}" y="{fmt(bw / 2)}" width="{fmt(size - bw)}" height="{fmt(size - bw)}" rx="{fmt(radius - bw / 2)}" '
        f'fill="none" stroke="{CYAN}" stroke-opacity=".25" stroke-width="{fmt(bw)}"/>'
    )
    return defs, body


def placed(body, size, box, x, y):
    s = box / size
    return f'<g transform="translate({fmt(x)} {fmt(y)}) scale({fmt(s)})">{body}</g>'


# ---- wordmark ----------------------------------------------------------------

def wordmark(p, x, baseline, size, os_fill, word_fill):
    """HARDLINE + OS in Chakra Petch 700, letter-spacing .06em, OS 0.1em
    further right (its margin-left on the canvas). Returns (svg, defs, end x)."""
    d1, x1 = chakra.run("HARDLINE", size, x, baseline, 0.06)
    os_start = x1 + 0.1 * size
    d2, x2 = chakra.run("OS", size, os_start, baseline, 0.06)
    defs = ""
    if os_fill == "gradient":
        # The gradient spans the OS span's box, letter-spacing included.
        defs = (
            f'<linearGradient id="{p}o" gradientUnits="userSpaceOnUse" x1="{fmt(os_start)}" y1="0" x2="{fmt(x2)}" y2="0">'
            f'<stop offset="0" stop-color="{CYAN}"/><stop offset="1" stop-color="{VIOLET}"/></linearGradient>'
        )
        os_fill = f"url(#{p}o)"
    # The visible end is the last glyph, not its trailing letter-spacing.
    end = x2 - 0.06 * size
    return f'<path fill="{word_fill}" d="{d1}"/><path fill="{os_fill}" d="{d2}"/>', defs, end


def tagline(x, baseline, size, fill):
    d, xe = jbm.run("NAS · APPS · VMS · CLUSTER", size, x, baseline, 0.3)
    return f'<path fill="{fill}" d="{d}"/>', xe - 0.3 * size


def write(name, content):
    with open(os.path.join(OUT, name), "w") as f:
        f.write(content)


# ---- files -------------------------------------------------------------------

def gen():
    # Mark: square, padded so the glow and the diamonds aren't clipped.
    write("hardlineos-mark.svg", svg("-16 -16 544 544", 544, 544,
          f"<defs>{mark_defs('m')}{glow_def('m')}</defs>{mark_body('m')}", "HardlineOS"))
    write("hardlineos-mark-small.svg", svg("0 0 512 512", 512, 512,
          f"<defs>{mark_defs('s')}</defs>{mark_small_body('s')}", "HardlineOS"))

    # Icon: 180 px canvas tile with a 146 px mark and 40 px corners, at 512.
    tdefs, tbody = tile("i", 512, 40 / 180 * 512)
    box = 146 / 180 * 512
    write("hardlineos-icon.svg", svg("0 0 512 512", 512, 512,
          f"<defs>{tdefs}{mark_defs('i')}{glow_def('i')}</defs>{tbody}"
          + placed(mark_body("i"), 512, box, (512 - box) / 2, (512 - box) / 2), "HardlineOS"))

    # Favicon: the same tile with the simplified mark, a little larger.
    tdefs, tbody = tile("f", 512, 40 / 180 * 512)
    box = 0.86 * 512
    write("hardlineos-favicon.svg", svg("0 0 512 512", 512, 512,
          f"<defs>{tdefs}{mark_defs('f')}</defs>{tbody}"
          + placed(mark_small_body("f"), 512, box, (512 - box) / 2, (512 - box) / 2), "HardlineOS"))

    # Horizontal logo, proportions from the canvas card (mark 88, gap 22,
    # wordmark 52, tagline 13 with a 10 px gap), scaled by 4.
    k = 4
    mark_box, gap, wsize, tsize = 88 * k, 22 * k, 52 * k, 13 * k
    pad = 40 * k
    height = mark_box + 2 * pad
    cy = height / 2
    cap_w = chakra.cap * wsize / chakra.upm
    cap_t = jbm.cap * tsize / jbm.upm
    vgap = 0.42 * wsize
    block = cap_w + vgap + cap_t
    wbase = cy - block / 2 + cap_w
    tbase = wbase + vgap + cap_t
    tx = pad + mark_box + gap

    for variant in ("dark", "light"):
        p = "d" if variant == "dark" else "l"
        if variant == "dark":
            bg, word, osf, tag = INK, "#FFF", "gradient", "#8FA3C7"
        else:
            bg, word, osf, tag = "#F4F7FC", INK, "#6D3FF0", "#5B6B8F"
        wm, wdefs, wend = wordmark(p, tx, wbase, wsize, osf, word)
        tg, tend = tagline(tx, tbase, tsize, tag)
        width = max(wend, tend) + pad
        body = (
            f"<defs>{mark_defs(p)}{glow_def(p)}{wdefs}</defs>"
            f'<rect width="{fmt(width)}" height="{fmt(height)}" fill="{bg}"/>'
            + placed(mark_body(p), 512, mark_box, pad, cy - mark_box / 2)
            + wm + tg
        )
        name = "hardlineos-logo-horizontal.svg" if variant == "dark" else "hardlineos-logo-horizontal-light.svg"
        write(name, svg(f"0 0 {fmt(width)} {fmt(height)}", width, height, body, "HardlineOS"))

    # Wordmark alone (for the web desktop's installer header), dark surfaces.
    size, m = 100, 3
    wm, wdefs, wend = wordmark("w", m, m + chakra.cap * size / chakra.upm, size, "gradient", "#FFF")
    h = chakra.cap * size / chakra.upm + 2 * m
    wend += m
    write("hardlineos-wordmark.svg", svg(f"0 0 {fmt(wend)} {fmt(h)}", wend, h,
          f"<defs>{wdefs}</defs>{wm}", "HardlineOS"))

    # Splash pieces: the mark plus wordmark and tagline, stacked and centred.
    for w, h in ((640, 480), (800, 600)):
        s = w / 800
        cx = w / 2
        mbox = 150 * s
        mtop = 44 * s
        ws = 46 * s
        ts = 12 * s
        ww = chakra.width("HARDLINE", ws, 0.06) + 0.1 * ws + chakra.width("OS", ws, 0.06) - 0.06 * ws
        wtop = mtop + mbox + 22 * s
        wb = wtop + chakra.cap * ws / chakra.upm
        wm, wdefs, _ = wordmark("sp", cx - ww / 2, wb, ws, "gradient", "#FFF")
        tw = jbm.width("NAS · APPS · VMS · CLUSTER", ts, 0.3) - 0.3 * ts
        tb = wb + 22 * s + jbm.cap * ts / jbm.upm
        tg, _ = tagline(cx - tw / 2, tb, ts, "#8FA3C7")
        body = (
            "<defs>"
            f'<radialGradient id="bga" cx="{fmt(cx)}" cy="{fmt(mtop + mbox / 2 + 30 * s)}" r="{fmt(330 * s)}" gradientUnits="userSpaceOnUse">'
            f'<stop offset="0" stop-color="{CYAN}" stop-opacity=".13"/><stop offset="1" stop-color="{CYAN}" stop-opacity="0"/></radialGradient>'
            f'<radialGradient id="bgb" cx="{fmt(w * .86)}" cy="{fmt(h * 1.0)}" r="{fmt(330 * s)}" gradientUnits="userSpaceOnUse">'
            f'<stop offset="0" stop-color="{VIOLET}" stop-opacity=".16"/><stop offset="1" stop-color="{VIOLET}" stop-opacity="0"/></radialGradient>'
            f'<radialGradient id="bgc" cx="{fmt(w * .08)}" cy="{fmt(h * .92)}" r="{fmt(260 * s)}" gradientUnits="userSpaceOnUse">'
            f'<stop offset="0" stop-color="{CYAN}" stop-opacity=".06"/><stop offset="1" stop-color="{CYAN}" stop-opacity="0"/></radialGradient>'
            f"{mark_defs('sp')}{glow_def('sp')}{wdefs}</defs>"
            f'<rect width="{w}" height="{h}" fill="#03050B"/>'
            f'<rect width="{w}" height="{h}" fill="url(#bga)"/><rect width="{w}" height="{h}" fill="url(#bgb)"/>'
            f'<rect width="{w}" height="{h}" fill="url(#bgc)"/>'
            + placed(mark_body("sp"), 512, mbox, cx - mbox / 2, mtop)
            + wm + tg
        )
        write(f"splash-{w}x{h}.svg", svg(f"0 0 {w} {h}", w, h, body, "HardlineOS"))


gen()
