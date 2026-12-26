#!/usr/bin/env python3
"""Deterministic pure-stdlib icon generator for nirzor-clipboard-ios-pwa.

Generates original geometric clipboard-vault icons using only Python stdlib
(zlib, struct, math, pathlib). Zero external dependencies, zero APK assets.
"""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "public" / "icons"

# Calm slate + teal + crisp light palette
BG_TOP_LEFT = (15, 23, 42)       # #0f172a
BG_BOTTOM_RIGHT = (15, 118, 110) # #0f766e
BG_GLOW = (20, 184, 166)         # #14b8a6

BOARD_FILL = (17, 29, 46)        # #111d2e
BOARD_INNER = (22, 38, 59)       # #16263b
BOARD_BORDER = (45, 212, 191)    # #2dd4bf

CLASP_DARK = (13, 148, 136)      # #0d9488
CLASP_LIGHT = (94, 234, 212)     # #5eead4
CLASP_HOLE = (15, 23, 42)        # #0f172a

LOCK_COLOR = (94, 234, 212)      # #5eead4
LOCK_CORE = (15, 23, 42)         # #0f172a
LINE_COLOR = (226, 232, 240)     # #e2e8f0
LINE_ACCENT = (45, 212, 191)     # #2dd4bf


def clamp01(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def blend_over(
    dst: tuple[float, float, float, float],
    src: tuple[float, float, float, float],
) -> tuple[float, float, float, float]:
    sr, sg, sb, sa = src
    if sa <= 0.0:
        return dst
    dr, dg, db, da = dst
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-9:
        return (0.0, 0.0, 0.0, 0.0)
    out_r = (sr * sa + dr * da * (1.0 - sa)) / out_a
    out_g = (sg * sa + dg * da * (1.0 - sa)) / out_a
    out_b = (sb * sa + db * da * (1.0 - sa)) / out_a
    return (out_r, out_g, out_b, out_a)


def sd_rounded_box(
    px: float, py: float, cx: float, cy: float, hw: float, hh: float, r: float
) -> float:
    qx = abs(px - cx) - (hw - r)
    qy = abs(py - cy) - (hh - r)
    ox = max(qx, 0.0)
    oy = max(qy, 0.0)
    return math.hypot(ox, oy) + min(max(qx, qy), 0.0) - r


def sd_circle(px: float, py: float, cx: float, cy: float, r: float) -> float:
    return math.hypot(px - cx, py - cy) - r


def coverage(dist: float, aa: float) -> float:
    return clamp01(0.5 - dist / aa)


def sample_icon(nx: float, ny: float, content_scale: float, rounded_outer: bool) -> tuple[int, int, int, int]:
    """Sample icon in normalized [0, 1] x [0, 1] coordinates.

    `content_scale` scales only the foreground clipboard/vault mark around (0.5, 0.5).
    For maskable icons, content_scale ~0.72 keeps the entire mark well inside the
    central 409x409 safe circle (radius 0.40).
    """
    aa = 1.0 / 512.0

    # Background diagonal gradient + soft top-right teal glow
    grad_t = clamp01(0.58 * nx + 0.62 * ny - 0.12)
    bg_r = lerp(BG_TOP_LEFT[0], BG_BOTTOM_RIGHT[0], grad_t)
    bg_g = lerp(BG_TOP_LEFT[1], BG_BOTTOM_RIGHT[1], grad_t)
    bg_b = lerp(BG_TOP_LEFT[2], BG_BOTTOM_RIGHT[2], grad_t)

    glow_d = math.hypot((nx - 0.72) * 1.1, (ny - 0.22) * 1.1)
    glow_a = clamp01(1.0 - glow_d / 0.70) ** 2 * 0.24
    bg_r = lerp(bg_r, BG_GLOW[0], glow_a)
    bg_g = lerp(bg_g, BG_GLOW[1], glow_a)
    bg_b = lerp(bg_b, BG_GLOW[2], glow_a)

    # Transform point into mark coordinate space centered at (0.5, 0.5)
    mx = (nx - 0.5) / content_scale + 0.5
    my = (ny - 0.5) / content_scale + 0.5
    m_aa = aa / content_scale

    outer_a = 1.0
    if rounded_outer:
        d_outer = sd_rounded_box(nx, ny, 0.5, 0.5, 0.48, 0.48, 0.21)
        outer_a = coverage(d_outer, aa * 1.5)

    col: tuple[float, float, float, float] = (bg_r, bg_g, bg_b, outer_a)

    # Subtle outer halo ring behind clipboard for visual depth
    d_halo = sd_circle(mx, my, 0.5, 0.51, 0.34)
    halo_a = clamp01(1.0 - abs(d_halo) / 0.08) * 0.12 * outer_a
    if halo_a > 0.0:
        col = blend_over(col, (94.0, 234.0, 212.0, halo_a))

    # Drop shadow under clipboard body
    d_shadow = sd_rounded_box(mx, my, 0.5, 0.555, 0.238, 0.285, 0.056)
    shadow_a = clamp01(0.5 - (d_shadow - 0.015) / 0.055) * 0.34 * outer_a
    if shadow_a > 0.0:
        col = blend_over(col, (6.0, 11.0, 20.0, shadow_a))

    # Clipboard outer body (centered slightly low to balance top clasp)
    d_board = sd_rounded_box(mx, my, 0.5, 0.535, 0.235, 0.285, 0.052)
    a_board = coverage(d_board, m_aa * 1.4) * outer_a
    if a_board > 0.0:
        # Subtle vertical sheen inside board
        bt = clamp01((my - 0.25) / 0.57)
        br = lerp(BOARD_INNER[0], BOARD_FILL[0], bt)
        bg = lerp(BOARD_INNER[1], BOARD_FILL[1], bt)
        bb = lerp(BOARD_INNER[2], BOARD_FILL[2], bt)
        col = blend_over(col, (br, bg, bb, a_board))

    # Crisp teal outline around clipboard body
    d_border = abs(d_board) - 0.014
    a_border = coverage(d_border, m_aa * 1.3) * outer_a
    if a_border > 0.0:
        col = blend_over(col, (BOARD_BORDER[0], BOARD_BORDER[1], BOARD_BORDER[2], a_border * 0.92))

    # Top vault clasp pill
    d_clasp = sd_rounded_box(mx, my, 0.5, 0.245, 0.115, 0.050, 0.025)
    a_clasp = coverage(d_clasp, m_aa * 1.3) * outer_a
    if a_clasp > 0.0:
        ct = clamp01((mx - 0.385) / 0.23)
        cr = lerp(CLASP_DARK[0], CLASP_LIGHT[0], ct)
        cg = lerp(CLASP_DARK[1], CLASP_LIGHT[1], ct)
        cb = lerp(CLASP_DARK[2], CLASP_LIGHT[2], ct)
        col = blend_over(col, (cr, cg, cb, a_clasp))

    # Small recessed slot inside clasp
    d_clasp_hole = sd_rounded_box(mx, my, 0.5, 0.245, 0.044, 0.012, 0.006)
    a_hole = coverage(d_clasp_hole, m_aa * 1.2) * outer_a
    if a_hole > 0.0:
        col = blend_over(col, (CLASP_HOLE[0], CLASP_HOLE[1], CLASP_HOLE[2], a_hole * 0.85))

    # Encrypted vault padlock centered in upper-middle of clipboard
    # Shackle arc (outer circle minus inner circle, clipped to upper half)
    shackle_outer = sd_circle(mx, my, 0.5, 0.435, 0.068)
    shackle_inner = sd_circle(mx, my, 0.5, 0.435, 0.042)
    d_shackle_ring = max(shackle_outer, -shackle_inner)
    d_shackle = max(d_shackle_ring, my - 0.458)
    a_shackle = coverage(d_shackle, m_aa * 1.2) * outer_a
    if a_shackle > 0.0:
        col = blend_over(col, (LOCK_COLOR[0], LOCK_COLOR[1], LOCK_COLOR[2], a_shackle))

    # Lock body
    d_lock = sd_rounded_box(mx, my, 0.5, 0.505, 0.095, 0.068, 0.022)
    a_lock = coverage(d_lock, m_aa * 1.2) * outer_a
    if a_lock > 0.0:
        col = blend_over(col, (LOCK_COLOR[0], LOCK_COLOR[1], LOCK_COLOR[2], a_lock))

    # Keyhole dot + stem
    d_key_dot = sd_circle(mx, my, 0.5, 0.495, 0.018)
    d_key_stem = sd_rounded_box(mx, my, 0.5, 0.518, 0.009, 0.020, 0.005)
    d_key = min(d_key_dot, d_key_stem)
    a_key = coverage(d_key, m_aa * 1.1) * outer_a
    if a_key > 0.0:
        col = blend_over(col, (LOCK_CORE[0], LOCK_CORE[1], LOCK_CORE[2], a_key))

    # Two minimal encrypted clip lines beneath the lock
    d_line1 = sd_rounded_box(mx, my, 0.5, 0.648, 0.130, 0.016, 0.008)
    a_line1 = coverage(d_line1, m_aa * 1.2) * outer_a
    if a_line1 > 0.0:
        col = blend_over(col, (LINE_COLOR[0], LINE_COLOR[1], LINE_COLOR[2], a_line1 * 0.94))

    d_line2 = sd_rounded_box(mx, my, 0.455, 0.712, 0.085, 0.016, 0.008)
    a_line2 = coverage(d_line2, m_aa * 1.2) * outer_a
    if a_line2 > 0.0:
        col = blend_over(col, (LINE_ACCENT[0], LINE_ACCENT[1], LINE_ACCENT[2], a_line2 * 0.85))

    # Small status dot to the right of line 2
    d_dot = sd_circle(mx, my, 0.602, 0.712, 0.018)
    a_dot = coverage(d_dot, m_aa * 1.2) * outer_a
    if a_dot > 0.0:
        col = blend_over(col, (LINE_COLOR[0], LINE_COLOR[1], LINE_COLOR[2], a_dot * 0.90))

    r, g, b, a = col
    return (
        max(0, min(255, int(round(r)))),
        max(0, min(255, int(round(g)))),
        max(0, min(255, int(round(b)))),
        max(0, min(255, int(round(a * 255.0)))),
    )


def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def write_png(
    path: Path,
    size: int,
    *,
    opaque_rgb: bool,
    content_scale: float,
    rounded_outer: bool,
) -> None:
    color_type = 2 if opaque_rgb else 6
    ihdr = struct.pack(">IIBBBBB", size, size, 8, color_type, 0, 0, 0)

    raw = bytearray()
    inv = 1.0 / size
    for y in range(size):
        raw.append(0)  # Filter type 0 (None)
        ny = (y + 0.5) * inv
        for x in range(size):
            nx = (x + 0.5) * inv
            r, g, b, a = sample_icon(nx, ny, content_scale, rounded_outer)
            if opaque_rgb:
                raw.extend((r, g, b))
            else:
                raw.extend((r, g, b, a))

    compressed = zlib.compress(bytes(raw), level=9)
    png = b"\x89PNG\r\n\x1a\n"
    png += png_chunk(b"IHDR", ihdr)
    png += png_chunk(b"IDAT", compressed)
    png += png_chunk(b"IEND", b"")
    path.write_bytes(png)


def write_svg(path: Path) -> None:
    svg = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512" role="img" aria-label="Nirzor Clipboard Vault">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#0f766e"/>
    </linearGradient>
    <linearGradient id="board" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#16263b"/>
      <stop offset="100%" stop-color="#111d2e"/>
    </linearGradient>
    <linearGradient id="clasp" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#0d9488"/>
      <stop offset="100%" stop-color="#5eead4"/>
    </linearGradient>
  </defs>
  <rect x="10" y="10" width="492" height="492" rx="108" fill="url(#bg)"/>
  <circle cx="256" cy="261" r="174" fill="none" stroke="#5eead4" stroke-opacity="0.14" stroke-width="26"/>
  <rect x="136" y="128" width="240" height="292" rx="28" fill="url(#board)" stroke="#2dd4bf" stroke-width="14"/>
  <rect x="197" y="100" width="118" height="52" rx="26" fill="url(#clasp)"/>
  <rect x="234" y="119" width="44" height="14" rx="7" fill="#0f172a" fill-opacity="0.85"/>
  <path d="M227 235 v-12 a29 29 0 0 1 58 0 v12" fill="none" stroke="#5eead4" stroke-width="13" stroke-linecap="round"/>
  <rect x="207" y="224" width="98" height="70" rx="12" fill="#5eead4"/>
  <circle cx="256" cy="253" r="9" fill="#0f172a"/>
  <rect x="251.5" y="255" width="9" height="20" rx="4" fill="#0f172a"/>
  <rect x="189" y="324" width="134" height="16" rx="8" fill="#e2e8f0" fill-opacity="0.94"/>
  <rect x="189" y="357" width="88" height="16" rx="8" fill="#2dd4bf" fill-opacity="0.85"/>
  <circle cx="308" cy="365" r="9" fill="#e2e8f0" fill-opacity="0.90"/>
</svg>
"""
    path.write_text(svg, encoding="utf-8")


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    # 180x180 opaque RGB for iOS Home Screen (zero alpha channel)
    write_png(
        OUT_DIR / "apple-touch-icon.png",
        180,
        opaque_rgb=True,
        content_scale=0.90,
        rounded_outer=False,
    )
    # Standard PWA icons (purpose: any)
    write_png(
        OUT_DIR / "icon-192.png",
        192,
        opaque_rgb=False,
        content_scale=0.92,
        rounded_outer=True,
    )
    write_png(
        OUT_DIR / "icon-512.png",
        512,
        opaque_rgb=False,
        content_scale=0.92,
        rounded_outer=True,
    )
    # Maskable 512x512 opaque RGB with entire mark inside central 409x409 safe circle
    write_png(
        OUT_DIR / "icon-512-maskable.png",
        512,
        opaque_rgb=True,
        content_scale=0.72,
        rounded_outer=False,
    )
    write_svg(OUT_DIR / "icon.svg")
    print(f"Generated icons in {OUT_DIR}")


if __name__ == "__main__":
    main()
