#!/usr/bin/env python3
"""Offline end-to-end demo and pure-stdlib GIF/SVG asset generator for actiongate.

Runs the real `actiongate` CLI on bundled synthetic GitHub Actions workflow fixtures:
  1. `actiongate scan examples/vulnerable-workflows --out <new-dir> --format json`
     - Catches AC101, AC102, AC201, AC202, AC203, AC301, and AC302 -> exit 1.
     - Redacts synthetic token placeholder to `<REDACTED_SECRET>` across all reports.
     - Emits create-only report.json, report.md, and zero-script CSP report.html.
  2. `actiongate scan examples/hardened-workflows --format json`
     - Passes cleanly (exit 0, 0 findings).
  3. Create-only guard check: reusing an existing `--out` directory refuses with exit 2 (`E_OUTPUT_EXISTS`).

Pass `--write-assets` to refresh docs/assets/actiongate-demo-{transcript.txt,svg,gif}
using 100% pure Python 3.11+ standard library (zero Pillow or external binary dependencies).
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from actiongate import __version__
from actiongate.cli import main as cli_main


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _run_cli_json(argv: list[str]) -> tuple[int, dict[str, Any], str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        code = cli_main(argv)
    payload = json.loads(out_buf.getvalue()) if out_buf.getvalue().strip() else {}
    return code, payload, err_buf.getvalue().strip()


# ---------------------------------------------------------------------------
# Pure Python stdlib 5x7 crisp bitmap font + GIF89a / LZW terminal renderer
# ---------------------------------------------------------------------------

_FONT_5X7: dict[str, tuple[int, ...]] = {
    " ": (0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
    "!": (0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04),
    '"': (0x0A, 0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00),
    "#": (0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00),
    "$": (0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04),
    "%": (0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03),
    "&": (0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D),
    "'": (0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00),
    "(": (0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02),
    ")": (0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08),
    "*": (0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00),
    "+": (0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00),
    ",": (0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08),
    "-": (0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00),
    ".": (0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06),
    "/": (0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10),
    "0": (0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E),
    "1": (0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "2": (0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F),
    "3": (0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E),
    "4": (0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02),
    "5": (0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E),
    "6": (0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E),
    "7": (0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08),
    "8": (0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E),
    "9": (0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C),
    ":": (0x00, 0x06, 0x06, 0x00, 0x06, 0x06, 0x00),
    ";": (0x00, 0x06, 0x06, 0x00, 0x06, 0x04, 0x08),
    "<": (0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02),
    "=": (0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00),
    ">": (0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08),
    "?": (0x0E, 0x11, 0x02, 0x04, 0x04, 0x00, 0x04),
    "@": (0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E),
    "A": (0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
    "B": (0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E),
    "C": (0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E),
    "D": (0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C),
    "E": (0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F),
    "F": (0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10),
    "G": (0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F),
    "H": (0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
    "I": (0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "J": (0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C),
    "K": (0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11),
    "L": (0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F),
    "M": (0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11),
    "N": (0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11),
    "O": (0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E),
    "P": (0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10),
    "Q": (0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D),
    "R": (0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11),
    "S": (0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E),
    "T": (0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04),
    "U": (0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E),
    "V": (0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04),
    "W": (0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11),
    "X": (0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11),
    "Y": (0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04),
    "Z": (0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F),
    "[": (0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E),
    "\\": (0x10, 0x08, 0x08, 0x04, 0x02, 0x02, 0x01),
    "]": (0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E),
    "^": (0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00),
    "_": (0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F),
    "`": (0x08, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00),
    "a": (0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F),
    "b": (0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E),
    "c": (0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E),
    "d": (0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F),
    "e": (0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E),
    "f": (0x06, 0x08, 0x1E, 0x08, 0x08, 0x08, 0x08),
    "g": (0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x0E),
    "h": (0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11),
    "i": (0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E),
    "j": (0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C),
    "k": (0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12),
    "l": (0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "m": (0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11),
    "n": (0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11),
    "o": (0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E),
    "p": (0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10),
    "q": (0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x01),
    "r": (0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10),
    "s": (0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E),
    "t": (0x08, 0x08, 0x1E, 0x08, 0x08, 0x09, 0x06),
    "u": (0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D),
    "v": (0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04),
    "w": (0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A),
    "x": (0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11),
    "y": (0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E),
    "z": (0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F),
    "{": (0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02),
    "|": (0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04),
    "}": (0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08),
    "~": (0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00),
}

# 16-color palette (4-bit global color table for ultra-crisp, compact GIF89a output)
_PALETTE: tuple[tuple[int, int, int], ...] = (
    (11, 16, 32),     # 0: #0b1020 canvas bg
    (17, 25, 51),     # 1: #111933 chrome header
    (37, 50, 82),     # 2: #253252 border
    (30, 41, 59),     # 3: #1e293b pill / track bg
    (51, 65, 85),     # 4: #334155 pill border
    (226, 232, 240),  # 5: #e2e8f0 text
    (148, 163, 184),  # 6: #94a3b8 muted
    (56, 189, 248),   # 7: #38bdf8 cyan
    (52, 211, 153),   # 8: #34d399 green
    (248, 113, 113),  # 9: #f87171 red
    (251, 191, 36),   # 10: #fbbf24 amber
    (239, 68, 68),    # 11: #ef4444 traffic red
    (245, 158, 11),   # 12: #f59e0b traffic amber
    (16, 185, 129),   # 13: #10b981 traffic green
    (15, 23, 42),     # 14: #0f172a terminal body
    (248, 250, 252),  # 15: #f8fafc bright white
)

C_BG = 0
C_CHROME = 1
C_BORDER = 2
C_PILL = 3
C_PILL_BORDER = 4
C_TEXT = 5
C_MUTED = 6
C_CYAN = 7
C_GREEN = 8
C_RED = 9
C_AMBER = 10
C_DOT_R = 11
C_DOT_Y = 12
C_DOT_G = 13
C_BODY = 14
C_WHITE = 15


class _IndexedCanvas:
    """Fast pure-stdlib 8-bit indexed pixel canvas."""

    def __init__(self, width: int, height: int, fill: int = C_BG) -> None:
        self.width = width
        self.height = height
        self.pixels = bytearray([fill]) * (width * height)

    def fill_rect(self, x0: int, y0: int, x1: int, y1: int, color: int) -> None:
        x0 = max(0, min(self.width, x0))
        x1 = max(0, min(self.width, x1))
        y0 = max(0, min(self.height, y0))
        y1 = max(0, min(self.height, y1))
        if x1 <= x0 or y1 <= y0:
            return
        span = bytes([color]) * (x1 - x0)
        w = self.width
        buf = self.pixels
        for y in range(y0, y1):
            start = y * w + x0
            buf[start : start + (x1 - x0)] = span

    def draw_rect_border(self, x0: int, y0: int, x1: int, y1: int, color: int, thickness: int = 1) -> None:
        self.fill_rect(x0, y0, x1, y0 + thickness, color)
        self.fill_rect(x0, y1 - thickness, x1, y1, color)
        self.fill_rect(x0, y0, x0 + thickness, y1, color)
        self.fill_rect(x1 - thickness, y0, x1, y1, color)

    def fill_rounded_rect(self, x0: int, y0: int, x1: int, y1: int, radius: int, color: int) -> None:
        r = max(0, min(radius, (x1 - x0) // 2, (y1 - y0) // 2))
        if r == 0:
            self.fill_rect(x0, y0, x1, y1, color)
            return
        self.fill_rect(x0 + r, y0, x1 - r, y1, color)
        self.fill_rect(x0, y0 + r, x1, y1 - r, color)
        r2 = r * r
        for dy in range(r):
            for dx in range(r):
                if (r - dx - 0.5) ** 2 + (r - dy - 0.5) ** 2 <= r2:
                    self._set_px(x0 + dx, y0 + dy, color)
                    self._set_px(x1 - 1 - dx, y0 + dy, color)
                    self._set_px(x0 + dx, y1 - 1 - dy, color)
                    self._set_px(x1 - 1 - dx, y1 - 1 - dy, color)

    def fill_circle(self, cx: int, cy: int, radius: int, color: int) -> None:
        r2 = radius * radius
        for dy in range(-radius, radius + 1):
            for dx in range(-radius, radius + 1):
                if dx * dx + dy * dy <= r2:
                    self._set_px(cx + dx, cy + dy, color)

    def _set_px(self, x: int, y: int, color: int) -> None:
        if 0 <= x < self.width and 0 <= y < self.height:
            self.pixels[y * self.width + x] = color

    def draw_text(self, x: int, y: int, text: str, color: int, *, scale: int = 2, bold: bool = False) -> None:
        cursor_x = x
        pitch = 5 * scale + scale  # 12 px at scale=2
        w = self.width
        h = self.height
        buf = self.pixels
        for ch in text:
            rows = _FONT_5X7.get(ch, _FONT_5X7["?"])
            for row_idx, bits in enumerate(rows):
                if not bits:
                    continue
                py0 = y + row_idx * scale
                for col_idx in range(5):
                    if bits & (1 << (4 - col_idx)):
                        px0 = cursor_x + col_idx * scale
                        px_w = scale + (1 if bold else 0)
                        for sy in range(scale):
                            py = py0 + sy
                            if 0 <= py < h:
                                row_off = py * w
                                for sx in range(px_w):
                                    px = px0 + sx
                                    if 0 <= px < w:
                                        buf[row_off + px] = color
            cursor_x += pitch


def _lzw_encode_gif(pixels: bytes | bytearray, min_code_size: int = 4) -> bytes:
    """Spec-compliant GIF LZW compressor (variable 5..12-bit LSB-first packing)."""
    clear_code = 1 << min_code_size
    eoi_code = clear_code + 1
    code_size = min_code_size + 1
    next_code = eoi_code + 1
    code_limit = 1 << code_size

    out = bytearray()
    bit_buf = 0
    bit_count = 0

    def emit(code: int) -> None:
        nonlocal bit_buf, bit_count
        bit_buf |= code << bit_count
        bit_count += code_size
        while bit_count >= 8:
            out.append(bit_buf & 0xFF)
            bit_buf >>= 8
            bit_count -= 8

    table: dict[int, int] = {}
    emit(clear_code)

    if not pixels:
        emit(eoi_code)
    else:
        prefix = pixels[0]
        for px in pixels[1:]:
            key = (prefix << 8) | px
            found = table.get(key)
            if found is not None:
                prefix = found
            else:
                emit(prefix)
                if next_code < 4096:
                    table[key] = next_code
                    next_code += 1
                    if next_code > code_limit and code_size < 12:
                        code_size += 1
                        code_limit = 1 << code_size
                else:
                    emit(clear_code)
                    table.clear()
                    code_size = min_code_size + 1
                    code_limit = 1 << code_size
                    next_code = eoi_code + 1
                prefix = px
        emit(prefix)
        emit(eoi_code)

    if bit_count > 0:
        out.append(bit_buf & 0xFF)

    # Pack into GIF sub-blocks (max 255 bytes each) + zero terminator
    packed = bytearray([min_code_size])
    pos = 0
    total = len(out)
    while pos < total:
        chunk_len = min(255, total - pos)
        packed.append(chunk_len)
        packed.extend(out[pos : pos + chunk_len])
        pos += chunk_len
    packed.append(0)
    return bytes(packed)


def _encode_gif89a(
    width: int,
    height: int,
    palette: tuple[tuple[int, int, int], ...],
    frames: list[tuple[bytes | bytearray, int]],
) -> bytes:
    """Encode a list of `(indexed_pixels, delay_ms)` frames into a looping GIF89a file."""
    assert len(palette) == 16, "Global color table expects exactly 16 RGB colors"
    buf = bytearray()
    # Header + Logical Screen Descriptor (GCT flag=1, res=7, sort=0, size=3 -> 16 colors)
    buf.extend(b"GIF89a")
    buf.extend(struct.pack("<HHBBB", width, height, 0xF3, 0, 0))
    for r, g, b in palette:
        buf.extend(bytes((r, g, b)))
    # NETSCAPE2.0 Application Extension for infinite looping
    buf.extend(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00")

    for pixels, delay_ms in frames:
        delay_cs = max(1, round(delay_ms / 10))
        # Graphic Control Extension (disposal=1, no transparency)
        buf.extend(struct.pack("<BBBBHBB", 0x21, 0xF9, 4, 0x04, delay_cs, 0, 0))
        # Image Descriptor
        buf.extend(struct.pack("<BHHHHB", 0x2C, 0, 0, width, height, 0))
        # LZW Image Data (min_code_size=4 for 16-color palette)
        buf.extend(_lzw_encode_gif(pixels, min_code_size=4))

    buf.append(0x3B)  # GIF Trailer
    return bytes(buf)


def _build_svg(vuln_rep: dict[str, Any], hard_rep: dict[str, Any]) -> str:
    v_hits = vuln_rep["summary"]["finding_count"]
    v_rules = len(vuln_rep["summary"]["counts_by_rule"])
    v_ms = vuln_rep["elapsed_ms"]
    h_ms = hard_rep["elapsed_ms"]
    h_steps = hard_rep["stats"]["ai_agent_steps"]

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="960" height="440" viewBox="0 0 960 440" role="img" aria-label="actiongate catches PromptPwnd injection, over-privileged permissions/secrets/tools, and pull_request_target checkout vs hardened workflow pass">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0b1020"/>
      <stop offset="100%" stop-color="#111933"/>
    </linearGradient>
    <linearGradient id="accentGreen" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#10b981"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <linearGradient id="accentRed" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#ef4444"/>
      <stop offset="100%" stop-color="#f97316"/>
    </linearGradient>
  </defs>

  <rect width="960" height="440" rx="16" fill="url(#bg)"/>
  <rect x="1.5" y="1.5" width="957" height="437" rx="15" fill="none" stroke="#253252" stroke-width="2"/>

  <!-- Header -->
  <text x="36" y="48" fill="#f8fafc" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="24" font-weight="700">actiongate</text>
  <rect x="200" y="27" width="144" height="26" rx="13" fill="#1e293b" stroke="#334155"/>
  <text x="272" y="44" text-anchor="middle" fill="#38bdf8" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12" font-weight="600">v{__version__}</text>
  <text x="36" y="76" fill="#94a3b8" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="14">Offline static security gate for GitHub Actions AI Coding Agent workflows (Claude Code, Gemini CLI, Codex, Copilot)</text>

  <!-- Left Panel: Vulnerable Workflows -->
  <rect x="36" y="102" width="420" height="248" rx="12" fill="#0f172a" stroke="#7f1d1d" stroke-width="1.5"/>
  <rect x="52" y="118" width="276" height="24" rx="6" fill="#450a0a"/>
  <text x="190" y="134" text-anchor="middle" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5" font-weight="700">EXAMPLES/VULNERABLE-WORKFLOWS</text>
  <text x="52" y="170" fill="#f87171" font-family="ui-monospace, Consolas, monospace" font-size="22" font-weight="700">FAIL (exit 1)</text>
  <rect x="276" y="146" width="164" height="28" rx="8" fill="#7f1d1d"/>
  <text x="358" y="165" text-anchor="middle" fill="#fee2e2" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">{v_rules} rules / {v_hits} hits</text>
  <text x="52" y="192" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="12">ai-triage-vulnerable.yml ({v_ms:.2f} ms, offline)</text>

  <rect x="52" y="210" width="388" height="12" rx="6" fill="#1e293b"/>
  <rect x="52" y="210" width="388" height="12" rx="6" fill="url(#accentRed)"/>

  <text x="52" y="244" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5">AC101/102: PromptPwnd event.comment/issue -&gt; AI</text>
  <text x="52" y="266" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5">AC201/202: write-all + NPM_TOKEN &amp; AWS_SECRET</text>
  <text x="52" y="288" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5">AC203: Bash(*), WebFetch, --yolo, skip-perms</text>
  <text x="52" y="310" fill="#fde68a" font-family="ui-monospace, Consolas, monospace" font-size="11.5">AC301/302: PR head checkout + @beta/@main ref</text>
  <text x="52" y="332" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="11.5">Emits report.json, report.md, zero-script CSP HTML</text>

  <!-- Center Arrow -->
  <polygon points="468,214 494,226 468,238" fill="#38bdf8"/>

  <!-- Right Panel: Hardened Workflows -->
  <rect x="504" y="102" width="420" height="248" rx="12" fill="#0f172a" stroke="#134e4a" stroke-width="1.5"/>
  <rect x="520" y="118" width="268" height="24" rx="6" fill="#064e3b"/>
  <text x="654" y="134" text-anchor="middle" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="11.5" font-weight="700">EXAMPLES/HARDENED-WORKFLOWS</text>
  <text x="520" y="170" fill="#34d399" font-family="ui-monospace, Consolas, monospace" font-size="22" font-weight="700">PASS (exit 0)</text>
  <rect x="772" y="146" width="136" height="28" rx="8" fill="#065f46"/>
  <text x="840" y="165" text-anchor="middle" fill="#ecfdf5" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">0 findings</text>
  <text x="520" y="192" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="12">ai-triage-hardened.yml ({h_ms:.2f} ms, {h_steps} AI step)</text>

  <rect x="520" y="210" width="388" height="12" rx="6" fill="#1e293b"/>
  <rect x="520" y="210" width="388" height="12" rx="6" fill="url(#accentGreen)"/>

  <text x="520" y="244" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="11.5">OWNER/MEMBER/COLLABORATOR author_association gate</text>
  <text x="520" y="266" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="11.5">Least-privilege contents: read + issues: write</text>
  <text x="520" y="288" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="11.5">Read,Grep,Glob only (no Bash(*) or WebFetch)</text>
  <text x="520" y="310" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="11.5">40-char commit SHA pinned + no PR head checkout</text>
  <text x="520" y="332" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="11.5">Zero PyYAML, zero network calls, secrets redacted</text>

  <!-- Footer Metrics Strip -->
  <rect x="36" y="370" width="888" height="46" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="56" y="398" fill="#38bdf8" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="600">Pure Python 3.11+ stdlib</text>
  <text x="248" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="268" y="398" fill="#e2e8f0" font-family="ui-monospace, Consolas, monospace" font-size="12">Zero PyYAML / Zero network</text>
  <text x="478" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="498" y="398" fill="#e2e8f0" font-family="ui-monospace, Consolas, monospace" font-size="12">AC1xx-AC3xx rules</text>
  <text x="646" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="666" y="398" fill="#34d399" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="600">Exit codes: 0 / 1 / 2</text>
</svg>
"""


def _write_demo_gif(
    gif_path: Path,
    vuln_rep: dict[str, Any],
    hard_rep: dict[str, Any],
    existing_out_exit: int,
) -> None:
    """Render a crisp 15-second terminal demo GIF (1000x480, 12 frames = 15,000 ms) in pure stdlib."""
    width, height = 1000, 480

    v_ms = vuln_rep["elapsed_ms"]
    v_hits = vuln_rep["summary"]["finding_count"]
    v_blk = vuln_rep["summary"]["blocking_count"]
    h_ms = hard_rep["elapsed_ms"]
    h_wf = hard_rep["stats"]["workflows_scanned"]
    h_ai = hard_rep["stats"]["ai_agent_steps"]
    counts = vuln_rep["summary"]["counts_by_rule"]

    scene1_cmd: list[tuple[int, bool, str]] = [
        (C_CYAN, True, "$ actiongate scan examples/vulnerable-workflows --out ./report"),
    ]
    scene1_body: list[tuple[int, bool, str]] = [
        (
            C_RED,
            True,
            f"[FAIL] actiongate scan ({v_ms:.2f} ms) | blocking={v_blk}/{v_hits} (exit 1)",
        ),
        (
            C_RED,
            False,
            f"  - AC101 x{counts.get('AC101', 0)} / AC102 x{counts.get('AC102', 0)}: PromptPwnd untrusted event -> AI prompt/env",
        ),
        (
            C_RED,
            False,
            f"  - AC201 x{counts.get('AC201', 0)}: permissions: write-all & omitted permissions block",
        ),
        (
            C_RED,
            False,
            f"  - AC202 x{counts.get('AC202', 0)}: NPM_TOKEN, AWS_SECRET_ACCESS_KEY (<REDACTED_SECRET>)",
        ),
        (
            C_RED,
            False,
            f"  - AC203 x{counts.get('AC203', 0)}: Bash(*), WebFetch, --dangerously-skip-permissions, --yolo",
        ),
        (
            C_AMBER,
            False,
            f"  - AC301 x{counts.get('AC301', 0)} / AC302 x{counts.get('AC302', 0)}: PR head checkout + floating @beta/@main refs",
        ),
        (C_MUTED, False, "    (pure Python 3.11+ stdlib -- zero PyYAML, zero network calls)"),
        (C_CYAN, False, "  [OUT] report.json, report.md, report.html (zero-script CSP)"),
        (C_RED, True, "$ echo $?  -> 1  (Blocked PromptPwnd AI workflow before merge!)"),
    ]

    scene2: list[tuple[int, bool, str]] = [
        (C_CYAN, True, "$ actiongate scan examples/hardened-workflows"),
        (
            C_GREEN,
            True,
            f"[PASS] actiongate scan ({h_ms:.2f} ms) | wf={h_wf} ai_steps={h_ai} | exit=0",
        ),
        (C_TEXT, False, "  - OWNER/MEMBER/COLLABORATOR author_association gate verified"),
        (C_TEXT, False, "  - Explicit permissions: contents: read, issues: write"),
        (C_TEXT, False, "  - SHA-pinned actions + Read,Grep,Glob tools (no Bash/WebFetch)"),
        (C_GREEN, True, "$ echo $?  -> 0"),
        (C_MUTED, False, ""),
        (C_CYAN, True, "$ actiongate scan examples/hardened-workflows --out ./report"),
        (
            C_AMBER,
            True,
            f"[UNABLE] E_OUTPUT_EXISTS: Refusing existing path (exit {existing_out_exit})",
        ),
        (C_MUTED, False, ""),
        (C_CYAN, False, "Synthetic offline demo | Pure Python stdlib | 0 deps | Exit 0/1/2"),
    ]

    # 12 frames totaling exactly 15,000 ms (15.0 s)
    frame_specs: list[tuple[str, list[tuple[int, bool, str]], int, float]] = [
        ("1/2 Vulnerable Fail", scene1_cmd, 700, 0.08),
        ("1/2 Vulnerable Fail", scene1_cmd + scene1_body[:2], 1000, 0.18),
        ("1/2 Vulnerable Fail", scene1_cmd + scene1_body[:4], 1200, 0.30),
        ("1/2 Vulnerable Fail", scene1_cmd + scene1_body[:7], 1300, 0.44),
        ("1/2 Vulnerable Fail", scene1_cmd + scene1_body, 2800, 0.58),
        ("2/2 Hardened + Guard", scene2[:2], 900, 0.68),
        ("2/2 Hardened + Guard", scene2[:5], 1100, 0.78),
        ("2/2 Hardened + Guard", scene2[:6], 900, 0.84),
        ("2/2 Hardened + Guard", scene2[:8], 1000, 0.90),
        ("2/2 Hardened + Guard", scene2[:9], 1100, 0.94),
        ("2/2 Hardened + Guard", scene2[:10], 1000, 0.97),
        ("2/2 Hardened + Guard", scene2, 2000, 1.00),
    ]

    rendered_frames: list[tuple[bytes, int]] = []
    for stage_label, lines, duration_ms, progress in frame_specs:
        canvas = _IndexedCanvas(width, height, fill=C_BG)

        # Window frame + chrome bar
        canvas.fill_rounded_rect(8, 8, width - 8, height - 8, 12, C_BODY)
        canvas.draw_rect_border(8, 8, width - 8, height - 8, C_BORDER, thickness=2)
        canvas.fill_rect(10, 10, width - 10, 48, C_CHROME)
        canvas.fill_rect(10, 48, width - 10, 50, C_BORDER)

        # Traffic light buttons
        canvas.fill_circle(30, 29, 6, C_DOT_R)
        canvas.fill_circle(50, 29, 6, C_DOT_Y)
        canvas.fill_circle(70, 29, 6, C_DOT_G)

        # Title + stage pill
        canvas.draw_text(94, 22, f"actiongate {__version__} -- AI Actions Gate", C_WHITE, scale=2, bold=True)
        pill_w = 276
        canvas.fill_rounded_rect(width - pill_w - 22, 16, width - 22, 42, 8, C_PILL)
        canvas.draw_rect_border(width - pill_w - 22, 16, width - 22, 42, C_PILL_BORDER, thickness=1)
        canvas.draw_text(width - pill_w - 8, 22, stage_label, C_CYAN, scale=2, bold=False)

        # Terminal lines (scale=2 -> 14px tall, 12px pitch -> ~78 chars comfortably inside 940px)
        y = 70
        line_h = 31
        for color_idx, is_bold, text in lines:
            if text:
                canvas.draw_text(28, y, text[:78], color_idx, scale=2, bold=is_bold)
            y += line_h

        # Progress bar
        bar_y = height - 30
        canvas.fill_rounded_rect(28, bar_y, width - 28, bar_y + 10, 4, C_PILL)
        fill_w = max(14, int((width - 56) * progress))
        bar_color = C_GREEN if progress >= 0.65 else C_RED
        canvas.fill_rounded_rect(28, bar_y, 28 + fill_w, bar_y + 10, 4, bar_color)

        rendered_frames.append((bytes(canvas.pixels), duration_ms))

    gif_bytes = _encode_gif89a(width, height, _PALETTE, rendered_frames)
    gif_path.parent.mkdir(parents=True, exist_ok=True)
    gif_path.write_bytes(gif_bytes)


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    args = sys.argv[1:] if argv is None else argv
    write_assets = "--write-assets" in args

    out_lines: list[str] = []

    def emit(line: str = "") -> None:
        out_lines.append(line)
        print(line)

    prev_cwd = Path.cwd()
    try:
        os.chdir(ROOT)
        emit("=== actiongate offline GitHub Actions AI Agent security gate demo ===\n")

        with tempfile.TemporaryDirectory(prefix="actiongate_demo_") as tmp:
            report_dir = Path(tmp) / "actiongate-report"

            # 1. Vulnerable workflows scan + create-only report bundle -> exit 1
            v_exit, vuln_rep, v_err = _run_cli_json(
                [
                    "scan",
                    "examples/vulnerable-workflows",
                    "--out",
                    str(report_dir),
                    "--format",
                    "json",
                ]
            )
            assert v_exit == 1, f"Expected vulnerable workflows exit 1, got {v_exit} stderr={v_err}"
            expected_rules = {"AC101", "AC102", "AC201", "AC202", "AC203", "AC301", "AC302"}
            triggered = set(vuln_rep["summary"]["counts_by_rule"].keys())
            assert expected_rules.issubset(triggered), f"Missing rules: {expected_rules - triggered}"

            for fname in ("report.json", "report.md", "report.html"):
                body = (report_dir / fname).read_text(encoding="utf-8")
                assert "ghp_syntheticDemoToken000000" not in body, f"Unredacted token leaked in {fname}"
                assert "<REDACTED_SECRET>" in body or "&lt;REDACTED_SECRET&gt;" in body, (
                    f"Missing redaction marker in {fname}"
                )
            html_body = (report_dir / "report.html").read_text(encoding="utf-8")
            assert "<script" not in html_body.lower(), "HTML report must be zero-script"
            assert "script-src 'none'" in html_body, "HTML report must enforce CSP script-src 'none'"

            written_names = sorted(Path(p).name for p in vuln_rep["reports_written"].values())
            emit(
                f"[1/3] actiongate scan examples/vulnerable-workflows --out <new-dir> "
                f"({vuln_rep['elapsed_ms']:.2f} ms)"
            )
            emit(
                f"      Result          : FAIL (exit {v_exit}) | "
                f"workflows={vuln_rep['stats']['workflows_scanned']} "
                f"ai_agent_steps={vuln_rep['stats']['ai_agent_steps']} | "
                f"blocking={vuln_rep['summary']['blocking_count']}/{vuln_rep['summary']['finding_count']}"
            )
            emit(f"      Rule counts     : {json.dumps(vuln_rep['summary']['counts_by_rule'])}")
            for f in vuln_rep["findings"]:
                emit(
                    f"      - {f['rule_id']} [{f['severity'].upper()}] ({f['rule_name']}) "
                    f"{f['target_symbol']} @ {f['location']}"
                )
            emit(
                f"      Reports written : {', '.join(written_names)} "
                "(create-only, redacted, zero-script CSP HTML)\n"
            )

            # 3 (preflight while report_dir exists): Create-only guard check -> exit 2
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                existing_out_exit = cli_main(["scan", "examples/hardened-workflows", "--out", str(report_dir)])
            assert existing_out_exit == 2, f"Expected exit 2 for existing --out, got {existing_out_exit}"
            err_line = err_buf.getvalue().strip()
            assert "E_OUTPUT_EXISTS" in err_line, f"Expected E_OUTPUT_EXISTS in stderr, got {err_line}"

        # 2. Hardened workflows scan -> exit 0
        h_exit, hard_rep, h_err = _run_cli_json(
            [
                "scan",
                "examples/hardened-workflows",
                "--format",
                "json",
            ]
        )
        assert h_exit == 0 and hard_rep["summary"]["finding_count"] == 0, (
            f"Expected hardened workflows pass, got exit={h_exit} err={h_err} findings={hard_rep.get('findings')}"
        )
        emit(
            f"[2/3] actiongate scan examples/hardened-workflows ({hard_rep['elapsed_ms']:.2f} ms)"
        )
        emit(
            f"      Result          : PASS (exit {h_exit}) | "
            f"workflows={hard_rep['stats']['workflows_scanned']} "
            f"ai_agent_steps={hard_rep['stats']['ai_agent_steps']} | findings=0\n"
        )

        emit("[3/3] actiongate scan examples/hardened-workflows --out <existing-dir>")
        emit(
            f"      Result          : UNABLE (exit {existing_out_exit}) | E_OUTPUT_EXISTS -- "
            "create-only guard refused existing directory"
        )

        total_ms = vuln_rep["elapsed_ms"] + hard_rep["elapsed_ms"]
        emit(
            f"\nTotal offline scan time: {total_ms:.2f} ms "
            "(synthetic offline workflows, pure Python 3.11+ stdlib, zero PyYAML, zero network calls)"
        )
    finally:
        os.chdir(prev_cwd)

    if write_assets:
        assets_dir = ROOT / "docs" / "assets"
        assets_dir.mkdir(parents=True, exist_ok=True)
        (assets_dir / "actiongate-demo-transcript.txt").write_text(
            "\n".join(out_lines) + "\n", encoding="utf-8", newline="\n"
        )
        (assets_dir / "actiongate-demo.svg").write_text(
            _build_svg(vuln_rep, hard_rep), encoding="utf-8", newline="\n"
        )
        _write_demo_gif(assets_dir / "actiongate-demo.gif", vuln_rep, hard_rep, existing_out_exit)
        print("\n[ASSETS] Refreshed transcript, SVG, and pure-stdlib GIF in docs/assets/")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
