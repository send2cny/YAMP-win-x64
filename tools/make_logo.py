#!/usr/bin/env python3
"""Generate every YAMP icon/logo asset from one 'Shield + Code' mark:
  .defaults/yamp.ico   (multi-size: window / taskbar / tray)
  docs/yamp-logo.svg   (the mark, vector)
  docs/yamp-logo.png   (256px, for README / slides)
  docs/yamp-wordmark.svg (horizontal lockup with tagline)
  docs/favicon.ico     (same mark, for the HTML guides)
"""
import io
import os
import cairosvg
from PIL import Image

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # kit root
INDIGO, ACCENT, WHITE = "#312e81", "#4f46e5", "#ffffff"

# The mark on a 256 canvas: indigo shield, accent stroke, white </> code brackets.
MARK = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <path d="M48 56 Q48 40 64 40 L192 40 Q208 40 208 56 L208 150 Q208 198 128 230 Q48 198 48 150 Z"
        fill="{indigo}" stroke="{accent}" stroke-width="8"/>
  <path d="M104 100 L84 128 L104 156 M152 100 L172 128 L152 156 M146 92 L110 164"
        fill="none" stroke="{white}" stroke-width="13" stroke-linecap="round" stroke-linejoin="round"/>
</svg>""".format(indigo=INDIGO, accent=ACCENT, white=WHITE)

WORDMARK = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 520 160">
  <path d="M26 38 Q26 28 36 28 L116 28 Q126 28 126 38 L126 98 Q126 128 76 150 Q26 128 26 98 Z"
        fill="{indigo}" stroke="{accent}" stroke-width="5"/>
  <path d="M60 60 L48 78 L60 96 M92 60 L104 78 L92 96 M88 55 L64 101"
        fill="none" stroke="{white}" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="150" y="104" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="78"
        font-weight="600" fill="{indigo}" letter-spacing="1">yamp</text>
  <text x="152" y="134" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="20"
        font-weight="500" fill="#4f46e5" letter-spacing="3">SECURE CODING STACK</text>
</svg>""".format(indigo=INDIGO, accent=ACCENT, white=WHITE)


def png_bytes(svg, px):
    return cairosvg.svg2png(bytestring=svg.encode(), output_width=px, output_height=px)


def write_ico(svg, path, sizes=(16, 20, 24, 32, 40, 48, 64, 128, 256)):
    # Render each size from the SVG for crispness, then pack them all into one .ico.
    frames = [Image.open(io.BytesIO(png_bytes(svg, s))).convert("RGBA") for s in sizes]
    base = frames[-1]                       # 256px master
    base.save(path, format="ICO", sizes=[(s, s) for s in sizes], append_images=frames[:-1])


def main():
    os.makedirs(os.path.join(HERE, "docs"), exist_ok=True)
    write_ico(MARK, os.path.join(HERE, ".defaults", "yamp.ico"))
    write_ico(MARK, os.path.join(HERE, "docs", "favicon.ico"))
    open(os.path.join(HERE, "docs", "yamp-logo.svg"), "w", encoding="utf-8").write(MARK)
    open(os.path.join(HERE, "docs", "yamp-wordmark.svg"), "w", encoding="utf-8").write(WORDMARK)
    Image.open(io.BytesIO(png_bytes(MARK, 256))).save(os.path.join(HERE, "docs", "yamp-logo.png"))
    cairosvg.svg2png(bytestring=WORDMARK.encode(), output_width=520, output_height=160,
                     write_to=os.path.join(HERE, "docs", "yamp-wordmark.png"))
    print("wrote: .defaults/yamp.ico, docs/{favicon.ico, yamp-logo.svg, yamp-logo.png, "
          "yamp-wordmark.svg, yamp-wordmark.png}")


if __name__ == "__main__":
    main()
