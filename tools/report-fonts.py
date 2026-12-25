"""Cuts the website's fonts down to what the HTML report shows, into src/ApiTester.Core/ReportFonts.

The report carries its fonts inside, and they are part of certapi.exe, so the weights, letters and
features it never uses are left out. Needs fonttools and brotli. Run it again when a font in docs/fonts
changes, or when HtmlReportBuilder or DoctorSealSvg uses a weight outside these ranges.

    python tools/report-fonts.py
"""
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "fonts"
TARGET = ROOT / "src" / "ApiTester.Core" / "ReportFonts"

# Name, the weights the report asks for, and whether it shows capitals only (titles are upper-cased).
FONTS = [
    ("albert-sans", 400, 720, False),
    ("azeret-mono", 400, 600, False),
    ("big-shoulders-stencil", 700, 820, True),
]


def cut(name: str, lightest: int, heaviest: int, capitals: bool) -> None:
    source = SOURCE / f"{name}-latin.woff2"
    font = TTFont(source, recalcTimestamp=False)
    characters = set(font.getBestCmap())
    if capitals:
        characters = {c for c in characters if not chr(c).islower() or chr(c).upper() == chr(c)}
    options = subset.Options(
        flavor="woff2", hinting=False, glyph_names=False, notdef_outline=True, name_IDs=[0, 1, 2, 13, 14],
        layout_features=["ccmp", "locl", "liga", "calt", "kern", "mark", "mkmk"], drop_tables=["STAT"])
    cutter = subset.Subsetter(options)
    cutter.populate(unicodes=characters)
    cutter.subset(font)
    font = instancer.instantiateVariableFont(font, {"wght": (lightest, heaviest)})
    TARGET.mkdir(exist_ok=True)
    target = TARGET / f"{name}.woff2"
    subset.save_font(font, target, options)
    print(f"{name}: {source.stat().st_size:,} -> {target.stat().st_size:,} bytes, {len(characters)} characters, {lightest}-{heaviest}")


if __name__ == "__main__":
    for entry in FONTS:
        cut(*entry)
