"""Pair the product illustration with both RFS landscape variants."""
import os
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BRAND = Path(os.environ.get("RFS_BRAND_DIR", REPO.parent / "rfs-brand"))
ASSETS = REPO / "docs" / "assets"


def main():
    scene = (ASSETS / "shield.svg").read_text(encoding="utf-8")
    # An external SVG can start animating before it receives the page's
    # motion preference. Give the picture element a static first frame.
    before, _, tail = scene.partition("<style>")
    motion, end, after = tail.partition("</style>")
    if not end or "@keyframes ca-press" not in motion or "<style>" in after:
        raise ValueError("Check the shield animation before exporting its still")
    (ASSETS / "shield-still.svg").write_text(before + after.lstrip("\n"), encoding="utf-8", newline="\n")
    foreground = scene.split("</title>", 1)[1].rsplit("</svg>", 1)[0]
    for mode, suffix in (("dark", ""), ("light", "-light")):
        source = BRAND / "docs" / "assets" / f"cover-art{suffix}.svg"
        target = ASSETS / f"landscape-{mode}.svg"
        # Keep the birds against the sun, above the certificate at every frame.
        landscape = source.read_text(encoding="utf-8").rstrip()
        if landscape.count('<g class="birds"') != 1:
            raise ValueError(f"Check the flock in {source.name}")
        landscape = landscape.replace('<g class="birds"', '<g class="birds" transform="translate(16 49) scale(.79)"')
        target.write_text(
            landscape + "\n" + foreground,
            encoding="utf-8", newline="\n",
        )
        print(f"[ok] Wrote {target.name}")


if __name__ == "__main__":
    main()
