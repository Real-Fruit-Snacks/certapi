#!/usr/bin/env python3
"""Regenerate all certapi web favicons and WPF desktop icon from docs/icon.svg
using Real-Fruit-Snacks/rfs-brand tools/make-app-icon.py ([dwg] rfs-06).

usage: python3 docs/tools/make-assets.py [path/to/rfs-brand]

Writes:
  docs/{favicon.ico, favicon-{16,32,48}.png, icon-192.png, icon-512.png, icon-maskable-512.png, apple-touch-icon.png}
  src/ApiTester.App/icon.ico   (multi-size 16..256px Windows WPF executable & window icon)

Requires: resvg-py, pillow.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = os.path.join(ROOT, "docs")


def main():
    brand_root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(ROOT), "rfs-brand")
    cli = os.path.join(brand_root, "tools", "make-app-icon.py")
    if not os.path.isfile(cli):
        sys.exit(f"rfs-brand tools/make-app-icon.py not found at {cli}")
    svg = os.path.join(DOCS, "icon.svg")
    app_ico = os.path.join(ROOT, "src", "ApiTester.App", "icon.ico")
    subprocess.run(
        [sys.executable, cli, "--svg", svg, "--out", DOCS, "--favicon-pngs", "--desktop-ico", app_ico],
        check=True,
    )


if __name__ == "__main__":
    main()
