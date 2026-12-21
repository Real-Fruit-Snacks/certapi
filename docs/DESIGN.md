# CertAPI design

The shield and check identify CertAPI on the desktop, in browser tabs and in exported reports.
The orange check belongs to the product mark. A request result always includes text and a status code.

The [RFS manual](https://real-fruit-snacks.github.io/rfs-brand/) defines the type, colors and controls.
Dark is the initial theme. The light theme keeps the same layout, keyboard order and command labels.
Use Albert Sans for instructions, Azeret Mono for requests and values, and Big Shoulders Stencil for display headings.

## Update artwork

Use a sibling checkout of [rfs-brand](https://github.com/Real-Fruit-Snacks/rfs-brand) at v3.3.2.
Install the dependencies for its icon and cover tools. From the CertAPI repository root, run the following in PowerShell.

```powershell
python docs/tools/make-assets.py ../rfs-brand
python tools/cover.py
python ../rfs-brand/tools/make-cover.py docs/assets/cover.toml --out docs/assets
```

- `docs/icon.svg` supplies the browser, install and Windows icons. Check the 16 px tab, the taskbar and the title bar.
- `docs/assets/shield.svg` supplies the foreground for both landscape covers. The cover script also writes `shield-still.svg` for the project page. With reduced motion enabled, the orange check should be visible from the first frame.
- Commit the still shield, the two cover SVGs, both reduced-motion cover PNGs and `social-dark.png`. Keep rendering intermediates local.
- For the two desktop screenshots, use the same example workspace and 1220 × 800 window in both themes. Use synthetic requests, no credentials and no private certificate names.

## Update the connection example

The two recordings under `docs/art` describe one endpoint with and without its public test certificate.
The illustration, six timing rows and HTTP status must agree for each recording.
Regenerate the inline diagram and downloadable SVGs together.

```powershell
python -m pip install -r docs/art/requirements.txt
python docs/art/make-seal.py
```

## Check the interfaces

- Open the desktop window at its minimum size and at 150% scaling. Check focus, toolbar overflow, the request editor and the response tabs.
- In Studio, compare all ten panels with a long URL and an empty workspace. Confirm that Escape cancels destructive actions.
- Inspect the site at 320 px and desktop widths. Switch themes and confirm that the full-size screenshot matches the thumbnail. With reduced motion enabled, both example results should appear immediately.
- Change handbook content in `wiki/` or `tools/wiki_assets/`. Run `python tools/build-wiki.py` to refresh the site and `python tools/build-wiki.py --check` to check the output.
- Open a single-file handbook and exported report with the network disconnected. Check search, filters, printing and both themes. The files include their own fonts and artwork.
