#!/usr/bin/env python3
# Copied from Real-Fruit-Snacks/rfs-brand v2.5.0 (skills/rfs-brand/scripts/verify-brand.py).
# To update, copy the newer file over this one and keep these two lines.
"""Verify Real-Fruit-Snacks (RFS) Cyclorama Dawn brand kit integrity, sibling parity, or any tool repo.

Usage:
    python tools/verify-brand.py [--workspace DIR] [--repo DIR ...] [--github] [--json]

Exit codes (RFS CLI standard):
    0  all checks passed
    1  one or more brand invariant checks failed
    2  invalid arguments
"""
import argparse
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
C_OK = "\033[38;2;61;220;151m" if USE_COLOR else ""
C_WARN = "\033[38;2;255;194;71m" if USE_COLOR else ""
C_FAIL = "\033[38;2;255;92;108m" if USE_COLOR else ""
C_INFO = "\033[38;2;116;184;232m" if USE_COLOR else ""
C_RST = "\033[0m" if USE_COLOR else ""

RX_OKLCH = re.compile(r"gradient\([^)]*in oklch")
RX_MODAL = re.compile(r"(?<![.\w$])(?:(?:window|self|globalThis)\.)?(?:alert|confirm|prompt)\s*\((?![^)]*\)\s*:)")
RX_JS_COMMENTS = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/")
RX_PRIVATE = re.compile(r"\b(?:private-project-two|private-project-one)\b")
RX_OLD_STROKE = re.compile(r'stroke-width[:=]\s*["\']?1\.65')
RX_CDN_FONTS = re.compile(r"fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net")
RX_BANNED_COPY = re.compile(r"\b(blazing|supercharge|seamless|awesome)\b", re.I)
RX_SHIELDS = re.compile(r"img\.shields\.io", re.I)
RX_EMOJI = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
RFS_MONOGRAM_SIG = "M18.54 40 16.22 31.46"
RX_RFS_ICON_ARIA = re.compile(r'aria-label\s*=\s*["\'](?:RFS|Real-Fruit-Snacks)["\']', re.I)
ORG_HUB_REPOS = {
    ".github",
    "real-fruit-snacks",
    "real-fruit-snacks.github.io",
    "rfs.tools",
    "rfs-brand",
    "rfs-themes",
}


class Reporter:
    def __init__(self, as_json: bool = False):
        self.as_json = as_json
        self.passed = []
        self.warnings = []
        self.errors = []

    def ok(self, msg: str):
        self.passed.append(msg)
        if not self.as_json:
            print(f"{C_OK}[ok]{C_RST} {msg}")

    def warn(self, msg: str):
        self.warnings.append(msg)
        if not self.as_json:
            print(f"{C_WARN}[!]{C_RST}  {msg}")

    def info(self, msg: str):
        if not self.as_json:
            print(f"{C_INFO}[i]{C_RST}  {msg}")

    def fail(self, msg: str):
        self.errors.append(msg)
        if not self.as_json:
            print(f"{C_FAIL}[x]{C_RST}  {msg}")

    def finish(self):
        if self.as_json:
            print(
                json.dumps(
                    {
                        "ok": len(self.errors) == 0,
                        "passed": self.passed,
                        "warnings": self.warnings,
                        "errors": self.errors,
                    },
                    indent=2,
                )
            )
        elif self.errors:
            self.info(f"verification finished with {len(self.errors)} failure(s)")
        else:
            self.ok("all Cyclorama Dawn brand checks passed")
        sys.exit(1 if self.errors else 0)


def sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def should_skip_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    if any(seg in norm.split("/") for seg in (".git", "node_modules", "dist", "target", ".venv", "__pycache__")):
        return True
    if "stockfish" in norm:
        return True
    if norm.startswith("tests/") or "/tests/" in norm or norm.endswith(".test.js") or norm.endswith(".test.ts"):
        return True
    return False


def manifest_descriptions(repo_dir: str):
    """Yield (relative path, description) from package manifests and cover.toml (standard-readme sync rule)."""
    try:
        import tomllib
    except ImportError:  # Python < 3.11
        tomllib = None
    for rel in ("Cargo.toml", "app/Cargo.toml", "pyproject.toml", "package.json", "docs/assets/cover.toml"):
        p = os.path.join(repo_dir, *rel.split("/"))
        if not os.path.isfile(p):
            continue
        try:
            raw = open(p, encoding="utf-8").read()
            if rel.endswith("package.json"):
                desc = json.loads(raw).get("description")
            elif tomllib is None:
                continue
            else:
                data = tomllib.loads(raw)
                if rel.endswith("cover.toml"):
                    desc = data.get("description")
                else:
                    desc = (data.get("package") or data.get("project") or {}).get("description")
        except Exception:
            continue
        if desc:
            yield rel, desc.strip()


def github_metadata_check(repo_dir: str, name: str, readme_summary: str, rep: "Reporter"):
    """Warn-only live GitHub metadata audit (description, topics, homepage, social preview)."""
    import subprocess

    try:
        url = subprocess.run(
            ["git", "-C", repo_dir, "remote", "get-url", "origin"], capture_output=True, text=True, timeout=10
        ).stdout.strip()
    except Exception:
        url = ""
    m = re.search(r"github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?$", url)
    if not m:
        rep.warn(f"[{name}] --github: no GitHub origin remote found; skipped metadata check")
        return
    owner, repo = m.group(1), m.group(2)
    query = (
        'query($o:String!,$r:String!){repository(owner:$o,name:$r){description homepageUrl '
        "usesCustomOpenGraphImage repositoryTopics(first:25){nodes{topic{name}}}}}"
    )
    try:
        res = subprocess.run(
            ["gh", "api", "graphql", "-f", f"query={query}", "-F", f"o={owner}", "-F", f"r={repo}"],
            capture_output=True, text=True, timeout=30,
        )
        data = json.loads(res.stdout)["data"]["repository"]
    except Exception:
        rep.warn(f"[{name}] --github: could not query GitHub (is `gh` installed and authenticated?)")
        return

    desc = (data.get("description") or "").strip()
    topics = [n["topic"]["name"] for n in data["repositoryTopics"]["nodes"]]
    is_hub = name.lower() in ORG_HUB_REPOS
    lo, hi = (5, 10) if is_hub else (10, 15)
    problems = 0
    if not desc:
        rep.warn(f"[{name}] GitHub description is empty"); problems += 1
    else:
        if len(desc) > 60:
            rep.warn(f"[{name}] GitHub description is {len(desc)} chars (target <= 60)"); problems += 1
        if desc.endswith("."):
            rep.warn(f"[{name}] GitHub description ends with a trailing period"); problems += 1
        if readme_summary and desc.rstrip(".") != readme_summary.rstrip("."):
            rep.warn(f"[{name}] GitHub description differs from README line 1: {desc!r} vs {readme_summary!r}"); problems += 1
    if not (lo <= len(topics) <= 20):
        rep.warn(f"[{name}] has {len(topics)} topics (target {lo}-{hi}, GitHub max 20)"); problems += 1
    if "local-first" not in topics:
        rep.warn(f"[{name}] topics missing shared `local-first` tag"); problems += 1
    if not data.get("homepageUrl"):
        rep.warn(f"[{name}] GitHub homepage URL is empty (link the GitHub Pages site)"); problems += 1
    if not data.get("usesCustomOpenGraphImage"):
        rep.warn(f"[{name}] no custom social preview; upload docs/assets/social-dark.png in Settings (no API)"); problems += 1
    if not problems:
        rep.ok(f"[{name}] GitHub metadata verified ({len(topics)} topics, local-first, homepage, social preview)")


def audit_repo(repo_path: str, rep: Reporter, github: bool = False):
    repo_dir = os.path.abspath(repo_path)
    name = os.path.basename(repo_dir)
    if not os.path.isdir(repo_dir):
        rep.fail(f"[{name}] repository path does not exist: {repo_dir}")
        return

    # 1. README checks (ultra-minimal landing page contract)
    readme_path = os.path.join(repo_dir, "README.md")
    summary = ""
    if os.path.exists(readme_path):
        lines = open(readme_path, encoding="utf-8", errors="ignore").read().splitlines()
        body = "\n".join(lines)
        if len(lines) > 65:
            rep.warn(f"[{name}] README.md is {len(lines)} lines (target 40-60 lines; move deep docs to docs/*.md)")
        else:
            rep.ok(f"[{name}] README.md length within budget ({len(lines)} lines)")

        # One-line summary check (first non-empty line after H1)
        summary = ""
        saw_h1 = False
        for ln in lines:
            s = ln.strip()
            if not saw_h1 and s.startswith("# "):
                saw_h1 = True
                continue
            if saw_h1 and s and not s.startswith("<"):
                summary = s
                break
        if summary:
            if len(summary) > 60:
                rep.warn(f"[{name}] README summary is {len(summary)} chars (target <= 60): {summary!r}")
            if summary.endswith("."):
                rep.warn(f"[{name}] README summary ends with a trailing period: {summary!r}")
            if "!" in summary:
                rep.fail(f"[{name}] README summary contains exclamation mark: {summary!r}")

        if RX_SHIELDS.search(body):
            rep.fail(f"[{name}] README.md contains shields.io badge URL (forbidden)")
        if RX_BANNED_COPY.search(body):
            hit = RX_BANNED_COPY.search(body).group(1)
            rep.fail(f"[{name}] README.md contains banned hype word '{hit}'")
        if RX_EMOJI.search(body):
            rep.fail(f"[{name}] README.md contains emoji (forbidden)")

        # README help + license contract (standard-readme, readme-checklist): warn-only
        if name.lower() not in ORG_HUB_REPOS:
            headings = re.findall(r"^## (.+?)\s*$", body, re.M)
            if not headings or headings[-1].lower() not in ("license", "licence"):
                rep.warn(f"[{name}] README.md: `## License` should be the last section")
            if "/issues" not in body:
                rep.warn(f"[{name}] README.md: add an Issues link (where to ask questions and report bugs)")

        # Check adaptive cover if cover-dark.svg or cover-light.svg exists
        cover_dark = os.path.join(repo_dir, "docs", "assets", "cover-dark.svg")
        cover_light = os.path.join(repo_dir, "docs", "assets", "cover-light.svg")
        if os.path.exists(cover_dark) or os.path.exists(cover_light):
            has_dark_svg = bool(re.search(r"-dark\.svg\b", body))
            has_light_svg = bool(re.search(r"-light\.svg\b", body))
            if "<picture>" not in body or not (has_dark_svg and has_light_svg):
                rep.fail(f"[{name}] README.md missing adaptive <picture> referencing -dark.svg & -light.svg cover pair")
            else:
                rep.ok(f"[{name}] README.md adaptive <picture> cover verified")
    else:
        rep.warn(f"[{name}] README.md not found")

    # 1b. One canonical description (standard-readme): manifests + cover must match README line 1
    if summary:
        drift = [f"{rel}={d!r}" for rel, d in manifest_descriptions(repo_dir) if d.rstrip(".") != summary.rstrip(".")]
        if drift:
            rep.warn(f"[{name}] description drift vs README line 1 {summary!r}: {'; '.join(drift)}")

    # 2. Cover SVG wash & reduced-motion guard
    cover_light = os.path.join(repo_dir, "docs", "assets", "cover-light.svg")
    cover_dark = os.path.join(repo_dir, "docs", "assets", "cover-dark.svg")
    if os.path.exists(cover_light):
        svg_l = open(cover_light, encoding="utf-8", errors="ignore").read()
        if 'opacity="0.14"' in svg_l:
            rep.fail(f"[{name}] docs/assets/cover-light.svg still uses legacy 0.14 wash (regenerate for 0.32)")
        elif 'opacity="0.32"' in svg_l:
            rep.ok(f"[{name}] docs/assets/cover-light.svg uses calibrated 0.32 light floor wash")
        if "@keyframes" in svg_l and "prefers-reduced-motion:no-preference" not in svg_l and "prefers-reduced-motion: no-preference" not in svg_l:
            rep.fail(f"[{name}] docs/assets/cover-light.svg has @keyframes outside prefers-reduced-motion guard")
    if os.path.exists(cover_dark):
        svg_d = open(cover_dark, encoding="utf-8", errors="ignore").read()
        if "@keyframes" in svg_d and "prefers-reduced-motion:no-preference" not in svg_d and "prefers-reduced-motion: no-preference" not in svg_d:
            rep.fail(f"[{name}] docs/assets/cover-dark.svg has @keyframes outside prefers-reduced-motion guard")

    # 3. Code & web-surface scan
    hits = []
    html_files = []
    for r, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "dist", "target", ".venv", "__pycache__")]
        for fn in files:
            if fn in ("verify-brand.py", "verify-themes.py"):
                continue
            fp = os.path.join(r, fn)
            rel = os.path.relpath(fp, repo_dir)
            if should_skip_file(rel):
                continue
            if fn.endswith((".css", ".html", ".js", ".ts")):
                txt = open(fp, encoding="utf-8", errors="ignore").read()
                if RX_OKLCH.search(txt):
                    hits.append(f"in oklch gradient in {rel}")
                if fn.endswith((".js", ".ts")) and RX_MODAL.search(RX_JS_COMMENTS.sub("", txt)):
                    hits.append(f"native modal call in {rel}")
                if RX_OLD_STROKE.search(txt):
                    hits.append(f"legacy 1.65 stroke in {rel}")
                if RX_CDN_FONTS.search(txt):
                    hits.append(f"external font CDN URL in {rel}")
                if fn == "rfs.css" and "body.rfs-shell" in txt and "overflow: clip" not in txt:
                    hits.append(f"stale .rfs-shell lock without overflow: clip in {rel} (sync rfs.css >= v2.3.2)")
                if fn.endswith(".html") and (rel == "index.html" or rel.replace("\\", "/") == "docs/index.html"):
                    html_files.append((rel, txt))
            if fn.endswith((".html", ".js", ".ts", ".json", ".toml", ".md", ".py")):
                txt = open(fp, encoding="utf-8", errors="ignore").read()
                if RX_PRIVATE.search(txt):
                    hits.append(f"private repo reference in {rel}")

    for rel, html in html_files:
        if 'name="color-scheme"' in html and 'content="light dark"' in html:
            hits.append(f"auto 'light dark' color-scheme in {rel} (must default to explicit dark)")
        elif 'name="color-scheme" content="dark"' in html:
            rep.ok(f"[{name}] {rel} sets explicit dark default (LX 263)")

    # 3b. Pages SEO head contract (warn-only): title, meta description, canonical, JSON-LD for tools
    for rel, html in html_files:
        head = html.split("</head>", 1)[0]
        templated = "%SITE_" in head
        seo = []
        mt = re.search(r"<title>(.*?)</title>", head, re.S)
        if not mt:
            seo.append("missing <title>")
        md = re.search(r'<meta\s+name="description"\s+content="([^"]*)"', head, re.I)
        if not md:
            seo.append("missing meta description")
        elif not templated and len(md.group(1)) > 160:
            seo.append(f"meta description is {len(md.group(1))} chars (target <= 160)")
        if not re.search(r'rel="canonical"', head):
            seo.append("missing canonical URL")
        if name.lower() not in ORG_HUB_REPOS and name.lower() not in ("rfs-themes",):
            if mt and not templated and not mt.group(1).strip().lower().startswith(name.lower()):
                seo.append(f"<title> should start with the repo name ({name})")
            ld = re.search(r'<script type="application/ld\+json">\s*(\{.*?\})\s*</script>', head, re.S)
            if not ld:
                seo.append("missing SoftwareApplication JSON-LD")
            else:
                try:
                    if json.loads(ld.group(1)).get("@type") != "SoftwareApplication":
                        seo.append("JSON-LD @type is not SoftwareApplication")
                except ValueError:
                    seo.append("JSON-LD does not parse")
        if seo:
            rep.warn(f"[{name}] {rel} SEO head: {'; '.join(seo)}")
        else:
            rep.ok(f"[{name}] {rel} SEO head verified (title, description, canonical{', JSON-LD' if name.lower() not in ORG_HUB_REPOS else ''})")

    # 4. Product & Application Icon ownership check ([dwg] rfs-06: standalone tools must not clone RFS mark)
    if name.lower() not in ORG_HUB_REPOS:
        icon_candidates = [
            "icon.svg",
            os.path.join("docs", "icon.svg"),
            os.path.join("docs", "assets", "icon.svg"),
            os.path.join("public", "favicon.svg"),
            os.path.join("public", "icon.svg"),
        ]
        checked_icons = []
        for cand in icon_candidates:
            cp = os.path.join(repo_dir, cand)
            if os.path.isfile(cp):
                checked_icons.append(cand.replace("\\", "/"))
                itxt = open(cp, encoding="utf-8", errors="ignore").read()
                if RFS_MONOGRAM_SIG in itxt or RX_RFS_ICON_ARIA.search(itxt):
                    hits.append(
                        f"{cand.replace(os.sep, '/')} clones parent RFS monogram instead of a bespoke Product Icon ([dwg] rfs-06)"
                    )
        for rel, html in html_files:
            m_hdr = re.search(r"<header[\s\S]*?</header>", html, re.I)
            if m_hdr and RFS_MONOGRAM_SIG in m_hdr.group(0):
                hits.append(
                    f"{rel} header inlines parent RFS monogram instead of a bespoke Product Icon ([dwg] rfs-06)"
                )
        if checked_icons and not any("clones parent RFS monogram" in h or "inlines parent RFS monogram" in h for h in hits):
            rep.ok(f"[{name}] bespoke Product Icon verified ({', '.join(checked_icons)})")

    if hits:
        for h in hits:
            rep.fail(f"[{name}] {h}")
    else:
        rep.ok(f"[{name}] zero oklch gradients, native popups, CDN fonts, 1.65 strokes, or private leaks")

    # 5. Optional live GitHub metadata (warn-only; network + `gh` required)
    if github:
        github_metadata_check(repo_dir, name, summary, rep)


def verify_brand_kit(args, rep: Reporter):
    # 1. Validate tokens JSON + CHANGELOG parity
    tok_path = os.path.join(ROOT, "brand", "tokens", "rfs.tokens.json")
    try:
        tokens = json.load(open(tok_path, encoding="utf-8"))
        version = tokens["meta"]["version"]
        rep.ok(f"rfs.tokens.json valid (v{version})")
    except Exception as e:
        rep.fail(f"rfs.tokens.json invalid: {e}")
        version = None

    if version:
        cl_path = os.path.join(ROOT, "CHANGELOG.md")
        cl = open(cl_path, encoding="utf-8").read() if os.path.exists(cl_path) else ""
        if re.search(rf"^## {re.escape(version)} ", cl, re.M):
            rep.ok(f"CHANGELOG.md contains '## {version} ' release section")
        else:
            rep.fail(f"CHANGELOG.md is missing '## {version} ' section")

    # 1b. Validate W3C DTCG export + SKILL.md + docs/llms.txt
    dtcg_path = os.path.join(ROOT, "brand", "tokens", "rfs.dtcg.json")
    try:
        dtcg = json.load(open(dtcg_path, encoding="utf-8"))
        assert "$schema" in dtcg and "color" in dtcg and "$type" in dtcg["color"]
        rep.ok("rfs.dtcg.json valid W3C DTCG export")
    except Exception as e:
        rep.fail(f"rfs.dtcg.json invalid: {e}")

    skill_dir = os.path.join(ROOT, "skills", "rfs-brand")
    skill_path = os.path.join(skill_dir, "SKILL.md")
    if os.path.exists(skill_path):
        stxt = open(skill_path, encoding="utf-8").read()
        has_fm = stxt.startswith("---\n") and re.search(r"^name:\s*rfs-brand\s*$", stxt, re.M) and re.search(r"^description:\s*.+", stxt, re.M)
        refs = re.findall(r"references/[a-z0-9\-]+\.md", stxt)
        missing_refs = [r for r in sorted(set(refs)) if not os.path.exists(os.path.join(skill_dir, r))]
        bundled_assets = [
            "scripts/verify-brand.py",
            "scripts/make-app-icon.py",
            "assets/starter-page.html",
        ]
        missing_bundled = [a for a in bundled_assets if not os.path.exists(os.path.join(skill_dir, a))]
        if not has_fm:
            rep.fail("skills/rfs-brand/SKILL.md missing valid YAML frontmatter (name/description)")
        elif missing_refs:
            rep.fail(f"skills/rfs-brand/SKILL.md references missing files: {missing_refs}")
        elif missing_bundled:
            rep.fail(f"skills/rfs-brand/ missing standalone bundle file(s): {missing_bundled}")
        else:
            rep.ok(f"skills/rfs-brand/SKILL.md valid ({len(set(refs))} references + verify-brand.py, make-app-icon.py & starter asset bundled)")
    else:
        rep.fail("skills/rfs-brand/SKILL.md missing")

    llms_path = os.path.join(ROOT, "docs", "llms.txt")
    if os.path.exists(llms_path) and os.path.getsize(llms_path) > 200:
        rep.ok("docs/llms.txt present")
    else:
        rep.fail("docs/llms.txt missing or empty")

    # 2. Validate 60-icon library completeness
    icons_json = os.path.join(ROOT, "brand", "icons", "icons.json")
    sprite_path = os.path.join(ROOT, "brand", "icons", "rfs-icons.svg")
    try:
        idata = json.load(open(icons_json, encoding="utf-8"))
        sprite = open(sprite_path, encoding="utf-8").read()
        missing = []
        for item in idata["icons"]:
            n = item["name"]
            if not os.path.exists(os.path.join(ROOT, "brand", "icons", f"{n}.svg")):
                missing.append(f"{n}.svg")
            if f'id="rfs-i-{n}"' not in sprite:
                missing.append(f"sprite:#rfs-i-{n}")
        if missing:
            rep.fail(f"icon library incomplete: {', '.join(missing[:6])}")
        else:
            rep.ok(f"icon library complete ({len(idata['icons'])} standalone SVGs + sprite symbols)")
    except Exception as e:
        rep.fail(f"icon library check failed: {e}")

    # 3. Verify byte-sync between brand/ & assets/ and docs/assets/
    sync_pairs = [
        ("brand/tokens/rfs.css", "docs/assets/rfs.css"),
        ("brand/tokens/rfs-components.css", "docs/assets/rfs-components.css"),
        ("brand/tokens/rfs-motion.js", "docs/assets/rfs-motion.js"),
        ("brand/tokens/rfs.tokens.json", "docs/assets/rfs.tokens.json"),
        ("brand/tokens/rfs.dtcg.json", "docs/assets/rfs.dtcg.json"),
        ("brand/tokens/rfs-tailwind.css", "docs/assets/rfs-tailwind.css"),
        ("brand/tokens/rfs-tokens.ts", "docs/assets/rfs-tokens.ts"),
        ("brand/BRAND-RULES.md", "docs/assets/BRAND-RULES.md"),
        ("brand/icons/rfs-icons.svg", "docs/assets/rfs-icons.svg"),
        ("brand/icons/icons.json", "docs/assets/icons.json"),
        ("assets/rfs-banner-dark.svg", "docs/assets/rfs-banner-dark.svg"),
        ("assets/rfs-banner-light.svg", "docs/assets/rfs-banner-light.svg"),
        ("assets/rfs-banner-dark-animated.svg", "docs/assets/rfs-banner-dark-animated.svg"),
        ("assets/rfs-banner-light-animated.svg", "docs/assets/rfs-banner-light-animated.svg"),
        ("assets/rfs-mark-dark.svg", "docs/assets/rfs-mark-dark.svg"),
        ("assets/rfs-mark-light.svg", "docs/assets/rfs-mark-light.svg"),
        ("assets/rfs-lockup-dark.svg", "docs/assets/rfs-lockup-dark.svg"),
        ("assets/rfs-lockup-light.svg", "docs/assets/rfs-lockup-light.svg"),
        ("brand/social/rfs-social-org-dark-1280x640.png", "docs/assets/rfs-social-org-dark-1280x640.png"),
        ("brand/social/rfs-social-org-light-1280x640.png", "docs/assets/rfs-social-org-light-1280x640.png"),
        ("brand/social/rfs-header-dark-1500x500.png", "docs/assets/rfs-header-dark-1500x500.png"),
        ("brand/social/rfs-header-light-1500x500.png", "docs/assets/rfs-header-light-1500x500.png"),
        ("tools/verify-brand.py", "skills/rfs-brand/scripts/verify-brand.py"),
        ("tools/make-app-icon.py", "skills/rfs-brand/scripts/make-app-icon.py"),
    ]
    drift = []
    for src_rel, dst_rel in sync_pairs:
        src = os.path.join(ROOT, src_rel)
        dst = os.path.join(ROOT, dst_rel)
        if not os.path.exists(src) or not os.path.exists(dst):
            drift.append(f"missing {src_rel} or {dst_rel}")
        elif sha256(src) != sha256(dst):
            drift.append(f"{src_rel} != {dst_rel}")
    if drift:
        rep.fail(f"asset drift detected: {'; '.join(drift)}")
    else:
        rep.ok(f"all {len(sync_pairs)} canonical brand <-> docs/assets pairs byte-synced")

    # 4. Scan code files for forbidden regressions
    scan_roots = [ROOT]
    if args.workspace:
        for sib in ("Real-Fruit-Snacks", "Real-Fruit-Snacks.github.io", "rfs.tools"):
            sp = os.path.join(args.workspace, sib)
            if os.path.isdir(sp):
                scan_roots.append(sp)

    code_hits = []
    for sr in scan_roots:
        for r, dirs, files in os.walk(sr):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
            for fn in files:
                if fn == "verify-brand.py":
                    continue
                fp = os.path.join(r, fn)
                rel = os.path.relpath(fp, args.workspace or ROOT)
                if fn.endswith((".css", ".html", ".js")):
                    txt = open(fp, encoding="utf-8", errors="ignore").read()
                    if RX_OKLCH.search(txt):
                        code_hits.append(f"in oklch gradient in {rel}")
                    if fn.endswith(".js") and RX_MODAL.search(RX_JS_COMMENTS.sub("", txt)):
                        code_hits.append(f"native modal call in {rel}")
                    if RX_OLD_STROKE.search(txt):
                        code_hits.append(f"legacy 1.65 stroke in {rel}")
                if fn.endswith((".html", ".js", ".json", ".toml", ".md", ".py")):
                    txt = open(fp, encoding="utf-8", errors="ignore").read()
                    if RX_PRIVATE.search(txt):
                        code_hits.append(f"private repo reference in {rel}")

    if code_hits:
        for h in code_hits:
            rep.fail(h)
    else:
        rep.ok(f"zero oklch gradients, native popups, 1.65 strokes, or private-repo leaks across {len(scan_roots)} repo(s)")

    # 5. Optional sibling active-tool catalog parity check
    if args.workspace:
        tools_json = os.path.join(args.workspace, "Real-Fruit-Snacks.github.io", "tools.json")
        board_py = os.path.join(args.workspace, "Real-Fruit-Snacks", "art", "make-board.py")
        covers_dir = os.path.join(args.workspace, "_repo-covers")
        if os.path.exists(tools_json) and os.path.exists(board_py):
            tj_repos = [t["repo"] for t in json.load(open(tools_json, encoding="utf-8"))["tools"]]
            board_src = open(board_py, encoding="utf-8").read()
            missing_board = [r for r in tj_repos if f'"{r}"' not in board_src]
            cover_root = covers_dir if os.path.isdir(covers_dir) else args.workspace
            cover_label = "_repo-covers" if os.path.isdir(covers_dir) else "sibling repos"
            missing_covers = [
                r for r in tj_repos
                if not os.path.exists(os.path.join(cover_root, r, "docs", "assets", "cover-dark.svg"))
            ]
            if missing_board:
                rep.fail(f"make-board.py missing tools: {missing_board}")
            if missing_covers:
                rep.fail(f"{cover_label} missing covers: {missing_covers}")
            if not missing_board and not missing_covers:
                rep.ok(f"{len(tj_repos)}-tool parity verified across tools.json, make-board.py, and {cover_label} ({len(tj_repos)} tools)")


def main():
    ap = argparse.ArgumentParser(description="Verify RFS Cyclorama Dawn brand kit, sibling parity, or any tool repo.")
    ap.add_argument("--workspace", help="Optional parent folder containing sibling staged repos")
    ap.add_argument("--repo", action="append", help="Audit one or more target RFS repository directories")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    ap.add_argument(
        "--github",
        action="store_true",
        help="With --repo: add warn-only live GitHub metadata checks (description, topics, homepage, social preview)",
    )
    args = ap.parse_args()

    rep = Reporter(as_json=args.json)
    if args.repo:
        for repo_path in args.repo:
            audit_repo(repo_path, rep, github=args.github)
    elif os.path.exists(os.path.join(ROOT, "brand", "tokens", "rfs.tokens.json")):
        verify_brand_kit(args, rep)
    else:
        # Standalone skill mode (installed outside rfs-brand via `npx skills add`): audit cwd
        audit_repo(os.getcwd(), rep, github=args.github)
    rep.finish()


if __name__ == "__main__":
    main()
