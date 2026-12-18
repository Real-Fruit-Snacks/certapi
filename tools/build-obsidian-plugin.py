#!/usr/bin/env python3
"""Zero-dependency pure-stdlib CommonJS bundler and zip packager for the certapi Obsidian plugin.

Bundles obsidian-plugin/src/**/*.js into a single deterministic CommonJS main.js with zero npm
dependencies (keeping require("obsidian") and Node built-ins external), verifies manifest.json
version parity with src/ApiTester.Cli/ApiTester.Cli.csproj, and packages
certapi-<version>-obsidian-plugin.zip ready to extract into <vault>/.obsidian/plugins/.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_ROOT = REPO_ROOT / "obsidian-plugin"
SRC_DIR = PLUGIN_ROOT / "src"
MANIFEST_PATH = PLUGIN_ROOT / "manifest.json"
STYLES_PATH = PLUGIN_ROOT / "styles.css"
README_PATH = PLUGIN_ROOT / "README.md"
CLI_CSPROJ = REPO_ROOT / "src" / "ApiTester.Cli" / "ApiTester.Cli.csproj"

REQUIRE_RE = re.compile(r"""\brequire\s*\(\s*(['"])([^'"]+)\1\s*\)""")
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def read_csproj_version() -> str:
    text = CLI_CSPROJ.read_text(encoding="utf-8")
    m = re.search(r"<Version>([^<]+)</Version>", text)
    if not m:
        raise RuntimeError(f"Missing <Version> in {CLI_CSPROJ}")
    return m.group(1).strip()


def normalize_lf(text: str) -> str:
    out = text.replace("\r\n", "\n").replace("\r", "\n")
    return out if out.endswith("\n") else out + "\n"


def posix_rel(path: Path, base: Path) -> str:
    return path.relative_to(base).as_posix()


def resolve_relative_module(from_id: str, spec: str, known_ids: set[str]) -> str | None:
    if not (spec.startswith("./") or spec.startswith("../")):
        return None
    base_parts = from_id.split("/")[:-1]
    parts = list(base_parts)
    for seg in spec.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    cand_base = "/".join(parts)
    for cand in (cand_base, cand_base + ".js", cand_base + "/index.js"):
        if cand in known_ids:
            return cand
    return None


REGEX_PREFIX_KEYWORDS = frozenset({
    "return", "case", "throw", "typeof", "in", "of", "else", "do",
    "yield", "await", "void", "delete", "new", "instanceof",
})
REGEX_PREFIX_CHARS = frozenset("=(,:;[{!?&|^~+-*%<>")


def _can_start_regex(out: list[str]) -> bool:
    """Returns True when the last non-whitespace token before '/' permits a JS regex literal."""
    j = len(out) - 1
    while j >= 0 and out[j] in (" ", "\t", "\r", "\n"):
        j -= 1
    if j < 0:
        return True
    last = out[j]
    if last in REGEX_PREFIX_CHARS:
        return True
    if last.isalnum() or last in ("_", "$"):
        end = j + 1
        while j >= 0 and (out[j].isalnum() or out[j] in ("_", "$")):
            j -= 1
        word = "".join(out[j + 1 : end])
        return word in REGEX_PREFIX_KEYWORDS
    return False


def strip_js_comments_preserving_strings(code: str) -> str:
    """Strips // and /* */ comments while preserving strings, template literals (scanning inside
    `${...}` interpolations), and regex literals so literals like "/*", "https://...", or
    /[^\\s"'<>]+/ never desynchronize require() checks."""
    out: list[str] = []
    n = len(code)
    i = 0
    tpl_expr_depths: list[int] = []

    def copy_template_body(pos: int) -> int:
        while pos < n:
            c = code[pos]
            out.append(c)
            if c == "\\" and pos + 1 < n:
                pos += 1
                out.append(code[pos])
                pos += 1
                continue
            if c == "`":
                return pos + 1
            if c == "$" and pos + 1 < n and code[pos + 1] == "{":
                out.append("{")
                tpl_expr_depths.append(0)
                return pos + 2
            pos += 1
        return pos

    while i < n:
        ch = code[i]
        if ch == "}" and tpl_expr_depths:
            out.append(ch)
            if tpl_expr_depths[-1] == 0:
                tpl_expr_depths.pop()
                i = copy_template_body(i + 1)
                continue
            tpl_expr_depths[-1] -= 1
            i += 1
            continue
        if ch == "{" and tpl_expr_depths:
            out.append(ch)
            tpl_expr_depths[-1] += 1
            i += 1
            continue
        # Template literal
        if ch == "`":
            out.append(ch)
            i = copy_template_body(i + 1)
            continue
        # Single or double string literal
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = code[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(code[i])
                    i += 1
                    continue
                if c == quote or c == "\n":
                    i += 1
                    break
                i += 1
            continue
        # Line comment
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            i += 2
            while i < n and code[i] != "\n":
                i += 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            i += 2
            while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                if code[i] == "\n":
                    out.append("\n")
                i += 1
            i = min(n, i + 2)
            continue
        # JS regex literal (handles [...] character classes so quotes/slashes inside never desync)
        if ch == "/" and _can_start_regex(out):
            out.append(ch)
            i += 1
            in_class = False
            while i < n:
                c = code[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(code[i])
                    i += 1
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    i += 1
                    while i < n and code[i].isalpha():
                        out.append(code[i])
                        i += 1
                    break
                elif c == "\n":
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_require_specifiers(code: str) -> list[str]:
    """Extracts static require("...") specifiers strictly from executable JS code,
    ignoring comments, regex literals, and quoted string contents while still scanning
    executable `${...}` interpolations inside template literals."""
    stripped = strip_js_comments_preserving_strings(code)
    specs: list[str] = []
    n = len(stripped)
    i = 0
    # Stack of brace depths for active template `${...}` expressions (0 means waiting for matching `}`)
    tpl_expr_depths: list[int] = []

    def resume_template(pos: int) -> int:
        """Advance through template-literal text starting at `pos` until closing `` ` `` or `${`."""
        while pos < n:
            c = stripped[pos]
            if c == "\\" and pos + 1 < n:
                pos += 2
                continue
            if c == "`":
                return pos + 1
            if c == "$" and pos + 1 < n and stripped[pos + 1] == "{":
                tpl_expr_depths.append(0)
                return pos + 2
            pos += 1
        return pos

    while i < n:
        ch = stripped[i]
        # Resume template literal when closing an active `${...}` expression
        if ch == "}" and tpl_expr_depths:
            if tpl_expr_depths[-1] == 0:
                tpl_expr_depths.pop()
                i = resume_template(i + 1)
                continue
            tpl_expr_depths[-1] -= 1
            i += 1
            continue
        if ch == "{" and tpl_expr_depths:
            tpl_expr_depths[-1] += 1
            i += 1
            continue
        # Skip plain string literals
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                c = stripped[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == quote or c == "\n":
                    i += 1
                    break
                i += 1
            continue
        # Scan template literals: skip literal text, recurse into `${...}` expressions
        if ch == "`":
            i = resume_template(i + 1)
            continue
        # Skip regex literals
        if ch == "/" and _can_start_regex(list(stripped[max(0, i - 32) : i])):
            i += 1
            in_class = False
            while i < n:
                c = stripped[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif (c == "/" and not in_class) or c == "\n":
                    i += 1
                    break
                i += 1
            continue
        # Match identifier `require` followed by optional whitespace and `('spec')`
        if stripped.startswith("require", i):
            prev_ok = i == 0 or not (stripped[i - 1].isalnum() or stripped[i - 1] in ("_", "$", "."))
            after = i + 7
            next_ok = after < n and not (stripped[after].isalnum() or stripped[after] in ("_", "$"))
            if prev_ok and next_ok:
                m = REQUIRE_RE.match(stripped, i)
                if m:
                    specs.append(m.group(2))
                    i = m.end()
                    continue
        i += 1
    return specs


def collect_modules() -> list[tuple[str, str]]:
    if not SRC_DIR.is_dir():
        raise RuntimeError(f"Missing plugin source directory: {SRC_DIR}")
    files = sorted(SRC_DIR.rglob("*.js"), key=lambda p: posix_rel(p, PLUGIN_ROOT))
    if not files:
        raise RuntimeError(f"No .js files found under {SRC_DIR}")

    modules: list[tuple[str, str]] = []
    for path in files:
        mod_id = posix_rel(path, PLUGIN_ROOT)
        code = normalize_lf(path.read_text(encoding="utf-8"))
        modules.append((mod_id, code))

    known_ids = {mod_id for mod_id, _ in modules}
    if "src/main.js" not in known_ids:
        raise RuntimeError("Missing entry module obsidian-plugin/src/main.js")

    unresolved: list[str] = []
    for mod_id, code in modules:
        for spec in extract_require_specifiers(code):
            if spec.startswith("./") or spec.startswith("../"):
                if resolve_relative_module(mod_id, spec, known_ids) is None:
                    unresolved.append(f"{mod_id}: unresolved require({spec!r})")
    if unresolved:
        raise RuntimeError("Unresolved relative module imports:\n  " + "\n  ".join(unresolved))

    return modules


def build_bundle(version: str) -> str:
    modules = collect_modules()
    parts: list[str] = [
        f"/* certapi Obsidian plugin v{version} — deterministic zero-dependency bundle */\n",
        '"use strict";\n\n',
        "const __rfsModules = {\n",
    ]
    for mod_id, code in modules:
        parts.append(f"  {json.dumps(mod_id)}: function(require, module, exports) {{\n")
        parts.append(code)
        parts.append("  },\n")
    parts.append("};\n\n")
    parts.append(
        """const __rfsCache = Object.create(null);

function __rfsResolve(fromId, spec) {
  if (!spec.startsWith("./") && !spec.startsWith("../")) {
    return null;
  }
  const base = fromId ? fromId.split("/").slice(0, -1) : [];
  const parts = base.slice();
  for (const seg of spec.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (parts.length === 0) return null;
      parts.pop();
    } else {
      parts.push(seg);
    }
  }
  const stem = parts.join("/");
  if (Object.prototype.hasOwnProperty.call(__rfsModules, stem)) return stem;
  if (Object.prototype.hasOwnProperty.call(__rfsModules, stem + ".js")) return stem + ".js";
  if (Object.prototype.hasOwnProperty.call(__rfsModules, stem + "/index.js")) return stem + "/index.js";
  return null;
}

function __rfsRequire(fromId, spec) {
  if (spec.startsWith("./") || spec.startsWith("../")) {
    const resolved = __rfsResolve(fromId, spec);
    if (!resolved) {
      throw new Error("Cannot find bundled module '" + spec + "' from '" + fromId + "'");
    }
    if (Object.prototype.hasOwnProperty.call(__rfsCache, resolved)) {
      return __rfsCache[resolved].exports;
    }
    const mod = { exports: {} };
    __rfsCache[resolved] = mod;
    const localRequire = function(nextSpec) {
      return __rfsRequire(resolved, nextSpec);
    };
    __rfsModules[resolved](localRequire, mod, mod.exports);
    return mod.exports;
  }
  return require(spec);
}

module.exports = __rfsRequire("", "./src/main.js");
"""
    )
    return "".join(parts)


def load_and_validate_manifest(expected_version: str | None, override_version: str | None) -> dict:
    if not MANIFEST_PATH.is_file():
        raise RuntimeError(f"Missing {MANIFEST_PATH}")
    data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    for key in ("id", "name", "version", "minAppVersion", "description", "author", "isDesktopOnly"):
        if key not in data:
            raise RuntimeError(f"manifest.json missing required field '{key}'")
    if data["id"] != "certapi":
        raise RuntimeError(f"manifest.json id must be 'certapi', got {data['id']!r}")
    if data["isDesktopOnly"] is not True:
        raise RuntimeError("manifest.json must set isDesktopOnly: true")

    if override_version:
        data["version"] = override_version
    elif expected_version and data["version"] != expected_version:
        raise RuntimeError(
            f"obsidian-plugin/manifest.json version ({data['version']}) does not match "
            f"ApiTester.Cli.csproj version ({expected_version})."
        )
    return data


def stage_plugin_dir(out_dir: Path, version: str, manifest_data: dict) -> Path:
    if not STYLES_PATH.is_file():
        raise RuntimeError(f"Missing {STYLES_PATH}")
    if not README_PATH.is_file():
        raise RuntimeError(f"Missing {README_PATH}")

    out_dir.mkdir(parents=True, exist_ok=True)
    bundle = build_bundle(version)
    manifest_text = json.dumps(manifest_data, indent=2) + "\n"
    styles_text = normalize_lf(STYLES_PATH.read_text(encoding="utf-8"))
    readme_text = normalize_lf(README_PATH.read_text(encoding="utf-8"))

    (out_dir / "manifest.json").write_bytes(manifest_text.encode("utf-8"))
    (out_dir / "main.js").write_bytes(bundle.encode("utf-8"))
    (out_dir / "styles.css").write_bytes(styles_text.encode("utf-8"))
    (out_dir / "README.md").write_bytes(readme_text.encode("utf-8"))
    return out_dir


def write_plugin_zip(stage_dir: Path, zip_path: Path) -> None:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name in ("manifest.json", "main.js", "styles.css", "README.md"):
            src = stage_dir / name
            info = zipfile.ZipInfo(filename=f"certapi/{name}", date_time=FIXED_ZIP_TIME)
            info.create_system = 3  # UNIX — keeps zip bytes & SHA-256 identical across Windows/Linux/macOS
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, src.read_bytes())


def syntax_check_with_node(main_js: Path, required: bool = False) -> None:
    node = shutil.which("node")
    if not node:
        if required:
            raise RuntimeError("node is required for --check syntax validation but was not found on PATH.")
        print("[!] node not found on PATH; skipped syntax check", file=sys.stderr)
        return
    res = subprocess.run([node, "--check", str(main_js)], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"node --check failed on bundled main.js:\n{res.stderr or res.stdout}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and package the certapi Obsidian plugin.")
    parser.add_argument("--version", default="", help="Override plugin version (defaults to ApiTester.Cli.csproj)")
    parser.add_argument("--out-dir", default="", help="Write unpacked plugin files (manifest.json, main.js, styles.css, README.md) to this directory")
    parser.add_argument("--out-zip", default="", help="Write certapi-<version>-obsidian-plugin.zip to this path")
    parser.add_argument("--check", action="store_true", help="Validate manifest parity, imports, deterministic bundling, and JS syntax")
    args = parser.parse_args(argv)

    csproj_version = read_csproj_version()
    target_version = args.version.strip() or csproj_version
    manifest_data = load_and_validate_manifest(
        expected_version=csproj_version if not args.version.strip() else None,
        override_version=args.version.strip() or None,
    )

    if args.check:
        with tempfile.TemporaryDirectory(prefix="certapi-obsidian-check-") as td:
            stage = Path(td) / "certapi"
            stage_plugin_dir(stage, target_version, manifest_data)
            syntax_check_with_node(stage / "main.js", required=True)
            zpath = Path(td) / f"certapi-{target_version}-obsidian-plugin.zip"
            write_plugin_zip(stage, zpath)
            with zipfile.ZipFile(zpath, "r") as zf:
                names = sorted(zf.namelist())
                expected = ["certapi/README.md", "certapi/main.js", "certapi/manifest.json", "certapi/styles.css"]
                if names != expected:
                    raise RuntimeError(f"Unexpected zip entries: {names}")
            size = (stage / "main.js").stat().st_size
            print(f"[ok] Obsidian plugin v{target_version} check passed (main.js {size} bytes, zip {zpath.stat().st_size} bytes)")
        return 0

    out_dir = Path(args.out_dir).resolve() if args.out_dir else (PLUGIN_ROOT / "dist" / "certapi")
    stage_plugin_dir(out_dir, target_version, manifest_data)
    syntax_check_with_node(out_dir / "main.js")
    print(f"[ok] Built Obsidian plugin v{target_version} -> {out_dir}")

    if args.out_zip:
        zip_path = Path(args.out_zip).resolve()
        write_plugin_zip(out_dir, zip_path)
        print(f"[ok] Packaged Obsidian plugin zip -> {zip_path} ({zip_path.stat().st_size} bytes)")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"[x] {exc}", file=sys.stderr)
        raise SystemExit(1)
