#!/usr/bin/env python3
"""Zero-dependency pure-stdlib static compiler for the certapi Cyclorama Dawn Web Handbook.

Reads wiki/*.md and generates:
  - docs/wiki/index.html + <chapter>.html (all chapters with sidebar, TOC, Ctrl+K search)
  - docs/wiki/builder.html (Interactive Visual CLI Command Builder)
  - docs/wiki/triage.html (Interactive mTLS Failure Triage Decision Tree)
  - docs/wiki/wiki.css, docs/wiki/wiki.js, docs/wiki/search-index.json, docs/wiki/search-data.js
  - docs/llms.txt and docs/llms-full.txt (AI-native offline docs corpus)
  - Optional --single-file <out.html> air-gapped hash-locked-CSP standalone handbook

Uses 100% Python stdlib so it works identically in CI, local machines, and the offline dev kit.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
WIKI_DIR = REPO_ROOT / "wiki"
DOCS_DIR = REPO_ROOT / "docs"
OUT_WIKI_DIR = DOCS_DIR / "wiki"
ASSETS_DIR = Path(__file__).resolve().parent / "wiki_assets"
SITE_BASE = "https://real-fruit-snacks.github.io/certapi"
REPO_BLOB_BASE = "https://github.com/Real-Fruit-Snacks/certapi/blob/main"

CATEGORIES: list[tuple[str, list[int]]] = [
    ("Getting started", [0, 1, 2, 3, 4, 5]),
    ("Sending requests", [6, 7, 8, 9, 10]),
    ("Beyond a single call", [11, 12, 13, 14, 15, 16, 26, 27]),
    ("Tooling & automation", [17, 18, 19, 20, 21]),
    ("Enterprise & v3 power tools", [29, 30, 31, 32, 33, 34, 35, 36]),
    ("Reference", [28, 22, 23, 24, 25]),
]


def read_version() -> str:
    csproj = REPO_ROOT / "src" / "ApiTester.Cli" / "ApiTester.Cli.csproj"
    if csproj.exists():
        m = re.search(r"<Version>([^<]+)</Version>", csproj.read_text(encoding="utf-8"))
        if m:
            return m.group(1).strip()
    return "3.0.0"


def github_anchor(heading_raw: str) -> str:
    """Matches DocsTests.Anchor and GitHub's exact heading-to-anchor rule."""
    kept = "".join(c for c in heading_raw.lower() if c.isalnum() or c in (" ", "-"))
    return kept.replace(" ", "-")


def strip_md_inline(text: str) -> str:
    text = re.sub(r"`([^`]*)`", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"[*_~]+", "", text)
    return re.sub(r"\s+", " ", text).strip()


def chapter_number(slug: str) -> int:
    if slug.lower() == "readme":
        return -1
    m = re.match(r"^(\d+)-", slug)
    return int(m.group(1)) if m else 999


def rewrite_href(href: str, single_file: bool, current_slug: str = "") -> tuple[str, dict[str, str]]:
    """Rewrite wiki/*.md and repo-relative links to valid HTML or single-file targets."""
    attrs: dict[str, str] = {}
    if href.startswith(("http://", "https://", "mailto:")):
        return href, attrs

    if href.startswith("#"):
        frag = href[1:]
        if single_file and current_slug and frag:
            target_id = f"sf-{current_slug}-{frag}"
            attrs["data-sf-slug"] = current_slug
            attrs["data-sf-anchor"] = target_id
            return f"#{target_id}", attrs
        return href, attrs

    if href.startswith("../"):
        rel = href[3:]
        return f"{REPO_BLOB_BASE}/{rel}", attrs

    m = re.match(r"^([A-Za-z0-9_-]+)\.md(?:#([a-z0-9-]+))?$", href)
    if m:
        stem, frag = m.group(1), m.group(2)
        if stem.lower() == "readme":
            if single_file:
                attrs["data-sf-slug"] = "index"
                return "#index", attrs
            return ("index.html" + (f"#{frag}" if frag else "")), attrs
        if single_file:
            attrs["data-sf-slug"] = stem
            if frag:
                target_id = f"sf-{stem}-{frag}"
                attrs["data-sf-anchor"] = target_id
                return f"#{stem}/{target_id}", attrs
            return f"#{stem}", attrs
        return f"{stem}.html" + (f"#{frag}" if frag else ""), attrs

    return href, attrs


def render_inline(text: str, single_file: bool = False, current_slug: str = "") -> str:
    """Safe Markdown inline renderer (escapes all raw HTML first)."""
    # Protect inline code spans first
    code_slots: list[str] = []

    def stash_code(m: re.Match[str]) -> str:
        idx = len(code_slots)
        code_slots.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00CODE{idx}\x00"

    text = re.sub(r"`([^`\n]+)`", stash_code, text)

    # Protect markdown links [label](url)
    link_slots: list[str] = []

    def stash_link(m: re.Match[str]) -> str:
        idx = len(link_slots)
        label_raw = m.group(1)
        href_raw = m.group(2).strip()
        href, extra = rewrite_href(href_raw, single_file, current_slug)
        label_html = render_inline_formatting(label_raw, code_slots)
        extra_str = "".join(f' {k}="{html.escape(v, quote=True)}"' for k, v in extra.items())
        link_slots.append(f'<a href="{html.escape(href, quote=True)}"{extra_str}>{label_html}</a>')
        return f"\x00LINK{idx}\x00"

    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", stash_link, text)

    rendered = render_inline_formatting(text, code_slots)
    for i, link_html in enumerate(link_slots):
        rendered = rendered.replace(f"\x00LINK{i}\x00", link_html)
    for i, code_html in enumerate(code_slots):
        rendered = rendered.replace(f"\x00CODE{i}\x00", code_html)
    return rendered


def render_inline_formatting(text: str, code_slots: list[str]) -> str:
    escaped = html.escape(text)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", escaped)
    for i, code_html in enumerate(code_slots):
        escaped = escaped.replace(f"\x00CODE{i}\x00", code_html)
    return escaped


def highlight_code(code: str, lang: str) -> str:
    """Deterministic lightweight Cyclorama Dawn .rfs-tok-* highlighter (zero external deps)."""
    low = (lang or "text").lower()
    if low in ("powershell", "pwsh", "sh", "bash", "shell", "console", "cmd"):
        out_lines = []
        for line in code.split("\n"):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                out_lines.append(f'<span class="rfs-tok-cm">{html.escape(line)}</span>')
                continue
            out_lines.append(highlight_shell_line(line))
        return "\n".join(out_lines)
    if low == "json":
        return highlight_json(code)
    return html.escape(code)


def highlight_shell_line(line: str) -> str:
    tokens = re.split(r'("[^"]*"|\'[^\']*\'|\s+)', line)
    out: list[str] = []
    seen_cmd = False
    for tok in tokens:
        if not tok:
            continue
        if tok.isspace():
            out.append(tok)
        elif (tok.startswith('"') and tok.endswith('"')) or (tok.startswith("'") and tok.endswith("'")):
            out.append(f'<span class="rfs-tok-str">{html.escape(tok)}</span>')
        elif not seen_cmd and tok in ("certapi", "certapi.exe", "dotnet", "scoop", "curl.exe", "echo", "Get-Content"):
            seen_cmd = True
            out.append(f'<span class="rfs-tok-fn">{html.escape(tok)}</span>')
        elif tok.startswith("-"):
            out.append(f'<span class="rfs-tok-kw">{html.escape(tok)}</span>')
        elif tok.startswith(("http://", "https://", "ws://", "wss://", "mqtts://")):
            out.append(f'<span class="rfs-tok-str">{html.escape(tok)}</span>')
        else:
            out.append(html.escape(tok))
    return "".join(out)


def highlight_json(code: str) -> str:
    pattern = re.compile(r'("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?)')
    pos = 0
    out: list[str] = []
    for m in pattern.finditer(code):
        out.append(html.escape(code[pos : m.start()]))
        if m.group(1) is not None:
            cls = "rfs-tok-kw" if m.group(2) else "rfs-tok-str"
            out.append(f'<span class="{cls}">{html.escape(m.group(1))}</span>')
            if m.group(2):
                out.append(html.escape(m.group(2)))
        elif m.group(3) is not None:
            out.append(f'<span class="rfs-tok-fn">{html.escape(m.group(3))}</span>')
        else:
            out.append(f'<span class="rfs-tok-num">{html.escape(m.group(4))}</span>')
        pos = m.end()
    out.append(html.escape(code[pos:]))
    return "".join(out)


def split_table_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    cells: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s) and s[i + 1] == "|":
            cur.append("|")
            i += 2
        elif s[i] == "|":
            cells.append("".join(cur).strip())
            cur = []
            i += 1
        else:
            cur.append(s[i])
            i += 1
    cells.append("".join(cur).strip())
    return cells


def is_table_sep(line: str) -> bool:
    s = line.strip()
    if "|" not in s:
        return False
    cells = split_table_row(s)
    return bool(cells) and all(re.match(r"^:?-{2,}:?$", c) for c in cells)


def render_markdown(md: str, slug: str, single_file: bool = False) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    """Convert Markdown to Cyclorama Dawn HTML, returning (html, toc, search_sections)."""
    lines = md.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    toc: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []
    used_ids: dict[str, int] = {}

    cur_sec_heading = ""
    cur_sec_anchor = ""
    cur_sec_lines: list[str] = []
    cur_sec_flags: set[str] = set()

    def flush_section() -> None:
        text = re.sub(r"\s+", " ", " ".join(cur_sec_lines)).strip()
        if cur_sec_heading or text:
            sections.append({
                "section": cur_sec_heading,
                "anchor": cur_sec_anchor,
                "text": text[:600],
                "flags": " ".join(sorted(cur_sec_flags)),
            })

    def unique_id(base: str) -> str:
        prefix = f"sf-{slug}-" if single_file else ""
        cand = prefix + (base or "section")
        n = used_ids.get(cand, 0)
        used_ids[cand] = n + 1
        return cand if n == 0 else f"{cand}-{n}"

    i = 0
    n_lines = len(lines)
    while i < n_lines:
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        # Fenced code block
        if stripped.startswith("```"):
            lang = stripped[3:].strip() or "text"
            code_lines: list[str] = []
            i += 1
            while i < n_lines and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            if i < n_lines:
                i += 1
            code_text = "\n".join(code_lines)
            for fl in re.findall(r"--[a-z0-9-]+", code_text):
                cur_sec_flags.add(fl)
            cur_sec_lines.append(code_text[:280])
            highlighted = highlight_code(code_text, lang)
            badge_lang = html.escape(lang.lower())
            out.append(
                '<div class="rfs-code-card">'
                '<div class="rfs-code-head">'
                f'<span class="rfs-badge b-steel"><span class="k">[{badge_lang}]</span> snippet</span>'
                '<button class="rfs-btn rfs-btn-outline rfs-btn-sm wiki-copy-btn" type="button">Copy</button>'
                '</div>'
                f'<pre class="rfs-code-block"><code>{highlighted}</code></pre>'
                '</div>'
            )
            continue

        # Headings
        hm = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if hm:
            level = len(hm.group(1))
            raw_heading = hm.group(2).strip()
            anchor = unique_id(github_anchor(raw_heading))
            if level in (2, 3):
                flush_section()
                cur_sec_heading = strip_md_inline(raw_heading)
                cur_sec_anchor = anchor
                cur_sec_lines = []
                cur_sec_flags = set()
                toc.append({"level": level, "text": cur_sec_heading, "id": anchor})
            elif level == 1:
                cur_sec_heading = strip_md_inline(raw_heading)
                cur_sec_anchor = anchor
            heading_html = render_inline(raw_heading, single_file, slug)
            out.append(f'<h{level} id="{html.escape(anchor, quote=True)}">{heading_html}</h{level}>')
            if level == 1:
                out.append('<div class="wiki-horizon-rule" aria-hidden="true"></div>')
            i += 1
            continue

        # Horizontal rule
        if re.match(r"^-{3,}$", stripped) or re.match(r"^\*{3,}$", stripped):
            out.append("<hr>")
            i += 1
            continue

        # Blockquote
        if stripped.startswith(">"):
            bq_lines: list[str] = []
            while i < n_lines and lines[i].strip().startswith(">"):
                bq_lines.append(lines[i].strip().lstrip(">").strip())
                i += 1
            joined = " ".join(bq_lines)
            cur_sec_lines.append(strip_md_inline(joined))
            out.append(f"<blockquote><p>{render_inline(joined, single_file, slug)}</p></blockquote>")
            continue

        # Table
        if "|" in stripped and i + 1 < n_lines and is_table_sep(lines[i + 1]):
            headers = split_table_row(lines[i])
            i += 2
            rows: list[list[str]] = []
            while i < n_lines and lines[i].strip() and "|" in lines[i]:
                rows.append(split_table_row(lines[i]))
                i += 1
            thead = "".join(f"<th>{render_inline(h, single_file, slug)}</th>" for h in headers)
            tbody_rows: list[str] = []
            for row in rows:
                for fl in re.findall(r"--[a-z0-9-]+", " ".join(row)):
                    cur_sec_flags.add(fl)
                cur_sec_lines.append(strip_md_inline(" ".join(row)))
                padded = row + [""] * max(0, len(headers) - len(row))
                tds = "".join(f"<td>{render_inline(c, single_file, slug)}</td>" for c in padded[: len(headers)])
                tbody_rows.append(f"<tr>{tds}</tr>")
            out.append(
                '<div class="wiki-table-wrap"><table>'
                f"<thead><tr>{thead}</tr></thead>"
                f'<tbody>{"".join(tbody_rows)}</tbody>'
                "</table></div>"
            )
            continue

        # Unordered or ordered list
        ol_start_m = re.match(r"^(\d+)\.\s+", stripped)
        if re.match(r"^[-*]\s+", stripped) or ol_start_m:
            ordered = bool(ol_start_m)
            start_num = int(ol_start_m.group(1)) if ol_start_m else 1
            tag = "ol" if ordered else "ul"
            items: list[str] = []
            while i < n_lines:
                cur_s = lines[i].strip()
                if not cur_s:
                    break
                lm = re.match(r"^\d+\.\s+(.*)$", cur_s) if ordered else re.match(r"^[-*]\s+(.*)$", cur_s)
                if lm:
                    items.append(lm.group(1))
                    i += 1
                elif lines[i].startswith(("  ", "\t")) and items and not cur_s.startswith("```"):
                    items[-1] += " " + cur_s
                    i += 1
                else:
                    break
            li_html: list[str] = []
            for item in items:
                for fl in re.findall(r"--[a-z0-9-]+", item):
                    cur_sec_flags.add(fl)
                cur_sec_lines.append(strip_md_inline(item))
                li_html.append(f"<li>{render_inline(item, single_file, slug)}</li>")
            open_tag = f'<ol start="{start_num}">' if ordered and start_num != 1 else f"<{tag}>"
            out.append(f"{open_tag}{''.join(li_html)}</{tag}>")
            continue

        # Paragraph
        para_lines: list[str] = []
        while i < n_lines:
            cur_s = lines[i].strip()
            if (
                not cur_s
                or cur_s.startswith(("```", "#", ">", "---", "***"))
                or re.match(r"^[-*]\s+", cur_s)
                or re.match(r"^\d+\.\s+", cur_s)
                or ("|" in cur_s and i + 1 < n_lines and is_table_sep(lines[i + 1]))
            ):
                break
            para_lines.append(cur_s)
            i += 1
        para = " ".join(para_lines)
        for fl in re.findall(r"--[a-z0-9-]+", para):
            cur_sec_flags.add(fl)
        cur_sec_lines.append(strip_md_inline(para))
        out.append(f"<p>{render_inline(para, single_file, slug)}</p>")

    flush_section()
    return "\n".join(out), toc, sections


def truncate_word_boundary(text: str, max_len: int = 160) -> str:
    if len(text) <= max_len:
        return text
    cut = text.rfind(" ", 0, max_len - 3)
    if cut < max_len // 2:
        cut = max_len - 3
    return text[:cut].rstrip(",;:- ") + "..."


def extract_first_paragraph(md: str) -> str:
    """Extract the full first prose paragraph, skipping headings, blockquotes, lists (with continuations), tables, and code blocks."""
    para_lines: list[str] = []
    in_fence = False
    in_list = False
    for raw in md.split("\n"):
        s = raw.strip()
        if s.startswith("```"):
            in_fence = not in_fence
            if para_lines:
                break
            in_list = False
            continue
        if in_fence:
            continue
        if not s:
            if para_lines:
                break
            in_list = False
            continue
        if s.startswith(("#", ">", "|", "---", "***", "!")):
            if para_lines:
                break
            in_list = False
            continue
        if re.match(r"^([-*]|\d+\.)\s+", s):
            if para_lines:
                break
            in_list = True
            continue
        if in_list and raw.startswith(("  ", "\t")):
            continue
        in_list = False
        para_lines.append(s)
    if para_lines:
        return truncate_word_boundary(strip_md_inline(" ".join(para_lines)), 160)
    return ""


def load_chapters() -> list[dict[str, Any]]:
    chapters: list[dict[str, Any]] = []
    for path in sorted(WIKI_DIR.glob("*.md"), key=lambda p: (chapter_number(p.stem), p.stem.lower())):
        slug = path.stem
        if slug.lower() == "readme":
            continue
        md = path.read_text(encoding="utf-8").replace("\r\n", "\n")
        title = slug
        for line in md.split("\n"):
            s = line.strip()
            if s.startswith("# "):
                title = strip_md_inline(s[2:].strip())
                break
        summary = extract_first_paragraph(md)
        if not summary:
            for line in md.split("\n"):
                s = line.strip()
                if s and not s.startswith(("#", ">", "|", "---", "```", "!")):
                    summary = truncate_word_boundary(strip_md_inline(s.lstrip("-* ")), 160)
                    break
        num = chapter_number(slug)
        chapters.append({
            "slug": slug,
            "file": path.name,
            "num": num,
            "title": title,
            "short_title": re.sub(r"^\d+\.\s*", "", title),
            "summary": summary,
            "md": md,
        })
    return chapters


def ordered_chapters(chapters: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_num = {c["num"]: c for c in chapters}
    ordered: list[dict[str, Any]] = []
    seen: set[int] = set()
    for _, nums in CATEGORIES:
        for n in nums:
            if n in by_num and n not in seen:
                ordered.append(by_num[n])
                seen.add(n)
    for c in chapters:
        if c["num"] not in seen:
            ordered.append(c)
    return ordered


def build_sidebar_html(chapters: list[dict[str, Any]], active_slug: str, single_file: bool = False) -> str:
    by_num = {c["num"]: c for c in chapters}
    parts: list[str] = []

    # Tools group at top
    def nav_item(slug: str, badge: str, label: str) -> str:
        is_active = slug == active_slug
        if single_file:
            cls = "sf-nav-btn is-active" if is_active else "sf-nav-btn"
            return f'<li><button type="button" class="{cls}" data-slug="{html.escape(slug)}"><span class="num">{badge}</span><span>{html.escape(label)}</span></button></li>'
        href = "index.html" if slug == "index" else f"{slug}.html"
        aria = ' aria-current="page"' if is_active else ""
        return f'<li><a href="{html.escape(href)}"{aria}><span class="num">{badge}</span><span>{html.escape(label)}</span></a></li>'

    parts.append(
        '<div class="wiki-side-group"><div class="wiki-side-label">Handbook &amp; tools</div><ul class="wiki-side-list">'
        + nav_item("index", "00", "Overview")
        + nav_item("builder", "CLI", "Command Builder")
        + nav_item("triage", "TLS", "mTLS Triage Tree")
        + "</ul></div>"
    )

    for cat_name, nums in CATEGORIES:
        items = [by_num[n] for n in nums if n in by_num]
        if not items:
            continue
        li_html = "".join(nav_item(c["slug"], f"{c['num']:02d}", c["short_title"]) for c in items)
        parts.append(
            f'<div class="wiki-side-group"><div class="wiki-side-label">{html.escape(cat_name)}</div>'
            f'<ul class="wiki-side-list">{li_html}</ul></div>'
        )
    return "\n".join(parts)


def build_builder_markup() -> str:
    return """
<section id="cli-builder" aria-labelledby="builder-h">
  <div class="wiki-kicker">
    <span class="rfs-badge b-beacon"><span class="k">[builder]</span> Interactive CLI generator</span>
    <span class="rfs-badge b-steel"><span class="k">[offline]</span> 12 workflows · zero network</span>
  </div>
  <h1 id="builder-h" class="wiki-hero-h">Command builder</h1>
  <div class="wiki-horizon-rule" aria-hidden="true"></div>
  <p>Pick a task, client certificate source, proxy setting, guardrail mode, and output format to assemble a verified <code>certapi</code> command with per-flag explanations.</p>

  <div class="builder-picker">
    <span class="builder-legend" id="b-task-label">1. Task</span>
    <div class="builder-tasks" id="b-tasks" role="group" aria-labelledby="b-task-label"></div>
  </div>
  <div class="builder-grid">
    <div class="builder-panel" role="region" aria-label="Task options" tabindex="0">
      <div class="builder-field">
        <label for="b-target">2. Target URL, host, or file</label>
        <input id="b-target" class="builder-input" type="text" value="https://api.corp/health">
      </div>

      <div class="builder-field">
        <label for="b-cert-source">3. Client certificate source</label>
        <select id="b-cert-source" class="builder-select">
          <option value="store-user" title="Windows Store — CurrentUser\\My (zero key export)">Current user</option>
          <option value="store-machine" title="Windows Store — LocalMachine\\My">Local machine</option>
          <option value="pfx" title=".pfx / .p12 file (--cert-file)">PFX or P12</option>
          <option value="pem" title=".pem + .key files (--cert-file + --key-file)">PEM and key</option>
          <option value="pkcs11" title="Smart card / HSM (CNG KSP or PKCS#11)">Card or HSM</option>
          <option value="none" title="No client certificate">None</option>
        </select>
      </div>

      <div class="builder-field">
        <label for="b-cert-value">Certificate subject, thumbprint, or file path</label>
        <input id="b-cert-value" class="builder-input" type="text" value="CN=My Client">
      </div>

      <div class="builder-field">
        <label for="b-proxy-mode">4. Proxy &amp; network</label>
        <select id="b-proxy-mode" class="builder-select">
          <option value="system" title="System / PAC default">System</option>
          <option value="explicit" title="Explicit proxy (--proxy)">Custom proxy</option>
          <option value="noproxy" title="Direct bypass (--no-proxy)">Direct</option>
        </select>
      </div>

      <div class="builder-field" hidden>
        <label for="b-proxy-url">Proxy URL</label>
        <input id="b-proxy-url" class="builder-input" type="text" value="http://proxy.corp:8080">
      </div>

      <div class="builder-field">
        <label for="b-output">5. Output / report format</label>
        <select id="b-output" class="builder-select">
          <option value="default" title="Default terminal output">Terminal</option>
          <option value="json" title="--json (machine-readable JSON)">JSON</option>
          <option value="html" title="--html-report (offline Cyclorama Dawn HTML5)">HTML report</option>
          <option value="sarif" title="--sarif (GitHub Code Scanning SARIF 2.1.0)">SARIF</option>
          <option value="junit" title="--junit (CI JUnit XML)">JUnit XML</option>
          <option value="prometheus" title="--prometheus (Prometheus metrics)">Prometheus</option>
          <option value="ndjson" title="--ndjson (streaming batch NDJSON)">NDJSON</option>
          <option value="pretty" title="--pretty (formatted body)">Formatted</option>
          <option value="print-claude" title="--print-config claude (MCP JSON)">Claude JSON</option>
          <option value="print-codex" title="--print-config codex (MCP TOML)">Codex TOML</option>
        </select>
      </div>

      <div class="builder-field">
        <span class="builder-legend">6. Guardrails &amp; protocol switches</span>
        <div class="builder-checks">
          <label class="builder-check"><input id="b-safe-mode" type="checkbox"> --safe-mode</label>
          <label class="builder-check"><input id="b-ja4" type="checkbox"> --ja4 / --probe-pq</label>
          <label class="builder-check"><input id="b-http3" type="checkbox"> --http3</label>
          <label class="builder-check"><input id="b-insecure" type="checkbox"> --insecure</label>
        </div>
        <div class="builder-checks" id="b-mcp-extras" hidden>
          <label class="builder-check"><input id="b-mcp-safe" type="checkbox" checked> --preset safe</label>
          <label class="builder-check"><input id="b-mcp-dry" type="checkbox"> --dry-run</label>
          <label class="builder-check"><input id="b-mcp-http" type="checkbox"> --http 8833</label>
        </div>
      </div>
    </div>

    <div class="builder-panel builder-out" role="region" aria-label="Preview and explanation" tabindex="0">
      <div class="rfs-code-card">
        <div class="rfs-code-head">
          <span class="rfs-badge b-steel"><span class="k">[powershell]</span> Generated command</span>
          <button class="rfs-btn rfs-btn-outline rfs-btn-sm wiki-copy-btn" type="button" id="b-copy">Copy</button>
        </div>
        <pre class="rfs-code-block"><code id="b-code">certapi doctor https://api.corp/health --cert "CN=My Client"</code></pre>
      </div>

      <div class="builder-note" id="b-note"></div>

      <div>
        <span class="builder-legend">Flag breakdown</span>
        <div class="builder-explain" id="b-explain"></div>
      </div>

      <div>
        <a id="b-chapter-link" class="rfs-btn rfs-btn-steel rfs-btn-sm" href="23-Troubleshooting.html">Read chapter</a>
      </div>
    </div>
  </div>
</section>
"""


def build_triage_markup() -> str:
    return """
<section id="mtls-triage" aria-labelledby="triage-h">
  <div class="wiki-kicker">
    <span class="rfs-badge b-fail"><span class="k">[triage]</span> Interactive decision tree</span>
    <span class="rfs-badge b-steel"><span class="k">[mtls]</span> 6 common failure paths</span>
  </div>
  <h1 id="triage-h" class="wiki-hero-h">Connection troubleshooting</h1>
  <div class="wiki-horizon-rule" aria-hidden="true"></div>
  <p>Select the symptom you are seeing. Step through what <code>certapi doctor</code>, <code>certapi proxy</code>, or <code>certapi cors</code> reports to reach the exact diagnostic command and remediation chapter.</p>

  <div class="triage-grid" id="t-symptoms" role="group" aria-label="Failure symptoms"></div>
  <div id="t-stage" aria-live="polite"></div>
</section>
"""


def build_overview_markup(chapters: list[dict[str, Any]], version: str, single_file: bool = False) -> str:
    by_num = {c["num"]: c for c in chapters}

    def link_attrs(slug: str) -> str:
        if single_file:
            return f'href="#{html.escape(slug)}" data-sf-slug="{html.escape(slug)}"'
        return f'href="{html.escape(slug)}.html"'

    cats_html: list[str] = []
    for cat_name, nums in CATEGORIES:
        cards: list[str] = []
        for n in nums:
            c = by_num.get(n)
            if not c:
                continue
            cards.append(
                f'<a class="wiki-chapter-card" {link_attrs(c["slug"])}>'
                f'<span class="ch-num">Chapter {c["num"]:02d}</span>'
                f'<span class="ch-title">{html.escape(c["short_title"])}</span>'
                f'<span class="ch-desc">{html.escape(c["summary"])}</span>'
                "</a>"
            )
        if cards:
            cats_html.append(
                f'<h2 id="{github_anchor(cat_name)}">{html.escape(cat_name)}</h2>'
                f'<div class="wiki-cat-grid">{"".join(cards)}</div>'
            )

    return f"""
<article class="wiki-article">
  <div class="wiki-cover">
    <div>
      <div class="wiki-label">CertAPI v{html.escape(version)} · {len(chapters)} chapters</div>
      <h1>Handbook</h1>
      <p>Start with the desktop app, open Studio in your browser or work from the command line.</p>
      <a class="rfs-btn rfs-btn-beacon" {link_attrs("03-Quick-Start")}>Send your first request</a>
    </div>
  </div>

  <div class="wiki-feature-grid">
    <a class="wiki-feature-card" {link_attrs("02-Installation")}>
      <span class="wiki-label">Setup</span>
      <strong>Install CertAPI</strong>
      <span>Choose a portable download or set up the offline kit.</span>
    </a>
    <a class="wiki-feature-card" {link_attrs("06-Certificates-and-mTLS")}>
      <span class="wiki-label">Windows</span>
      <strong>Client certificates</strong>
      <span>Find a certificate in the Windows Personal store.</span>
    </a>
    <a class="wiki-feature-card" {link_attrs("builder")}>
      <span class="wiki-label">Command line</span>
      <strong>Command builder</strong>
      <span>Review a command and its options before copying.</span>
    </a>
    <a class="wiki-feature-card" {link_attrs("triage")}>
      <span class="wiki-label">Troubleshooting</span>
      <strong>Connection problems</strong>
      <span>Look up common errors in a mutual TLS connection.</span>
    </a>
  </div>

  {"".join(cats_html)}
</article>
"""


def build_search_dialog_html() -> str:
    return """
<dialog class="rfs-dialog wiki-search-dialog" id="search-dialog" aria-labelledby="search-title">
  <div class="wiki-search-head">
    <span id="search-title" class="rfs-badge b-steel"><span class="k">[search]</span> Handbook</span>
    <input id="search-input" class="wiki-search-input" type="search" placeholder="Search commands, flags, errors (e.g. diff-env, --html-report, 407)..." autocomplete="off" aria-label="Search handbook">
    <button class="rfs-btn rfs-btn-outline rfs-btn-sm" type="button" id="search-close-btn">Esc</button>
  </div>
  <div class="wiki-search-results" id="search-results" role="region" aria-label="Search results"></div>
  <div class="wiki-search-foot">
    <span id="search-count">0 matches</span>
    <span>Arrows to move · Enter to open · Esc to close</span>
  </div>
</dialog>
<div id="toast-region" class="rfs-toast-region" popover="manual" role="region" aria-label="Notifications"></div>
<div id="toast-sr" class="rfs-sr-only" aria-live="polite"></div>
"""


def render_page_shell(
    *,
    title: str,
    description: str,
    canonical_file: str,
    active_slug: str,
    sidebar_html: str,
    main_html: str,
    toc: list[dict[str, Any]],
    pager_html: str,
    wide: bool = False,
) -> str:
    toc_html = ""
    if toc and not wide:
        lis = "".join(
            f'<li class="lvl-{t["level"]}"><a href="#{html.escape(t["id"], quote=True)}">{html.escape(t["text"])}</a></li>'
            for t in toc
        )
        toc_html = f'<aside class="wiki-toc" aria-label="On this page"><div class="wiki-toc-title">On this page</div><ul>{lis}</ul></aside>'

    layout_cls = "wiki-layout is-wide" if (wide or not toc) else "wiki-layout"
    desc_trimmed = description[:158] if len(description) > 158 else description

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{html.escape(title)} — CertAPI Handbook</title>
<meta name="description" content="{html.escape(desc_trimmed, quote=True)}">
<link rel="canonical" href="{SITE_BASE}/wiki/{html.escape(canonical_file, quote=True)}">
<link rel="icon" href="../favicon.ico" sizes="16x16 32x32 48x48">
<link rel="icon" href="../icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="../apple-touch-icon.png">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#050507">
<link rel="stylesheet" href="../rfs.css">
<link rel="stylesheet" href="../rfs-components.css">
<link rel="stylesheet" href="wiki.css">
</head>
<body class="rfs-shell">
<a class="rfs-skip" href="#wiki-main">Skip to content</a>

<header class="rfs-shell-header wiki-top">
  <div class="wiki-top-inner">
    <button class="wiki-menu-btn" type="button" id="wiki-menu-btn" aria-controls="wiki-sidebar" aria-expanded="false" aria-label="Toggle chapter list">
      <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M3 5h18M3 12h18M3 19h18"/></svg>
    </button>
    <a class="wiki-brand" href="../" aria-label="CertAPI home">
      <img class="wiki-brand-tile" src="../icon.svg" alt="" width="34" height="34">
      <span class="wiki-brand-text">CertAPI</span>
        </a>
    <nav class="wiki-nav" aria-label="Handbook navigation">
      <a href="index.html"{' aria-current="page"' if active_slug == 'index' else ''}>Handbook</a>
      <a class="hide-sm" href="builder.html"{' aria-current="page"' if active_slug == 'builder' else ''}>Builder</a>
      <a class="hide-sm" href="triage.html"{' aria-current="page"' if active_slug == 'triage' else ''}>Triage</a>
      <a class="hide-md" href="../llms.txt">llms.txt</a>
      <a class="hide-md" href="https://github.com/Real-Fruit-Snacks/certapi">GitHub</a>
    </nav>
    <button class="wiki-search-btn" type="button" id="search-open-btn" aria-label="Search Ctrl+K" aria-keyshortcuts="Control+k /">
      <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/></svg>
      <span class="search-lbl">Search</span>
      <span class="wiki-search-kbd">Ctrl+K</span>
    </button>
    <button class="theme-btn" type="button" id="theme-toggle" data-theme-toggle aria-label="Use light theme">
      <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75">
        <g class="t-dark"><circle cx="12" cy="12" r="4"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M5 5l2 2m10 10 2 2M5 19l2-2M17 7l2-2"/></g>
        <path class="t-light" d="M20 14A9 9 0 0 1 10 3a9 9 0 1 0 10 11Z"/>
      </svg>
    </button>
  </div>
</header>

<div class="rfs-scroll-region wiki-shell-scroll" id="wiki-scroll">
  <div class="{layout_cls}">
    <nav class="wiki-sidebar" id="wiki-sidebar" aria-label="Handbook chapters">
      {sidebar_html}
    </nav>
    <main class="wiki-main" id="wiki-main" tabindex="-1">
      {main_html}
      {pager_html}
    </main>
    {toc_html}
  </div>
</div>

{build_search_dialog_html()}
<script src="search-data.js"></script>
<script src="wiki.js"></script>
</body>
</html>
"""


def build_site(out_wiki: Path, out_docs: Path, version: str) -> list[dict[str, Any]]:
    chapters = ordered_chapters(load_chapters())
    out_wiki.mkdir(parents=True, exist_ok=True)

    # Copy static CSS/JS assets cleanly (LF endings)
    for asset_name in ("wiki.css", "wiki.js"):
        src = (ASSETS_DIR / asset_name).read_text(encoding="utf-8").replace("\r\n", "\n")
        (out_wiki / asset_name).write_text(src, encoding="utf-8", newline="\n")

    search_entries: list[dict[str, Any]] = [
        {
            "slug": "builder",
            "title": "Visual CLI Command Builder",
            "section": "Interactive tool",
            "anchor": "",
            "href": "builder.html",
            "text": "Interactive visual command builder for send, doctor, audit, inspect, certs --health, diff-env, graphql, mcp, batch, bench, cassette, and workspace.",
            "flags": "--cert --cert-file --safe-mode --ja4 --http3 --html-report --sarif --junit --preset --dry-run --http",
        },
        {
            "slug": "triage",
            "title": "mTLS Failure Triage Tree",
            "section": "Interactive tool",
            "anchor": "",
            "href": "triage.html",
            "text": "Interactive step-by-step diagnostic decision tree for 400 No SSL cert sent, TLS inspection proxy, Proxy 407, handshake reset, CORS blocked, and expired certificates.",
            "flags": "doctor proxy cors tls trace --proxy --no-proxy --ca-file --revocation",
        },
    ]

    # Render each chapter page
    for idx, ch in enumerate(chapters):
        body_html, toc, sections = render_markdown(ch["md"], ch["slug"], single_file=False)
        for sec in sections:
            href = f"{ch['slug']}.html" + (f"#{sec['anchor']}" if sec["anchor"] else "")
            search_entries.append({
                "slug": ch["slug"],
                "title": ch["title"],
                "section": sec["section"] or ch["short_title"],
                "anchor": sec["anchor"],
                "href": href,
                "text": sec["text"],
                "flags": sec["flags"],
            })

        prev_ch = chapters[idx - 1] if idx > 0 else None
        next_ch = chapters[idx + 1] if idx + 1 < len(chapters) else None
        pager_parts: list[str] = []
        if prev_ch:
            pager_parts.append(
                f'<a class="prev" href="{html.escape(prev_ch["slug"])}.html">'
                '<span class="dir">Previous chapter</span>'
                f'<span class="title">{html.escape(prev_ch["title"])}</span></a>'
            )
        else:
            pager_parts.append(
                '<a class="prev" href="index.html"><span class="dir">Overview</span><span class="title">Handbook Home</span></a>'
            )
        if next_ch:
            pager_parts.append(
                f'<a class="next" href="{html.escape(next_ch["slug"])}.html">'
                '<span class="dir">Next chapter</span>'
                f'<span class="title">{html.escape(next_ch["title"])}</span></a>'
            )
        else:
            pager_parts.append(
                '<a class="next" href="builder.html"><span class="dir">Interactive tool</span><span class="title">Visual CLI Builder</span></a>'
            )
        pager_html = f'<nav class="wiki-pager" aria-label="Chapter pagination">{"".join(pager_parts)}</nav>'

        kicker = (
            '<div class="wiki-kicker">'
            f'<span class="wiki-label">Chapter {ch["num"]:02d}</span>'
            f'<a class="rfs-badge b-beacon wiki-badge-link" href="{REPO_BLOB_BASE}/wiki/{html.escape(ch["file"])}">View Markdown</a>'
            "</div>"
        )
        article_html = f'<article class="wiki-article">{kicker}{body_html}</article>'
        page_html = render_page_shell(
            title=ch["title"],
            description=ch["summary"] or ch["title"],
            canonical_file=f"{ch['slug']}.html",
            active_slug=ch["slug"],
            sidebar_html=build_sidebar_html(chapters, ch["slug"], single_file=False),
            main_html=article_html,
            toc=toc,
            pager_html=pager_html,
            wide=False,
        )
        (out_wiki / f"{ch['slug']}.html").write_text(page_html, encoding="utf-8", newline="\n")

    # Overview index.html
    index_html = render_page_shell(
        title="Overview",
        description="Browse the CertAPI desktop, Studio and command-line reference. Search by topic or jump to a chapter.",
        canonical_file="index.html",
        active_slug="index",
        sidebar_html=build_sidebar_html(chapters, "index", single_file=False),
        main_html=build_overview_markup(chapters, version, single_file=False),
        toc=[],
        pager_html="",
        wide=True,
    )
    (out_wiki / "index.html").write_text(index_html, encoding="utf-8", newline="\n")

    # Builder page
    builder_html = render_page_shell(
        title="Visual CLI Command Builder",
        description="Interactive offline CLI command builder for certapi mTLS, Studio, diff-env, audit, and DLP-safe MCP workflows.",
        canonical_file="builder.html",
        active_slug="builder",
        sidebar_html=build_sidebar_html(chapters, "builder", single_file=False),
        main_html=build_builder_markup(),
        toc=[],
        pager_html="",
        wide=True,
    )
    (out_wiki / "builder.html").write_text(builder_html, encoding="utf-8", newline="\n")

    # Triage page
    triage_html = render_page_shell(
        title="mTLS Failure Triage Tree",
        description="Interactive mTLS diagnostic decision tree for 400 No SSL Cert, TLS inspection proxies, Proxy 407, and CORS issues.",
        canonical_file="triage.html",
        active_slug="triage",
        sidebar_html=build_sidebar_html(chapters, "triage", single_file=False),
        main_html=build_triage_markup(),
        toc=[],
        pager_html="",
        wide=True,
    )
    (out_wiki / "triage.html").write_text(triage_html, encoding="utf-8", newline="\n")

    # Search index (JSON + file://-friendly JS payload)
    search_json = json.dumps(search_entries, ensure_ascii=False, separators=(",", ":"))
    (out_wiki / "search-index.json").write_text(search_json + "\n", encoding="utf-8", newline="\n")
    (out_wiki / "search-data.js").write_text(
        f"window.__CERTAPI_WIKI_INDEX = {search_json};\n", encoding="utf-8", newline="\n"
    )

    # AI-native docs/llms.txt and docs/llms-full.txt
    write_llms_files(out_docs, chapters, version)
    return chapters


def write_llms_files(out_docs: Path, chapters: list[dict[str, Any]], version: str) -> None:
    lines = [
        "# CertAPI",
        "",
        f"> mTLS API client for the Windows certificate store (v{version}). Use the desktop app (`ApiTester.App.exe`), CertAPI Studio (`certapi ui`) or the command line (`certapi.exe`).",
        "",
        "## Core Links",
        f"- [Project Page]({SITE_BASE}/): Desktop screenshots, shortcuts, recorded connection examples and downloads",
        f"- [Web Handbook]({SITE_BASE}/wiki/): Searchable Cyclorama Dawn handbook (all {len(chapters)} chapters)",
        f"- [Visual CLI Command Builder]({SITE_BASE}/wiki/builder.html): Interactive command generator",
        f"- [mTLS Failure Triage Tree]({SITE_BASE}/wiki/triage.html): Interactive diagnostic decision tree",
        f"- [Full Plain-Text Corpus]({SITE_BASE}/llms-full.txt): Complete handbook concatenated for AI context",
        f"- [Quick Usage Guide]({REPO_BLOB_BASE}/docs/USAGE.md): Quick reference, config, known issues, and build",
        "",
        "## Handbook Chapters",
    ]
    for c in chapters:
        lines.append(f"- [{c['title']}]({SITE_BASE}/wiki/{c['slug']}.html): {c['summary']}")
    lines.append("")
    lines.append("## Offline MCP Access")
    lines.append("- Run `certapi mcp --preset safe --allow <host>` to read any chapter offline via `certapi://wiki/index`, `certapi://wiki/{slug}`, or tool `wiki_search`.")
    lines.append("")
    (out_docs / "llms.txt").write_text("\n".join(lines), encoding="utf-8", newline="\n")

    full_parts = [
        f"# certapi v{version} — Complete Handbook Corpus\n",
        f"Source: {SITE_BASE}/wiki/\n",
    ]
    for c in chapters:
        full_parts.append(f"\n---\n<!-- chapter: {c['slug']} | uri: certapi://wiki/{c['slug']} -->\n\n{c['md'].strip()}\n")
    (out_docs / "llms-full.txt").write_text("\n".join(full_parts), encoding="utf-8", newline="\n")


def sha256_csp(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


def build_single_file(out_path: Path, version: str) -> None:
    """Emit a standalone, air-gapped, hash-locked-CSP single-file HTML5 handbook."""
    chapters = ordered_chapters(load_chapters())

    # Keep the offline handbook self-contained. Embed exactly the fonts and images used by wiki.css.
    rfs_css = (DOCS_DIR / "rfs.css").read_text(encoding="utf-8").replace("\r\n", "\n")
    comp_css = (DOCS_DIR / "rfs-components.css").read_text(encoding="utf-8").replace("\r\n", "\n")
    wiki_css = (ASSETS_DIR / "wiki.css").read_text(encoding="utf-8").replace("\r\n", "\n")
    def embed_asset(match: re.Match[str]) -> str:
        name = match.group(1)
        mime = {".woff2": "font/woff2", ".png": "image/png", ".svg": "image/svg+xml"}[Path(name).suffix]
        data = base64.b64encode((DOCS_DIR / name).read_bytes()).decode("ascii")
        return f'url("data:{mime};base64,{data}")'

    wiki_css = re.sub(r'url\("\.\./((?:fonts|assets)/[\w.-]+)"\)', embed_asset, wiki_css)
    combined_css = (rfs_css + "\n" + comp_css + "\n" + wiki_css).strip()

    wiki_js = (ASSETS_DIR / "wiki.js").read_text(encoding="utf-8").replace("\r\n", "\n").strip()

    # Inline data-URI icon so zero external image requests exist
    icon_svg = (DOCS_DIR / "icon.svg").read_bytes()
    icon_data_uri = "data:image/svg+xml;base64," + base64.b64encode(icon_svg).decode("ascii")

    search_entries: list[dict[str, Any]] = [
        {
            "slug": "builder",
            "title": "Visual CLI Command Builder",
            "section": "Interactive tool",
            "anchor": "",
            "text": "Interactive visual command builder for send, doctor, audit, inspect, certs --health, diff-env, graphql, mcp, batch, bench, cassette, and workspace.",
            "flags": "--cert --cert-file --safe-mode --ja4 --http3 --html-report --sarif --junit --preset --dry-run --http",
        },
        {
            "slug": "triage",
            "title": "mTLS Failure Triage Tree",
            "section": "Interactive tool",
            "anchor": "",
            "text": "Interactive diagnostic tree for 400 No SSL Cert, TLS inspection proxy, Proxy 407, handshake reset, CORS blocked, and expired certificates.",
            "flags": "doctor proxy cors tls trace --proxy --no-proxy --ca-file --revocation",
        },
    ]

    panels: list[str] = [
        f'<div class="sf-panel" data-slug="index">{build_overview_markup(chapters, version, single_file=True)}</div>',
        f'<div class="sf-panel" data-slug="builder" hidden>{build_builder_markup()}</div>',
        f'<div class="sf-panel" data-slug="triage" hidden>{build_triage_markup()}</div>',
    ]

    for ch in chapters:
        body_html, _, sections = render_markdown(ch["md"], ch["slug"], single_file=True)
        for sec in sections:
            search_entries.append({
                "slug": ch["slug"],
                "title": ch["title"],
                "section": sec["section"] or ch["short_title"],
                "anchor": sec["anchor"],
                "text": sec["text"],
                "flags": sec["flags"],
            })
        kicker = (
            '<div class="wiki-kicker">'
            f'<span class="wiki-label">Chapter {ch["num"]:02d}</span>'
            '<span class="rfs-badge b-steel"><span class="k">[local]</span> Offline edition</span>'
            "</div>"
        )
        panels.append(
            f'<div class="sf-panel" data-slug="{html.escape(ch["slug"])}" hidden>'
            f'<article class="wiki-article">{kicker}{body_html}</article></div>'
        )

    # Escape </script> inside embedded JSON data block safely
    search_json = json.dumps(search_entries, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")

    style_hash = sha256_csp(combined_css)
    script_hash = sha256_csp(wiki_js)
    csp = (
        f"default-src 'none'; img-src data:; font-src data:; style-src {style_hash}; "
        f"script-src {script_hash}; base-uri 'none'; form-action 'none';"
    )

    sidebar_html = build_sidebar_html(chapters, "index", single_file=True)
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>CertAPI Handbook · Offline v{html.escape(version)}</title>
<meta name="description" content="Search the CertAPI v{html.escape(version)} reference and examples offline.">
<link rel="icon" href="{icon_data_uri}" type="image/svg+xml">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#050507">
<style>{combined_css}</style>
</head>
<body class="rfs-shell" data-single-file="true">
<a class="rfs-skip" href="#wiki-main">Skip to content</a>

<header class="rfs-shell-header wiki-top">
  <div class="wiki-top-inner">
    <button class="wiki-menu-btn" type="button" id="wiki-menu-btn" aria-controls="wiki-sidebar" aria-expanded="false" aria-label="Toggle chapter list">
      <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><path d="M3 5h18M3 12h18M3 19h18"/></svg>
    </button>
    <a class="wiki-brand" href="#index" data-sf-slug="index" aria-label="CertAPI Offline handbook">
      <img class="wiki-brand-tile" src="{icon_data_uri}" alt="" width="34" height="34">
      <span class="wiki-brand-text">CertAPI</span>
      <span class="wiki-brand-sub">Offline</span>
    </a>
    <nav class="wiki-nav" aria-label="Handbook navigation">
      <a href="#index" data-sf-slug="index">Handbook</a>
      <a class="hide-sm" href="#builder" data-sf-slug="builder">Builder</a>
      <a class="hide-sm" href="#triage" data-sf-slug="triage">Triage</a>
    </nav>
    <button class="wiki-search-btn" type="button" id="search-open-btn" aria-label="Search Ctrl+K" aria-keyshortcuts="Control+k /">
      <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/></svg>
      <span class="search-lbl">Search</span>
      <span class="wiki-search-kbd">Ctrl+K</span>
    </button>
    <button class="theme-btn" type="button" id="theme-toggle" data-theme-toggle aria-label="Use light theme">
      <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75">
        <g class="t-dark"><circle cx="12" cy="12" r="4"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M5 5l2 2m10 10 2 2M5 19l2-2M17 7l2-2"/></g>
        <path class="t-light" d="M20 14A9 9 0 0 1 10 3a9 9 0 1 0 10 11Z"/>
      </svg>
    </button>
  </div>
</header>

<div class="rfs-scroll-region wiki-shell-scroll" id="wiki-scroll">
  <div class="wiki-layout is-wide">
    <nav class="wiki-sidebar" id="wiki-sidebar" aria-label="Handbook chapters">
      {sidebar_html}
    </nav>
    <main class="wiki-main" id="wiki-main" tabindex="-1">
      {"".join(panels)}
    </main>
  </div>
</div>

{build_search_dialog_html()}
<script type="application/json" id="wiki-search-data">{search_json}</script>
<script>{wiki_js}</script>
</body>
</html>
"""
    # Verify zero broken internal anchors in the single-file edition
    ids = set(re.findall(r'\bid="([^"]+)"', doc))
    broken_sf = [a for a in re.findall(r'data-sf-anchor="([^"]+)"', doc) if a not in ids]
    broken_hash = [
        h for h in re.findall(r'href="#([^"]+)"', doc)
        if "/" not in h and h not in ("index", "builder", "triage", "wiki-main")
        and not re.match(r"^\d{2}-", h) and h not in ids
    ]
    if broken_sf or broken_hash:
        raise RuntimeError(
            f"Single-file handbook has broken internal anchors: "
            f"data-sf-anchor={broken_sf[:5]}, href={broken_hash[:5]}"
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(doc, encoding="utf-8", newline="\n")


def check_sync(version: str) -> int:
    with tempfile.TemporaryDirectory(prefix="certapi-wiki-check-") as td:
        tmp_docs = Path(td) / "docs"
        tmp_wiki = tmp_docs / "wiki"
        build_site(tmp_wiki, tmp_docs, version)
        build_single_file(Path(td) / "handbook-check.html", version)

        diffs: list[str] = []
        for rel in ("llms.txt", "llms-full.txt"):
            gen = tmp_docs / rel
            cur = DOCS_DIR / rel
            if not cur.exists() or cur.read_bytes().replace(b"\r\n", b"\n") != gen.read_bytes().replace(b"\r\n", b"\n"):
                diffs.append(f"docs/{rel}")

        gen_files = {p.name: p for p in tmp_wiki.iterdir() if p.is_file()}
        cur_files = {p.name: p for p in OUT_WIKI_DIR.iterdir() if p.is_file()} if OUT_WIKI_DIR.exists() else {}
        for name in sorted(set(gen_files) | set(cur_files)):
            if name not in gen_files:
                diffs.append(f"docs/wiki/{name} (stale extra file)")
            elif name not in cur_files:
                diffs.append(f"docs/wiki/{name} (missing)")
            elif cur_files[name].read_bytes().replace(b"\r\n", b"\n") != gen_files[name].read_bytes().replace(b"\r\n", b"\n"):
                diffs.append(f"docs/wiki/{name} (out of sync)")

        if diffs:
            print("[x] Generated wiki handbook / llms files are out of sync with wiki/*.md:", file=sys.stderr)
            for d in diffs:
                print(f"    - {d}", file=sys.stderr)
            print("[i] Run: python tools/build-wiki.py", file=sys.stderr)
            return 1
        print(f"[ok] docs/wiki ({len(gen_files)} files), docs/llms.txt, and docs/llms-full.txt are up to date.")
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile wiki/*.md into the certapi Cyclorama Dawn web handbook.")
    parser.add_argument("--check", action="store_true", help="Verify docs/wiki and docs/llms*.txt are up to date (exit 1 on drift).")
    parser.add_argument("--single-file", type=Path, help="Emit a single-file air-gapped HTML5 handbook to this path.")
    parser.add_argument("--version", type=str, default=None, help="Override product version string.")
    args = parser.parse_args()

    version = args.version or read_version()

    if args.single_file:
        build_single_file(args.single_file, version)
        size_kb = args.single_file.stat().st_size / 1024.0
        print(f"[ok] wrote single-file offline handbook: {args.single_file} ({size_kb:.1f} KiB)")
        return 0

    if args.check:
        return check_sync(version)

    # Clean stale generated files in docs/wiki before writing fresh deterministic output
    if OUT_WIKI_DIR.exists():
        shutil.rmtree(OUT_WIKI_DIR)
    chapters = build_site(OUT_WIKI_DIR, DOCS_DIR, version)
    print(f"[ok] built docs/wiki/ ({len(chapters)} chapters + overview, builder, triage, search) + docs/llms.txt + docs/llms-full.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
