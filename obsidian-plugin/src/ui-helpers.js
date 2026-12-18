"use strict";

const fs = require("fs");
const path = require("path");
const { Notice } = require("obsidian");
const { parseEnvFile, extractFrontmatterContext } = require("./parser");
const { isSecretHeaderName, redactUrl, redactText } = require("./redact");

/**
 * Shared Cyclorama Dawn DOM helpers (strictly DOM-constructed, zero innerHTML)
 * and vault path / writeback helpers.
 */

function isLightTheme(el) {
  const doc = el && el.ownerDocument ? el.ownerDocument : typeof document !== "undefined" ? document : null;
  if (!doc || !doc.body) return false;
  return doc.body.classList.contains("theme-light");
}

function createToken(parent, prefix, label, extraCls) {
  const cls = ["certapi-token", extraCls || ""].filter(Boolean).join(" ");
  const span = parent.createEl("span", { cls });
  if (prefix) {
    span.createEl("span", { cls: "k", text: prefix });
  }
  if (label !== undefined && label !== null && label !== "") {
    span.createEl("span", { text: String(label) });
  }
  return span;
}

function renderSyntaxJson(preEl, text) {
  let formatted = text;
  let isJson = false;
  try {
    formatted = JSON.stringify(JSON.parse(text), null, 2);
    isJson = true;
  } catch {
    formatted = String(text || "");
  }

  if (!isJson || formatted.length > 120000) {
    preEl.setText(formatted);
    return;
  }

  const tokenRe =
    /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  let lastIdx = 0;
  let m;
  while ((m = tokenRe.exec(formatted)) !== null) {
    if (m.index > lastIdx) {
      preEl.appendText(formatted.slice(lastIdx, m.index));
    }
    const tok = m[0];
    let cls = "certapi-tok-num";
    if (tok.startsWith('"')) {
      cls = tok.endsWith(":") ? "certapi-tok-key" : "certapi-tok-str";
    } else if (tok === "true" || tok === "false") {
      cls = "certapi-tok-bool";
    } else if (tok === "null") {
      cls = "certapi-tok-null";
    }
    preEl.createEl("span", { cls, text: tok });
    lastIdx = tokenRe.lastIndex;
  }
  if (lastIdx < formatted.length) {
    preEl.appendText(formatted.slice(lastIdx));
  }
}

function createCodeCard(parent, language, text, options) {
  const opts = options || {};
  const card = parent.createDiv({ cls: "certapi-code-card" });
  const head = card.createDiv({ cls: "certapi-code-card-head" });
  head.createEl("span", { text: language || "text" });

  const actions = head.createDiv({ cls: "certapi-actions" });
  if (opts.copyable !== false) {
    const copyBtn = actions.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Copy",
      attr: { type: "button" },
    });
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(String(text || ""));
        new Notice("[ok] Copied to clipboard");
      } catch {
        new Notice("[!] Clipboard write unavailable");
      }
    });
  }

  const pre = card.createEl("pre", { cls: "certapi-code-pre" });
  if (language === "json") {
    renderSyntaxJson(pre, text);
  } else {
    pre.setText(String(text || ""));
  }
  return card;
}

function createBanner(parent, tone, text) {
  return parent.createDiv({ cls: `certapi-banner ${tone || ""}`.trim(), text });
}

function getVaultBasePath(app) {
  if (app && app.vault && app.vault.adapter && typeof app.vault.adapter.getBasePath === "function") {
    return app.vault.adapter.getBasePath();
  }
  return "";
}

function resolveInsideVault(app, vaultRelativePath) {
  const base = getVaultBasePath(app);
  if (!base) return null;
  const cleaned = String(vaultRelativePath || "")
    .trim()
    .replace(/^\[\[/, "")
    .replace(/\]\]$/, "")
    .split("|")[0]
    .trim();
  if (!cleaned) return null;

  const fullBase = path.resolve(base);
  const fullTarget = path.resolve(fullBase, cleaned);
  const prefix = fullBase.endsWith(path.sep) ? fullBase : fullBase + path.sep;
  if (fullTarget !== fullBase && !fullTarget.startsWith(prefix)) {
    throw new Error(`Refusing path outside vault root: '${cleaned}'`);
  }
  return { fullPath: fullTarget, vaultPath: path.relative(fullBase, fullTarget).split(path.sep).join("/") };
}

function getFrontmatterForContext(app, sourcePath) {
  if (!app || !app.metadataCache || !sourcePath) return {};
  const cache = app.metadataCache.getCache(sourcePath);
  return (cache && cache.frontmatter) || {};
}

function loadWorkspaceEnvVars(plugin, frontmatter) {
  const vars = Object.create(null);
  const base = getVaultBasePath(plugin.app);
  if (!base) return vars;
  const fm = extractFrontmatterContext(frontmatter);
  const relWs = fm.workspace || plugin.settings.workspaceFolder || "";
  if (!relWs) return vars;
  let wsDir;
  try {
    const resolved = resolveInsideVault(plugin.app, relWs);
    wsDir = resolved ? resolved.fullPath : "";
  } catch {
    return vars;
  }
  if (!wsDir || !fs.existsSync(wsDir)) return vars;

  for (const fname of [".env", ".env.local"]) {
    const fpath = path.join(wsDir, fname);
    if (fs.existsSync(fpath)) {
      try {
        Object.assign(vars, parseEnvFile(fs.readFileSync(fpath, "utf8")));
      } catch {
        // ignore unreadable env files
      }
    }
  }
  return vars;
}

function sanitizeFileSegment(raw) {
  return String(raw || "report")
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64) || "report";
}

function makeTimestampSlug() {
  return new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
}

function allocateVaultReportPath(plugin, prefix, hostOrName, ext) {
  const folder = plugin.settings.attachmentsFolder || "certapi-reports";
  const safeName = `${prefix}-${sanitizeFileSegment(hostOrName)}-${makeTimestampSlug()}.${ext}`;
  const resolved = resolveInsideVault(plugin.app, path.join(folder, safeName));
  if (!resolved) throw new Error("Unable to resolve vault filesystem path.");
  fs.mkdirSync(path.dirname(resolved.fullPath), { recursive: true });
  return resolved;
}

async function insertTextAfterBlock(plugin, ctx, el, markdownToInsert) {
  const sourcePath = ctx && ctx.sourcePath;
  if (!sourcePath || !plugin.app || !plugin.app.vault) {
    new Notice("[!] Unable to locate active note file for writeback");
    return false;
  }
  const file = plugin.app.vault.getAbstractFileByPath(sourcePath);
  if (!file) {
    new Notice(`[x] Could not find note '${sourcePath}'`);
    return false;
  }
  const section = ctx && typeof ctx.getSectionInfo === "function" ? ctx.getSectionInfo(el) : null;
  const content = await plugin.app.vault.read(file);
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  const redacted = redactText(markdownToInsert, { redactPii: plugin.settings.redactPii === true });

  if (section && typeof section.lineEnd === "number" && section.lineEnd < lines.length) {
    lines.splice(section.lineEnd + 1, 0, "", redacted);
  } else {
    lines.push("", redacted);
  }
  await plugin.app.vault.modify(file, lines.join("\n"));
  new Notice("[ok] Inserted redacted snapshot into note");
  return true;
}

function formatRedactedCurl(spec) {
  const parts = ["curl", "-X", spec.method || "GET", JSON.stringify(redactUrl(spec.url || ""))];
  if (spec.http === "2") parts.push("--http2");
  else if (spec.http === "3") parts.push("--http3");
  if (spec.cert) parts.push("--cert", JSON.stringify(spec.cert));
  if (spec.proxy) parts.push("-x", JSON.stringify(spec.proxy));
  for (const h of spec.headers || []) {
    const val = isSecretHeaderName(h.name) ? "[REDACTED]" : h.value;
    parts.push("-H", JSON.stringify(`${h.name}: ${val}`));
  }
  if (spec.body) {
    parts.push("--data-raw", JSON.stringify(redactText(spec.body, { redactPii: false })));
  }
  return parts.join(" ");
}

function formatBytes(n) {
  const v = Number(n || 0);
  if (!Number.isFinite(v) || v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / (1024 * 1024)).toFixed(2)} MB`;
}

module.exports = {
  isLightTheme,
  createToken,
  renderSyntaxJson,
  createCodeCard,
  createBanner,
  getVaultBasePath,
  resolveInsideVault,
  getFrontmatterForContext,
  loadWorkspaceEnvVars,
  allocateVaultReportPath,
  insertTextAfterBlock,
  formatRedactedCurl,
  formatBytes,
};
