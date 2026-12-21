"use strict";

const fs = require("fs");
const path = require("path");
const { Notice } = require("obsidian");
const { parseEnvFile, extractFrontmatterContext } = require("./parser");
const { assertSafeOptionValue } = require("./guardrails");
const { isSecretHeaderName, redactUrl, redactText } = require("./redact");

/**
 * Shared Cyclorama Dawn DOM helpers (strictly DOM-constructed, zero innerHTML)
 * and vault path / writeback helpers with realpath symlink/junction containment.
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

function normPathForCompare(p) {
  return process.platform === "win32" ? p.toLowerCase() : p;
}

function isContainedIn(targetPath, basePath) {
  const cmpBase = normPathForCompare(basePath);
  const cmpTarget = normPathForCompare(targetPath);
  const prefix = cmpBase.endsWith(path.sep) ? cmpBase : cmpBase + path.sep;
  return cmpTarget === cmpBase || cmpTarget.startsWith(prefix);
}

/**
 * Resolves a path strictly inside the Obsidian vault root:
 * - Refuses UNC paths, control chars, lexical `..` escapes, and symlinks/NTFS junctions
 *   pointing outside the vault root.
 * - Handles Windows drive-letter / folder case differences cleanly.
 */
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
  if (/[\r\n\0]/.test(cleaned)) {
    throw new Error("Refusing path containing control characters.");
  }
  if (/^\\\\|^\/\//.test(cleaned)) {
    throw new Error(`Refusing UNC/network path outside vault: '${cleaned}'`);
  }

  const fullBase = path.resolve(base);
  let realBase;
  try {
    realBase = fs.realpathSync(fullBase);
  } catch (err) {
    throw new Error(`Unable to resolve vault root: ${err.message}`);
  }

  const fullTarget = path.resolve(fullBase, cleaned);
  let relFromBase;
  if (isContainedIn(fullTarget, realBase)) {
    relFromBase = path.relative(realBase, fullTarget);
  } else if (isContainedIn(fullTarget, fullBase)) {
    relFromBase = path.relative(fullBase, fullTarget);
  } else {
    throw new Error(`Refusing path outside vault root: '${cleaned}'`);
  }

  // Forward lstat walk from realBase: catches BOTH live and dangling symlinks/NTFS junctions
  // at any ancestor or leaf component, failing closed on any broken/unresolvable link.
  const segments = relFromBase ? relFromBase.split(path.sep).filter(Boolean) : [];
  let cur = realBase;
  for (let i = 0; i < segments.length; i++) {
    const next = path.join(cur, segments[i]);
    let stat;
    try {
      stat = fs.lstatSync(next);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        cur = path.join(next, ...segments.slice(i + 1));
        break;
      }
      throw new Error(`Refusing unreadable vault path '${cleaned}': ${err.message}`);
    }
    if (stat.isSymbolicLink()) {
      let resolvedLink;
      try {
        resolvedLink = fs.realpathSync(next);
      } catch {
        throw new Error(`Refusing dangling symlink/junction inside vault: '${cleaned}'`);
      }
      if (!isContainedIn(resolvedLink, realBase)) {
        throw new Error(`Refusing symlink/junction path escaping vault root: '${cleaned}'`);
      }
      cur = resolvedLink;
    } else {
      cur = next;
    }
  }

  if (!isContainedIn(cur, realBase)) {
    throw new Error(`Refusing symlink/junction path escaping vault root: '${cleaned}'`);
  }

  return {
    fullPath: cur,
    vaultPath: path.relative(realBase, cur).split(path.sep).join("/"),
  };
}

function getFrontmatterForContext(app, sourcePath) {
  if (!app || !app.metadataCache || !sourcePath) return {};
  const cache = app.metadataCache.getCache(sourcePath);
  return (cache && cache.frontmatter) || {};
}

function readSimpleEnvFileInto(fpath, targetVars) {
  if (!fs.existsSync(fpath)) return;
  try {
    const raw = fs.readFileSync(fpath, "utf8");
    // Skip certapi FolderWorkspace DPAPI JSON `.env.local` files cleanly (not KEY=VALUE)
    if (raw.trimStart().startsWith("{")) return;
    Object.assign(targetVars, parseEnvFile(raw));
  } catch {
    // ignore unreadable env files
  }
}

function loadWorkspaceEnvVars(plugin, frontmatter) {
  const vars = Object.create(null);
  const base = getVaultBasePath(plugin.app);
  if (!base) return vars;
  const fm = extractFrontmatterContext(frontmatter);
  const relWs = fm.workspace || plugin.settings.workspaceFolder || "";
  if (!relWs) return vars;
  let wsDir;
  let wsVaultPath = "";
  try {
    const resolved = resolveInsideVault(plugin.app, relWs);
    wsDir = resolved ? resolved.fullPath : "";
    wsVaultPath = resolved ? resolved.vaultPath : "";
  } catch {
    return vars;
  }
  if (!wsDir || !fs.existsSync(wsDir)) return vars;

  const tryLoadVaultEnv = (relPath) => {
    try {
      const target = resolveInsideVault(plugin.app, relPath);
      if (target) readSimpleEnvFileInto(target.fullPath, vars);
    } catch {
      // ignore invalid or escaping env file symlink/junction
    }
  };

  tryLoadVaultEnv(wsVaultPath ? path.join(wsVaultPath, ".env") : ".env");

  // Load Git folder workspace environment file (`environments/<certapi_env>.env`) when selected
  if (fm.env) {
    try {
      const safeEnv = assertSafeOptionValue("certapi_env", fm.env).replace(/[\\/]/g, "");
      if (safeEnv) {
        const envRel = wsVaultPath ? path.join(wsVaultPath, "environments", `${safeEnv}.env`) : path.join("environments", `${safeEnv}.env`);
        tryLoadVaultEnv(envRel);
      }
    } catch {
      // ignore invalid env name
    }
  }

  tryLoadVaultEnv(wsVaultPath ? path.join(wsVaultPath, ".env.local") : ".env.local");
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
  if (spec.certFile) parts.push("--cert-file", JSON.stringify(spec.certFile));
  else if (spec.cert) parts.push("--cert", JSON.stringify(spec.cert));
  if (spec.proxy) parts.push("-x", JSON.stringify(redactUrl(spec.proxy)));
  for (const h of spec.headers || []) {
    const val = isSecretHeaderName(h.name) ? "[REDACTED]" : redactText(h.value, { redactPii: false });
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

// Keep one Tab stop per group, including when a sidebar redraw replaces its buttons.
function connectTabs(list, name) {
  list.setAttribute("aria-label", name);
  list.addEventListener("keydown", (event) => {
    if (event.ctrlKey || event.altKey || event.metaKey) return;
    const tabs = Array.from(list.querySelectorAll('[role="tab"]'));
    const index = tabs.indexOf(event.target);
    if (index < 0) return;
    const last = tabs.length - 1;
    let next;
    switch (event.key) {
      case "ArrowLeft": next = index ? index - 1 : last; break;
      case "ArrowRight": next = index === last ? 0 : index + 1; break;
      case "Home": next = 0; break;
      case "End": next = last; break;
      default: return;
    }
    event.preventDefault();
    tabs[next].focus();
    tabs[next].click();
  });
}

module.exports = {
  connectTabs,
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
