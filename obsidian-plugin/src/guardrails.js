"use strict";

const fs = require("fs");
const path = require("path");

/**
 * Security & vault-sync guardrails:
 * 1. Read-only --safe-mode policy for Markdown blocks (including full-document GraphQL scanner).
 * 2. Strict CLI argument & URL validators preventing global-option injection (--log-file=, --config=).
 * 3. Strict validation for external obsidian://certapi?... URI actions (read-only only).
 * 4. Vault Sync Guard: detects unignored .env.local / private key / combined .pem files.
 */

const READ_ONLY_HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const ALLOWED_URI_ACTIONS = new Set(["doctor", "audit", "inspect", "triage"]);
const SENSITIVE_KEY_EXTENSIONS = new Set([".pfx", ".p12", ".key", ".p8", ".jks", ".kdbx"]);

/**
 * Full-document GraphQL read-only classifier matching ApiTester.Core.GraphQL.ClassifyOperation.
 * Supports explicit `operationName` on multi-operation documents (e.g. `query Read { ... } mutation Drop { ... }`
 * with `operation: Read`), strips # comments, """block strings""", and "strings", and fails closed on
 * duplicate operation names, unknown/missing operationName, mutations/subscriptions, or malformed syntax.
 */
function classifyGraphQlOperation(queryText, operationName) {
  if (!queryText || typeof queryText !== "string" || !queryText.trim()) return "unknown";
  const s = queryText;
  const n = s.length;
  let i = 0;

  const isNameStart = (ch) => (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || ch === "_";
  const isNameChar = (ch) => isNameStart(ch) || (ch >= "0" && ch <= "9");

  function skipIgnored() {
    while (i < n) {
      const ch = s[i];
      if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n" || ch === ",") {
        i++;
        continue;
      }
      if (ch === "#") {
        while (i < n && s[i] !== "\n" && s[i] !== "\r") i++;
        continue;
      }
      break;
    }
  }

  function skipString() {
    if (s.slice(i, i + 3) === '"""') {
      i += 3;
      while (i < n) {
        if (s[i] === "\\" && s.slice(i, i + 4) === '\\"""') {
          i += 4;
          continue;
        }
        if (s.slice(i, i + 3) === '"""') {
          i += 3;
          return true;
        }
        i++;
      }
      return false;
    }
    i++; // opening '"'
    while (i < n) {
      if (s[i] === "\\" && i + 1 < n) {
        i += 2;
        continue;
      }
      if (s[i] === "\n" || s[i] === "\r") return false;
      if (s[i] === '"') {
        i++;
        return true;
      }
      i++;
    }
    return false;
  }

  function readName() {
    const start = i;
    while (i < n && isNameChar(s[i])) i++;
    return s.slice(start, i);
  }

  function skipBalancedSelectionSet() {
    if (i >= n || s[i] !== "{") return false;
    let depth = 0;
    while (i < n) {
      skipIgnored();
      if (i >= n) return false;
      const ch = s[i];
      if (ch === '"') {
        if (!skipString()) return false;
        continue;
      }
      if (ch === "{") {
        depth++;
        i++;
        continue;
      }
      if (ch === "}") {
        depth--;
        i++;
        if (depth === 0) return true;
        if (depth < 0) return false;
        continue;
      }
      i++;
    }
    return false;
  }

  function skipHeaderAndSelectionSet() {
    let parenDepth = 0;
    let bracketDepth = 0;
    while (i < n) {
      skipIgnored();
      if (i >= n) return false;
      const ch = s[i];
      if (ch === '"') {
        if (!skipString()) return false;
        continue;
      }
      if (ch === "(") { parenDepth++; i++; continue; }
      if (ch === ")") { if (--parenDepth < 0) return false; i++; continue; }
      if (ch === "[") { bracketDepth++; i++; continue; }
      if (ch === "]") { if (--bracketDepth < 0) return false; i++; continue; }
      if (ch === "{") {
        if (parenDepth === 0 && bracketDepth === 0) return skipBalancedSelectionSet();
        if (!skipBalancedSelectionSet()) return false;
        continue;
      }
      i++;
    }
    return false;
  }

  const ops = [];
  while (i < n) {
    skipIgnored();
    if (i >= n) break;
    const ch = s[i];
    if (ch === "{") {
      ops.push({ kind: "query", name: null });
      if (!skipBalancedSelectionSet()) return "unknown";
      continue;
    }
    if (isNameStart(ch)) {
      const kw = readName();
      if (kw === "query" || kw === "mutation" || kw === "subscription") {
        skipIgnored();
        const name = i < n && isNameStart(s[i]) ? readName() : null;
        ops.push({ kind: kw, name });
        if (!skipHeaderAndSelectionSet()) return "unknown";
        continue;
      }
      if (kw === "fragment") {
        if (!skipHeaderAndSelectionSet()) return "unknown";
        continue;
      }
      return "unknown";
    }
    return "unknown";
  }

  if (ops.length === 0) return "unknown";

  if (operationName && String(operationName).trim()) {
    const wanted = String(operationName).trim();
    let matchedKind = null;
    for (const op of ops) {
      if (op.name === wanted) {
        if (matchedKind !== null) return "unknown"; // duplicate op names -> fail closed
        matchedKind = op.kind;
      }
    }
    return matchedKind || "unknown";
  }

  if (ops.length === 1) return ops[0].kind;
  if (ops.some((o) => o.kind === "mutation")) return "mutation";
  if (ops.some((o) => o.kind === "subscription")) return "subscription";
  return "query";
}

function isReadOnlyGraphQl(queryText, operationName) {
  if (!queryText || typeof queryText !== "string") return true;
  if (!queryText.trim()) return !operationName;
  return classifyGraphQlOperation(queryText, operationName) === "query";
}

/**
 * Validates that a scalar option value passed to `certapi` cannot inject CLI flags
 * (such as --log-file=, --trace-file=, --config=) or control characters.
 */
function assertSafeOptionValue(label, value) {
  if (value === undefined || value === null || value === "") return "";
  const str = String(value).trim();
  if (/[\r\n\0]/.test(str)) {
    throw new Error(`Invalid ${label}: control characters are not allowed.`);
  }
  if (str.startsWith("-")) {
    throw new Error(`Invalid ${label}: value must not start with '-' (refusing flag-shaped argument).`);
  }
  return str;
}

/**
 * Validates that a target/proxy/origin URL is strictly http:// or https:// with no
 * control chars, leading '-', or '@file' indirection.
 */
function assertHttpUrl(label, value) {
  const str = assertSafeOptionValue(label, value);
  if (!str) throw new Error(`Missing ${label}.`);
  if (str.startsWith("@")) {
    throw new Error(`Invalid ${label}: '@file' references are not allowed from Markdown blocks.`);
  }
  let parsed;
  try {
    parsed = new URL(str);
  } catch {
    throw new Error(`Invalid ${label}: '${str}' is not a valid http(s) URL.`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Invalid ${label}: only http:// and https:// URLs are permitted (got '${parsed.protocol}').`);
  }
  return str;
}

/**
 * Validates GraphQL variables from Markdown blocks: must be an inline JSON object (never @file).
 */
function assertInlineJsonVariables(raw) {
  if (!raw || !String(raw).trim()) return "";
  const str = String(raw).trim();
  if (/[\r\n\0]/.test(str)) {
    // Allow multi-line inline JSON by normalizing whitespace, still disallow NUL
    if (str.includes("\0")) throw new Error("Invalid GraphQL variables: NUL byte not allowed.");
  }
  if (str.startsWith("@") || str.startsWith("-")) {
    throw new Error("Invalid GraphQL variables: '@file' and flag-shaped values are refused; supply inline JSON.");
  }
  let parsed;
  try {
    parsed = JSON.parse(str);
  } catch (err) {
    throw new Error(`Invalid GraphQL variables JSON: ${err.message}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid GraphQL variables: expected a JSON object.");
  }
  return JSON.stringify(parsed);
}

/**
 * Evaluates whether a parsed request block can run immediately, needs a confirmation modal,
 * or is hard-blocked by global --safe-mode / frontmatter certapi_safe_mode.
 */
function evaluateRequestPolicy(block, settings, frontmatterSafeMode) {
  const method = String(block.method || (block.graphql ? "POST" : "GET")).toUpperCase();
  const isGraphQl = Boolean(block.graphql);
  const isMutating = isGraphQl
    ? !isReadOnlyGraphQl(block.body || block.query || "", block.operation)
    : !READ_ONLY_HTTP_METHODS.has(method);

  const safeLocked = frontmatterSafeMode === true || block.safeMode === true;

  if (!isMutating) {
    return {
      allowed: true,
      requiresConfirmation: false,
      isMutating: false,
      enforceCliSafeMode: safeLocked || settings.safeMode !== false,
      reason: "",
    };
  }

  if (safeLocked) {
    return {
      allowed: false,
      requiresConfirmation: false,
      isMutating: true,
      enforceCliSafeMode: true,
      reason: `Blocked by safe mode: ${isGraphQl ? "GraphQL mutation" : method} is read-only locked on this note/block.`,
    };
  }

  const effectiveSafeMode = settings.safeMode !== false && block.allowMutation !== true;
  if (effectiveSafeMode) {
    return {
      allowed: false,
      requiresConfirmation: false,
      isMutating: true,
      enforceCliSafeMode: true,
      reason: `Blocked by default --safe-mode: add 'allow_mutation: true' to this block (or disable global Safe Mode in Settings) to permit ${isGraphQl ? "GraphQL mutation" : method}.`,
    };
  }

  return {
    allowed: true,
    requiresConfirmation: settings.confirmMutations !== false,
    isMutating: true,
    enforceCliSafeMode: false,
    reason: `Mutating request (${isGraphQl ? "GraphQL mutation" : method}) requires confirmation.`,
  };
}

/**
 * Validates incoming obsidian://certapi?... parameters.
 * Strictly permits read-only diagnostic actions and clean http(s) URLs.
 */
function validateProtocolParams(params) {
  const rawAction = String((params && params.action) || "").trim().toLowerCase();
  if (!ALLOWED_URI_ACTIONS.has(rawAction)) {
    return {
      ok: false,
      error: `Unsupported or unsafe URI action '${rawAction}'. Allowed read-only actions: doctor, audit, inspect, triage.`,
    };
  }

  if (rawAction === "inspect") {
    return { ok: true, action: "inspect", url: "" };
  }

  const rawUrl = String((params && params.url) || "").trim();
  if (!rawUrl) {
    return { ok: false, error: `Action '${rawAction}' requires a 'url' query parameter.` };
  }
  if (/[\r\n\0]/.test(rawUrl) || rawUrl.length > 2048) {
    return { ok: false, error: "URL contains control characters or exceeds maximum length." };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, error: `Invalid URL '${rawUrl}'.` };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, error: `Only http:// and https:// URLs are allowed (got '${parsed.protocol}').` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Refusing URI with embedded username/password credentials." };
  }

  return { ok: true, action: rawAction, url: parsed.toString() };
}

function parseIgnoreRules(filePath, baseDir) {
  if (!fs.existsSync(filePath)) return [];
  try {
    return fs
      .readFileSync(filePath, "utf8")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith("#"))
      .map((raw) => {
        const negated = raw.startsWith("!");
        const pattern = negated ? raw.slice(1).trim() : raw;
        return { negated, pattern, baseDir };
      })
      .filter((r) => r.pattern.length > 0);
  } catch {
    return [];
  }
}

function globToRegExp(glob) {
  let re = "^";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*" && glob[i + 1] === "*") {
      const atSegmentStart = i === 0 || glob[i - 1] === "/";
      if (atSegmentStart && glob[i + 2] === "/") {
        // Gitignore leading/slash-delimited `**/` matches zero or more directories
        re += "(?:.*/)?";
        i += 2;
      } else if (atSegmentStart && i + 2 === glob.length) {
        // Standalone `**` or trailing `/**` matches everything inside
        re += ".*";
        i++;
      } else {
        // Per gitignore(5), non-slash-delimited `**` (e.g. `prod**/demo.key`, `ws/**demo.key`)
        // behaves as single-segment wildcard `[^/]*` and never crosses `/`
        while (glob[i + 1] === "*") i++;
        re += "[^/]*";
      }
    } else if (c === "*") {
      re += "[^/]*";
    } else if (c === "?") {
      re += "[^/]";
    } else {
      re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(re + "$", process.platform === "win32" ? "i" : "");
}

function ruleMatchesPath(pattern, relPosix, fileName) {
  const dirOnly = pattern.endsWith("/");
  const anchored = pattern.startsWith("/");
  const clean = pattern.replace(/^\/+/, "").replace(/\/+$/, "");
  if (!clean) return false;

  const cmpRel = process.platform === "win32" ? relPosix.toLowerCase() : relPosix;
  const cmpFile = process.platform === "win32" ? fileName.toLowerCase() : fileName;
  const cmpClean = process.platform === "win32" ? clean.toLowerCase() : clean;

  if (dirOnly) {
    // Directory rule `secrets/` matches `secrets/a.pfx` or `sub/secrets/a.pfx` (unless anchored)
    if (anchored) {
      return cmpRel.startsWith(cmpClean + "/");
    }
    return cmpRel.startsWith(cmpClean + "/") || cmpRel.includes("/" + cmpClean + "/");
  }

  if (clean.includes("/")) {
    const rx = globToRegExp(clean);
    return rx.test(relPosix);
  }

  const rx = globToRegExp(clean);
  if (anchored) return rx.test(relPosix);
  return rx.test(cmpFile) || rx.test(cmpRel);
}

function isFileIgnoredByRules(fullPath, ruleSets) {
  let ignored = false;
  for (const rule of ruleSets) {
    const rel = path.relative(rule.baseDir, fullPath).split(path.sep).join("/");
    if (!rel || rel.startsWith("..")) continue;
    const fileName = path.basename(fullPath);
    if (ruleMatchesPath(rule.pattern, rel, fileName)) {
      ignored = !rule.negated;
    }
  }
  return ignored;
}

/**
 * Scans a bound workspace folder (up to 3 levels deep) for exposed .env.local or private key files
 * (including combined cert+key .pem bundles up to 64 KiB) not covered by .gitignore / .obsidianignore.
 */
function scanWorkspaceSyncSafety(workspaceDir, vaultRootDir) {
  const warnings = [];
  if (!workspaceDir || !fs.existsSync(workspaceDir)) {
    return { ok: true, warnings, checkedFiles: 0 };
  }

  const absWs = path.resolve(workspaceDir);
  const absVault = vaultRootDir ? path.resolve(vaultRootDir) : absWs;

  // Walk the complete ancestor chain from vault root down to workspace dir in outer-to-inner order
  // so intermediate `.gitignore` / `.obsidianignore` overrides (e.g. `team/.gitignore` for `team/ws`) apply like Git
  const rules = [];
  const relFromVault = path.relative(absVault, absWs);
  const ancestorChain = [];
  if (relFromVault && !relFromVault.startsWith("..") && !path.isAbsolute(relFromVault)) {
    ancestorChain.push(absVault);
    let cur = absVault;
    for (const seg of relFromVault.split(path.sep).filter(Boolean)) {
      cur = path.join(cur, seg);
      ancestorChain.push(cur);
    }
  } else {
    if (absVault !== absWs) ancestorChain.push(absVault);
    ancestorChain.push(absWs);
  }
  for (const dir of ancestorChain) {
    rules.push(
      ...parseIgnoreRules(path.join(dir, ".gitignore"), dir),
      ...parseIgnoreRules(path.join(dir, ".obsidianignore"), dir)
    );
  }

  let checkedFiles = 0;

  function walk(dir, depth, inheritedRules) {
    if (depth > 3 || checkedFiles > 500) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    // Inherit outer rules and append this directory's own .gitignore / .obsidianignore (supports nested !negations)
    let dirRules = inheritedRules;
    if (depth > 0) {
      const localGit = parseIgnoreRules(path.join(dir, ".gitignore"), dir);
      const localObs = parseIgnoreRules(path.join(dir, ".obsidianignore"), dir);
      if (localGit.length > 0 || localObs.length > 0) {
        dirRules = inheritedRules.concat(localGit, localObs);
      }
    }

    for (const entry of entries) {
      if (entry.name === ".git" || entry.name === ".obsidian" || entry.name === "node_modules") {
        continue;
      }
      const fullPath = path.join(dir, entry.name);
      const relPosix = path.relative(absWs, fullPath).split(path.sep).join("/");
      if (entry.isDirectory()) {
        walk(fullPath, depth + 1, dirRules);
        continue;
      }
      if (!entry.isFile()) continue;
      checkedFiles++;

      const lower = entry.name.toLowerCase();
      const ext = path.extname(lower);
      if (lower === ".env.local" || lower.endsWith(".env.local")) {
        if (!isFileIgnoredByRules(fullPath, dirRules)) {
          warnings.push({
            severity: "high",
            file: relPosix,
            message: `${relPosix} is not listed in .gitignore / .obsidianignore and may sync secrets out of this vault.`,
          });
        }
      } else if (SENSITIVE_KEY_EXTENSIONS.has(ext)) {
        if (!isFileIgnoredByRules(fullPath, dirRules)) {
          warnings.push({
            severity: "high",
            file: relPosix,
            message: `Certificate/key file ${relPosix} is not ignored; keep private keys in the Windows Certificate Store or add '${ext}' to .gitignore.`,
          });
        }
      } else if (ext === ".pem") {
        try {
          // Read up to 64 KiB so combined cert+key PEM bundles (cert ~2 KB followed by key) are caught
          const fd = fs.openSync(fullPath, "r");
          let head = "";
          try {
            const buf = Buffer.alloc(65536);
            const bytes = fs.readSync(fd, buf, 0, buf.length, 0);
            head = buf.subarray(0, bytes).toString("utf8");
          } finally {
            fs.closeSync(fd);
          }
          if (/BEGIN [A-Z0-9 ]*PRIVATE KEY/i.test(head) && !isFileIgnoredByRules(fullPath, dirRules)) {
            warnings.push({
              severity: "high",
              file: relPosix,
              message: `PEM private key ${relPosix} is inside the vault without an ignore rule.`,
            });
          }
        } catch {
          // ignore unreadable files
        }
      }
    }
  }

  walk(absWs, 0, rules);
  return { ok: warnings.length === 0, warnings, checkedFiles };
}

module.exports = {
  READ_ONLY_HTTP_METHODS,
  ALLOWED_URI_ACTIONS,
  isReadOnlyGraphQl,
  assertSafeOptionValue,
  assertHttpUrl,
  assertInlineJsonVariables,
  evaluateRequestPolicy,
  validateProtocolParams,
  scanWorkspaceSyncSafety,
};
