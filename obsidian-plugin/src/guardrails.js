"use strict";

const fs = require("fs");
const path = require("path");

/**
 * Security & vault-sync guardrails:
 * 1. Read-only --safe-mode policy for Markdown blocks (allows GET/HEAD/OPTIONS and read-only GraphQL queries).
 * 2. Strict validation for external obsidian://certapi?... URI actions (read-only only).
 * 3. Vault Sync Guard: detects unignored .env.local / private key / .pfx files inside a bound workspace.
 */

const READ_ONLY_HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const ALLOWED_URI_ACTIONS = new Set(["doctor", "audit", "inspect", "triage"]);
const SENSITIVE_KEY_EXTENSIONS = new Set([".pfx", ".p12", ".key", ".p8", ".jks", ".kdbx"]);

function isReadOnlyGraphQl(queryText) {
  if (!queryText || typeof queryText !== "string") return true;
  const cleaned = queryText
    .replace(/#[^\n]*/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return true;
  if (/^\s*(mutation|subscription)\b/i.test(cleaned)) return false;
  return true;
}

/**
 * Evaluates whether a parsed request block can run immediately, needs a confirmation modal,
 * or is hard-blocked by global --safe-mode.
 *
 * Returns: { allowed: boolean, requiresConfirmation: boolean, isMutating: boolean, reason: string }
 */
function evaluateRequestPolicy(block, settings, frontmatterSafeMode) {
  const method = String(block.method || (block.graphql ? "POST" : "GET")).toUpperCase();
  const isGraphQl = Boolean(block.graphql);
  const isMutating = isGraphQl
    ? !isReadOnlyGraphQl(block.body || block.query || "")
    : !READ_ONLY_HTTP_METHODS.has(method);

  if (!isMutating) {
    return { allowed: true, requiresConfirmation: false, isMutating: false, reason: "" };
  }

  // Frontmatter safe_mode: true can only tighten; settings.safeMode defaults to true.
  const effectiveSafeMode =
    frontmatterSafeMode === true ||
    block.safeMode === true ||
    (settings.safeMode !== false && block.allowMutation !== true);

  if (frontmatterSafeMode === true || block.safeMode === true) {
    return {
      allowed: false,
      requiresConfirmation: false,
      isMutating: true,
      reason: `Blocked by safe mode: ${isGraphQl ? "GraphQL mutation" : method} is read-only locked on this note/block.`,
    };
  }

  if (effectiveSafeMode) {
    return {
      allowed: false,
      requiresConfirmation: false,
      isMutating: true,
      reason: `Blocked by default --safe-mode: add 'allow_mutation: true' to this block (or disable global Safe Mode in Settings) to permit ${isGraphQl ? "GraphQL mutation" : method}.`,
    };
  }

  return {
    allowed: true,
    requiresConfirmation: settings.confirmMutations !== false,
    isMutating: true,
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

function parseIgnoreRules(filePath) {
  if (!fs.existsSync(filePath)) return [];
  try {
    return fs
      .readFileSync(filePath, "utf8")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith("#"));
  } catch {
    return [];
  }
}

function ruleMatchesFile(rule, relPosix, fileName) {
  const cleanRule = rule.replace(/^\/+/, "").replace(/\/+$/, "");
  if (!cleanRule) return false;
  if (cleanRule === fileName || cleanRule === relPosix) return true;
  if (cleanRule.startsWith("*.")) {
    return fileName.toLowerCase().endsWith(cleanRule.slice(1).toLowerCase());
  }
  if (cleanRule.endsWith("/*")) {
    const dir = cleanRule.slice(0, -2);
    return relPosix === dir || relPosix.startsWith(dir + "/");
  }
  return relPosix.endsWith("/" + cleanRule);
}

/**
 * Scans a bound workspace folder (up to 3 levels deep) for exposed .env.local or private key files
 * that are not covered by .gitignore or .obsidianignore.
 */
function scanWorkspaceSyncSafety(workspaceDir, vaultRootDir) {
  const warnings = [];
  if (!workspaceDir || !fs.existsSync(workspaceDir)) {
    return { ok: true, warnings, checkedFiles: 0 };
  }

  const ignoreRules = [
    ...parseIgnoreRules(path.join(workspaceDir, ".gitignore")),
    ...parseIgnoreRules(path.join(workspaceDir, ".obsidianignore")),
  ];
  if (vaultRootDir && path.resolve(vaultRootDir) !== path.resolve(workspaceDir)) {
    ignoreRules.push(
      ...parseIgnoreRules(path.join(vaultRootDir, ".gitignore")),
      ...parseIgnoreRules(path.join(vaultRootDir, ".obsidianignore"))
    );
  }

  const isIgnored = (relPosix, fileName) =>
    ignoreRules.some((rule) => ruleMatchesFile(rule, relPosix, fileName));

  let checkedFiles = 0;

  function walk(dir, depth) {
    if (depth > 3 || checkedFiles > 500) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.name === ".git" || entry.name === ".obsidian" || entry.name === "node_modules") {
        continue;
      }
      const fullPath = path.join(dir, entry.name);
      const relPosix = path.relative(workspaceDir, fullPath).split(path.sep).join("/");
      if (entry.isDirectory()) {
        walk(fullPath, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      checkedFiles++;

      const lower = entry.name.toLowerCase();
      const ext = path.extname(lower);
      if (lower === ".env.local" || lower.endsWith(".env.local")) {
        if (!isIgnored(relPosix, entry.name)) {
          warnings.push({
            severity: "high",
            file: relPosix,
            message: `${relPosix} is not listed in .gitignore / .obsidianignore and may sync secrets out of this vault.`,
          });
        }
      } else if (SENSITIVE_KEY_EXTENSIONS.has(ext)) {
        if (!isIgnored(relPosix, entry.name)) {
          warnings.push({
            severity: "high",
            file: relPosix,
            message: `Certificate/key file ${relPosix} is not ignored; keep private keys in the Windows Certificate Store or add '${ext}' to .gitignore.`,
          });
        }
      } else if (ext === ".pem") {
        try {
          const head = fs.readFileSync(fullPath, "utf8").slice(0, 512);
          if (/BEGIN [A-Z0-9 ]*PRIVATE KEY/i.test(head) && !isIgnored(relPosix, entry.name)) {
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

  walk(workspaceDir, 0);
  return { ok: warnings.length === 0, warnings, checkedFiles };
}

module.exports = {
  READ_ONLY_HTTP_METHODS,
  ALLOWED_URI_ACTIONS,
  isReadOnlyGraphQl,
  evaluateRequestPolicy,
  validateProtocolParams,
  scanWorkspaceSyncSafety,
};
