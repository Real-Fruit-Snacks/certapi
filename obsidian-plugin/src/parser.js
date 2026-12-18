"use strict";

/**
 * Dual-syntax block parser, frontmatter/variable resolver, JSONPath extractor,
 * assertion evaluator, cURL-to-certapi converter, and whole-note block scanner.
 */

const {
  isSecretKeyName,
  isSecretHeaderName,
  redactUrl,
  redactJsonText,
  redactText,
  formatSafeCodeFence,
} = require("./redact");

const RAW_HTTP_LINE_RE =
  /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)(?:\s+HTTP\/(\d(?:\.\d)?))?\s*$/i;

const KNOWN_BLOCK_LANGS = new Set([
  "certapi",
  "certapi-doctor",
  "certapi-health",
  "certapi-audit",
  "certapi-diff",
  "certapi-inspect",
  "certapi-cassette",
]);

function parseBool(val, fallback) {
  if (typeof val === "boolean") return val;
  if (val === undefined || val === null || val === "") return fallback;
  const s = String(val).trim().toLowerCase();
  if (s === "true" || s === "yes" || s === "1" || s === "on") return true;
  if (s === "false" || s === "no" || s === "0" || s === "off") return false;
  return fallback;
}

function parseIntOrNull(val) {
  if (val === undefined || val === null || val === "") return null;
  const n = Number.parseInt(String(val).trim(), 10);
  return Number.isFinite(n) ? n : null;
}

function unquoteScalar(val) {
  const s = String(val || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function parseEnvFile(text) {
  const vars = Object.create(null);
  if (!text) return vars;
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const stripped = line.startsWith("export ") ? line.slice(7).trim() : line;
    const eq = stripped.indexOf("=");
    if (eq <= 0) continue;
    const key = stripped.slice(0, eq).trim();
    const val = unquoteScalar(stripped.slice(eq + 1));
    if (key) vars[key] = val;
  }
  return vars;
}

function extractFrontmatterContext(frontmatter) {
  const fm = frontmatter && typeof frontmatter === "object" ? frontmatter : {};
  const vars = Object.create(null);
  if (fm.certapi_vars && typeof fm.certapi_vars === "object" && !Array.isArray(fm.certapi_vars)) {
    for (const [k, v] of Object.entries(fm.certapi_vars)) {
      if (v !== undefined && v !== null) vars[k] = String(v);
    }
  }
  return {
    cert: fm.certapi_cert ? String(fm.certapi_cert).trim() : "",
    store: fm.certapi_store ? String(fm.certapi_store).trim() : "",
    baseUrl: fm.certapi_base_url ? String(fm.certapi_base_url).trim() : "",
    env: fm.certapi_env ? String(fm.certapi_env).trim() : "",
    workspace: fm.certapi_workspace ? String(fm.certapi_workspace).trim() : "",
    proxy: fm.certapi_proxy ? String(fm.certapi_proxy).trim() : "",
    http: fm.certapi_http ? String(fm.certapi_http).trim() : "",
    safeMode:
      fm.certapi_safe_mode !== undefined ? parseBool(fm.certapi_safe_mode, undefined) : undefined,
    vars,
  };
}

function interpolateString(text, varMap, unresolvedOut) {
  if (text === null || text === undefined) return "";
  const str = String(text);
  if (!str.includes("{{")) return str;
  return str.replace(/\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}/g, (full, name) => {
    if (varMap && Object.prototype.hasOwnProperty.call(varMap, name) && varMap[name] !== undefined) {
      return String(varMap[name]);
    }
    if (unresolvedOut) unresolvedOut.add(name);
    return full;
  });
}

function joinBaseUrl(baseUrl, url) {
  if (!url) return "";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url)) return url;
  if (!baseUrl) return url;
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const cleanPath = url.startsWith("/") ? url : "/" + url;
  return cleanBase + cleanPath;
}

function parseHeaderLine(raw) {
  const idx = raw.indexOf(":");
  if (idx <= 0) return null;
  const name = raw.slice(0, idx).trim();
  const value = raw.slice(idx + 1).trim();
  if (!name) return null;
  return { name, value };
}

function parseCaptureSpec(raw) {
  const idx = raw.indexOf("=");
  if (idx <= 0) return null;
  const name = raw.slice(0, idx).trim();
  const path = raw.slice(idx + 1).trim();
  if (!name || !path) return null;
  return { name, path };
}

function parseDirective(spec, key, rawVal) {
  const k = key.toLowerCase().replace(/-/g, "_");
  const val = unquoteScalar(rawVal);
  switch (k) {
    case "name":
    case "title":
      spec.name = val;
      break;
    case "method":
      spec.method = val.toUpperCase();
      break;
    case "url":
    case "endpoint":
      spec.url = val;
      break;
    case "base_url":
      spec.baseUrl = val;
      break;
    case "cert":
    case "certificate":
      spec.cert = val;
      break;
    case "store":
      spec.store = val;
      break;
    case "cert_file":
      spec.certFile = val;
      break;
    case "http":
    case "http_version":
      spec.http = val;
      break;
    case "proxy":
      spec.proxy = val;
      break;
    case "sni":
      spec.sni = val;
      break;
    case "ca_file":
    case "cacert":
      spec.caFile = val;
      break;
    case "insecure":
      spec.insecure = parseBool(val, false);
      break;
    case "timeout":
      spec.timeout = parseIntOrNull(val);
      break;
    case "graphql":
      spec.graphql = parseBool(val, true);
      break;
    case "operation":
      spec.operation = val;
      break;
    case "variables":
      spec.variables = rawVal.trim();
      break;
    case "allow_mutation":
      spec.allowMutation = parseBool(val, false);
      break;
    case "safe_mode":
      spec.safeMode = parseBool(val, true);
      break;
    case "expect_status":
      spec.expectStatus = parseIntOrNull(val);
      break;
    case "expect_max_ms":
      spec.expectMaxMs = parseIntOrNull(val);
      break;
    case "expect_json":
      if (val) spec.expectJson.push(val);
      break;
    case "capture": {
      const cap = parseCaptureSpec(val);
      if (cap) spec.captures.push(cap);
      break;
    }
    case "header": {
      const hdr = parseHeaderLine(val);
      if (hdr) spec.headers.push(hdr);
      break;
    }
    case "var": {
      const eq = val.indexOf("=");
      if (eq > 0) {
        spec.blockVars[val.slice(0, eq).trim()] = unquoteScalar(val.slice(eq + 1));
      }
      break;
    }
    default:
      spec.extra[k] = val;
      break;
  }
}

/**
 * Dual-syntax parser for ```certapi``` blocks:
 * Automatically detects raw `.http` syntax (e.g. `GET https://...`) OR YAML-style `key: value` headers + body.
 */
function parseRequestBlock(source, context) {
  const ctx = context || {};
  const fm = extractFrontmatterContext(ctx.frontmatter);
  const spec = {
    syntax: "yaml",
    name: "",
    method: "",
    url: "",
    baseUrl: fm.baseUrl || "",
    cert: fm.cert || "",
    store: fm.store || "",
    certFile: "",
    http: fm.http || "",
    proxy: fm.proxy || "",
    sni: "",
    caFile: "",
    insecure: false,
    timeout: null,
    graphql: false,
    operation: "",
    variables: "",
    allowMutation: false,
    safeMode: undefined,
    expectStatus: null,
    expectMaxMs: null,
    expectJson: [],
    captures: [],
    headers: [],
    body: "",
    blockVars: Object.create(null),
    extra: Object.create(null),
    unresolvedVars: [],
    frontmatterSafeMode: fm.safeMode,
  };

  const lines = String(source || "").replace(/\r\n/g, "\n").split("\n");
  let firstContentIdx = -1;
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t || t.startsWith("#") || t.startsWith("//")) continue;
    firstContentIdx = i;
    break;
  }

  if (firstContentIdx === -1) {
    return spec;
  }

  const isRawHttp = RAW_HTTP_LINE_RE.test(lines[firstContentIdx].trim());
  if (isRawHttp) {
    spec.syntax = "http";
    // Parse comment directives above the request line (# @cert ..., # @name ..., # @allow_mutation true)
    for (let i = 0; i < firstContentIdx; i++) {
      const t = lines[i].trim();
      const dm = t.match(/^(?:#|\/\/)\s*@([A-Za-z0-9_-]+)(?:\s*[:=]\s*|\s+)(.+)$/);
      if (dm) {
        parseDirective(spec, dm[1], dm[2]);
      } else {
        const vm = t.match(/^@([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
        if (vm) spec.blockVars[vm[1]] = unquoteScalar(vm[2]);
      }
    }

    const reqMatch = lines[firstContentIdx].trim().match(RAW_HTTP_LINE_RE);
    spec.method = reqMatch[1].toUpperCase();
    spec.url = reqMatch[2].trim();
    if (reqMatch[3]) spec.http = reqMatch[3];

    let bodyStart = -1;
    for (let i = firstContentIdx + 1; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.trim();
      if (trimmed === "") {
        bodyStart = i + 1;
        break;
      }
      if (trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
      const hdr = parseHeaderLine(raw);
      if (hdr) spec.headers.push(hdr);
    }
    if (bodyStart >= 0 && bodyStart < lines.length) {
      spec.body = lines.slice(bodyStart).join("\n").trim();
    }
  } else {
    spec.syntax = "yaml";
    let bodyStart = -1;
    let inHeadersList = false;
    let inBodyLiteral = false;
    const bodyLines = [];

    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.trim();

      if (inBodyLiteral) {
        bodyLines.push(raw.replace(/^ {2}/, ""));
        continue;
      }

      if (trimmed === "") {
        bodyStart = i + 1;
        break;
      }
      if (trimmed.startsWith("#")) continue;

      if (inHeadersList && /^\s+-\s+/.test(raw)) {
        const hdr = parseHeaderLine(trimmed.replace(/^-\s+/, ""));
        if (hdr) spec.headers.push(hdr);
        continue;
      }
      if (inHeadersList && /^\s+[A-Za-z0-9_-]+\s*:/.test(raw)) {
        const hdr = parseHeaderLine(trimmed);
        if (hdr) spec.headers.push(hdr);
        continue;
      }
      inHeadersList = false;

      const kv = raw.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (!kv) {
        bodyStart = i;
        break;
      }
      const key = kv[1].toLowerCase().replace(/-/g, "_");
      const val = kv[2];

      if (key === "headers" && val.trim() === "") {
        inHeadersList = true;
        continue;
      }
      if ((key === "body" || key === "query") && (val.trim() === "|" || val.trim() === "|-")) {
        inBodyLiteral = true;
        continue;
      }
      if (key === "body" || key === "query") {
        spec.body = val.trim();
        continue;
      }
      parseDirective(spec, key, val);
    }

    if (inBodyLiteral) {
      spec.body = bodyLines.join("\n").trimEnd();
    } else if (bodyStart >= 0 && bodyStart < lines.length && !spec.body) {
      spec.body = lines.slice(bodyStart).join("\n").trim();
    }
  }

  if (!spec.method) {
    spec.method = spec.graphql ? "POST" : "GET";
  }

  // Precedence: frontmatter < note captures < workspace .env < block-local vars
  // Workspace .env wins over response captures so untrusted responses cannot hijack BASE_URL/env endpoints.
  const mergedVars = Object.assign(
    Object.create(null),
    fm.vars || {},
    ctx.sessionCaptures || {},
    ctx.envVars || {},
    spec.blockVars || {}
  );

  const unresolved = new Set();
  spec.baseUrl = interpolateString(spec.baseUrl, mergedVars, unresolved);
  spec.url = joinBaseUrl(spec.baseUrl, interpolateString(spec.url, mergedVars, unresolved));
  spec.cert = interpolateString(spec.cert, mergedVars, unresolved);
  spec.proxy = interpolateString(spec.proxy, mergedVars, unresolved);
  spec.sni = interpolateString(spec.sni, mergedVars, unresolved);
  spec.operation = interpolateString(spec.operation, mergedVars, unresolved);
  spec.variables = interpolateString(spec.variables, mergedVars, unresolved);
  spec.body = interpolateString(spec.body, mergedVars, unresolved);
  spec.headers = spec.headers.map((h) => ({
    name: interpolateString(h.name, mergedVars, unresolved),
    value: interpolateString(h.value, mergedVars, unresolved),
  }));
  spec.unresolvedVars = Array.from(unresolved);

  return spec;
}

/**
 * Parses YAML-like key: value + optional bullet list blocks for doctor/health/audit/diff/cassette.
 */
function parseKeyValueBlock(source, context) {
  const ctx = context || {};
  const fm = extractFrontmatterContext(ctx.frontmatter);
  const mergedVars = Object.assign(
    Object.create(null),
    fm.vars || {},
    ctx.sessionCaptures || {},
    ctx.envVars || {}
  );

  const result = {
    values: Object.create(null),
    lists: Object.create(null),
    unresolvedVars: [],
    frontmatter: fm,
  };
  const unresolved = new Set();
  const lines = String(source || "").replace(/\r\n/g, "\n").split("\n");
  let activeListKey = null;

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (activeListKey && /^-\s+/.test(trimmed)) {
      const item = interpolateString(unquoteScalar(trimmed.replace(/^-\s+/, "")), mergedVars, unresolved);
      if (item) result.lists[activeListKey].push(item);
      continue;
    }

    const kv = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (!kv) {
      // Bare URL line convenience (e.g. ```certapi-doctor\nhttps://api.example.com\n```)
      if (!result.values.url && /^https?:\/\//i.test(trimmed)) {
        result.values.url = interpolateString(trimmed, mergedVars, unresolved);
      }
      activeListKey = null;
      continue;
    }

    const key = kv[1].toLowerCase().replace(/-/g, "_");
    const valRaw = kv[2].trim();
    if (valRaw === "") {
      activeListKey = key;
      if (!result.lists[key]) result.lists[key] = [];
      continue;
    }

    activeListKey = null;
    // Preserve Obsidian wikilinks like `file: [[demo.certsnap]]` as scalars, not inline YAML arrays
    if (valRaw.startsWith("[") && valRaw.endsWith("]") && !(valRaw.startsWith("[[") && valRaw.endsWith("]]"))) {
      const items = valRaw
        .slice(1, -1)
        .split(",")
        .map((x) => interpolateString(unquoteScalar(x), mergedVars, unresolved))
        .filter(Boolean);
      result.lists[key] = items;
      result.values[key] = items.join(",");
    } else {
      const val = interpolateString(unquoteScalar(valRaw), mergedVars, unresolved);
      if (result.values[key] !== undefined) {
        if (!result.lists[key]) result.lists[key] = [result.values[key]];
        result.lists[key].push(val);
      } else {
        result.values[key] = val;
      }
    }
  }

  // Apply frontmatter fallbacks for common fields
  if (!result.values.cert && fm.cert) result.values.cert = fm.cert;
  if (!result.values.store && fm.store) result.values.store = fm.store;
  if (!result.values.proxy && fm.proxy) result.values.proxy = fm.proxy;
  if (result.values.url) {
    result.values.url = joinBaseUrl(fm.baseUrl, result.values.url);
  }

  result.unresolvedVars = Array.from(unresolved);
  return result;
}

/**
 * Evaluates a dot/bracket JSON path like `$.data.items[0].id` or `access_token`.
 */
function extractJsonPath(data, expr) {
  if (data === null || data === undefined || !expr) return undefined;
  let path = String(expr).trim();
  if (path === "$") return data;
  if (path.startsWith("$.")) path = path.slice(2);
  else if (path.startsWith("$")) path = path.slice(1);

  const tokens = [];
  const re = /([A-Za-z0-9_$-]+)|\[(\d+|"[^"]+"|'[^']+')\]/g;
  let m;
  while ((m = re.exec(path)) !== null) {
    if (m[1] !== undefined) tokens.push(m[1]);
    else if (m[2] !== undefined) {
      const raw = m[2];
      if (/^\d+$/.test(raw)) tokens.push(Number.parseInt(raw, 10));
      else tokens.push(raw.slice(1, -1));
    }
  }

  let cur = data;
  for (const tok of tokens) {
    if (cur === null || cur === undefined) return undefined;
    if (tok === "length" && (Array.isArray(cur) || typeof cur === "string")) {
      cur = cur.length;
      continue;
    }
    if (typeof tok === "number") {
      if (!Array.isArray(cur) || tok < 0 || tok >= cur.length) return undefined;
      cur = cur[tok];
    } else if (typeof cur === "object" && Object.prototype.hasOwnProperty.call(cur, tok)) {
      cur = cur[tok];
    } else {
      return undefined;
    }
  }
  return cur;
}

function parseAssertionLiteral(raw) {
  const s = raw.trim();
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "null") return null;
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);
  return unquoteScalar(s);
}

/**
 * Evaluates block assertions against a parsed response envelope.
 */
function evaluateAssertions(spec, envelope) {
  const results = [];
  if (spec.expectStatus !== null && spec.expectStatus !== undefined) {
    const actual = envelope && envelope.status;
    const passed = actual === spec.expectStatus;
    results.push({
      label: `status == ${spec.expectStatus}`,
      passed,
      detail: passed
        ? `got ${actual}`
        : actual == null
        ? `expected ${spec.expectStatus}, HTTP status unavailable`
        : `expected ${spec.expectStatus}, got ${actual}`,
    });
  }

  if (spec.expectMaxMs !== null && spec.expectMaxMs !== undefined) {
    const actual = envelope && typeof envelope.elapsedMs === "number" ? envelope.elapsedMs : null;
    const passed = actual !== null && actual <= spec.expectMaxMs;
    results.push({
      label: `elapsedMs <= ${spec.expectMaxMs}`,
      passed,
      detail: actual !== null ? `${actual} ms` : "no timing",
    });
  }

  if (spec.expectJson && spec.expectJson.length > 0) {
    let parsedBody = null;
    let parseErr = "";
    try {
      parsedBody =
        envelope && typeof envelope.body === "string"
          ? JSON.parse(envelope.body)
          : envelope && envelope.parsedJson !== undefined
          ? envelope.parsedJson
          : null;
    } catch (err) {
      parseErr = err.message;
    }

    for (const rule of spec.expectJson) {
      if (parseErr || parsedBody === null) {
        results.push({
          label: rule,
          passed: false,
          detail: parseErr ? `response is not JSON (${parseErr})` : "empty JSON body",
        });
        continue;
      }
      const m = rule.match(/^(.+?)\s*(==|!=|>=|<=|>|<|contains)\s*(.+)$/);
      const isSensitivePath = (expr) =>
        String(expr || "")
          .split(/[^A-Za-z0-9_-]+/)
          .some((seg) => seg && (isSecretKeyName(seg) || isSecretHeaderName(seg)));
      const formatActual = (expr, val) => {
        if (val === undefined) return "undefined";
        if (isSensitivePath(expr)) return "[REDACTED]";
        return redactText(JSON.stringify(val), { redactPii: false });
      };
      if (!m) {
        const val = extractJsonPath(parsedBody, rule);
        const passed = val !== undefined && val !== null && val !== "";
        results.push({
          label: `${rule} exists`,
          passed,
          detail: passed ? `value: ${formatActual(rule, val)}` : "missing or empty",
        });
        continue;
      }

      const lhsExpr = m[1].trim();
      const actual = extractJsonPath(parsedBody, lhsExpr);
      const op = m[2];
      const expected = parseAssertionLiteral(m[3]);
      const actualNum =
        actual === null || actual === undefined || actual === "" || typeof actual === "boolean"
          ? NaN
          : Number(actual);
      const expectedNum =
        expected === null || expected === undefined || expected === "" || typeof expected === "boolean"
          ? NaN
          : Number(expected);
      let passed = false;
      if (op === "==") {
        passed = actual === undefined ? expected === undefined : actual === expected || String(actual) === String(expected);
      } else if (op === "!=") {
        passed = actual === undefined ? expected !== undefined : actual !== expected && String(actual) !== String(expected);
      } else if (op === ">=") {
        passed = Number.isFinite(actualNum) && Number.isFinite(expectedNum) && actualNum >= expectedNum;
      } else if (op === "<=") {
        passed = Number.isFinite(actualNum) && Number.isFinite(expectedNum) && actualNum <= expectedNum;
      } else if (op === ">") {
        passed = Number.isFinite(actualNum) && Number.isFinite(expectedNum) && actualNum > expectedNum;
      } else if (op === "<") {
        passed = Number.isFinite(actualNum) && Number.isFinite(expectedNum) && actualNum < expectedNum;
      } else if (op === "contains") {
        passed = actual !== undefined && actual !== null && String(actual).includes(String(expected));
      }

      results.push({
        label: rule,
        passed,
        detail: `actual=${formatActual(lhsExpr, actual)}`,
      });
    }
  }

  return results;
}

/**
 * Extracts session captures (volatile in-memory only) from a JSON response body.
 */
function extractCaptures(spec, envelope) {
  const captured = {};
  if (!spec.captures || spec.captures.length === 0) return captured;
  let parsed = null;
  try {
    if (envelope && typeof envelope.body === "string") parsed = JSON.parse(envelope.body);
    else if (envelope && envelope.parsedJson !== undefined) parsed = envelope.parsedJson;
  } catch {
    return captured;
  }
  if (!parsed || typeof parsed !== "object") return captured;
  for (const cap of spec.captures) {
    if (cap.name === "__proto__" || cap.name === "constructor" || cap.name === "prototype") continue;
    const val = extractJsonPath(parsed, cap.path);
    if (val !== undefined && val !== null) {
      captured[cap.name] = typeof val === "object" ? JSON.stringify(val) : String(val);
    }
  }
  return captured;
}

/**
 * Tokenizes a shell/PowerShell cURL command string safely without invoking any shell.
 * Only strips backslash-newline / backtick-newline line continuations outside quotes so
 * quoted multiline bodies with trailing backticks are preserved verbatim.
 */
function tokenizeShellArgs(input) {
  const normalized = String(input || "").trim();
  const tokens = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < normalized.length && /["\\`$]/.test(normalized[i + 1])) {
        cur += normalized[++i];
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
    } else if ((ch === "\\" || ch === "`") && (normalized[i + 1] === "\n" || (normalized[i + 1] === "\r" && normalized[i + 2] === "\n"))) {
      // Unquoted bash/PowerShell line continuation
      if (cur.length > 0) {
        tokens.push(cur);
        cur = "";
      }
      i += normalized[i + 1] === "\r" ? 2 : 1;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = "";
      }
    } else if (ch === "\\" && i + 1 < normalized.length && /[\s"'\\]/.test(normalized[i + 1])) {
      cur += normalized[++i];
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) tokens.push(cur);
  return tokens;
}

function stripCertPasswordPreservingDrive(rawCert) {
  const s = String(rawCert || "").trim();
  // Preserve Windows drive letter prefix like C:\certs\client.pfx:pass/with/slash
  const searchFrom = /^[A-Za-z]:[\\/]/.test(s) ? 2 : 0;
  const colonIdx = s.indexOf(":", searchFrom);
  if (colonIdx > 0) {
    return { path: s.slice(0, colonIdx), hadPassword: true };
  }
  return { path: s, hadPassword: false };
}

function formatGraphQlErrorEntry(entry) {
  if (entry === null || entry === undefined) return "null error entry";
  if (typeof entry === "object" && typeof entry.message === "string" && entry.message.trim()) {
    return entry.message;
  }
  try {
    return JSON.stringify(entry);
  } catch {
    return String(entry);
  }
}

/**
 * Validates a GraphQL-over-HTTP JSON response envelope strictly per spec:
 * - Must be a plain JSON object containing `data` and/or `errors`.
 * - If `data` is present, it must be `null` or a plain object (never a string/array/primitive).
 * - If `errors` is present, it must be a non-empty array (never a string/primitive or empty `[]`).
 */
function inspectGraphQlResponse(res) {
  const json = res && res.json;
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    return {
      valid: false,
      errors: [],
      errorSummary: "",
      invalidReason: "invalid GraphQL response (expected JSON object)",
    };
  }
  const hasData = Object.prototype.hasOwnProperty.call(json, "data");
  const hasErrors = Object.prototype.hasOwnProperty.call(json, "errors");
  if (!hasData && !hasErrors) {
    return {
      valid: false,
      errors: [],
      errorSummary: "",
      invalidReason: "invalid GraphQL response (missing data/errors)",
    };
  }
  if (hasData && json.data !== null && (typeof json.data !== "object" || Array.isArray(json.data))) {
    return {
      valid: false,
      errors: [],
      errorSummary: "",
      invalidReason: "invalid GraphQL response (data must be an object or null)",
    };
  }
  if (hasErrors) {
    if (!Array.isArray(json.errors)) {
      return {
        valid: false,
        errors: [],
        errorSummary: "",
        invalidReason: "invalid GraphQL response (errors must be an array)",
      };
    }
    if (json.errors.length === 0) {
      return {
        valid: false,
        errors: [],
        errorSummary: "",
        invalidReason: "invalid GraphQL response (errors array must not be empty)",
      };
    }
    return {
      valid: true,
      errors: json.errors,
      errorSummary: json.errors.map(formatGraphQlErrorEntry).join("; "),
      invalidReason: "",
    };
  }
  if (hasData && json.data === null && !hasErrors) {
    return {
      valid: false,
      errors: [],
      errorSummary: "",
      invalidReason: "invalid GraphQL response (data is null without errors)",
    };
  }
  return { valid: true, errors: [], errorSummary: "", invalidReason: "" };
}

function redactParsedJsonSecrets(rawJson, counter) {
  return redactJsonText(rawJson, { redactPii: false, pretty: true }, counter);
}

/**
 * Converts a pasted `curl ...` command into an executable ```certapi``` Markdown block,
 * automatically scrubbing inline secret headers, URL/proxy credentials, cookies, bearer
 * tokens, and JSON/form body secrets so synced vaults never store raw credentials.
 */
function convertCurlToCertapiBlock(curlText) {
  const rawTokens = tokenizeShellArgs(curlText);
  if (rawTokens.length === 0) return null;
  const first = rawTokens[0].toLowerCase();
  if (first !== "curl" && first !== "curl.exe") return null;

  // Expand attached short options like `-XDELETE`, `-HAuthorization: ...`, `-d{...}`, `-Eclient.pfx:pw`, `-xuser:pw@proxy:8080`
  const tokens = [rawTokens[0]];
  for (let i = 1; i < rawTokens.length; i++) {
    const t = rawTokens[i];
    const attached = t.match(/^(-[XHdExub])(.+)$/);
    if (attached) {
      tokens.push(attached[1], attached[2]);
    } else {
      tokens.push(t);
    }
  }

  let method = "";
  let url = "";
  let cert = "";
  let certIsFile = false;
  let proxy = "";
  let http = "";
  let insecure = false;
  const headers = [];
  const dataParts = [];
  let scrubbedSecrets = 0;

  for (let i = 1; i < tokens.length; i++) {
    const t = tokens[i];
    const next = () => (i + 1 < tokens.length ? tokens[++i] : "");
    if (t === "-X" || t === "--request") {
      method = next().toUpperCase();
    } else if (t === "-H" || t === "--header") {
      const hdr = parseHeaderLine(next());
      if (hdr) {
        if (isSecretHeaderName(hdr.name)) {
          scrubbedSecrets++;
          const varName = hdr.name.toLowerCase().replace(/[^a-z0-9]+/g, "_");
          const prefixMatch = hdr.value.match(/^(Bearer|Basic|ApiKey)\s+/i);
          hdr.value = prefixMatch ? `${prefixMatch[1]} {{${varName}}}` : `{{${varName}}}`;
        } else {
          const masked = redactText(hdr.value, { redactPii: false });
          if (masked !== hdr.value) scrubbedSecrets++;
          hdr.value = masked;
        }
        headers.push(hdr);
      }
    } else if (t === "-b" || t === "--cookie") {
      next();
      scrubbedSecrets++;
      headers.push({ name: "Cookie", value: "{{cookie}}" });
    } else if (t === "--oauth2-bearer") {
      next();
      scrubbedSecrets++;
      headers.push({ name: "Authorization", value: "Bearer {{bearer_token}}" });
    } else if (t === "-d" || t === "--data" || t === "--data-raw" || t === "--data-binary" || t === "--data-ascii") {
      dataParts.push(next());
      if (!method) method = "POST";
    } else if (t === "--json") {
      dataParts.push(next());
      if (!method) method = "POST";
      if (!headers.some((h) => h.name.toLowerCase() === "content-type")) {
        headers.push({ name: "Content-Type", value: "application/json" });
      }
      if (!headers.some((h) => h.name.toLowerCase() === "accept")) {
        headers.push({ name: "Accept", value: "application/json" });
      }
    } else if (t === "-E" || t === "--cert") {
      const parsedCert = stripCertPasswordPreservingDrive(next());
      cert = parsedCert.path;
      if (parsedCert.hadPassword) scrubbedSecrets++;
      certIsFile = /[\\/.]/.test(cert);
    } else if (t === "-x" || t === "--proxy") {
      const rawProxy = next();
      const safeProxy = redactUrl(rawProxy);
      if (safeProxy !== rawProxy) scrubbedSecrets++;
      proxy = safeProxy;
    } else if (t === "--http2") {
      http = "2";
    } else if (t === "--http3") {
      http = "3";
    } else if (t === "-k" || t === "--insecure") {
      insecure = true;
    } else if (t === "-u" || t === "--user") {
      next();
      scrubbedSecrets++;
      headers.push({ name: "Authorization", value: "Basic {{basic_auth_b64}}" });
    } else if (t === "--url") {
      url = next();
    } else if (!t.startsWith("-") && !url && /^https?:\/\//i.test(t)) {
      url = t;
    }
  }

  if (!url) return null;
  const safeUrl = redactUrl(url);
  if (safeUrl !== url) scrubbedSecrets++;
  url = safeUrl;

  if (!method) method = "GET";

  const inner = [];
  inner.push(`method: ${method}`);
  inner.push(`url: ${url}`);
  if (cert) inner.push(`${certIsFile ? "cert_file" : "cert"}: ${cert}`);
  if (http) inner.push(`http: ${http}`);
  if (proxy) inner.push(`proxy: ${proxy}`);
  if (insecure) inner.push("insecure: true");
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    inner.push("allow_mutation: true");
  }
  for (const h of headers) {
    inner.push(`header: ${h.name}: ${h.value}`);
  }
  if (dataParts.length > 0) {
    inner.push("");
    const rawBody = dataParts.join("&");
    let formattedBody = "";
    try {
      const parsedObj = JSON.parse(rawBody);
      if (parsedObj && typeof parsedObj === "object") {
        const counter = { count: 0 };
        formattedBody = redactParsedJsonSecrets(rawBody, counter);
        scrubbedSecrets += counter.count;
      } else {
        const safeBody = redactText(rawBody, { redactPii: false });
        if (safeBody !== rawBody) scrubbedSecrets++;
        formattedBody = safeBody;
      }
    } catch {
      const safeBody = redactText(rawBody, { redactPii: false });
      if (safeBody !== rawBody) scrubbedSecrets++;
      formattedBody = safeBody;
    }
    inner.push(formattedBody);
  }

  return {
    markdown: formatSafeCodeFence("certapi", inner.join("\n")),
    scrubbedSecrets,
    method,
    url,
  };
}

/**
 * Scans a Markdown note for all executable certapi* fenced code blocks with line spans.
 */
function extractNoteCertapiBlocks(markdown) {
  const lines = String(markdown || "").replace(/\r\n/g, "\n").split("\n");
  const blocks = [];
  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;
  let currentLang = "";
  let startLine = 0;
  let bodyLines = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trimStart();
    if (!inFence) {
      const m = trimmed.match(/^(`{3,}|~{3,})\s*([A-Za-z0-9_-]*)/);
      if (m) {
        inFence = true;
        fenceChar = m[1][0];
        fenceLen = m[1].length;
        currentLang = (m[2] || "").toLowerCase();
        startLine = i;
        bodyLines = [];
      }
    } else {
      const closeRe = new RegExp(`^${fenceChar}{${fenceLen},}\\s*$`);
      if (closeRe.test(trimmed)) {
        if (KNOWN_BLOCK_LANGS.has(currentLang)) {
          blocks.push({
            lang: currentLang,
            startLine,
            endLine: i,
            source: bodyLines.join("\n"),
          });
        }
        inFence = false;
        currentLang = "";
        bodyLines = [];
      } else {
        bodyLines.push(line);
      }
    }
  }

  return blocks;
}

module.exports = {
  KNOWN_BLOCK_LANGS,
  parseBool,
  parseIntOrNull,
  parseEnvFile,
  extractFrontmatterContext,
  interpolateString,
  parseRequestBlock,
  parseKeyValueBlock,
  extractJsonPath,
  evaluateAssertions,
  extractCaptures,
  formatGraphQlErrorEntry,
  inspectGraphQlResponse,
  tokenizeShellArgs,
  convertCurlToCertapiBlock,
  extractNoteCertapiBlocks,
};
