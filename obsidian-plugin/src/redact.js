"use strict";

/**
 * Secret and optional PII redaction plus Markdown callout/fence sanitization applied
 * before writing any snapshot, triage diagnosis, or verification callout into an
 * Obsidian Markdown note.
 */

const SECRET_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-access-token",
  "x-session-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-amz-security-token",
  "x-client-secret",
  "ocp-apim-subscription-key",
  "private-token",
]);

const SECRET_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "id_token",
  "refresh_token",
  "api_key",
  "apikey",
  "key",
  "secret",
  "client_secret",
  "password",
  "passwd",
  "pwd",
  "sig",
  "signature",
  "auth",
  "code",
  "session",
  "session_id",
  "sessionid",
  "sas",
  "x-amz-signature",
  "x-amz-credential",
  "x-goog-signature",
  "x-goog-credential",
]);

const SECRET_JSON_KEY_RE =
  /("(?:access[-_]?token|accessToken|refresh[-_]?token|refreshToken|id[-_]?token|idToken|client[-_]?secret|clientSecret|x[-_]?client[-_]?secret|xClientSecret|password|passwd|pwd|passphrase|secret|api[-_]?secret|apiSecret|api[-_]?key|apiKey|x[-_]?api[-_]?key|private[-_]?key|privateKey|private[-_]?token|privateToken|session[-_]?token|sessionToken|session[-_]?id|sessionId|bearer[-_]?token|bearerToken|auth[-_]?token|authToken|x[-_]?auth[-_]?token|x[-_]?access[-_]?token|x[-_]?session[-_]?token|x[-_]?csrf[-_]?token|x[-_]?xsrf[-_]?token|authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|setCookie|token|jwt|signature|credential|credentials|x[-_]?goog[-_]?signature|x[-_]?goog[-_]?credential|x[-_]?amz[-_]?signature|x[-_]?amz[-_]?credential|x[-_]?amz[-_]?security[-_]?token|ocp[-_]?apim[-_]?subscription[-_]?key)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")/gi;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g;
// Matches Bearer/Basic/Negotiate/NTLM/ApiKey including Base64 '=' padding (no trailing \b)
const AUTH_SCHEME_RE = /\b(Bearer|Basic|Negotiate|NTLM|ApiKey)\s+[A-Za-z0-9._~+/=-]{4,}(?=$|[\s"'`,;)\]}])/gi;
// Matches HTTP Digest challenge/credential headers with comma-separated key=value params
// (handles raw quotes, escaped quotes, JSON-escaped \"...\", and stops before JSON closing delimiters; avoids English "Digest summary")
const DIGEST_PARAM_SRC =
  `[a-z0-9_-]+\\s*=\\s*(?:\\\\"(?:\\\\[^"]|[^"\\\\])*\\\\"|"(?:\\\\.|[^"\\\\])*"|[^,\\s"'\`)\\]}]+)`;
const DIGEST_RE = new RegExp(`\\bDigest\\s+${DIGEST_PARAM_SRC}(?:\\s*,\\s*${DIGEST_PARAM_SRC})*`, "gi");
// Matches application/x-www-form-urlencoded secret fields (password=, client_secret=, access_token=, etc.)
const FORM_SECRET_RE =
  /(^|[&\s])((?:access_token|accessToken|refresh_token|refreshToken|id_token|idToken|client_secret|clientSecret|password|passwd|pwd|secret|api_secret|apiSecret|api_key|apiKey|private_key|privateKey|session_token|sessionToken|session_id|csrf_token|bearer_token|auth_token|token|auth|authorization)=)([^&\s"'<>#]+)/gi;
const PEM_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

// Optional PII patterns (enabled when redactPii === true)
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const CREDIT_CARD_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;

const UNAMBIGUOUS_SECRET_SUBSTRINGS = [
  "token",
  "secret",
  "password",
  "passwd",
  "passphrase",
  "passcode",
  "credential",
  "signature",
  "bearer",
  "cookie",
  "jwt",
  "apikey",
  "accesskey",
  "privatekey",
  "secretkey",
  "signingkey",
  "sessionid",
];

const SECRET_KEY_SEGMENTS = new Set([
  "token",
  "tokens",
  "jwt",
  "secret",
  "secrets",
  "password",
  "passwords",
  "passwd",
  "pwd",
  "pass",
  "passphrase",
  "apikey",
  "apikeys",
  "key",
  "keys",
  "sig",
  "signature",
  "signatures",
  "credential",
  "credentials",
  "session",
  "sessionid",
  "cookie",
  "cookies",
  "authorization",
  "auth",
  "bearer",
  "sas",
]);

function isSecretKeyName(key) {
  const raw = String(key || "").trim();
  if (!raw) return false;
  const lower = raw.toLowerCase();
  if (SECRET_QUERY_KEYS.has(lower)) return true;
  // Unambiguous stems match even in run-together lowercase names like `accesstoken`, `clientsecret`, `privatekey`
  if (UNAMBIGUOUS_SECRET_SUBSTRINGS.some((stem) => lower.includes(stem))) return true;
  // Tokenize on punctuation and camelCase boundaries (stripping numeric suffixes like `token2`/`key1`)
  // so short/ambiguous stems like `key`/`pass`/`auth` never false-positive on `monkey`, `compass`, `author`
  const segments = raw
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  return segments.some((seg) => {
    if (SECRET_KEY_SEGMENTS.has(seg)) return true;
    const stripped = seg.replace(/\d+$/, "");
    return Boolean(stripped) && SECRET_KEY_SEGMENTS.has(stripped);
  });
}

function isSecretHeaderName(name) {
  if (!name) return false;
  const lower = String(name).trim().toLowerCase();
  if (SECRET_HEADER_NAMES.has(lower)) return true;
  return (
    lower.includes("token") ||
    lower.includes("secret") ||
    lower.includes("password") ||
    lower.includes("apikey") ||
    lower.includes("api-key") ||
    lower.includes("cookie")
  );
}

function redactQueryLikePairs(text) {
  return text.replace(/([?&#])([^=&#\s]+)=([^&#\s]*)/g, (full, sep, rawKey, val) => {
    let decodedKey = rawKey;
    try {
      decodedKey = decodeURIComponent(rawKey);
    } catch {
      // keep raw key
    }
    if (isSecretKeyName(decodedKey)) {
      return `${sep}${rawKey}=[REDACTED]`;
    }
    return full;
  });
}

function redactUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  // Schemeless host/proxy credentials like `user:pass@proxy.corp:8080` (including `@` inside passwords)
  // must NOT be passed to `new URL()`, which misparses `user:` as a URL scheme.
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rawUrl)) {
    const maskedCreds = rawUrl
      .replace(/^([^/?#@\s:]+):([^/?#\s]+)@(?=[a-zA-Z0-9[.-])/, "REDACTED:REDACTED@")
      .replace(/^([^/?#@\s:]+)@(?=[a-zA-Z0-9[.-])/, "REDACTED@");
    return redactQueryLikePairs(maskedCreds);
  }
  try {
    const parsed = new URL(rawUrl);
    let changed = false;
    if (parsed.username || parsed.password) {
      parsed.username = parsed.username ? "REDACTED" : "";
      parsed.password = parsed.password ? "REDACTED" : "";
      changed = true;
    }
    for (const k of Array.from(parsed.searchParams.keys())) {
      if (isSecretKeyName(k)) {
        parsed.searchParams.set(k, "[REDACTED]");
        changed = true;
      }
    }
    // Redact OAuth2 / implicit fragment parameters like #access_token=...&id_token=...
    if (parsed.hash && parsed.hash.length > 1 && parsed.hash.includes("=")) {
      const fragParams = new URLSearchParams(parsed.hash.slice(1));
      let fragChanged = false;
      for (const k of Array.from(fragParams.keys())) {
        if (isSecretKeyName(k)) {
          fragParams.set(k, "[REDACTED]");
          fragChanged = true;
        }
      }
      if (fragChanged) {
        parsed.hash = "#" + fragParams.toString();
        changed = true;
      }
    }
    return changed ? parsed.toString() : rawUrl;
  } catch {
    const maskedCreds = rawUrl
      .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/?#@\s:]+):([^/?#\s]+)@(?=[a-zA-Z0-9[.-])/g, "$1REDACTED:REDACTED@")
      .replace(/^([^/?#@\s:]+):([^/?#\s]+)@(?=[a-zA-Z0-9[.-])/, "REDACTED:REDACTED@");
    return redactQueryLikePairs(maskedCreds);
  }
}

function redactHeaders(headers) {
  if (!headers || typeof headers !== "object") return {};
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    if (isSecretHeaderName(k)) {
      out[k] = "[REDACTED]";
    } else if (Array.isArray(v)) {
      out[k] = v.map((item) => redactText(String(item), { redactPii: false }));
    } else {
      out[k] = redactText(String(v), { redactPii: false });
    }
  }
  return out;
}

function passesLuhn(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

/**
 * Recursively redacts sensitive keys (regardless of JSON value type: strings, numbers, arrays, objects)
 * and runs string-level redaction on remaining leaf strings. Shared across snapshot writeback and cURL import.
 */
function redactJsonValue(value, options, counter) {
  const opts = options || {};
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item, opts, counter));
  }
  if (value && typeof value === "object") {
    const out = Object.create(null);
    for (const [k, v] of Object.entries(value)) {
      const safeKey = redactPlainText(k, opts);
      if (safeKey !== k && counter) counter.count++;
      if (isSecretKeyName(k) || isSecretHeaderName(k)) {
        if (v !== null && v !== undefined && v !== "[REDACTED]") {
          if (counter) counter.count++;
          out[safeKey] = "[REDACTED]";
        } else {
          out[safeKey] = v;
        }
      } else {
        out[safeKey] = redactJsonValue(v, opts, counter);
      }
    }
    return out;
  }
  if (typeof value === "string") {
    const masked = redactPlainText(value, opts);
    if (masked !== value && counter) counter.count++;
    return masked;
  }
  if (typeof value === "number" && opts.redactPii === true && Number.isFinite(value)) {
    const digits = String(Math.trunc(Math.abs(value)));
    if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
      if (counter) counter.count++;
      return "[REDACTED CARD]";
    }
  }
  return value;
}

function redactPlainText(input, options) {
  if (input === null || input === undefined) return "";
  const opts = options || {};
  let text = String(input);

  text = text.replace(PEM_KEY_RE, "[REDACTED PRIVATE KEY]");
  text = text.replace(JWT_RE, "[REDACTED JWT]");
  text = text.replace(DIGEST_RE, "Digest [REDACTED]");
  text = text.replace(AUTH_SCHEME_RE, "$1 [REDACTED]");
  text = text.replace(SECRET_JSON_KEY_RE, "$1[REDACTED]$3");
  text = text.replace(FORM_SECRET_RE, "$1$2[REDACTED]");

  // Mask raw header lines like "Authorization: ...", "X-Client-Secret: ...", "Private-Token: ..."
  const secretHeaderPattern =
    "(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-session-token|x-client-secret|x-amz-security-token|ocp-apim-subscription-key|private-token|[a-z0-9-]*(?:token|secret|password|api-?key|cookie)[a-z0-9-]*)";
  text = text.replace(
    new RegExp(`^([ \\t]*${secretHeaderPattern}[ \\t]*:[ \\t]*)(.+)$`, "gim"),
    "$1[REDACTED]"
  );

  // Mask inline CLI `-H` / `--header` secret header arguments anywhere on a line (spaced, attached, or `=` forms; honors escaped quotes)
  text = text.replace(
    new RegExp(`((?:-H|--header)(?:\\s*=\\s*|\\s*)")(${secretHeaderPattern}\\s*:\\s*)((?:\\\\.|[^"\\\\])*)(")`, "gi"),
    "$1$2[REDACTED]$4"
  );
  text = text.replace(
    new RegExp(`((?:-H|--header)(?:\\s*=\\s*|\\s*)')(${secretHeaderPattern}\\s*:\\s*)((?:\\\\.|[^'\\\\])*)(')`, "gi"),
    "$1$2[REDACTED]$4"
  );
  text = text.replace(
    new RegExp(`((?:-H|--header)(?:\\s*=\\s*|\\s+)|-H)(${secretHeaderPattern}\\s*:\\s*)([^\\s"'\\x60]+(?:;\\s*[^\\s"'\\x60]+)*)`, "gi"),
    "$1$2[REDACTED]"
  );

  // Redact free-text schemeless proxy credentials (`user:pass@host:port`, including Markdown backticks,
  // parentheses/brackets, sentence-ending periods, and `@` inside passwords) without matching email addresses.
  text = text.replace(
    /(^|[\s"'=(`\[{])([^/@\s:"'<>()`\[\]{}]+):([^/\s"'<>()`\[\]{}]+)@([a-zA-Z0-9.-]+:\d{1,5})(?=$|[\s"'<>`)/,;\]}]|\.(?:$|\s|["'`),;\]}]))/g,
    "$1REDACTED:REDACTED@$4"
  );

  // Redact inline URLs carrying secret query/fragment params or credentials.
  // Keep internal `)` inside URL values (e.g. `?token=abc)def`), peeling only unmatched trailing delimiters.
  text = text.replace(/https?:\/\/[^\s"'<>`]+/gi, (match) => {
    let urlPart = match;
    let suffix = "";
    while (urlPart.length > 0) {
      const last = urlPart[urlPart.length - 1];
      if (last === "." || last === "," || last === ";") {
        suffix = last + suffix;
        urlPart = urlPart.slice(0, -1);
      } else if (last === ")") {
        const opens = (urlPart.match(/\(/g) || []).length;
        const closes = (urlPart.match(/\)/g) || []).length;
        if (closes > opens) {
          suffix = last + suffix;
          urlPart = urlPart.slice(0, -1);
        } else {
          break;
        }
      } else {
        break;
      }
    }
    return redactUrl(urlPart) + suffix;
  });

  if (opts.redactPii) {
    text = text.replace(EMAIL_RE, "[REDACTED EMAIL]");
    text = text.replace(SSN_RE, "[REDACTED SSN]");
    text = text.replace(CREDIT_CARD_RE, (match) => {
      const digits = match.replace(/\D/g, "");
      if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
        return "[REDACTED CARD]";
      }
      return match;
    });
    text = text.replace(IPV4_RE, (ip) => {
      if (ip === "127.0.0.1" || ip === "0.0.0.0") return ip;
      return "[REDACTED IP]";
    });
  }

  return text;
}

function redactText(input, options) {
  if (input === null || input === undefined) return "";
  const opts = options || {};
  const text = String(input);
  const trimmed = text.trim();
  // When the payload is valid JSON, apply structural redaction so numeric/array/unicode-escaped secret
  // fields, property-name secrets/PII, and numeric card PII are masked while preserving valid JSON.
  // If nothing changed, return original text untouched to preserve large integer precision and formatting.
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object") {
        const counter = { count: 0 };
        const cleaned = redactJsonValue(parsed, opts, counter);
        if (counter.count > 0) {
          return JSON.stringify(cleaned, null, text.includes("\n") ? 2 : 0);
        }
        return text;
      }
    } catch {
      // fall through to text-level redaction
    }
  }
  return redactPlainText(text, opts);
}

/**
 * Collapses CR/LF so server-controlled text cannot break out of a Markdown blockquote callout line.
 */
function sanitizeCalloutInline(text) {
  return String(text ?? "")
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Sanitizes text for a Markdown table cell inside a callout (no newlines, escaped pipe).
 */
function sanitizeTableCell(text) {
  return sanitizeCalloutInline(text).replace(/\|/g, "\\|");
}

/**
 * Wraps multiline text inside a blockquote-prefixed fenced code block using a fence
 * strictly longer than any backtick sequence present in `text`, preventing fence breakout.
 */
function formatSafeCalloutCodeFence(lang, text) {
  const normalized = String(text ?? "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  let maxTicks = 0;
  const re = /`+/g;
  let m;
  while ((m = re.exec(normalized)) !== null) {
    if (m[0].length > maxTicks) maxTicks = m[0].length;
  }
  const fence = "`".repeat(Math.max(3, maxTicks + 1));
  const safeLang = String(lang || "text").replace(/[^a-zA-Z0-9_-]/g, "");
  return [
    `> ${fence}${safeLang}`,
    ...normalized.split("\n").map((line) => `> ${line}`),
    `> ${fence}`,
  ].join("\n");
}

/**
 * Wraps multiline text in a standalone fenced code block using a backtick fence
 * strictly longer than any backtick run in `text`, preventing fence breakout.
 */
function formatSafeCodeFence(lang, text) {
  const normalized = String(text ?? "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  let maxTicks = 0;
  const re = /`+/g;
  let m;
  while ((m = re.exec(normalized)) !== null) {
    if (m[0].length > maxTicks) maxTicks = m[0].length;
  }
  const fence = "`".repeat(Math.max(3, maxTicks + 1));
  const safeLang = String(lang || "text").replace(/[^a-zA-Z0-9_-]/g, "");
  return `${fence}${safeLang}\n${normalized}\n${fence}`;
}

module.exports = {
  isSecretKeyName,
  isSecretHeaderName,
  redactUrl,
  redactHeaders,
  redactJsonValue,
  redactText,
  sanitizeCalloutInline,
  sanitizeTableCell,
  formatSafeCodeFence,
  formatSafeCalloutCodeFence,
};
