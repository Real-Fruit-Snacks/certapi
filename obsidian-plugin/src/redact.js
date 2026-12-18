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
  /("(?:access_token|accessToken|refresh_token|refreshToken|id_token|idToken|client_secret|clientSecret|x_client_secret|xClientSecret|password|passwd|secret|api_secret|apiSecret|api_key|apiKey|private_key|privateKey|private_token|privateToken|session_token|sessionToken|session_id|sessionId|bearer_token|bearerToken|auth_token|authToken|authorization|cookie|set_cookie|setCookie|token|jwt|signature|credential|credentials|x_goog_signature|x_goog_credential)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")/gi;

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

function isSecretKeyName(key) {
  const lower = String(key || "").trim().toLowerCase();
  return (
    SECRET_QUERY_KEYS.has(lower) ||
    lower.includes("token") ||
    lower.includes("secret") ||
    lower.includes("key") ||
    lower.includes("pass") ||
    lower.includes("signature") ||
    lower.includes("credential") ||
    lower.includes("session")
  );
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

function redactUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  // Schemeless host/proxy credentials like `user:pass@proxy.corp:8080` must NOT be passed
  // to `new URL()`, which misparses `user:` as a URL scheme and leaves the password untouched.
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rawUrl)) {
    return rawUrl
      .replace(/^([^/@\s:]+):([^/@\s]+)@/, "REDACTED:REDACTED@")
      .replace(/^([^/@\s:]+)@/, "REDACTED@")
      .replace(
        /([?&#](?:token|access_token|id_token|refresh_token|api_key|apikey|key|secret|password|sig|signature|auth|session|session_id|sessionid|credential|x-amz-signature|x-amz-credential|x-goog-signature|x-goog-credential)=)[^&#\s]+/gi,
        "$1[REDACTED]"
      );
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
    return rawUrl
      .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@\s:]+):([^/@\s]+)@/g, "$1REDACTED:REDACTED@")
      .replace(/^([^/@\s:]+):([^/@\s]+)@/, "REDACTED:REDACTED@")
      .replace(
        /([?&#](?:token|access_token|id_token|refresh_token|api_key|apikey|key|secret|password|sig|signature|auth|session|session_id|sessionid|credential|x-amz-signature|x-amz-credential|x-goog-signature|x-goog-credential)=)[^&#\s]+/gi,
        "$1[REDACTED]"
      );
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

function redactText(input, options) {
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

  // Mask inline CLI `-H` / `--header` secret header arguments anywhere on a line (including blockquote callouts)
  text = text.replace(
    new RegExp(`((?:-H|--header)\\s+")(${secretHeaderPattern}\\s*:\\s*)([^"]*)(")`, "gi"),
    "$1$2[REDACTED]$4"
  );
  text = text.replace(
    new RegExp(`((?:-H|--header)\\s+')(${secretHeaderPattern}\\s*:\\s*)([^']*)(')`, "gi"),
    "$1$2[REDACTED]$4"
  );
  text = text.replace(
    new RegExp(`((?:-H|--header)\\s+)(${secretHeaderPattern}\\s*:\\s*)([^\\s"'\\x60]+(?:;\\s*[^\\s"'\\x60]+)*)`, "gi"),
    "$1$2[REDACTED]"
  );

  // Redact inline URLs carrying secret query/fragment params or credentials.
  // Keep internal `)` inside URL values (e.g. `?token=abc)def`), peeling only unmatched trailing delimiters.
  text = text.replace(/https?:\/\/[^\s"'<>]+/gi, (match) => {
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
  redactText,
  sanitizeCalloutInline,
  sanitizeTableCell,
  formatSafeCodeFence,
  formatSafeCalloutCodeFence,
};
