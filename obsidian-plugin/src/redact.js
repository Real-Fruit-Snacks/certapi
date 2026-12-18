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
  "sas",
  "x-amz-signature",
  "x-amz-credential",
]);

const SECRET_JSON_KEY_RE =
  /("(?:access_token|accessToken|refresh_token|refreshToken|id_token|idToken|client_secret|clientSecret|password|passwd|secret|api_secret|apiSecret|api_key|apiKey|private_key|privateKey|session_token|sessionToken|bearer_token|bearerToken|auth_token|authToken|authorization|cookie|set_cookie|setCookie|token|jwt)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")/gi;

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
    lower.includes("pass")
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
      .replace(/([?&#](?:token|access_token|id_token|refresh_token|api_key|apikey|key|secret|password|sig|auth)=)[^&#\s]+/gi, "$1[REDACTED]");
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

  // Mask raw header lines like "Authorization: ..." or "Cookie: ..."
  text = text.replace(
    /^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token)[ \t]*:[ \t]*)(.+)$/gim,
    "$1[REDACTED]"
  );

  // Redact inline URLs carrying secret query/fragment params or credentials
  text = text.replace(/https?:\/\/[^\s"'<>)]+/gi, (match) => redactUrl(match));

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

module.exports = {
  isSecretHeaderName,
  redactUrl,
  redactHeaders,
  redactText,
  sanitizeCalloutInline,
  sanitizeTableCell,
  formatSafeCalloutCodeFence,
};
