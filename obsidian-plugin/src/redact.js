"use strict";

/**
 * Secret and optional PII redaction applied before writing any snapshot,
 * triage diagnosis, or verification callout into an Obsidian Markdown note.
 * Mirrors certapi's own MarkdownSecrets / McpDlpPolicy rules so synced vaults
 * (Obsidian Sync, Git, OneDrive, iCloud) never leak credentials.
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
  /("(?:access_token|refresh_token|id_token|client_secret|password|passwd|secret|api_key|apiKey|private_key|privateKey|session_token|authorization|cookie|set_cookie|token)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")/gi;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const BEARER_RE = /\b(Bearer|Basic|Digest|Negotiate|NTLM|ApiKey)\s+[A-Za-z0-9._~+/=-]{8,}\b/gi;
const PEM_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

// Optional PII patterns (enabled when redactPii === true)
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const CREDIT_CARD_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;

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
    if (parsed.username || parsed.password) {
      parsed.username = parsed.username ? "REDACTED" : "";
      parsed.password = parsed.password ? "REDACTED" : "";
    }
    const keys = Array.from(parsed.searchParams.keys());
    let changed = false;
    for (const k of keys) {
      const lower = k.toLowerCase();
      if (
        SECRET_QUERY_KEYS.has(lower) ||
        lower.includes("token") ||
        lower.includes("secret") ||
        lower.includes("key") ||
        lower.includes("pass")
      ) {
        parsed.searchParams.set(k, "[REDACTED]");
        changed = true;
      }
    }
    return changed || rawUrl.includes("@") ? parsed.toString() : rawUrl;
  } catch {
    return rawUrl
      .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@\s:]+):([^/@\s]+)@/g, "$1REDACTED:REDACTED@")
      .replace(/([?&](?:token|access_token|api_key|apikey|key|secret|password|sig|auth)=)[^&#\s]+/gi, "$1[REDACTED]");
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
  text = text.replace(BEARER_RE, "$1 [REDACTED]");
  text = text.replace(SECRET_JSON_KEY_RE, "$1[REDACTED]$3");

  // Mask raw header lines like "Authorization: ..." or "Cookie: ..."
  text = text.replace(
    /^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token)[ \t]*:[ \t]*)(.+)$/gim,
    "$1[REDACTED]"
  );

  // Redact inline URLs carrying secret query params or credentials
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

module.exports = {
  isSecretHeaderName,
  redactUrl,
  redactHeaders,
  redactText,
};
