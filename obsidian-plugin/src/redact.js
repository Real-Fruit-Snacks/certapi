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

function tolerantDecodeQueryComponent(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw.replace(/%[0-9A-Fa-f]{2}/g, (m) => {
      try {
        return decodeURIComponent(m);
      } catch {
        return m;
      }
    });
  }
}

function redactQueryLikePairs(text) {
  if (!text || !text.includes("=")) return text;
  const n = text.length;
  let out = "";
  let cursor = 0;
  let i = 0;
  while (i < n) {
    const sep = text[i];
    if (sep !== "?" && sep !== "&" && sep !== "#") {
      i++;
      continue;
    }
    let end = i + 1;
    let eqPos = -1;
    while (end < n) {
      const ch = text[end];
      if (ch === "&" || ch === "#" || /\s/.test(ch) || (ch === "?" && eqPos >= 0)) break;
      if (ch === "=" && eqPos < 0) eqPos = end;
      end++;
    }
    if (eqPos > i + 1) {
      const rawKey = text.slice(i + 1, eqPos);
      const decodedKey = tolerantDecodeQueryComponent(rawKey);
      if (isSecretKeyName(decodedKey)) {
        // RFC 3986 §3.4 allows `?` inside query values; consume the entire secret value through `&`, `#`, or whitespace.
        while (end < n && text[end] !== "&" && text[end] !== "#" && !/\s/.test(text[end])) {
          end++;
        }
        out += text.slice(cursor, eqPos + 1) + "[REDACTED]";
        cursor = end;
      }
    }
    i = end;
  }
  if (cursor === 0) return text;
  return out + text.slice(cursor);
}

const VALID_AUTHORITY_HOST_RE = /^(?:\[[^\]]+\]|[^\s@#?=/:]+)(?::(?:\d{1,5}|\{\{[^{}]+\}\}))?$/;
const PORT_VALUE_RE = /^(?:\d{1,5}|\{\{[^{}]+\}\})$/;

/**
 * O(1) non-backtracking port suffix check (numeric `1..5` digits or `{{template}}`,
 * including templates with internal colons like `{{env:PORT}}`).
 */
function getPortColonIndex(host) {
  if (!host) return -1;
  const bracketClose = host.startsWith("[") ? host.indexOf("]") : -1;
  if (host.endsWith("}}")) {
    const open = host.lastIndexOf("{{");
    if (open > 1 && host[open - 1] === ":" && (bracketClose < 0 || open - 1 > bracketClose)) {
      const inner = host.slice(open + 2, -2);
      if (inner.length > 0 && !inner.includes("{") && !inner.includes("}")) {
        return open - 1;
      }
    }
    return -1;
  }
  const c = host.lastIndexOf(":");
  if (c <= 0 || (bracketClose >= 0 && c <= bracketClose)) return -1;
  return /^\d{1,5}$/.test(host.slice(c + 1)) ? c : -1;
}

function hasPortSuffix(host) {
  return getPortColonIndex(host) >= 0;
}

function looksLikeHostLabel(host) {
  if (!host) return false;
  const lower = host.toLowerCase();
  return (
    host.includes(".") ||
    host.includes(":") ||
    lower === "localhost" ||
    host.startsWith("[") ||
    host.includes("{{")
  );
}

/**
 * Single-pass O(n) per-segment check for an ambiguous `@host[:port]` inside a `?search` or `#hash` part.
 * Tracks `segEq` independently per `[?#&]` segment so an earlier `k=v` never masks a later keyless `&secret@host`,
 * and strips any `:port` / `:{{port}}` suffix before evaluating single-label / `localhost` / dotted host rules.
 */
function hasAmbiguousAtHost(part, opts) {
  if (!part || part.length < 2) return false;
  const n = part.length;
  let segStart = 1;
  while (segStart < n) {
    let segEnd = segStart;
    let segEq = -1;
    const segAts = [];
    while (segEnd < n) {
      const ch = part[segEnd];
      if (ch === "&" || ch === "?" || ch === "#") break;
      if (ch === "=" && segEq < 0) segEq = segEnd;
      else if (ch === "@") segAts.push(segEnd);
      segEnd++;
    }
    if (segAts.length > 0) {
      let slashPos = segStart;
      for (let j = 0; j < segAts.length; j++) {
        const atPos = segAts[j];
        if (slashPos <= atPos) {
          slashPos = atPos + 1;
          while (slashPos < segEnd && part[slashPos] !== "/") slashPos++;
        }
        // If another `@` occurs before `/` or `segEnd`, wait for that rightmost `@` within this host span
        if (j + 1 < segAts.length && segAts[j + 1] < slashPos) continue;
        const afterAtHost = part.slice(atPos + 1, slashPos);
        if (!afterAtHost) continue;

        const hasEqBeforeAt = segEq >= 0 && segEq < atPos;
        const portColon = getPortColonIndex(afterAtHost);
        const afterAtHasPort = portColon >= 0;
        const afterAtValidWithPort = afterAtHasPort && VALID_AUTHORITY_HOST_RE.test(afterAtHost);
        const afterAtBase = afterAtHasPort ? afterAtHost.slice(0, portColon) : afterAtHost;
        const afterAtHasDotOrLocal =
          afterAtBase.includes(".") ||
          afterAtBase.toLowerCase() === "localhost" ||
          afterAtBase.startsWith("[") ||
          afterAtBase.includes("{{");
        const afterAtSingleLabel =
          /^[a-zA-Z0-9._\u00A0-\uFFFF-]{2,}$/.test(afterAtBase) ||
          /^\{\{[^{}]+\}\}$/.test(afterAtBase);

        if (!opts.hostIsMultiLabelOrLocal) {
          if (
            (afterAtValidWithPort || afterAtHasDotOrLocal) &&
            (!hasEqBeforeAt || afterAtValidWithPort)
          ) {
            return true;
          }
          if (!hasEqBeforeAt && afterAtSingleLabel) {
            return true;
          }
        } else if (!hasEqBeforeAt) {
          if (afterAtValidWithPort) {
            return true;
          }
          if (opts.hadCredentials && afterAtHasDotOrLocal) {
            return true;
          }
        }
      }
    }
    segStart = segEnd + 1;
  }
  return false;
}

/**
 * Splits a pre-path `?search#hash` tail into search and hash components and scrubs any ambiguous
 * `@host[:port]` component while preserving keyed `?k=v` segments and scrubbing keyless `?` segments
 * individually when only `#hash` is ambiguous. Returns `null` if no ambiguous `@host` was found.
 */
function scrubPrePathTail(rawTail, opts) {
  if (!rawTail || !rawTail.includes("@")) return null;
  let rawSearch = "";
  let rawHash = "";
  if (rawTail[0] === "#") {
    rawHash = rawTail;
  } else if (rawTail[0] === "?") {
    const hashIdx = rawTail.indexOf("#");
    if (hashIdx >= 0) {
      rawSearch = rawTail.slice(0, hashIdx);
      rawHash = rawTail.slice(hashIdx);
    } else {
      rawSearch = rawTail;
    }
  } else {
    return null;
  }
  const searchOut = opts.parsedSearch !== undefined ? opts.parsedSearch : rawSearch;
  if (rawSearch && hasAmbiguousAtHost(rawSearch, opts)) {
    return "?[REDACTED]";
  }
  if (rawHash && hasAmbiguousAtHost(rawHash, opts)) {
    if (!opts.hostIsMultiLabelOrLocal) {
      return "#[REDACTED]";
    }
    if (!rawSearch) return "#[REDACTED]";
    // Inspect each `&` segment (and chained `?` sub-segments inside non-secret pairs) individually,
    // using tolerant percent-decoding so both keyless tokens and secret params (like `%74oken%ZZ=`) are masked.
    const rawAmpSegs = rawSearch.slice(1).split("&");
    let modified = false;
    const outAmpSegs = rawAmpSegs.map((ampSeg) => {
      if (!ampSeg) return ampSeg;
      const eqIdx = ampSeg.indexOf("=");
      if (eqIdx < 0) {
        modified = true;
        return "[REDACTED]";
      }
      const key = tolerantDecodeQueryComponent(ampSeg.slice(0, eqIdx));
      if (isSecretKeyName(key)) {
        modified = true;
        return `${ampSeg.slice(0, eqIdx + 1)}[REDACTED]`;
      }
      if (ampSeg.includes("?", eqIdx + 1)) {
        const parts = ampSeg.split(/(\?)/);
        let subChanged = false;
        for (let idx = 2; idx < parts.length; idx += 2) {
          const sub = parts[idx];
          if (!sub) continue;
          const subEq = sub.indexOf("=");
          if (subEq < 0) {
            parts[idx] = "[REDACTED]";
            subChanged = true;
          } else {
            const subKey = tolerantDecodeQueryComponent(sub.slice(0, subEq));
            if (isSecretKeyName(subKey)) {
              parts[idx] = `${sub.slice(0, subEq + 1)}[REDACTED]`;
              subChanged = true;
            }
          }
        }
        if (subChanged) {
          modified = true;
          return parts.join("");
        }
      }
      return ampSeg;
    });
    if (!modified) {
      return `${searchOut}#[REDACTED]`;
    }
    return `?${outAmpSegs.join("&")}#[REDACTED]`;
  }
  return null;
}

function redactAuthorityCredentials(str, hasScheme) {
  let start = 0;
  if (hasScheme) {
    const idx = str.indexOf("://");
    if (idx < 0) return str;
    start = idx + 3;
  }
  const slashIdx = str.indexOf("/", start);
  const prePath = slashIdx >= 0 ? str.slice(start, slashIdx) : str.slice(start);
  const pathTail = slashIdx >= 0 ? str.slice(slashIdx) : "";
  const atIndices = [];
  for (let pos = prePath.indexOf("@"); pos >= 0; pos = prePath.indexOf("@", pos + 1)) {
    atIndices.push(pos);
  }

  // Check once whether the rightmost `@` suffix ends in `:port` (O(1) tail slice)
  const firstColonIdx = prePath.indexOf(":");
  let chosenAt = -1;
  if (atIndices.length > 0) {
    const lastAtIdx = atIndices[atIndices.length - 1];
    const lastAfter = prePath.slice(lastAtIdx + 1);
    const lastPostQ = lastAfter.search(/[?#]/);
    const lastHostCandidate = lastPostQ >= 0 ? lastAfter.slice(0, lastPostQ) : lastAfter;
    const lastCandidateHasPort = hasPortSuffix(lastHostCandidate);

    // Single O(n) monotonic forward scan over `@` candidates:
    // `qPos` advances strictly forward and `firstColonIdx` is cached once before the loop.
    let qPos = 0;
    for (let j = 0; j < atIndices.length; j++) {
      const atIdx = atIndices[j];
      if (qPos <= atIdx) {
        qPos = atIdx + 1;
        while (qPos < prePath.length && prePath[qPos] !== "?" && prePath[qPos] !== "#") {
          qPos++;
        }
      }
      // If another `@` occurs before the next `?`/`#`, this `@` cannot terminate userinfo
      // (e.g. `user:abc@foo@proxy.test:3128` -> skip `@foo`, pick `@proxy.test:3128`).
      if (j + 1 < atIndices.length && atIndices[j + 1] < qPos) continue;

      const hostSeg = prePath.slice(atIdx + 1, qPos);
      if (!hostSeg || !VALID_AUTHORITY_HOST_RE.test(hostSeg)) continue;

      chosenAt = atIdx;
      // Stop at the first valid authority host followed by a query/fragment (any host-shaped label
      // such as dotted domain, `localhost`, IPv6, `:port`, or `{{template}}`, or a single-label host
      // before a keyed query) so trailing query/fragment `@`s never override or spoof the real host.
      if (qPos < prePath.length && j + 1 < atIndices.length) {
        const nextAt = atIndices[j + 1];
        const betweenQAndNextAt = prePath.slice(qPos + 1, nextAt);
        const segLooksLikeHost = looksLikeHostLabel(hostSeg);
        if (segLooksLikeHost || (betweenQAndNextAt.includes("=") && !lastCandidateHasPort)) {
          break;
        }
      }
    }
  }
  if (chosenAt < 0) {
    // Handle `/` inside a `?query`/`#hash` before `@` (e.g. `https://evil.test:{{port}}?email=a@b.com&path=/api#x@trusted.corp:443`,
    // `user:123#secret/2@proxy.corp:8080`, `http://user:p#s/s@proxy.corp:8080`) without trusting `includes(":")` as a host.
    if (pathTail.includes("@")) {
      const firstQH = prePath.search(/[?#]/);
      if (firstQH > 0) {
        const hostBeforeQH = prePath.slice(0, firstQH);
        if (!hostBeforeQH.includes("@")) {
          const portColon = getPortColonIndex(hostBeforeQH);
          const base = portColon >= 0 ? hostBeforeQH.slice(0, portColon) : hostBeforeQH;
          const baseIsMultiLabelOrLocal =
            (base.includes(".") ||
              base.toLowerCase() === "localhost" ||
              base.startsWith("[") ||
              base.includes("{{")) &&
            VALID_AUTHORITY_HOST_RE.test(hostBeforeQH);
          const scrubbed = scrubPrePathTail(prePath.slice(firstQH) + pathTail, {
            hostIsMultiLabelOrLocal: baseIsMultiLabelOrLocal,
            hadCredentials: false,
          });
          if (scrubbed !== null) {
            const safeHost = baseIsMultiLabelOrLocal ? hostBeforeQH : "REDACTED";
            return str.slice(0, start) + safeHost + (hasScheme ? "/" : "") + scrubbed;
          }
        }
      }
    }
    return str;
  }

  const userInfo = prePath.slice(0, chosenAt);
  const afterAt = prePath.slice(chosenAt + 1);
  // Separate host from any trailing `?query` or `#fragment` when there is no `/` before it
  const postHostIdx = afterAt.search(/[?#]/);
  const hostPart = postHostIdx >= 0 ? afterAt.slice(0, postHostIdx) : afterAt;
  const prePathTail = postHostIdx >= 0 ? afterAt.slice(postHostIdx) : "";

  // Host must be non-empty and not contain path/query/whitespace delimiters (supports Unicode, _, {{var}}, [::1])
  if (!hostPart || !VALID_AUTHORITY_HOST_RE.test(hostPart)) return str;

  const colonIdx = firstColonIdx >= 0 && firstColonIdx < chosenAt ? firstColonIdx : -1;
  const qIdx = userInfo.search(/[?#]/);
  if (qIdx >= 0) {
    const beforeQ = userInfo.slice(0, qIdx);
    const afterQ = userInfo.slice(qIdx + 1);
    const hostHasPort = hasPortSuffix(hostPart);
    // Preserve IPv6 hosts and normal `host[:port]?email=a@b` / `host[:port]#x@host:port` URLs
    // without ever promoting the post-`@` host as the destination.
    if (beforeQ.startsWith("[")) return str;
    // Because `?`/`#` occurs before `slashIdx`, `pathTail` is part of the query/fragment, not a URL path.
    const fullQueryHashTail = prePath.slice(qIdx) + pathTail;
    if (colonIdx < 0 || colonIdx > qIdx) {
      const beforeQLooksLikeHost =
        !beforeQ.includes("@") &&
        (beforeQ.includes(".") || beforeQ.toLowerCase() === "localhost" || beforeQ.includes("{{"));
      if (beforeQLooksLikeHost) {
        const scrubbed = scrubPrePathTail(fullQueryHashTail, {
          hostIsMultiLabelOrLocal: true,
          hadCredentials: false,
        });
        if (scrubbed !== null) {
          return str.slice(0, start) + beforeQ + (hasScheme ? "/" : "") + scrubbed;
        }
        return str;
      }
      if (afterQ.includes("=") || !hostHasPort) return str;
    } else {
      const lhs = beforeQ.slice(0, colonIdx);
      const portCandidate = beforeQ.slice(colonIdx + 1);
      const lhsLooksLikeHost =
        !lhs.includes("@") &&
        (lhs.includes(".") || lhs.toLowerCase() === "localhost" || lhs.includes("{{"));
      if (lhsLooksLikeHost && PORT_VALUE_RE.test(portCandidate)) {
        const scrubbed = scrubPrePathTail(fullQueryHashTail, {
          hostIsMultiLabelOrLocal: true,
          hadCredentials: false,
        });
        if (scrubbed !== null) {
          return str.slice(0, start) + beforeQ + (hasScheme ? "/" : "") + scrubbed;
        }
        return str;
      }
      if (afterQ.includes("=") && !hostHasPort && PORT_VALUE_RE.test(portCandidate)) {
        return str;
      }
    }
  }

  let maskedUserInfo;
  if (colonIdx >= 0) {
    const userPart = userInfo.slice(0, colonIdx);
    maskedUserInfo = `${userPart ? "REDACTED" : ""}:REDACTED`;
  } else if (userInfo.length > 0 && !/\s/.test(userInfo)) {
    maskedUserInfo = "REDACTED";
  } else {
    return str;
  }

  // Scrub any ambiguous `@host[:port]` inside the post-host `?search#hash` tail while preserving the real authority host.
  if (postHostIdx >= 0) {
    const fullPostHostTail = prePathTail + pathTail;
    const scrubbed = scrubPrePathTail(fullPostHostTail, {
      hostIsMultiLabelOrLocal: true,
      hadCredentials: true,
    });
    if (scrubbed !== null) {
      return str.slice(0, start) + maskedUserInfo + "@" + hostPart + scrubbed;
    }
  }

  return str.slice(0, start) + maskedUserInfo + "@" + hostPart + prePathTail + pathTail;
}

function redactUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  // Schemeless host/proxy credentials like `user:pass@proxy.corp:8080` (including `@`, `#`, `?` in passwords
  // and Unicode/templated hosts) must NOT be passed to `new URL()`, which misparses `user:` as a URL scheme.
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rawUrl)) {
    return redactQueryLikePairs(redactAuthorityCredentials(rawUrl, false));
  }
  // Always parse schemed URLs with WHATWG `new URL()` first so the displayed destination host
  // can NEVER be spoofed to text after `@` in a query or fragment (e.g. `https://evil.test:8443#x@trusted.corp:443`).
  try {
    const parsed = new URL(rawUrl);
    // Snapshot original query/hash BEFORE searchParams/fragParams rewriting percent-encodes `@` to `%40`.
    const rawSearch = parsed.search;
    const rawHash = parsed.hash;
    let changed = false;
    const hadCredentials = Boolean(parsed.username || parsed.password);
    if (hadCredentials) {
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

    // Handle ambiguous no-path `?`/`#` before `@` (e.g. unescaped `#`/`?` in proxy credentials like
    // `http://user:123#secret@proxy.corp:8080`, `http://ghp_tok#Demo42@proxy.test`,
    // `http://alice@corp.test:123#Demo42@proxy.test:8080`, or `https://evil.test:8443#x@trusted.corp:443`)
    // WITHOUT ever promoting the post-`@` host as destination.
    const schemeEnd = rawUrl.indexOf("://") + 3;
    const rawAfterScheme = rawUrl.slice(schemeEnd);
    const firstSlash = rawAfterScheme.indexOf("/");
    const firstQH = rawAfterScheme.search(/[?#]/);
    if (firstQH >= 0 && (firstSlash < 0 || firstQH < firstSlash)) {
      const hostIsMultiLabelOrLocal =
        parsed.hostname.includes(".") ||
        parsed.hostname.toLowerCase() === "localhost" ||
        parsed.hostname.startsWith("[");
      const scrubbed = scrubPrePathTail(rawSearch + rawHash, {
        hostIsMultiLabelOrLocal,
        hadCredentials,
        parsedSearch: parsed.search,
      });
      if (scrubbed !== null) {
        if (!hostIsMultiLabelOrLocal) {
          return `${parsed.protocol}//REDACTED/${scrubbed}`;
        }
        const credPrefix =
          parsed.username || parsed.password
            ? `${parsed.username}${parsed.password ? ":" + parsed.password : ""}@`
            : "";
        return `${parsed.protocol}//${credPrefix}${parsed.host}/${scrubbed}`;
      }
    }

    return changed ? parsed.toString() : rawUrl;
  } catch {
    return redactQueryLikePairs(redactAuthorityCredentials(rawUrl, true));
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
 * Lossless single-pass JSON token rewriter for validated JSON documents.
 * Preserves duplicate keys, exact large-integer precision (including 17-19 digit Luhn checks),
 * `__proto__` keys, and original formatting (or optional pretty-printing), while masking:
 * - all secret-key values regardless of JSON type (string, number, boolean, array, object),
 * - secrets/PII inside property names (disambiguating collisions with `#2`, `#3`, ...),
 * - secrets/PII inside leaf string values, and
 * - exact Luhn 13-19 digit numeric card values when `redactPii: true`.
 */
function extractExactLuhnCandidateDigits(numToken) {
  const m = numToken.match(/^-?(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/);
  if (!m) return "";
  const intPart = m[1];
  const fracPart = m[2] || "";
  const rawExp = m[3] ? Number.parseInt(m[3], 10) : 0;
  if (!Number.isFinite(rawExp)) return "";

  const allDigits = (intPart + fracPart).replace(/^0+/, "");
  if (!allDigits) return "";
  const exp = rawExp - fracPart.length;

  let intDigits;
  if (exp >= 0) {
    if (allDigits.length + exp > 19) return "";
    intDigits = allDigits + "0".repeat(exp);
  } else {
    const keepLen = allDigits.length + exp;
    if (keepLen < 13 || keepLen > 19) return "";
    intDigits = allDigits.slice(0, keepLen);
  }
  return intDigits.length >= 13 && intDigits.length <= 19 ? intDigits : "";
}

function redactJsonText(rawJson, options, counter) {
  const opts = options || {};
  const pretty = opts.pretty === true;
  const s = String(rawJson);
  const n = s.length;
  let i = 0;

  function readWs() {
    const start = i;
    // Consume RFC 8259 whitespace plus leading/trailing BOM (\uFEFF) / Unicode whitespace accepted by String.trim()
    while (i < n && /\s/.test(s[i])) i++;
    return s.slice(start, i);
  }

  function readStringToken() {
    const start = i;
    i++; // opening '"'
    while (i < n) {
      const c = s[i];
      if (c === "\\") {
        i += 2;
        continue;
      }
      if (c === '"') {
        i++;
        break;
      }
      i++;
    }
    const raw = s.slice(start, i);
    return { raw, decoded: JSON.parse(raw) };
  }

  function readPrimitiveToken() {
    const start = i;
    while (i < n && !/[\s,\]}:]/.test(s[i])) i++;
    return s.slice(start, i);
  }

  function skipValueSpan() {
    const ch = s[i];
    if (ch === '"') {
      readStringToken();
      return;
    }
    if (ch === "{" || ch === "[") {
      const closeCh = ch === "{" ? "}" : "]";
      let depth = 0;
      while (i < n) {
        const c = s[i];
        if (c === '"') {
          readStringToken();
          continue;
        }
        if (c === ch) depth++;
        else if (c === closeCh) {
          depth--;
          i++;
          if (depth === 0) return;
          continue;
        }
        i++;
      }
      return;
    }
    readPrimitiveToken();
  }

  function rewriteValue(maskSecret, depth) {
    const leadWs = readWs();
    const prefix = pretty ? "" : leadWs;
    if (i >= n) return prefix;

    if (maskSecret) {
      if (s.startsWith("null", i) && (i + 4 >= n || /[\s,\]}]/.test(s[i + 4]))) {
        i += 4;
        return prefix + "null";
      }
      if (s[i] === '"') {
        const tok = readStringToken();
        if (tok.decoded === "[REDACTED]") return prefix + tok.raw;
        if (counter) counter.count++;
        return prefix + '"[REDACTED]"';
      }
      skipValueSpan();
      if (counter) counter.count++;
      return prefix + '"[REDACTED]"';
    }

    const ch = s[i];
    if (ch === "{") {
      i++; // '{'
      const afterOpenWs = readWs();
      if (i < n && s[i] === "}") {
        i++;
        return prefix + "{" + (pretty ? "" : afterOpenWs) + "}";
      }
      // Collect all members of this object first so unchanged original property names are pre-reserved
      // before allocating `#2`/`#3` collision suffixes for redacted property names.
      const members = [];
      let closeWs = "";
      let first = true;
      while (i < n) {
        const preKeyWs = first ? afterOpenWs : readWs();
        first = false;
        const keyTok = readStringToken();
        const postKeyWs = readWs();
        i++; // ':'
        const redactedKey = redactPlainText(keyTok.decoded, opts);
        const keyChanged = redactedKey !== keyTok.decoded;
        const isSecret = isSecretKeyName(keyTok.decoded) || isSecretHeaderName(keyTok.decoded);
        const valOut = rewriteValue(isSecret, depth + 1);
        const postValWs = readWs();
        let hasComma = false;
        if (i < n && s[i] === ",") {
          i++;
          hasComma = true;
        } else if (i < n && s[i] === "}") {
          i++;
          closeWs = postValWs;
          members.push({ preKeyWs, keyTok, postKeyWs, redactedKey, keyChanged, valOut, postValWs: "", hasComma: false });
          break;
        }
        members.push({ preKeyWs, keyTok, postKeyWs, redactedKey, keyChanged, valOut, postValWs, hasComma });
        if (!hasComma) break;
      }
      const reservedKeys = new Set();
      for (const m of members) {
        if (!m.keyChanged) reservedKeys.add(m.keyTok.decoded);
      }
      const parts = [];
      for (const m of members) {
        let outKeyRaw = m.keyTok.raw;
        if (m.keyChanged) {
          if (counter) counter.count++;
          let candidate = m.redactedKey;
          let seq = 2;
          while (reservedKeys.has(candidate)) {
            candidate = `${m.redactedKey} #${seq++}`;
          }
          reservedKeys.add(candidate);
          outKeyRaw = JSON.stringify(candidate);
        }
        if (pretty) {
          const indent = "  ".repeat(depth + 1);
          parts.push(`\n${indent}${outKeyRaw}: ${m.valOut}`);
          if (m.hasComma) parts.push(",");
        } else {
          parts.push(m.preKeyWs + outKeyRaw + m.postKeyWs + ":" + m.valOut);
          if (m.hasComma) parts.push(m.postValWs + ",");
        }
      }
      return prefix + "{" + parts.join("") + (pretty ? `\n${"  ".repeat(depth)}` : closeWs) + "}";
    }

    if (ch === "[") {
      i++; // '['
      const afterOpenWs = readWs();
      if (i < n && s[i] === "]") {
        i++;
        return prefix + "[" + (pretty ? "" : afterOpenWs) + "]";
      }
      const parts = [];
      let first = true;
      while (i < n) {
        const itemLeadWs = first ? afterOpenWs : readWs();
        first = false;
        const valOut = rewriteValue(false, depth + 1);
        if (pretty) {
          const indent = "  ".repeat(depth + 1);
          parts.push(`\n${indent}${valOut}`);
        } else {
          parts.push(itemLeadWs + valOut);
        }
        const postItemWs = readWs();
        if (i < n && s[i] === ",") {
          i++;
          parts.push(pretty ? "," : postItemWs + ",");
          continue;
        }
        if (i < n && s[i] === "]") {
          i++;
          return prefix + "[" + parts.join("") + (pretty ? `\n${"  ".repeat(depth)}` : postItemWs) + "]";
        }
        break;
      }
      return prefix + "[" + parts.join("") + "]";
    }

    if (ch === '"') {
      const tok = readStringToken();
      const masked = redactPlainText(tok.decoded, opts);
      if (masked !== tok.decoded) {
        if (counter) counter.count++;
        return prefix + JSON.stringify(masked);
      }
      return prefix + tok.raw;
    }

    const prim = readPrimitiveToken();
    if (opts.redactPii === true) {
      const intDigits = extractExactLuhnCandidateDigits(prim);
      if (intDigits && passesLuhn(intDigits)) {
        if (counter) counter.count++;
        return prefix + '"[REDACTED CARD]"';
      }
    }
    return prefix + prim;
  }

  const body = rewriteValue(false, 0);
  const trailWs = readWs();
  if (i !== n) {
    return redactPlainText(s, opts);
  }
  return pretty ? body : body + trailWs;
}

function redactJsonValue(value, options, counter) {
  const opts = options || {};
  const raw = JSON.stringify(value);
  if (raw === undefined) return value;
  return JSON.parse(redactJsonText(raw, opts, counter));
}

const FREE_TEXT_PROXY_HOST_SOURCE =
  "@([a-zA-Z0-9._\\u00A0-\\uFFFF-]+:\\d{1,5})(?=$|[\\s\"'<>`)/,;\\]}&?#]|\\.(?:$|\\s|[\"'`),;\\]}&?#]))";

function redactFreeTextProxyCredentials(text, allowTailScrub = true) {
  if (!text || !text.includes("@") || !text.includes(":")) return text;
  const hostRe = new RegExp(FREE_TEXT_PROXY_HOST_SOURCE, "g");
  let out = "";
  let cursor = 0;
  let scanFloor = 0;
  let noAmbigTailUntil = 0;
  let m;
  while ((m = hostRe.exec(text)) !== null) {
    const atPos = m.index;
    const matchEnd = atPos + m[0].length;
    // Walk left across password characters (including literal `&` inside passwords like `u:Demo&42@host:3128`),
    // stopping at `&` only once `:` or `=` was seen to the right (preserves `?ts=12:30&ref=id@node:8080`).
    let p = atPos - 1;
    let sawColonOrEq = false;
    while (p >= scanFloor && !/[/\s"'<>()`]/.test(text[p])) {
      const ch = text[p];
      if (ch === "&" && sawColonOrEq) break;
      if (ch === ":" || ch === "=") sawColonOrEq = true;
      p--;
    }
    const spanStart = p + 1;
    // Single forward scan over [spanStart, atPos) to find the leftmost valid `user:pass` of any length.
    let credStart = -1;
    let pos = spanStart;
    while (pos < atPos) {
      if (pos > 0 && !/[\s"'=(`\[{;,?&#\]}]/.test(text[pos - 1])) {
        pos++;
        continue;
      }
      let q = pos;
      let colonPos = -1;
      while (q < atPos) {
        const ch = text[q];
        if (ch === ":") {
          colonPos = q;
          break;
        }
        if (/[@\s"'<>()`\[\]{}=/,;?&#]/.test(ch)) {
          break;
        }
        q++;
      }
      if (colonPos > pos && colonPos + 1 < atPos) {
        credStart = pos;
        break;
      }
      pos = q + 1;
    }
    if (credStart >= 0) {
      const insideSchemeAuthority =
        spanStart >= 3 &&
        text.slice(spanStart - 3, spanStart) === "://" &&
        !/[?&#,;[\]{}]/.test(text.slice(spanStart, credStart));
      if (!insideSchemeAuthority) {
        out += text.slice(cursor, credStart) + "REDACTED:REDACTED" + m[0];
        cursor = matchEnd;
        // If `?` or `#` immediately follows the matched proxy host (e.g. `proxy=u:ab@host:123?Demo42@real.test:8080`),
        // scrub any ambiguous `@host` tail and any proxy credentials preserved in its query before advancing.
        if (allowTailScrub && (text[matchEnd] === "?" || text[matchEnd] === "#") && matchEnd >= noAmbigTailUntil) {
          let tailEnd = matchEnd + 1;
          while (tailEnd < text.length) {
            const tc = text[tailEnd];
            if (tc === "{" && text[tailEnd + 1] === "{") {
              const close = text.indexOf("}}", tailEnd + 2);
              if (close >= 0) {
                tailEnd = close + 2;
                continue;
              }
            }
            if (/[\s"'<>`),;\[\]{}]/.test(tc)) break;
            tailEnd++;
          }
          while (tailEnd > matchEnd + 1 && text[tailEnd - 1] === ".") {
            tailEnd--;
          }
          const scrubbedTail = scrubPrePathTail(text.slice(matchEnd, tailEnd), {
            hostIsMultiLabelOrLocal: true,
            hadCredentials: true,
          });
          if (scrubbedTail !== null) {
            out += redactFreeTextProxyCredentials(scrubbedTail, false);
            cursor = tailEnd;
            scanFloor = tailEnd;
            hostRe.lastIndex = tailEnd;
            continue;
          }
          noAmbigTailUntil = tailEnd;
        }
      }
    }
    scanFloor = matchEnd;
  }
  if (cursor === 0) return text;
  return out + text.slice(cursor);
}

const INLINE_SCHEME_PREFIX_RE = /^(?:https?|socks[45]h?):\/\//i;
const INLINE_REDACTED_PROXY_RE = /^[,;[\]{}]+(?:[a-zA-Z0-9_.-]+=)?REDACTED(?::REDACTED)?@/;
const INLINE_NEXT_URL_RE = /^[,;[\]{}]+(?:[a-zA-Z0-9_.-]+=)?(?:https?|socks[45]h?):\/\//i;

function redactSingleInlineUrl(rawMatch) {
  let urlPart = rawMatch;
  let suffix = "";
  const schemeEnd = urlPart.indexOf("://") + 3;
  let k = schemeEnd;
  let sawAt = false;
  while (k < urlPart.length) {
    const ch = urlPart[k];
    if (ch === "/" || ch === "?" || ch === "#") break;
    if (ch === "@") {
      sawAt = true;
      k++;
      continue;
    }
    if (ch === "{" && urlPart[k + 1] === "{") {
      const close = urlPart.indexOf("}}", k + 2);
      if (close >= 0) {
        k = close + 2;
        continue;
      }
    }
    if (ch === "[" && (k === schemeEnd || urlPart[k - 1] === "@")) {
      const close = urlPart.indexOf("]", k + 1);
      if (close >= 0) {
        k = close + 1;
        continue;
      }
    }
    if (ch === "," || ch === ";" || ch === "[" || ch === "]" || ch === "{" || ch === "}") {
      const hostStart = sawAt ? urlPart.lastIndexOf("@", k - 1) + 1 : schemeEnd;
      const candidate = urlPart.slice(hostStart, k);
      const portColon = getPortColonIndex(candidate);
      const base = portColon >= 0 ? candidate.slice(0, portColon) : candidate;
      const baseLooksLikeHost =
        base.includes(".") ||
        base.toLowerCase() === "localhost" ||
        base.startsWith("[") ||
        base.includes("{{");
      if (candidate && baseLooksLikeHost && VALID_AUTHORITY_HOST_RE.test(candidate)) {
        // Never split inside valid URL userinfo (`https://alice.smith:1234,Secret@proxy:8080`):
        // if an `@` appears later before `[/?#]`, split only when the suffix starts with another scheme
        // or an already-masked `REDACTED:REDACTED@` from `redactFreeTextProxyCredentials`.
        const rest = urlPart.slice(k);
        const restPathIdx = rest.search(/[/?#]/);
        const restPrePath = restPathIdx >= 0 ? rest.slice(0, restPathIdx) : rest;
        if (
          !restPrePath.includes("@") ||
          INLINE_REDACTED_PROXY_RE.test(rest) ||
          INLINE_NEXT_URL_RE.test(rest)
        ) {
          suffix = rest + suffix;
          urlPart = urlPart.slice(0, k);
        }
      }
      break;
    }
    k++;
  }

  // Count paired delimiters once in O(n) before peeling unmatched trailing punctuation/brackets.
  let openParen = 0;
  let closeParen = 0;
  let openBracket = 0;
  let closeBracket = 0;
  let openBrace = 0;
  let closeBrace = 0;
  for (let i = 0; i < urlPart.length; i++) {
    const c = urlPart[i];
    if (c === "(") openParen++;
    else if (c === ")") closeParen++;
    else if (c === "[") openBracket++;
    else if (c === "]") closeBracket++;
    else if (c === "{") openBrace++;
    else if (c === "}") closeBrace++;
  }
  while (urlPart.length > 0) {
    const last = urlPart[urlPart.length - 1];
    if (last === "." || last === "," || last === ";") {
      suffix = last + suffix;
      urlPart = urlPart.slice(0, -1);
    } else if (last === ")" && closeParen > openParen) {
      closeParen--;
      suffix = last + suffix;
      urlPart = urlPart.slice(0, -1);
    } else if (last === "]" && closeBracket > openBracket) {
      closeBracket--;
      suffix = last + suffix;
      urlPart = urlPart.slice(0, -1);
    } else if (last === "}" && closeBrace > openBrace) {
      closeBrace--;
      suffix = last + suffix;
      urlPart = urlPart.slice(0, -1);
    } else {
      break;
    }
  }
  return redactUrl(urlPart) + suffix;
}

function redactInlineUrlRun(run) {
  // Split a whitespace-free run at framed/comma/semicolon-separated subsequent schemed URLs in O(n),
  // e.g. `https://api.test,https://other.test?token=Demo42` or `{url1=https://a}{url2=https://u:p@b}`.
  const schemeRe = /(?:https?|socks[45]h?):\/\//gi;
  const starts = [];
  let sm;
  while ((sm = schemeRe.exec(run)) !== null) {
    starts.push(sm.index);
  }
  if (starts.length <= 1) {
    return redactSingleInlineUrl(run);
  }

  let out = "";
  let chunkStart = 0;
  for (let s = 1; s < starts.length; s++) {
    const schemeIdx = starts[s];
    // Walk left from `schemeIdx` across optional `key=` to see if a list/frame delimiter (`[,;[\]{}]`) precedes it.
    let p = schemeIdx - 1;
    if (p >= chunkStart && run[p] === "=") {
      p--;
      while (p >= chunkStart && /[a-zA-Z0-9_.-]/.test(run[p])) p--;
    }
    if (p >= chunkStart && /[,;[\]{}]/.test(run[p])) {
      while (p > chunkStart && /[,;[\]{}]/.test(run[p - 1])) p--;
      const piece = run.slice(chunkStart, p);
      const sep = run.slice(p, schemeIdx);
      out += INLINE_SCHEME_PREFIX_RE.test(piece) ? redactSingleInlineUrl(piece) : piece;
      out += sep;
      chunkStart = schemeIdx;
    }
  }
  const tail = run.slice(chunkStart);
  out += INLINE_SCHEME_PREFIX_RE.test(tail) ? redactSingleInlineUrl(tail) : tail;
  return out;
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

  // Redact free-text schemeless proxy credentials (`user:pass@host:port`, including arbitrary-length
  // usernames/passwords, Markdown backticks, parentheses/brackets, sentence-ending periods,
  // brackets/braces/`@` inside passwords, and Unicode hosts) in strict O(n) linear time.
  text = redactFreeTextProxyCredentials(text);

  // Redact inline URLs carrying secret query/fragment params or credentials, including multi-URL
  // comma/semicolon/bracket/brace runs without splitting inside valid URL userinfo.
  text = text.replace(/(?:https?|socks[45]h?):\/\/[^\s"'<>`]+/gi, (match) => redactInlineUrlRun(match));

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
  // When the payload is valid JSON, apply lossless token-level redaction so duplicate keys,
  // 17-19 digit Luhn PANs, large integer precision, `__proto__` keys, and property names are all handled safely.
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]")) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2)
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      if ((parsed && typeof parsed === "object") || typeof parsed === "string") {
        return redactJsonText(text, opts, null);
      }
    } catch {
      // fall through to text-level redaction
    }
  } else if (opts.redactPii === true && /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(trimmed)) {
    const intDigits = extractExactLuhnCandidateDigits(trimmed);
    if (intDigits && passesLuhn(intDigits)) {
      return text.replace(trimmed, "[REDACTED CARD]");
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
  redactJsonText,
  redactJsonValue,
  redactText,
  sanitizeCalloutInline,
  sanitizeTableCell,
  formatSafeCodeFence,
  formatSafeCalloutCodeFence,
};
