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

function isSecretQueryKey(key) {
  if (!key) return false;
  if (isSecretKeyName(key)) return true;
  if (key.includes("?")) {
    return key.split("?").some(isSecretKeyName);
  }
  return false;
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
      if (ch === "&" || ch === "#" || /\s/.test(ch) || (ch === "?" && (eqPos >= 0 || end === i + 1))) break;
      if (ch === "=" && eqPos < 0) eqPos = end;
      end++;
    }
    if (eqPos > i + 1) {
      const rawKey = text.slice(i + 1, eqPos);
      const decodedKey = tolerantDecodeQueryComponent(rawKey);
      if (isSecretQueryKey(decodedKey)) {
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

function hasNestedSecretPattern(s) {
  return Boolean(
    s && (s.includes("://") || (s.includes("?") && s.includes("=")) || (s.includes("@") && s.includes(":")))
  );
}

function scrubTailQueryValue(rawVal, depth = 0) {
  if (!rawVal || depth >= 4) return rawVal;
  let out = rawVal;
  if (hasNestedSecretPattern(out)) {
    out = scrubNestedUrlText(out, depth);
  }
  if (out.includes("%")) {
    const decoded = tolerantDecodeQueryComponent(out);
    if (decoded !== out && hasNestedSecretPattern(decoded)) {
      const scrubbed = scrubNestedUrlText(decoded, depth);
      if (scrubbed !== decoded) {
        return encodeURIComponent(scrubbed);
      }
    }
  }
  return out;
}

/**
 * Splits a pre-path `?search#hash` tail into search and hash components and scrubs any ambiguous
 * `@host[:port]` component while preserving keyed `?k=v` segments and scrubbing keyless `?` segments
 * individually when only `#hash` is ambiguous. Returns `null` if no ambiguous `@host` was found.
 */
function scrubPrePathTail(rawTail, opts) {
  if (!rawTail || !rawTail.includes("@")) return null;
  const depth = opts.depth || 0;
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
    // Inspect each `&` segment (and chained `?` sub-segments, including before the first `=` and
    // leading `?` like `&?code=`) individually, reusing already-scrubbed parsed entries when available
    // to prevent exponential re-recursion and preserve redacted keys/values.
    const rawAmpSegs = rawSearch.slice(1).split("&");
    let modified = false;
    let entryIdx = 0;
    const outAmpSegs = rawAmpSegs.map((ampSeg) => {
      if (!ampSeg) return ampSeg;
      const entry =
        opts.scrubbedEntries && entryIdx < opts.scrubbedEntries.length ? opts.scrubbedEntries[entryIdx] : null;
      const origEntry =
        opts.origEntries && entryIdx < opts.origEntries.length ? opts.origEntries[entryIdx] : null;
      entryIdx++;
      if (ampSeg.includes("?")) {
        const firstEq = ampSeg.indexOf("=");
        const wholeKeySecret =
          firstEq > 0 && isSecretQueryKey(tolerantDecodeQueryComponent(ampSeg.slice(0, firstEq)));
        const parts = ampSeg.split(/(\?)/);
        let subChanged = false;
        let sawFirstEqPart = false;
        for (let idx = 0; idx < parts.length; idx += 2) {
          const sub = parts[idx];
          if (!sub) continue;
          const subEq = sub.indexOf("=");
          if (subEq < 0) {
            parts[idx] = "[REDACTED]";
            subChanged = true;
          } else {
            const isFirstEqHere = !sawFirstEqPart;
            sawFirstEqPart = true;
            const subKey = tolerantDecodeQueryComponent(sub.slice(0, subEq));
            if (isSecretQueryKey(subKey) || (isFirstEqHere && wholeKeySecret)) {
              parts[idx] = `${sub.slice(0, subEq + 1)}[REDACTED]`;
              parts.length = idx + 1;
              subChanged = true;
              break;
            }
            const subVal = sub.slice(subEq + 1);
            const scrubbedSubVal = scrubTailQueryValue(subVal, depth);
            if (scrubbedSubVal !== subVal) {
              parts[idx] = `${sub.slice(0, subEq + 1)}${scrubbedSubVal}`;
              subChanged = true;
            }
          }
        }
        if (subChanged) {
          modified = true;
          return parts.join("");
        }
        return ampSeg;
      }
      const eqIdx = ampSeg.indexOf("=");
      if (eqIdx < 0) {
        modified = true;
        return "[REDACTED]";
      }
      if (entry && origEntry) {
        const rawKey = ampSeg.slice(0, eqIdx);
        const rawVal = ampSeg.slice(eqIdx + 1);
        const [sk, sv] = entry;
        const [ok, ov] = origEntry;
        if (sk !== ok || sv !== ov) {
          modified = true;
          const outK = sk === ok ? rawKey : rawKey.includes("%") ? encodeURIComponent(sk) : sk;
          const outV = sv === ov ? rawVal : rawVal.includes("%") ? encodeURIComponent(sv) : sv;
          return `${outK}=${outV}`;
        }
        return ampSeg;
      }
      const rawKey = ampSeg.slice(0, eqIdx);
      const key = tolerantDecodeQueryComponent(rawKey);
      const scrubbedKey = scrubTailQueryValue(rawKey, depth);
      if (isSecretQueryKey(key)) {
        modified = true;
        return `${scrubbedKey}=[REDACTED]`;
      }
      const segVal = ampSeg.slice(eqIdx + 1);
      const scrubbedVal = scrubTailQueryValue(segVal, depth);
      if (scrubbedKey !== rawKey || scrubbedVal !== segVal) {
        modified = true;
        return `${scrubbedKey}=${scrubbedVal}`;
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

function redactAuthorityCredentials(str, hasScheme, depth = 0) {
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
      // When a password contains `@` before `?`/`#` and `/` (e.g. `user:Sec@ret?foo=1/2@proxy.corp`),
      // do not mistake single-label `ret` for the host when `pathTail` holds the real `@host`.
      if (
        qPos < prePath.length &&
        pathTail.includes("@") &&
        firstColonIdx >= 0 &&
        firstColonIdx < atIdx &&
        !looksLikeHostLabel(hostSeg)
      ) {
        continue;
      }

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
            depth,
          });
          if (scrubbed !== null) {
            const safeHost = baseIsMultiLabelOrLocal ? hostBeforeQH : "REDACTED";
            return str.slice(0, start) + safeHost + (hasScheme ? "/" : "") + scrubbed;
          }
        }
        // Non-port password containing `/` after `?`/`#` before `@host` (including email usernames like
        // `alice@corp.test:SecretPass?foo=1/2@proxy.corp`): stop at the FIRST valid authority `@host`
        // before any trailing `/path?email=a@evil.test` so destination host is never spoofed.
        if (hostBeforeQH.includes(":") && !VALID_AUTHORITY_HOST_RE.test(hostBeforeQH)) {
          let pickedAt = -1;
          let pickedHost = "";
          let pickedRest = "";
          for (let pos = pathTail.indexOf("@"); pos >= 0; pos = pathTail.indexOf("@", pos + 1)) {
            let endHost = pos + 1;
            while (endHost < pathTail.length && !/[/?#]/.test(pathTail[endHost])) endHost++;
            const nextAt = pathTail.indexOf("@", pos + 1);
            if (nextAt >= 0 && nextAt < endHost) continue;
            const candHost = pathTail.slice(pos + 1, endHost);
            if (candHost && VALID_AUTHORITY_HOST_RE.test(candHost)) {
              pickedAt = pos;
              pickedHost = candHost;
              pickedRest = pathTail.slice(endHost);
              break;
            }
          }
          if (pickedAt >= 0) {
            const userPart = hostBeforeQH.slice(0, hostBeforeQH.indexOf(":"));
            return str.slice(0, start) + `${userPart ? "REDACTED" : ""}:REDACTED@${pickedHost}${pickedRest}`;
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
    // Because `?`/`#` occurs before `slashIdx`, `pathTail` is part of the query/fragment, not a URL path.
    const fullQueryHashTail = prePath.slice(qIdx) + pathTail;
    if (beforeQ.startsWith("[")) {
      if (VALID_AUTHORITY_HOST_RE.test(beforeQ)) {
        const scrubbed = scrubPrePathTail(fullQueryHashTail, {
          hostIsMultiLabelOrLocal: true,
          hadCredentials: false,
        });
        if (scrubbed !== null) {
          return str.slice(0, start) + beforeQ + (hasScheme ? "/" : "") + scrubbed;
        }
      }
      return str;
    }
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
      if (afterQ.includes("=") || !hostHasPort) {
        const scrubbed = scrubPrePathTail(fullQueryHashTail, {
          hostIsMultiLabelOrLocal: false,
          hadCredentials: false,
        });
        if (scrubbed !== null) {
          return str.slice(0, start) + "REDACTED" + (hasScheme ? "/" : "") + scrubbed;
        }
        return str;
      }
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
      if (afterQ.includes("=") && !hostHasPort) {
        const scrubbed = scrubPrePathTail(fullQueryHashTail, {
          hostIsMultiLabelOrLocal: false,
          hadCredentials: false,
        });
        if (scrubbed !== null) {
          return str.slice(0, start) + "REDACTED" + (hasScheme ? "/" : "") + scrubbed;
        }
        if (PORT_VALUE_RE.test(portCandidate)) {
          return str;
        }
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

function scrubNestedUrlText(str, depth) {
  if (!str || depth >= 4) return str;
  let out = str;
  if (out.includes("@") && out.includes(":")) {
    out = redactFreeTextProxyCredentials(out);
  }
  if (out.includes("://")) {
    out = out.replace(/(?:https?|socks[45]h?):\/\/[^\s"'<>`]+/gi, (m, offset) => {
      let wsPos = offset - 1;
      const minPos = Math.max(0, offset - 256);
      while (wsPos >= minPos && !/\s/.test(out[wsPos])) wsPos--;
      const lead = wsPos + 1 < offset ? out.slice(wsPos + 1, offset) : "";
      return redactInlineUrlRun(m, lead, depth + 1);
    });
  }
  if (out.includes("?") && out.includes("=")) {
    out = redactQueryLikePairs(out);
  }
  return out;
}

function scrubFallbackSegmentPart(part, depth) {
  if (!part || depth >= 4) return part;
  let out = part;
  if (hasNestedSecretPattern(out)) {
    out = scrubNestedUrlText(out, depth);
  }
  if (out.includes("%")) {
    const decoded = tolerantDecodeQueryComponent(out);
    if (decoded !== out && hasNestedSecretPattern(decoded)) {
      const scrubbed = scrubNestedUrlText(decoded, depth);
      if (scrubbed !== decoded) {
        return encodeURIComponent(scrubbed);
      }
    }
  }
  return out;
}

function scrubFallbackQueryHash(urlStr, depth) {
  if (!urlStr || depth >= 4) return urlStr;
  const qh = urlStr.search(/[?#]/);
  if (qh < 0) return urlStr;
  const prefix = urlStr.slice(0, qh);
  const hashIdx = urlStr.indexOf("#", qh);
  const queryPart = urlStr[qh] === "?" ? (hashIdx >= 0 ? urlStr.slice(qh, hashIdx) : urlStr.slice(qh)) : "";
  const hashPart = hashIdx >= 0 ? urlStr.slice(hashIdx) : "";

  let nextQuery = queryPart;
  if (queryPart.length > 1) {
    const segs = queryPart.slice(1).split("&");
    let qChanged = false;
    const outSegs = segs.map((seg) => {
      if (!seg) return seg;
      const eq = seg.indexOf("=");
      if (eq < 0) {
        const s = scrubFallbackSegmentPart(seg, depth);
        if (s !== seg) qChanged = true;
        return s;
      }
      const rk = seg.slice(0, eq);
      const rv = seg.slice(eq + 1);
      const sk = scrubFallbackSegmentPart(rk, depth);
      const sv = scrubFallbackSegmentPart(rv, depth);
      if (sk !== rk || sv !== rv) qChanged = true;
      return `${sk}=${sv}`;
    });
    if (qChanged) nextQuery = "?" + outSegs.join("&");
  }

  let nextHash = hashPart;
  if (hashPart.length > 1) {
    if (
      hashPart.includes("@") &&
      hashPart.includes(":") &&
      hasAmbiguousAtHost(hashPart, { hostIsMultiLabelOrLocal: true, hadCredentials: false })
    ) {
      nextHash = "#[REDACTED]";
    } else {
      let body = hashPart.slice(1);
      if (hasNestedSecretPattern(body)) {
        body = scrubNestedUrlText(body, depth);
      }
      if (body.includes("=")) {
        const hSegs = body.split("&");
        let hChanged = false;
        const outH = hSegs.map((seg) => {
          const eq = seg.indexOf("=");
          if (eq < 0) {
            const s = scrubFallbackSegmentPart(seg, depth);
            if (s !== seg) hChanged = true;
            return s;
          }
          const rk = seg.slice(0, eq);
          const rv = seg.slice(eq + 1);
          const sk = scrubFallbackSegmentPart(rk, depth);
          const sv = scrubFallbackSegmentPart(rv, depth);
          if (sk !== rk || sv !== rv) hChanged = true;
          return `${sk}=${sv}`;
        });
        if (hChanged) body = outH.join("&");
      } else if (body.includes("%")) {
        const decoded = tolerantDecodeQueryComponent(body);
        if (decoded !== body) {
          let tmp = decoded.includes("=") ? redactQueryLikePairs("#" + decoded).slice(1) : decoded;
          if (hasNestedSecretPattern(tmp)) tmp = scrubNestedUrlText(tmp, depth);
          if (tmp !== decoded) body = encodeURIComponent(tmp);
        }
      }
      nextHash = "#" + body;
    }
  }

  return nextQuery !== queryPart || nextHash !== hashPart ? prefix + nextQuery + nextHash : urlStr;
}

function redactUrl(rawUrl, depth = 0) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  // Schemeless host/proxy credentials like `user:pass@proxy.corp:8080` (including `@`, `#`, `?` in passwords
  // and Unicode/templated hosts) must NOT be passed to `new URL()`, which misparses `user:` as a URL scheme.
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rawUrl)) {
    return scrubFallbackQueryHash(redactQueryLikePairs(redactAuthorityCredentials(rawUrl, false, depth)), depth);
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
    // Single-pass O(n) query traversal (avoids O(k^2) searchParams.getAll per key) covering secret keys
    // (including `?`-delimited keys like `?oauth?code=`), nested URLs in both keys and values, and proxies.
    const entries = Array.from(parsed.searchParams.entries());
    let queryChanged = false;
    const nextEntries = [];
    for (let idx = 0; idx < entries.length; idx++) {
      const [k, v] = entries[idx];
      let nextK = k;
      if (depth < 4 && k && (k.includes("://") || (k.includes("@") && k.includes(":")))) {
        nextK = scrubNestedUrlText(k, depth);
        if (nextK !== k) queryChanged = true;
      }
      if (isSecretQueryKey(k)) {
        nextEntries.push([nextK, "[REDACTED]"]);
        queryChanged = true;
      } else {
        let nextV = v;
        if (depth < 4 && hasNestedSecretPattern(v)) {
          nextV = scrubNestedUrlText(v, depth);
          if (nextV !== v) queryChanged = true;
        }
        nextEntries.push([nextK, nextV]);
      }
    }
    if (queryChanged) {
      parsed.search = new URLSearchParams(nextEntries).toString();
      changed = true;
    }
    // Redact OAuth2 / implicit fragment parameters like #access_token=... and nested URLs/proxies in #fragments.
    // Check rawHash for ambiguous `@host:port` BEFORE scrubbing or URLSearchParams rewriting percent-encodes `@`.
    if (parsed.hash && parsed.hash.length > 1) {
      if (
        rawHash.includes("@") &&
        rawHash.includes(":") &&
        hasAmbiguousAtHost(rawHash, { hostIsMultiLabelOrLocal: true, hadCredentials: false })
      ) {
        parsed.hash = "#[REDACTED]";
        changed = true;
      } else {
        // First scrub raw nested URLs/proxies BEFORE URLSearchParams splits on `=`/`&` inside nested passwords
        // (e.g. `#next=https://u:CANARY&b@b.test/p` or `#https://u:CANARY=a@b.test/p`).
        let fragWork = parsed.hash.slice(1);
        if (depth < 4 && (fragWork.includes("://") || (fragWork.includes("@") && fragWork.includes(":")))) {
          const preScrubbed = scrubNestedUrlText(fragWork, depth);
          if (preScrubbed !== fragWork) {
            fragWork = preScrubbed;
            parsed.hash = "#" + fragWork;
            changed = true;
          }
        }
        if (fragWork.includes("=")) {
          const fragParams = new URLSearchParams(fragWork);
          const fragEntries = Array.from(fragParams.entries());
          let fragChanged = false;
          const nextFrag = [];
          for (let idx = 0; idx < fragEntries.length; idx++) {
            const [fk, fv] = fragEntries[idx];
            let nextFk = fk;
            if (depth < 4 && fk && (fk.includes("://") || (fk.includes("@") && fk.includes(":")))) {
              nextFk = scrubNestedUrlText(fk, depth);
              if (nextFk !== fk) fragChanged = true;
            }
            if (isSecretQueryKey(fk)) {
              nextFrag.push([nextFk, "[REDACTED]"]);
              fragChanged = true;
            } else {
              let nextFv = fv;
              if (depth < 4 && hasNestedSecretPattern(fv)) {
                nextFv = scrubNestedUrlText(fv, depth);
                if (nextFv !== fv) fragChanged = true;
              }
              nextFrag.push([nextFk, nextFv]);
            }
          }
          if (fragChanged) {
            parsed.hash = "#" + new URLSearchParams(nextFrag).toString();
            changed = true;
          }
        } else if (depth < 4 && fragWork.includes("%")) {
          const decodedFrag = tolerantDecodeQueryComponent(fragWork);
          if (decodedFrag !== fragWork) {
            let tmp = decodedFrag.includes("=") ? redactQueryLikePairs("#" + decodedFrag).slice(1) : decodedFrag;
            if (hasNestedSecretPattern(tmp)) {
              tmp = scrubNestedUrlText(tmp, depth);
            }
            if (tmp !== decodedFrag) {
              parsed.hash = "#" + encodeURIComponent(tmp);
              changed = true;
            }
          }
        }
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
        scrubbedEntries: nextEntries,
        origEntries: entries,
        depth,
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
    return scrubFallbackQueryHash(redactQueryLikePairs(redactAuthorityCredentials(rawUrl, true, depth)), depth);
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

const QUERY_PARAM_ASSIGN_RE = /^[a-zA-Z_][a-zA-Z0-9_.-]*=[^=]/;

function isOutsideSchemeAuthority(text, spanStart, credStart, atPos, matchEnd, outerFrames) {
  const prefix = text.slice(spanStart, credStart);
  if (!prefix) return false;
  if (prefix.includes("?") || prefix.includes("#")) return true;
  const outerBracketDepth = outerFrames ? outerFrames.bracket : 0;
  const outerBraceDepth = outerFrames ? outerFrames.brace : 0;
  let bDepth = 0;
  let cDepth = 0;
  let openFrameIdx = -1;
  let openFrameChar = "";
  let firstCommaSemi = -1;
  for (let i = 0; i < prefix.length; i++) {
    const ch = prefix[i];
    if (ch === "[") {
      if (bDepth === 0 && cDepth === 0) {
        openFrameIdx = i;
        openFrameChar = "[";
      }
      bDepth++;
    } else if (ch === "]") {
      if (bDepth === 0) {
        if (outerBracketDepth > 0 && text[matchEnd] !== "/") return true;
        continue;
      }
      bDepth--;
      if (bDepth === 0 && cDepth === 0) openFrameIdx = -1;
    } else if (ch === "{") {
      if (bDepth === 0 && cDepth === 0) {
        openFrameIdx = i;
        openFrameChar = "{";
      }
      cDepth++;
    } else if (ch === "}") {
      if (cDepth === 0) {
        if (outerBraceDepth > 0 && text[matchEnd] !== "/") return true;
        continue;
      }
      cDepth--;
      if (bDepth === 0 && cDepth === 0) openFrameIdx = -1;
    } else if ((ch === "," || ch === ";") && firstCommaSemi < 0 && bDepth === 0 && cDepth === 0) {
      firstCommaSemi = i;
    }
  }
  // Fail closed whenever a host candidate could be `user:numericPass` (only no `:`, IPv6 `[...]`, or `{{template}}`
  // are unambiguous standalone hosts) and never split when `@host:port` is immediately followed by a URL `/path`.
  const isUnambiguousHost = (s) =>
    Boolean(s) &&
    (!s.includes(":") || s.startsWith("[") || s.includes("{{")) &&
    looksLikeHostLabel(s) &&
    VALID_AUTHORITY_HOST_RE.test(s);

  // An open `[`/`{` after a host (e.g. `https://api.corp:8443[u:p@proxy:3128]`) separates the proxy
  // ONLY if the frame stays open across `atPos`, closes within the current non-path segment after `matchEnd`,
  // and accounts for any outer `[`/`{` opened anywhere earlier before `scheme://`.
  if ((bDepth > 0 || cDepth > 0) && openFrameIdx > 0 && text[matchEnd] !== "/") {
    let bd = bDepth;
    let cd = cDepth;
    for (let i = credStart; i < atPos; i++) {
      const ch = text[i];
      if (ch === "[") bd++;
      else if (ch === "]" && bd > 0) bd--;
      else if (ch === "{") cd++;
      else if (ch === "}" && cd > 0) cd--;
    }
    if (bd > 0 || cd > 0) {
      const beforeOpen = prefix.slice(0, openFrameIdx);
      const expectedClose = openFrameChar === "[" ? "]" : "}";
      if (looksLikeHostLabel(beforeOpen) && VALID_AUTHORITY_HOST_RE.test(beforeOpen)) {
        const outerDepth = openFrameChar === "[" ? outerBracketDepth : outerBraceDepth;
        let needed = (openFrameChar === "[" ? bd : cd) + outerDepth;
        const limit = Math.min(text.length, matchEnd + 256);
        for (let ci = matchEnd; ci < limit; ci++) {
          const c = text[ci];
          if (c === openFrameChar) {
            needed++;
          } else if (c === expectedClose) {
            needed--;
            if (needed === 0) return true;
          } else if (/[/;,\s"'<>`]/.test(c)) {
            break;
          }
        }
      }
    }
  }
  // A `,` or `;` separates a standalone URL from a following proxy ONLY when the host before the separator
  // cannot be confused with `user:numericPass` and `@host:port` is not followed by a URL `/path`.
  if (firstCommaSemi > 0 && text[matchEnd] !== "/") {
    const beforeSep = prefix.slice(0, firstCommaSemi);
    if (isUnambiguousHost(beforeSep)) {
      return true;
    }
  }
  return false;
}

function redactFreeTextProxyCredentials(text, allowTailScrub = true) {
  if (!text || !text.includes("@") || !text.includes(":")) return text;
  const hostRe = new RegExp(FREE_TEXT_PROXY_HOST_SOURCE, "g");
  let out = "";
  let cursor = 0;
  let scanFloor = 0;
  let noAmbigTailUntil = 0;
  // Monotonic O(n) tracker of unmatched outer `[` and `{` frames before any `scheme://`.
  let outerFrameCursor = 0;
  let outerBracketDepth = 0;
  let outerBraceDepth = 0;
  let m;
  while ((m = hostRe.exec(text)) !== null) {
    const atPos = m.index;
    const matchEnd = atPos + m[0].length;
    // Walk left across all password characters (including literal `&`, `=`, `:` inside passwords).
    let p = atPos - 1;
    while (p >= scanFloor && !/[/\s"'<>()`]/.test(text[p])) {
      p--;
    }
    const spanStart = p + 1;

    // Bounded O(span) check for a URL query string (`?...&...`) strictly inside `[spanStart, atPos)`:
    // advance past `&` only when `?` precedes any non-host `:` and a preceding `k=v` segment is followed
    // by a new `key=val` parameter (or a keyless `user:pass` when the prior param did not already start `u:p`).
    let searchStart = spanStart;
    let firstQInSpan = -1;
    let sawColonBeforeQ = false;
    for (let qi = spanStart; qi < atPos; qi++) {
      const c = text[qi];
      if (c === "?") {
        firstQInSpan = qi;
        break;
      }
      if (c === ":") sawColonBeforeQ = true;
    }
    const isSchemeHostBeforeQ =
      firstQInSpan > spanStart &&
      spanStart >= 3 &&
      text.slice(spanStart - 3, spanStart) === "://" &&
      VALID_AUTHORITY_HOST_RE.test(text.slice(spanStart, firstQInSpan));
    if (firstQInSpan >= 0 && (!sawColonBeforeQ || isSchemeHostBeforeQ)) {
      let segStart = firstQInSpan + 1;
      let prevSegHadEq = false;
      let prevSegHadColonAfterEq = false;
      let scan = segStart;
      while (scan < atPos) {
        let segEnd = scan;
        while (segEnd < atPos && text[segEnd] !== "&") segEnd++;
        const seg = text.slice(scan, segEnd);
        const segEq = seg.indexOf("=");
        const segColon = seg.indexOf(":");
        if (scan > firstQInSpan + 1 && prevSegHadEq) {
          const looksLikeKeylessCred = segColon > 0 && (segEq < 0 || segColon < segEq);
          if (QUERY_PARAM_ASSIGN_RE.test(seg) || (!prevSegHadColonAfterEq && looksLikeKeylessCred)) {
            segStart = scan;
          }
        }
        prevSegHadEq = segEq >= 0;
        prevSegHadColonAfterEq = segEq >= 0 && segColon > segEq;
        scan = segEnd + 1;
      }
      if (segStart > firstQInSpan + 1) {
        searchStart = segStart;
      }
    }

    // Single forward scan over [searchStart, atPos) to find the leftmost valid `user:pass` of any length.
    let credStart = -1;
    let pos = searchStart;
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
      let insideSchemeAuthority = false;
      if (spanStart >= 3 && text.slice(spanStart - 3, spanStart) === "://") {
        const schemePos = spanStart - 3;
        while (outerFrameCursor < schemePos) {
          const fc = text[outerFrameCursor++];
          if (fc === "[") outerBracketDepth++;
          else if (fc === "]" && outerBracketDepth > 0) outerBracketDepth--;
          else if (fc === "{") outerBraceDepth++;
          else if (fc === "}" && outerBraceDepth > 0) outerBraceDepth--;
        }
        insideSchemeAuthority = !isOutsideSchemeAuthority(text, spanStart, credStart, atPos, matchEnd, {
          bracket: outerBracketDepth,
          brace: outerBraceDepth,
        });
      }
      if (!insideSchemeAuthority) {
        out += text.slice(cursor, credStart) + "REDACTED:REDACTED" + m[0];
        cursor = matchEnd;
        // If `?` or `#` immediately follows the matched proxy host (e.g. `proxy=u:ab@host:123?Demo42@real.test:8080`),
        // track brace/bracket depth in strict O(n) to scrub any ambiguous `@host` tail without crossing outer frames.
        if (allowTailScrub && (text[matchEnd] === "?" || text[matchEnd] === "#") && matchEnd >= noAmbigTailUntil) {
          let tailEnd = matchEnd + 1;
          let braceDepth = 0;
          let bracketDepth = 0;
          while (tailEnd < text.length) {
            const tc = text[tailEnd];
            if (tc === "{") {
              braceDepth++;
              tailEnd++;
              continue;
            }
            if (tc === "[") {
              bracketDepth++;
              tailEnd++;
              continue;
            }
            if (tc === "}") {
              if (braceDepth === 0) break;
              braceDepth--;
              tailEnd++;
              continue;
            }
            if (tc === "]") {
              if (bracketDepth === 0) break;
              bracketDepth--;
              tailEnd++;
              continue;
            }
            if (/[\s"'<>`)]/.test(tc)) break;
            if ((tc === "," || tc === ";") && braceDepth === 0 && bracketDepth === 0) break;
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
const INLINE_REDACTED_PROXY_STICKY_RE = /[,;[\]{})]+(?:[a-zA-Z0-9_.-]+=)?REDACTED(?::REDACTED)?@/y;
const INLINE_NEXT_URL_STICKY_RE = /[,;[\]{})]+(?:[a-zA-Z0-9_.-]+[=:])?(?:https?|socks[45]h?):\/\//iy;

function redactOneInlineUrlAt(rawMatch, startPos, depth) {
  const len = rawMatch.length;
  const schemeIdx = rawMatch.indexOf("://", startPos);
  if (schemeIdx < 0) return { text: rawMatch.slice(startPos), nextPos: len };
  const schemeEnd = schemeIdx + 3;
  let prePathEnd = schemeEnd;
  while (prePathEnd < len) {
    const c = rawMatch[prePathEnd];
    if (c === "/" || c === "?" || c === "#") break;
    prePathEnd++;
  }
  let lastPrePathAt = -1;
  for (let i = prePathEnd - 1; i >= schemeEnd; i--) {
    if (rawMatch[i] === "@") {
      lastPrePathAt = i;
      break;
    }
  }
  let lastAtPos = -1;
  let skipUntilAt = false;
  let noMoreDoubleCloseBrace = false;
  let noMoreCloseBracket = false;
  let splitAt = len;
  let k = schemeEnd;
  while (k < prePathEnd) {
    const ch = rawMatch[k];
    if (ch === "@") {
      lastAtPos = k;
      skipUntilAt = false;
      k++;
      continue;
    }
    if (skipUntilAt) {
      k++;
      continue;
    }
    if (ch === "{" && rawMatch[k + 1] === "{" && !noMoreDoubleCloseBrace) {
      let close = -1;
      for (let ci = k + 2; ci + 1 < prePathEnd; ci++) {
        if (rawMatch[ci] === "}" && rawMatch[ci + 1] === "}") {
          close = ci;
          break;
        }
      }
      if (close >= 0) {
        k = close + 2;
        continue;
      }
      noMoreDoubleCloseBrace = true;
    }
    if (ch === "[" && (k === schemeEnd || rawMatch[k - 1] === "@") && !noMoreCloseBracket) {
      let close = -1;
      for (let ci = k + 1; ci < prePathEnd; ci++) {
        if (rawMatch[ci] === "]") {
          close = ci;
          break;
        }
      }
      if (close >= 0) {
        k = close + 1;
        continue;
      }
      noMoreCloseBracket = true;
    }
    if (
      ch === "," ||
      ch === ";" ||
      ch === "[" ||
      ch === "]" ||
      ch === "{" ||
      ch === "}" ||
      ch === ")" ||
      (ch === "&" && lastPrePathAt >= 0 && k > lastPrePathAt)
    ) {
      const hostStart = lastAtPos >= 0 ? lastAtPos + 1 : schemeEnd;
      const candidate = rawMatch.slice(hostStart, k);
      const portColon = getPortColonIndex(candidate);
      const base = portColon >= 0 ? candidate.slice(0, portColon) : candidate;
      const baseLooksLikeHost =
        base.includes(".") ||
        base.toLowerCase() === "localhost" ||
        base.startsWith("[") ||
        base.includes("{{");
      if (candidate && baseLooksLikeHost && VALID_AUTHORITY_HOST_RE.test(candidate)) {
        const hasLaterPrePathAt = k < lastPrePathAt;
        let canSplit = !hasLaterPrePathAt;
        if (!canSplit) {
          INLINE_REDACTED_PROXY_STICKY_RE.lastIndex = k;
          INLINE_NEXT_URL_STICKY_RE.lastIndex = k;
          canSplit =
            INLINE_REDACTED_PROXY_STICKY_RE.test(rawMatch) ||
            INLINE_NEXT_URL_STICKY_RE.test(rawMatch);
        }
        if (canSplit) {
          splitAt = k;
          break;
        }
      }
      skipUntilAt = true;
    }
    k++;
  }

  // Count paired delimiters once over [startPos, splitAt) before peeling unmatched trailing punctuation/brackets.
  let urlEnd = splitAt;
  let openParen = 0;
  let closeParen = 0;
  let openBracket = 0;
  let closeBracket = 0;
  let openBrace = 0;
  let closeBrace = 0;
  for (let i = startPos; i < urlEnd; i++) {
    const c = rawMatch[i];
    if (c === "(") openParen++;
    else if (c === ")") closeParen++;
    else if (c === "[") openBracket++;
    else if (c === "]") closeBracket++;
    else if (c === "{") openBrace++;
    else if (c === "}") closeBrace++;
  }
  while (urlEnd > startPos) {
    const last = rawMatch[urlEnd - 1];
    if (last === "." || last === "," || last === ";") {
      urlEnd--;
    } else if (last === ")" && closeParen > openParen) {
      closeParen--;
      urlEnd--;
    } else if (last === "]" && closeBracket > openBracket) {
      closeBracket--;
      urlEnd--;
    } else if (last === "}" && closeBrace > openBrace) {
      closeBrace--;
      urlEnd--;
    } else {
      break;
    }
  }
  return { text: redactUrl(rawMatch.slice(startPos, urlEnd), depth), nextPos: urlEnd };
}

function redactSingleInlineUrl(rawMatch, depth = 0) {
  const len = rawMatch.length;
  const first = redactOneInlineUrlAt(rawMatch, 0, depth);
  if (first.nextPos >= len) return first.text;
  // Mask secret query/fragment values across the whole unconsumed suffix first so values like
  // `?code=https://c.test/private` are not split across a nested scheme boundary.
  const suffix = redactQueryLikePairs(rawMatch.slice(first.nextPos));
  const suffixLen = suffix.length;
  const schemeRe = /(?:https?|socks[45]h?):\/\//gi;
  let out = first.text;
  let pos = 0;
  const scrubGap = (gap) => {
    if (!gap) return gap;
    let g = gap;
    const hashIdx = g.indexOf("#");
    if (hashIdx >= 0) {
      const rawFrag = g.slice(hashIdx);
      if (
        rawFrag.includes("@") &&
        rawFrag.includes(":") &&
        hasAmbiguousAtHost(rawFrag, { hostIsMultiLabelOrLocal: true, hadCredentials: false })
      ) {
        g = g.slice(0, hashIdx) + "#[REDACTED]";
      }
    }
    if (g.includes("=") && g.includes("@") && g.includes(":")) {
      g = g.replace(/([?&][^=&#\s]+=)([^&#\s]*:[^&#\s]*@[^&#\s]+)/g, (_m, kPart, vPart) => {
        return kPart + redactAuthorityCredentials(vPart, false, depth);
      });
    }
    if (depth < 4 && g.includes("%")) {
      const dec = tolerantDecodeQueryComponent(g);
      if (dec !== g && hasNestedSecretPattern(dec)) {
        const scrubbed = scrubNestedUrlText(dec, depth);
        if (scrubbed !== dec) g = scrubbed;
      }
    }
    return g;
  };
  while (pos < suffixLen) {
    schemeRe.lastIndex = pos;
    const m = schemeRe.exec(suffix);
    if (!m) {
      out += scrubGap(suffix.slice(pos));
      break;
    }
    out += scrubGap(suffix.slice(pos, m.index));
    const step = redactOneInlineUrlAt(suffix, m.index, depth);
    out += step.text;
    pos = step.nextPos > m.index ? step.nextPos : m.index + m[0].length;
  }
  return out;
}

function isCompleteUrlPiece(piece) {
  if (!INLINE_SCHEME_PREFIX_RE.test(piece)) return true;
  const schemeEnd = piece.indexOf("://") + 3;
  if (piece.indexOf("/", schemeEnd) >= 0) return true;
  const qhIdx = piece.slice(schemeEnd).search(/[?#]/);
  const auth = qhIdx >= 0 ? piece.slice(schemeEnd, schemeEnd + qhIdx) : piece.slice(schemeEnd);
  const lastAt = auth.lastIndexOf("@");
  const host = lastAt >= 0 ? auth.slice(lastAt + 1) : auth;
  return Boolean(host) && VALID_AUTHORITY_HOST_RE.test(host);
}

function getOuterFrameClosers(prefix) {
  let pOpen = 0;
  let bOpen = 0;
  let cOpen = 0;
  for (let i = 0; i < prefix.length; i++) {
    const ch = prefix[i];
    if (ch === "(") pOpen++;
    else if (ch === ")" && pOpen > 0) pOpen--;
    else if (ch === "[") bOpen++;
    else if (ch === "]" && bOpen > 0) bOpen--;
    else if (ch === "{") cOpen++;
    else if (ch === "}" && cOpen > 0) cOpen--;
  }
  return { paren: pOpen > 0, bracket: bOpen > 0, brace: cOpen > 0 };
}

function redactInlineUrlRun(run, leadingTokenPrefix = "", depth = 0) {
  // Split a whitespace-free run at framed/comma/semicolon-separated subsequent schemed URLs in O(n),
  // preserving balanced host delimiters (IPv6 `[::1]`, `{{port}}`), never splitting an outer URL's
  // `?query`/`#fragment` on `,`/`;`, and handling `()`, `[]`, `{}`, adjacent Markdown links `)[label](`, and `key=`/`key:`.
  const schemeRe = /(?:https?|socks[45]h?):\/\//gi;
  const starts = [];
  let sm;
  while ((sm = schemeRe.exec(run)) !== null) {
    starts.push(sm.index);
  }
  if (starts.length <= 1) {
    return redactSingleInlineUrl(run, depth);
  }

  const n = run.length;
  // Precompute exact matching opener index for every `)`, `]`, `}` and next `?`/`#` index in O(n).
  const matchOpen = new Int32Array(n).fill(-1);
  const pStack = [];
  const bStack = [];
  const cStack = [];
  for (let i = 0; i < n; i++) {
    const ch = run[i];
    if (ch === "(") pStack.push(i);
    else if (ch === ")" && pStack.length > 0) matchOpen[i] = pStack.pop();
    else if (ch === "[") bStack.push(i);
    else if (ch === "]" && bStack.length > 0) matchOpen[i] = bStack.pop();
    else if (ch === "{") cStack.push(i);
    else if (ch === "}" && cStack.length > 0) matchOpen[i] = cStack.pop();
  }
  const nextQH = new Int32Array(n + 1);
  nextQH[n] = n;
  for (let i = n - 1; i >= 0; i--) {
    const ch = run[i];
    nextQH[i] = ch === "?" || ch === "#" ? i : nextQH[i + 1];
  }

  const outerClosers = getOuterFrameClosers(leadingTokenPrefix);

  function isUnmatchedFrameClose(idx, chunkStart) {
    const ch = run[idx];
    if (ch !== ")" && ch !== "]" && ch !== "}") return false;
    const openIdx = matchOpen[idx];
    if (openIdx >= chunkStart) return false;
    if (openIdx >= 0) return true; // matched an opener inside `run` BEFORE `chunkStart`
    if (ch === ")") return outerClosers.paren;
    if (ch === "]") return outerClosers.bracket;
    return outerClosers.brace;
  }

  let out = "";
  let chunkStart = 0;
  // Monotonic O(n) tracker for whether a nested query/fragment parameter immediately before `,`/`;` is secret.
  let paramScan = 0;
  let curParamStart = 0;
  let curParamEq = -1;
  let curParamSecret = false;
  for (let s = 1; s < starts.length; s++) {
    const schemeIdx = starts[s];
    const minP = Math.max(chunkStart, starts[s - 1]);
    let p = schemeIdx - 1;
    let ateOpenFrame = false;

    // 1. Opening frame immediately wrapping the next scheme, e.g. `(https://...)` or `[https://...]`
    //    or adjacent Markdown link `[label](https://...)`
    if (p >= minP && run[p] === "(" && p - 1 >= minP && run[p - 1] === "]") {
      let lb = p - 2;
      while (lb >= minP && run[lb] !== "[" && run[lb] !== "]") lb--;
      if (lb >= minP && run[lb] === "[") {
        ateOpenFrame = true;
        p = lb - 1;
      }
    }
    while (p >= minP && (run[p] === "(" || run[p] === "[" || run[p] === "{")) {
      ateOpenFrame = true;
      p--;
    }

    // 2. Optional `key=` or `key:` prefix before the next scheme / framed scheme
    if (p >= minP && (run[p] === "=" || run[p] === ":")) {
      const savedP = p;
      p--;
      let keyLen = 0;
      while (p >= minP && /[a-zA-Z0-9_.-]/.test(run[p])) {
        p--;
        keyLen++;
      }
      if (keyLen === 0) p = savedP;
    }

    // 3. Outer opening frame wrapping `key=URL` (e.g. `{url2=https://...}`)
    while (p >= minP && (run[p] === "(" || run[p] === "[" || run[p] === "{")) {
      ateOpenFrame = true;
      p--;
    }

    // 4. Walk left across `,`/`;` and ONLY unmatched closing frame delimiters `)`/`]`/`}`
    //    (never consuming matched IPv6 `]` or `{{port}}` `}` belonging to chunk 1).
    let sawUnmatchedClose = false;
    let sawListSep = false;
    let q = p;
    while (q >= minP) {
      const ch = run[q];
      if (ch === "," || ch === ";") {
        sawListSep = true;
        q--;
        continue;
      }
      if (isUnmatchedFrameClose(q, chunkStart)) {
        sawUnmatchedClose = true;
        q--;
        continue;
      }
      break;
    }
    const sepStart = q + 1;

    if (depth > 0 && sawListSep && nextQH[chunkStart] < sepStart) {
      while (paramScan < sepStart) {
        const pc = run[paramScan];
        if (pc === "&" || pc === "#" || (pc === "?" && !curParamSecret)) {
          curParamStart = paramScan + 1;
          curParamEq = -1;
          curParamSecret = false;
        } else if (pc === "=" && curParamEq < 0 && curParamStart > chunkStart) {
          curParamEq = paramScan;
          curParamSecret = isSecretQueryKey(tolerantDecodeQueryComponent(run.slice(curParamStart, curParamEq)));
        }
        paramScan++;
      }
    }

    let splitAt = -1;
    if (sawUnmatchedClose && (ateOpenFrame || nextQH[chunkStart] >= sepStart)) {
      splitAt = sepStart;
    } else if ((sawListSep || ateOpenFrame) && nextQH[chunkStart] >= sepStart) {
      splitAt = sepStart;
    } else if (depth > 0 && sawListSep && !curParamSecret) {
      // Inside an already-isolated nested query/fragment value (`depth > 0`), split flat `,`/`;`-separated
      // sibling URLs in O(n) at the current depth so arbitrary sibling counts never exhaust recursion depth.
      splitAt = sepStart;
    }

    if (splitAt > chunkStart) {
      const piece = run.slice(chunkStart, splitAt);
      if (isCompleteUrlPiece(piece)) {
        const sep = run.slice(splitAt, schemeIdx);
        out += INLINE_SCHEME_PREFIX_RE.test(piece) ? redactSingleInlineUrl(piece, depth) : piece;
        out += sep;
        chunkStart = schemeIdx;
        paramScan = schemeIdx;
        curParamStart = schemeIdx;
        curParamEq = -1;
        curParamSecret = false;
      }
    }
  }
  const tail = run.slice(chunkStart);
  out += INLINE_SCHEME_PREFIX_RE.test(tail) ? redactSingleInlineUrl(tail, depth) : tail;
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
  // comma/semicolon/bracket/brace/paren runs without splitting inside valid URL userinfo or outer queries.
  text = text.replace(/(?:https?|socks[45]h?):\/\/[^\s"'<>`]+/gi, (match, offset) => {
    let wsPos = offset - 1;
    const minPos = Math.max(0, offset - 256);
    while (wsPos >= minPos && !/\s/.test(text[wsPos])) wsPos--;
    const leadingPrefix = wsPos + 1 < offset ? text.slice(wsPos + 1, offset) : "";
    return redactInlineUrlRun(match, leadingPrefix);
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
