"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const {
  evaluateRequestPolicy,
  validateProtocolParams,
  scanWorkspaceSyncSafety,
} = require("../src/guardrails");
const { redactText, redactUrl, redactHeaders } = require("../src/redact");

test("evaluateRequestPolicy enforces default --safe-mode and frontmatter hard lock", () => {
  const settingsSafe = { safeMode: true, confirmMutations: true };

  // GET allowed with no confirmation
  const pGet = evaluateRequestPolicy({ method: "GET" }, settingsSafe, undefined);
  assert.equal(pGet.allowed, true);
  assert.equal(pGet.requiresConfirmation, false);

  // POST blocked under default safeMode without allow_mutation
  const pPostBlocked = evaluateRequestPolicy({ method: "POST" }, settingsSafe, undefined);
  assert.equal(pPostBlocked.allowed, false);

  // POST with allow_mutation: true allowed with confirmation modal
  const pPostOptIn = evaluateRequestPolicy({ method: "POST", allowMutation: true }, settingsSafe, undefined);
  assert.equal(pPostOptIn.allowed, true);
  assert.equal(pPostOptIn.requiresConfirmation, true);

  // Frontmatter certapi_safe_mode: true cannot be bypassed by allow_mutation: true
  const pFmLocked = evaluateRequestPolicy({ method: "DELETE", allowMutation: true }, { safeMode: false }, true);
  assert.equal(pFmLocked.allowed, false);

  // GraphQL query is read-only; GraphQL mutation is mutating
  assert.equal(
    evaluateRequestPolicy({ graphql: true, body: "query { viewer { id } }" }, settingsSafe, undefined).allowed,
    true
  );
  assert.equal(
    evaluateRequestPolicy({ graphql: true, body: "mutation { deleteUser(id: 1) }" }, settingsSafe, undefined).allowed,
    false
  );
});

test("validateProtocolParams permits only read-only actions and clean http(s) URLs", () => {
  assert.equal(validateProtocolParams({ action: "doctor", url: "https://api.internal.corp/health" }).ok, true);
  assert.equal(validateProtocolParams({ action: "inspect" }).ok, true);
  assert.equal(validateProtocolParams({ action: "send", url: "https://api.internal.corp" }).ok, false);
  assert.equal(validateProtocolParams({ action: "doctor", url: "file:///C:/Windows/win.ini" }).ok, false);
  assert.equal(validateProtocolParams({ action: "doctor", url: "https://user:pass@api.internal.corp" }).ok, false);
  assert.equal(validateProtocolParams({ action: "doctor", url: "https://api.internal.corp\n--exec" }).ok, false);
});

test("scanWorkspaceSyncSafety detects unignored .env.local and private keys and clears when ignored", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "certapi-sync-guard-"));
  try {
    fs.writeFileSync(path.join(tmp, ".env.local"), "API_SECRET=abc\n", "utf8");
    fs.writeFileSync(path.join(tmp, "client.pfx"), "fake-pfx", "utf8");
    fs.writeFileSync(
      path.join(tmp, "key.pem"),
      "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n",
      "utf8"
    );

    const unsafe = scanWorkspaceSyncSafety(tmp, tmp);
    assert.equal(unsafe.ok, false);
    assert.equal(unsafe.warnings.length, 3);

    fs.writeFileSync(path.join(tmp, ".gitignore"), ".env.local\n*.pfx\nkey.pem\n", "utf8");
    const safe = scanWorkspaceSyncSafety(tmp, tmp);
    assert.equal(safe.ok, true);
    assert.equal(safe.warnings.length, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("redactText, redactUrl, and redactHeaders strip credentials, JWTs, PEM keys, and optional PII", () => {
  const url = redactUrl("https://admin:hunter2@api.corp/v1?api_key=xyz123&page=2");
  assert.ok(!url.includes("hunter2"));
  assert.ok(!url.includes("xyz123"));
  assert.ok(url.includes("page=2"));

  const hdrs = redactHeaders({
    Authorization: "Bearer supersecrettoken12345",
    "Set-Cookie": "sid=987654",
    "Content-Type": "application/json",
  });
  assert.equal(hdrs.Authorization, "[REDACTED]");
  assert.equal(hdrs["Set-Cookie"], "[REDACTED]");
  assert.equal(hdrs["Content-Type"], "application/json");

  const sample = [
    '{"access_token":"tok-secret","email":"alice@example.com"}',
    "Authorization: Bearer abcdefgh12345678",
    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signaturePayload1234",
    "-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----",
    "SSN: 123-45-6789 host 10.20.30.40 loopback 127.0.0.1",
  ].join("\n");

  const masked = redactText(sample, { redactPii: true });
  assert.ok(!masked.includes("tok-secret"));
  assert.ok(!masked.includes("abcdefgh12345678"));
  assert.ok(!masked.includes("signaturePayload1234"));
  assert.ok(!masked.includes("BEGIN RSA PRIVATE KEY"));
  assert.ok(!masked.includes("alice@example.com"));
  assert.ok(!masked.includes("123-45-6789"));
  assert.ok(!masked.includes("10.20.30.40"));
  assert.ok(masked.includes("127.0.0.1"));
});
