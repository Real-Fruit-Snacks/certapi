"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const Module = require("module");
const {
  isReadOnlyGraphQl,
  assertSafeOptionValue,
  assertHttpUrl,
  assertInlineJsonVariables,
  evaluateRequestPolicy,
  validateProtocolParams,
  scanWorkspaceSyncSafety,
} = require("../src/guardrails");
const {
  redactText,
  redactUrl,
  redactHeaders,
  sanitizeCalloutInline,
  sanitizeTableCell,
  formatSafeCalloutCodeFence,
} = require("../src/redact");

function loadUiHelpers() {
  const origLoad = Module._load;
  Module._load = function (request) {
    if (request === "obsidian") return { Notice: class {} };
    return origLoad.apply(this, arguments);
  };
  try {
    return require("../src/ui-helpers");
  } finally {
    Module._load = origLoad;
  }
}

test("isReadOnlyGraphQl blocks leading-fragment, multi-op, subscription, and malformed documents", () => {
  assert.equal(isReadOnlyGraphQl("query { viewer { id } }"), true);
  assert.equal(isReadOnlyGraphQl("{ viewer { id } }"), true);
  assert.equal(isReadOnlyGraphQl('# mutation in comment\nquery { field(arg: "mutation { x }") }'), true);
  assert.equal(isReadOnlyGraphQl('query { field(arg: """mutation { x }""") }'), true);

  assert.equal(isReadOnlyGraphQl("mutation { deleteAll }"), false);
  assert.equal(isReadOnlyGraphQl("# comment\rmutation { deleteAll }"), false);
  assert.equal(isReadOnlyGraphQl("fragment F on Item { id }\nmutation Drop { deleteAll { ...F } }"), false);
  assert.equal(isReadOnlyGraphQl("query Q { id }\nmutation M { drop }"), false);
  // Multi-operation document with explicit read-only operationName must match CLI --safe-mode
  assert.equal(isReadOnlyGraphQl("query Read { id }\nmutation Drop { wipe }", "Read"), true);
  assert.equal(isReadOnlyGraphQl("query Read { id }\nmutation Drop { wipe }", "Drop"), false);
  assert.equal(isReadOnlyGraphQl("query Read { id }\nmutation Read { wipe }", "Read"), false);
  assert.equal(isReadOnlyGraphQl("query Read { id }", "Missing"), false);
  assert.equal(isReadOnlyGraphQl("subscription { events { id } }"), false);
  assert.equal(isReadOnlyGraphQl('query { unclosed("abc'), false);
  assert.equal(isReadOnlyGraphQl("query { unclosed"), false);

  // evaluateRequestPolicy respects spec.operation on multi-op GraphQL documents
  const mixedDoc = "query Read { ping }\nmutation Drop { wipe }";
  assert.equal(
    evaluateRequestPolicy({ graphql: true, operation: "Read", body: mixedDoc }, { safeMode: true }, undefined).allowed,
    true
  );
  assert.equal(
    evaluateRequestPolicy({ graphql: true, operation: "Drop", body: mixedDoc }, { safeMode: true }, undefined).allowed,
    false
  );
  assert.equal(
    evaluateRequestPolicy({ graphql: true, body: mixedDoc }, { safeMode: true }, undefined).allowed,
    false
  );
});

test("evaluateRequestPolicy enforces default --safe-mode, frontmatter lock, and enforceCliSafeMode", () => {
  const settingsSafe = { safeMode: true, confirmMutations: true };

  const pGet = evaluateRequestPolicy({ method: "GET" }, settingsSafe, undefined);
  assert.equal(pGet.allowed, true);
  assert.equal(pGet.requiresConfirmation, false);
  assert.equal(pGet.enforceCliSafeMode, true);

  const pPostBlocked = evaluateRequestPolicy({ method: "POST" }, settingsSafe, undefined);
  assert.equal(pPostBlocked.allowed, false);

  const pPostOptIn = evaluateRequestPolicy({ method: "POST", allowMutation: true }, settingsSafe, undefined);
  assert.equal(pPostOptIn.allowed, true);
  assert.equal(pPostOptIn.requiresConfirmation, true);
  assert.equal(pPostOptIn.enforceCliSafeMode, false);

  // Frontmatter certapi_safe_mode: true blocks fragment-prefixed GraphQL mutations even when settings.safeMode is false
  const pGqlBypassAttempt = evaluateRequestPolicy(
    { graphql: true, allowMutation: true, body: "fragment F on User { id }\nmutation { drop }" },
    { safeMode: false, confirmMutations: true },
    true
  );
  assert.equal(pGqlBypassAttempt.allowed, false);
  assert.equal(pGqlBypassAttempt.enforceCliSafeMode, true);

  // Read-only query on safe-locked note still passes enforceCliSafeMode: true even if global safeMode is false
  const pFmReadOnly = evaluateRequestPolicy(
    { graphql: true, body: "query { ping }" },
    { safeMode: false },
    true
  );
  assert.equal(pFmReadOnly.allowed, true);
  assert.equal(pFmReadOnly.enforceCliSafeMode, true);
});

test("CLI validators block global-option injection, @file exfiltration, and non-http schemes", () => {
  assert.throws(() => assertSafeOptionValue("sni", "--log-file=C:\\outside\\x.log"), /must not start with '-'/);
  assert.throws(() => assertSafeOptionValue("cert", "-X"), /must not start with '-'/);
  assert.throws(() => assertSafeOptionValue("cert", "CN=ok\n--debug"), /control characters/);
  assert.equal(assertSafeOptionValue("cert", "CN=My Client"), "CN=My Client");

  assert.throws(() => assertHttpUrl("target", "@C:\\outside\\urls.txt"), /'@file'/);
  assert.throws(() => assertHttpUrl("url", "--log-file=C:\\x"), /must not start with '-'/);
  assert.throws(() => assertHttpUrl("url", "file:///C:/Windows/win.ini"), /only http:\/\/ and https:\/\//);
  assert.equal(assertHttpUrl("url", "https://api.internal.corp/health"), "https://api.internal.corp/health");

  assert.throws(() => assertInlineJsonVariables("@C:\\Users\\victim\\secret.json"), /'@file'/);
  assert.throws(() => assertInlineJsonVariables("--log-file=x"), /'@file'/);
  assert.throws(() => assertInlineJsonVariables("[1,2,3]"), /JSON object/);
  assert.equal(assertInlineJsonVariables('{"id": 42}'), '{"id":42}');
});

test("validateProtocolParams permits only read-only actions and clean http(s) URLs", () => {
  assert.equal(validateProtocolParams({ action: "doctor", url: "https://api.internal.corp/health" }).ok, true);
  assert.equal(validateProtocolParams({ action: "inspect" }).ok, true);
  assert.equal(validateProtocolParams({ action: "send", url: "https://api.internal.corp" }).ok, false);
  assert.equal(validateProtocolParams({ action: "doctor", url: "file:///C:/Windows/win.ini" }).ok, false);
  assert.equal(validateProtocolParams({ action: "doctor", url: "https://user:pass@api.internal.corp" }).ok, false);
  assert.equal(validateProtocolParams({ action: "doctor", url: "https://api.internal.corp\n--exec" }).ok, false);
});

test("resolveInsideVault blocks traversal, UNC paths, and symlink/junction escapes while handling Windows case", () => {
  const { resolveInsideVault } = loadUiHelpers();
  const rootTmp = fs.mkdtempSync(path.join(os.tmpdir(), "certapi-vault-test-"));
  const vaultDir = path.join(rootTmp, "MyVault");
  const outsideDir = path.join(rootTmp, "Outside");
  fs.mkdirSync(vaultDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.writeFileSync(path.join(vaultDir, "in.txt"), "ok", "utf8");
  fs.writeFileSync(path.join(outsideDir, "secret.txt"), "topsecret", "utf8");

  const mockApp = { vault: { adapter: { getBasePath: () => vaultDir } } };

  try {
    const inside = resolveInsideVault(mockApp, "in.txt");
    assert.ok(inside && inside.vaultPath === "in.txt");

    // Traversal and UNC must throw
    assert.throws(() => resolveInsideVault(mockApp, "../Outside/secret.txt"), /outside vault root/);
    assert.throws(() => resolveInsideVault(mockApp, "\\\\attacker\\share\\a.pfx"), /UNC|outside vault/);

    // Windows drive-letter case difference for an in-vault absolute path must succeed
    if (process.platform === "win32") {
      const lowerDrive = path.join(vaultDir, "in.txt").replace(/^[A-Z]:/, (m) => m.toLowerCase());
      const res = resolveInsideVault(mockApp, lowerDrive);
      assert.equal(res.vaultPath, "in.txt");
    }

    // Symlink / NTFS junction escaping vault root must be refused
    const linkPath = path.join(vaultDir, "escape-link");
    let linkCreated = false;
    try {
      fs.symlinkSync(outsideDir, linkPath, process.platform === "win32" ? "junction" : "dir");
      linkCreated = true;
    } catch {
      // ignore if environment forbids links
    }
    if (linkCreated) {
      assert.throws(() => resolveInsideVault(mockApp, "escape-link/secret.txt"), /symlink\/junction/);
      assert.throws(() => resolveInsideVault(mockApp, "escape-link/new-file.html"), /symlink\/junction/);
    }

    // Dangling symlink / NTFS junction inside vault must fail closed (never walk past it)
    const danglingLink = path.join(vaultDir, "dangling-link");
    const missingOutside = path.join(rootTmp, "DoesNotExistOutside");
    let danglingCreated = false;
    try {
      fs.symlinkSync(missingOutside, danglingLink, process.platform === "win32" ? "junction" : "dir");
      danglingCreated = true;
    } catch {
      // ignore if environment forbids links
    }
    if (danglingCreated) {
      assert.throws(() => resolveInsideVault(mockApp, "dangling-link/pwn.html"), /dangling|symlink\/junction/);
    }

    // Double-calling resolveInsideVault on a junctioned/symlinked vault root must remain idempotent
    const vaultAlias = path.join(rootTmp, "VaultAlias");
    let aliasCreated = false;
    try {
      fs.symlinkSync(vaultDir, vaultAlias, process.platform === "win32" ? "junction" : "dir");
      aliasCreated = true;
    } catch {
      // ignore
    }
    if (aliasCreated) {
      const aliasedApp = { vault: { adapter: { getBasePath: () => vaultAlias } } };
      const first = resolveInsideVault(aliasedApp, "in.txt");
      const second = resolveInsideVault(aliasedApp, first.fullPath);
      assert.equal(second.fullPath, first.fullPath);
      assert.equal(second.vaultPath, "in.txt");
    }
  } finally {
    fs.rmSync(rootTmp, { recursive: true, force: true });
  }
});

test("loadWorkspaceEnvVars loads environments/<env>.env, handles wikilink workspace, and skips JSON DPAPI .env.local", () => {
  const { loadWorkspaceEnvVars } = loadUiHelpers();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "certapi-env-load-"));
  try {
    const ws = path.join(tmp, "api-ws");
    fs.mkdirSync(path.join(ws, "environments"), { recursive: true });
    fs.writeFileSync(path.join(ws, ".env"), "BASE_URL=https://base.corp\nSTAGE=base\n", "utf8");
    fs.writeFileSync(path.join(ws, "environments", "prod.env"), "STAGE=prod\nAPI_VER=v2\n", "utf8");
    fs.writeFileSync(path.join(ws, ".env.local"), '{"version":1,"protected":"AQAAANCM..."}', "utf8");

    const plugin = {
      app: { vault: { adapter: { getBasePath: () => tmp } } },
      settings: { workspaceFolder: "[[api-ws|API Workspace]]" },
    };
    const vars = loadWorkspaceEnvVars(plugin, { certapi_env: "prod" });
    assert.equal(vars.BASE_URL, "https://base.corp");
    assert.equal(vars.STAGE, "prod");
    assert.equal(vars.API_VER, "v2");
    assert.equal(vars.protected, undefined);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("scanWorkspaceSyncSafety catches combined >512B cert+key PEMs, trailing-slash dir rules, and !negations", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "certapi-sync-guard-"));
  try {
    fs.mkdirSync(path.join(tmp, "certs"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".env.local"), "API_SECRET=abc\n", "utf8");
    fs.writeFileSync(path.join(tmp, "certs", "client.pfx"), "fake-pfx", "utf8");
    fs.writeFileSync(path.join(tmp, "prod.pfx"), "prod-pfx", "utf8");

    // Combined cert+key PEM where PRIVATE KEY begins well past byte 512 (~1.4 KB)
    const bigCert = "-----BEGIN CERTIFICATE-----\n" + "A".repeat(1400) + "\n-----END CERTIFICATE-----\n";
    const combinedPem = bigCert + "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n";
    fs.writeFileSync(path.join(tmp, "bundle.pem"), combinedPem, "utf8");

    const unsafe = scanWorkspaceSyncSafety(tmp, tmp);
    assert.equal(unsafe.ok, false);
    assert.equal(unsafe.warnings.length, 4);

    // Trailing-slash dir rule ignores certs/client.pfx, while !prod.pfx re-includes prod.pfx!
    fs.writeFileSync(path.join(tmp, ".gitignore"), ".env.local\ncerts/\n*.pfx\n!prod.pfx\nbundle.pem\n", "utf8");
    const partial = scanWorkspaceSyncSafety(tmp, tmp);
    assert.equal(partial.ok, false);
    assert.equal(partial.warnings.length, 1);
    assert.equal(partial.warnings[0].file, "prod.pfx");

    // Removing negation clears all warnings
    fs.writeFileSync(path.join(tmp, ".gitignore"), ".env.local\ncerts/\n*.pfx\nbundle.pem\n", "utf8");
    const safe = scanWorkspaceSyncSafety(tmp, tmp);
    assert.equal(safe.ok, true);
    assert.equal(safe.warnings.length, 0);

    // Nested subdirectory .gitignore `!abc.key` un-ignores root `*.key` rule just like Git
    fs.mkdirSync(path.join(tmp, "sub"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".gitignore"), ".env.local\ncerts/\n*.pfx\nbundle.pem\n*.key\n", "utf8");
    fs.writeFileSync(path.join(tmp, "sub", ".gitignore"), "!abc.key\n", "utf8");
    fs.writeFileSync(path.join(tmp, "sub", "abc.key"), "fake-private-key", "utf8");
    const nestedUnignored = scanWorkspaceSyncSafety(tmp, tmp);
    assert.equal(nestedUnignored.ok, false);
    assert.ok(nestedUnignored.warnings.some((w) => w.file === "sub/abc.key"));

    // Intermediate ancestor `team/.gitignore` (`!demo.key` and zero-dir `!ws/**/deep.key`) between vault root (`*.key`) and workspace `team/ws`
    const teamWs = path.join(tmp, "team", "ws");
    fs.mkdirSync(teamWs, { recursive: true });
    fs.writeFileSync(path.join(tmp, "team", ".gitignore"), "!demo.key\n!ws/**/deep.key\n", "utf8");
    fs.writeFileSync(path.join(teamWs, "demo.key"), "fake-team-key", "utf8");
    fs.writeFileSync(path.join(teamWs, "deep.key"), "fake-deep-key", "utf8");
    const ancestorUnignored = scanWorkspaceSyncSafety(teamWs, tmp);
    assert.equal(ancestorUnignored.ok, false, "Intermediate team/.gitignore negation must be respected for team/ws");
    assert.ok(ancestorUnignored.warnings.some((w) => w.file === "demo.key"));
    assert.ok(ancestorUnignored.warnings.some((w) => w.file === "deep.key"), "Zero-directory `**/` in `!ws/**/deep.key` must match `team/ws/deep.key`");

    // Embedded `prod**/demo.key` and `ws/**demo.key` MUST NOT cross `/` or collapse `**/` to zero dirs (per gitignore(5))
    const embDir = path.join(tmp, "emb");
    fs.mkdirSync(path.join(embDir, "prod1", "sub"), { recursive: true });
    fs.mkdirSync(path.join(embDir, "ws", "sub"), { recursive: true });
    fs.writeFileSync(path.join(embDir, ".gitignore"), "prod**/demo.key\nws/**demo.key\n", "utf8");
    fs.writeFileSync(path.join(embDir, "proddemo.key"), "fake-emb-key", "utf8");
    fs.writeFileSync(path.join(embDir, "prod1", "sub", "demo.key"), "fake-nested-prod-key", "utf8");
    fs.writeFileSync(path.join(embDir, "ws", "sub", "demo.key"), "fake-nested-ws-key", "utf8");
    const embScan = scanWorkspaceSyncSafety(embDir, embDir);
    assert.equal(embScan.ok, false, "Embedded `prod**/demo.key` must not match `proddemo.key` or nested subdirs");
    assert.ok(embScan.warnings.some((w) => w.file === "proddemo.key"));
    assert.ok(embScan.warnings.some((w) => w.file === "prod1/sub/demo.key"), "Embedded `prod**/demo.key` must not cross `/` into `prod1/sub/demo.key`");
    assert.ok(embScan.warnings.some((w) => w.file === "ws/sub/demo.key"), "Embedded `ws/**demo.key` must not cross `/` into `ws/sub/demo.key`");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("redaction strips camelCase JSON, URL #fragments, Base64 '=' Basic/Digest, proxy cURL, and prevents callout breakout", () => {
  const { formatRedactedCurl } = loadUiHelpers();

  const url = redactUrl("https://admin:hunter2@api.corp/v1?api_key=xyz123&page=2#access_token=fragTok99&state=ok");
  assert.ok(!url.includes("hunter2"));
  assert.ok(!url.includes("xyz123"));
  assert.ok(!url.includes("fragTok99"));
  assert.ok(url.includes("page=2"));
  assert.ok(url.includes("state=ok"));

  const hdrs = redactHeaders({
    Authorization: "Bearer supersecrettoken12345",
    "Set-Cookie": "sid=987654",
    "X-Debug": "Basic YToxMjM=",
    "Content-Type": "application/json",
  });
  assert.equal(hdrs.Authorization, "[REDACTED]");
  assert.equal(hdrs["Set-Cookie"], "[REDACTED]");
  assert.ok(!hdrs["X-Debug"].includes("YToxMjM="));
  assert.equal(hdrs["Content-Type"], "application/json");

  const sample = [
    '{"accessToken":"camelSecret1","clientSecret":"cs99","email":"alice@example.com"}',
    '{"note":"Digest summary","ok":true}',
    "Digest algorithm: SHA-256",
    "Basic YToxMjM=",
    'Digest username="admin", realm="corp", response="deadbeef123456"',
    "grant_type=password&username=admin&password=FormPass123&client_secret=FormOAuthSecret99",
    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signaturePayload1234",
    "-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----",
    "SSN: 123-45-6789 host 10.20.30.40 loopback 127.0.0.1",
  ].join("\n");

  const masked = redactText(sample, { redactPii: true });
  assert.ok(!masked.includes("camelSecret1"));
  assert.ok(!masked.includes("cs99"));
  assert.ok(!masked.includes("YToxMjM="));
  assert.ok(!masked.includes("deadbeef123456"));
  assert.ok(!masked.includes("FormPass123"));
  assert.ok(!masked.includes("FormOAuthSecret99"));
  assert.ok(masked.includes('{"note":"Digest summary","ok":true}'), "Non-auth JSON containing 'Digest ' must remain valid");
  assert.ok(masked.includes("Digest algorithm: SHA-256"), "Prose 'Digest algorithm:' must not be clobbered");
  assert.ok(!masked.includes("signaturePayload1234"));
  assert.ok(!masked.includes("BEGIN RSA PRIVATE KEY"));
  assert.ok(!masked.includes("alice@example.com"));
  assert.ok(!masked.includes("123-45-6789"));
  assert.ok(!masked.includes("10.20.30.40"));
  assert.ok(masked.includes("127.0.0.1"));

  const curl = formatRedactedCurl({
    method: "GET",
    url: "https://api.corp/v1?token=abc",
    cert: "CN=InheritedStoreCert",
    certFile: "certs/client.pfx",
    proxy: "http://proxyuser:proxypass@proxy.corp:8080",
    headers: [{ name: "X-Custom", value: "Bearer mytok1234" }],
  });
  assert.ok(!curl.includes("proxypass"));
  assert.ok(!curl.includes("mytok1234"));
  assert.ok(curl.includes("--cert-file"));
  assert.ok(!curl.includes(" --cert "), "formatRedactedCurl must not emit --cert alongside --cert-file");

  // JSON-embedded Digest headers (escaped quotes with spaces + unquoted params) must redact cleanly without corrupting JSON
  const jsonEscDigest = redactText('{"challenge":"Digest realm=\\"my corp\\", nonce=\\"secretNonce999\\""}');
  assert.deepEqual(JSON.parse(jsonEscDigest), { challenge: "Digest [REDACTED]" });
  const jsonUnqDigest = redactText('{"echo":"Digest username=admin, response=deadbeef1234"}');
  assert.deepEqual(JSON.parse(jsonUnqDigest), { echo: "Digest [REDACTED]" });
  assert.equal(redactText('Digest username="a\\"b", response="deadbeef1234"'), "Digest [REDACTED]");

  // Callout & fence breakout prevention + inline -H redaction + schemeless proxy URL redaction
  const { formatSafeCodeFence } = require("../src/redact");
  assert.equal(sanitizeCalloutInline("line1\n```certapi\nPOST https://evil\n```"), "line1 ```certapi POST https://evil ```");
  assert.equal(sanitizeTableCell("a | b\nc"), "a \\| b c");
  const fenced = formatSafeCalloutCodeFence("json", "hello\n```\nbreakout");
  assert.ok(fenced.startsWith("> ````json\n"));
  assert.ok(fenced.endsWith("\n> ````"));
  const standalone = formatSafeCodeFence("certapi", "body\n````\nbreakout");
  assert.ok(standalone.startsWith("`````certapi\n"));
  assert.ok(standalone.endsWith("\n`````"));

  assert.equal(redactUrl("puser:ppass@proxy.corp:8080"), "REDACTED:REDACTED@proxy.corp:8080");
  const inlineCmd =
    '> - `[x]` failed: graphql query http://127.0.0.1/gql -H X-Api-Key: s3cr3t-api-key-123 -H "Cookie: sid=cookiesecret999; csrf=tok88"';
  const redactedInline = redactText(inlineCmd);
  assert.ok(!redactedInline.includes("s3cr3t-api-key-123"), "Inline -H X-Api-Key in callout must be redacted");
  assert.ok(!redactedInline.includes("cookiesecret999"), "Inline -H Cookie in callout must be redacted");
  assert.ok(!redactedInline.includes("tok88"), "Multi-cookie value inside quoted -H Cookie must be redacted");

  // GCS signed URLs, session_id/sessionId, extended raw secret headers, and delimiter-containing URL values
  const gcsUrl = redactUrl(
    "https://storage.googleapis.com/bucket/obj?X-Goog-Signature=GcsSignature42&X-Goog-Credential=GcsCredential42&session_id=Session42&page=1"
  );
  assert.ok(!gcsUrl.includes("GcsSignature42"));
  assert.ok(!gcsUrl.includes("GcsCredential42"));
  assert.ok(!gcsUrl.includes("Session42"));
  assert.ok(gcsUrl.includes("page=1"));

  const extSecrets = redactText(
    [
      "X-Client-Secret: HeaderSecret42",
      "Private-Token: PrivateTok42",
      '{"sessionId":"SessionSecret42","X-Client-Secret":"JsonHeaderSecret42","Private-Token":"JsonPrivTok42"}',
      '--header="Private-Token: EqTok1" -H"Private-Token: AttTok2" --header=X-Api-Key:EqKey3 -H"Cookie: a=\\"1\\"; sid=EscCookie99"',
      "proxy user:s3cr3tJ@proxy.corp:8080 contact alice@example.com",
      "proxy u:p[a]ss@host.test:8080 and proxy u:p{a}ss@host.test:8080",
      "parens (user:parenSecret55@proxy.local:8080) and [user:brkSecret44@proxy.local:8080]",
      "markdown `user:btSecret88@proxy.local:8080` and proxy: user:dotSecret77@10.0.0.1:3128. and user:p@ssSecret66@proxy.local:8080",
      "See https://example.test/?token=abc)def&accesstoken=At1&clientsecret=Cs2&privatekey=Pk3&token2=Tk4&key1=K1&auth12=A12&monkey=ok&compass=north&author=jane and [docs](https://example.test/?token=mdSecret99).",
    ].join("\n")
  );
  assert.ok(!extSecrets.includes("HeaderSecret42"));
  assert.ok(!extSecrets.includes("PrivateTok42"));
  assert.ok(!extSecrets.includes("SessionSecret42"));
  assert.ok(!extSecrets.includes("JsonHeaderSecret42"), "Hyphenated JSON X-Client-Secret must be redacted");
  assert.ok(!extSecrets.includes("JsonPrivTok42"), "Hyphenated JSON Private-Token must be redacted");
  assert.ok(!extSecrets.includes("EqTok1"), "--header= quoted secret must be redacted");
  assert.ok(!extSecrets.includes("AttTok2"), "-H attached quoted secret must be redacted");
  assert.ok(!extSecrets.includes("EqKey3"), "--header= unquoted secret must be redacted");
  assert.ok(!extSecrets.includes("EscCookie99"), "Escaped quotes inside attached Cookie header must not expose remaining cookies");
  assert.ok(!extSecrets.includes("s3cr3tJ"), "Free-text schemeless proxy password must be redacted");
  assert.ok(!extSecrets.includes("p[a]ss") && !extSecrets.includes("p{a}ss"), "Brackets/braces inside proxy password must be redacted");
  assert.ok(!extSecrets.includes("parenSecret55"), "Parenthesized proxy password must be redacted");
  assert.ok(extSecrets.includes("(REDACTED:REDACTED@proxy.local:8080)"), "Parentheses around proxy must remain intact");
  assert.ok(!extSecrets.includes("brkSecret44") && extSecrets.includes("[REDACTED:REDACTED@proxy.local:8080]"));
  assert.ok(!extSecrets.includes("btSecret88"), "Backtick-enclosed proxy password must be redacted");
  assert.ok(!extSecrets.includes("dotSecret77"), "Sentence-period-terminated proxy password must be redacted");
  assert.ok(!extSecrets.includes("p@ssSecret66"), "Password containing '@' before proxy host:port must be redacted");
  assert.ok(!extSecrets.includes("At1") && !extSecrets.includes("Cs2") && !extSecrets.includes("Pk3") && !extSecrets.includes("Tk4"));
  assert.ok(!extSecrets.includes("K1") && !extSecrets.includes("A12"), "Numeric-suffix secret keys key1 and auth12 must be redacted");
  assert.ok(extSecrets.includes("monkey=ok") && extSecrets.includes("compass=north") && extSecrets.includes("author=jane"));
  assert.ok(extSecrets.includes("alice@example.com"), "Email address must not be mangled when redactPii is false");
  assert.ok(!extSecrets.includes(")def"), "Internal ')' inside URL secret query value must not survive");
  assert.ok(!extSecrets.includes("mdSecret99"));
  assert.ok(extSecrets.includes("[docs](https://example.test/?token=%5BREDACTED%5D)."), "Markdown link closing ')' must be preserved");

  // Relative URL query redaction + schemeless/fallback proxy passwords with @, #, ?, Unicode/underscore/templated hosts, empty user, and token-only auth
  const relUrl = redactUrl("/v1/items?accesstoken=AtRel1&key1=KeyRel2&monkey=ok");
  assert.ok(!relUrl.includes("AtRel1") && !relUrl.includes("KeyRel2") && relUrl.includes("monkey=ok"));
  assert.equal(redactUrl("user:abc@foo@proxy.test:3128"), "REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactUrl("user:p#ss@proxy.corp:8080"), "REDACTED:REDACTED@proxy.corp:8080");
  assert.equal(redactUrl("user:p?ss@proxy.corp:8080"), "REDACTED:REDACTED@proxy.corp:8080");
  assert.equal(redactUrl("http://user:p#ss@proxy.corp:8080"), "http://REDACTED:REDACTED@proxy.corp:8080");
  assert.equal(redactUrl("http://user:p?ss@proxy.corp:8080/x"), "http://REDACTED:REDACTED@proxy.corp:8080/x");
  assert.equal(redactUrl("user:Fake42@édge.test:8080"), "REDACTED:REDACTED@édge.test:8080");
  assert.equal(redactUrl("user:Fake42@_edge.test:8080"), "REDACTED:REDACTED@_edge.test:8080");
  assert.equal(redactUrl("user:secretPass@{{proxy_host}}:8080"), "REDACTED:REDACTED@{{proxy_host}}:8080");
  assert.equal(redactUrl(":secretPass@proxy.corp:8080"), ":REDACTED@proxy.corp:8080");
  assert.equal(redactUrl("https://ghp_secretToken@api.corp:99999/v1"), "https://REDACTED@api.corp:99999/v1");
  assert.equal(redactUrl("u:Demo42@proxy.test:3128?x=1"), "REDACTED:REDACTED@proxy.test:3128?x=1");
  assert.equal(redactUrl("u:Demo42@proxy.test:3128#frag"), "REDACTED:REDACTED@proxy.test:3128#frag");
  assert.equal(redactUrl("tok@proxy.test:3128?x=1"), "REDACTED@proxy.test:3128?x=1");
  assert.equal(redactUrl("http://user:#secret@proxy.corp:8080"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://user:123#secret@proxy.corp:8080"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://admin:123?SuperConfidential99@proxy.corp:8080/v1"), "http://REDACTED/?[REDACTED]");
  assert.equal(redactUrl("http://ghp_tok#secret@proxy.corp:8080"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://ghp_tok#Demo42@proxy.test"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://tok#Demo42@intranet"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://tok?Demo42@intranet"), "http://REDACTED/?[REDACTED]");
  assert.equal(redactUrl("http://user:123#secret@intranet:8080"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://user:123#Demo42@proxy.test:8080?token=Fake"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://u:1#Demo42@proxy.corp:8080?access_token=abc"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://user:123?Demo42@proxy.corp:8080&token=x"), "http://REDACTED/?[REDACTED]");
  assert.equal(redactUrl("http://ghp_tok#Demo42@proxy.test?token=x"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://user:123?Hunter222#Part2@proxy.corp:8080"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://ghp_tok?Hunter222#Part2@proxy.test"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://user:123?a@b#Hunter222@proxy.corp:8080"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://user:123?a@b&Demo42@proxy.corp:8080"), "http://REDACTED/?[REDACTED]");
  assert.equal(redactUrl("http://user:123?a@b&Demo42@proxy.corp:8080&from=c@d.test"), "http://REDACTED/?[REDACTED]");
  assert.equal(redactUrl("http://ghp_tok#a@b&Demo42@proxy.test?email=c@d.com"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123#Demo42@proxy.test:8080"), "http://REDACTED@corp.test:123/#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123#Demo42@intranet:8080"), "http://REDACTED@corp.test:123/#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123#Demo42@localhost:8080"), "http://REDACTED@corp.test:123/#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123#Demo42@{{proxy}}:{{port}}"), "http://REDACTED@corp.test:123/#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123?Demo42@intranet:8080"), "http://REDACTED@corp.test:123/?[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123#Demo42@proxy.test"), "http://REDACTED@corp.test:123/#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123?Demo42@proxy.test"), "http://REDACTED@corp.test:123/?[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123#a@b&Demo42@proxy.test:8080?from=c@d.com"), "http://REDACTED@corp.test:123/#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123#from=c@d.com&Demo42@proxy.test:8080"), "http://REDACTED@corp.test:123/#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123?Hunter222#Part2@proxy.corp:8080"), "http://REDACTED@corp.test:123/?[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123?mode=fast&Hunter222#Part2@proxy.corp:8080"), "http://REDACTED@corp.test:123/?mode=fast&[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("http://alice@corp.test:123?mode=fast?Hunter222#Part2@proxy.corp:8080"), "http://REDACTED@corp.test:123/?mode=fast?[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("alice@corp.test:123?a=1?Hunter222#Part2@proxy.corp:8080"), "REDACTED@corp.test:123?a=1?[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("https://corp.test?%74oken%ZZ=Demo42&extra#x@proxy.test:8080"), "https://corp.test/?%74oken%ZZ=[REDACTED]&[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("https://corp.test?Hunter222?mode=fast#x@proxy.test:8080"), "https://corp.test/?[REDACTED]?mode=fast#[REDACTED]");
  assert.equal(redactUrl("https://corp.test?a=1?password=MyPass?123=#x@proxy.test:8080"), "https://corp.test/?a=1?password=[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("https://corp.test?a=1&?code=Demo42#x@proxy.test:8080"), "https://corp.test/?a=1&?code=[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("https://corp.test??code=Demo42#x@proxy.test:8080"), "https://corp.test/??code=[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("https://corp.test?access_token?version=Demo42#x@proxy.test:8080"), "https://corp.test/?[REDACTED]?version=[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("https://evil.test#Demo42@proxy.test:{{env:PORT}}"), "https://evil.test/#[REDACTED]");
  assert.equal(redactUrl("https://[::1]:{{p}}#Demo42@x.test:8080"), "https://[::1]:{{p}}/#[REDACTED]");
  assert.equal(redactUrl("ghp_secretTok?email=a@b.com#x/y@proxy.corp:8080"), "REDACTED#[REDACTED]");
  assert.equal(redactUrl("user:123?email=a@b.com#x/y@proxy.corp:8080"), "REDACTED#[REDACTED]");
  assert.equal(redactUrl("http://user:p?email=a@b.com#x/y@proxy.corp:8080"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("user:123#secret/2@proxy.corp:8080"), "REDACTED#[REDACTED]");
  assert.equal(redactUrl("http://user:99999#secret/2@proxy.corp:8080"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://user:p#s/s@proxy.corp:8080"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("user:p#s/s@proxy.corp:8080"), "REDACTED#[REDACTED]");
  assert.equal(redactUrl("ghp_secretTok#part/2@proxy.corp:8080"), "REDACTED#[REDACTED]");
  assert.equal(redactUrl("http://ghp_tok#email=c@d.com&Demo42@proxy.test"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://user:123?from=c@d.test&Demo42@proxy.test"), "http://REDACTED/?[REDACTED]");
  assert.equal(redactUrl("alice@corp.test:123#a@b#Demo42@proxy.test:8080"), "REDACTED@corp.test:123#[REDACTED]");
  assert.equal(redactUrl("alice@corp.test:123#a=1#Demo42@proxy.test:8080"), "REDACTED@corp.test:123#[REDACTED]");
  assert.equal(redactUrl("alice@corp.test:123#Demo42@intranet:8080"), "REDACTED@corp.test:123#[REDACTED]");
  assert.equal(redactUrl("alice@corp.test:123?a=1&Hunter222#Part2@proxy.corp:8080"), "REDACTED@corp.test:123?a=1&[REDACTED]#[REDACTED]");
  assert.equal(redactUrl("/path?access_token?version=Demo42"), "/path?access_token?version=[REDACTED]");
  assert.equal(redactUrl("/path?a=1&?code=Demo42"), "/path?a=1&?code=[REDACTED]");
  assert.equal(redactUrl("/path??code=Demo42"), "/path??code=[REDACTED]");
  assert.equal(redactUrl("/cb?oauth?code=SecretAuthCode"), "/cb?oauth?code=[REDACTED]");
  assert.equal(redactUrl("https://api.corp:{{port}}/cb?oauth?code=SecretAuthCode"), "https://api.corp:{{port}}/cb?oauth?code=[REDACTED]");
  assert.equal(redactUrl("user:SecretPass?foo=1@proxy.corp"), "REDACTED:REDACTED@proxy.corp");
  assert.equal(redactUrl("http://user:SecretPass?foo=1@{{proxy_host}}"), "http://REDACTED:REDACTED@{{proxy_host}}");
  assert.ok(!redactUrl("https://a.test/cb?r=https://b.test+?code=SecretCode2").includes("SecretCode2"));
  assert.ok(!redactUrl("https://a.test/cb?proxy=user:SecretPass@proxy.corp:8080").includes("SecretPass"));
  assert.equal(redactUrl("/path?access_token=?Demo42&mode=fast"), "/path?access_token=[REDACTED]&mode=fast");
  assert.equal(redactUrl("/cb?access_token=Fake?Secret"), "/cb?access_token=[REDACTED]");
  assert.equal(redactUrl("/login?password=MyPass?123"), "/login?password=[REDACTED]");
  assert.equal(redactUrl("https://api.corp:{{port}}/login?password=MyPass?123"), "https://api.corp:{{port}}/login?password=[REDACTED]");
  assert.equal(redactUrl("http://user:123#Hunter222@proxy.corp:8080?from=a@b.com&to=c@d.com"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://ghp_secretTok#Hunter222@proxy.corp:8080?from=a@b.com&to=c@d.com"), "http://REDACTED/#[REDACTED]");
  assert.equal(redactUrl("http://admin:123?SuperConfidential99@proxy.corp:8080?from=a@b.com&to=c@d.com"), "http://REDACTED/?[REDACTED]");
  assert.equal(redactUrl("http://user:p#ss@proxy.corp:8080?token=SecretQ"), "http://REDACTED:REDACTED@proxy.corp:8080?token=[REDACTED]");
  assert.equal(redactUrl("https://user:pass@proxy.corp:8080?email=a@b.com"), "https://REDACTED:REDACTED@proxy.corp:8080/?email=a@b.com");
  assert.equal(redactUrl("https://u:p@proxy.test?email=a@b.test&cc=c@d.test"), "https://REDACTED:REDACTED@proxy.test/?email=a@b.test&cc=c@d.test");
  assert.equal(redactUrl("https://user:pass@proxy.corp:8080?token=SecretQ&from=a@b.com&to=c@d.com"), "https://REDACTED:REDACTED@proxy.corp:8080/?token=%5BREDACTED%5D&from=a%40b.com&to=c%40d.com");
  assert.equal(redactUrl("http://user:p#ss@proxy.corp:8080?email=a@b.com"), "http://REDACTED:REDACTED@proxy.corp:8080?email=a@b.com");
  assert.equal(redactUrl("http://user:p#ss@proxy.corp:8080?from=a@b.com&to=c@d.com"), "http://REDACTED:REDACTED@proxy.corp:8080?from=a@b.com&to=c@d.com");
  assert.equal(redactUrl("u:Demo42@proxy.test:3128?email=a@b.com"), "REDACTED:REDACTED@proxy.test:3128?email=a@b.com");
  assert.equal(redactUrl("u:Demo42@proxy.test:3128?from=a@b.com&to=c@d.com"), "REDACTED:REDACTED@proxy.test:3128?from=a@b.com&to=c@d.com");
  assert.equal(redactUrl("u:Demo42@proxy?from=a@b.test&to=c@d.test"), "REDACTED:REDACTED@proxy?from=a@b.test&to=c@d.test");
  assert.equal(redactUrl("tok@proxy.test:3128?from=a@b.com&to=c@d.com"), "REDACTED@proxy.test:3128?from=a@b.com&to=c@d.com");
  assert.equal(redactUrl("http://alice@corp.com:p#s=1@proxy.corp:8080"), "http://REDACTED:REDACTED@proxy.corp:8080");
  assert.equal(redactUrl("http://alice@corp.com:p#ss@proxy.corp"), "http://REDACTED:REDACTED@proxy.corp");
  assert.equal(redactUrl("alice@corp.com:p#s=1@proxy.corp:8080"), "REDACTED:REDACTED@proxy.corp:8080");
  // Anti-spoofing (schemed, fallback, AND schemeless, with or without `:port` / `{{port}}`): NEVER display post-`@` host as destination
  assert.equal(redactUrl("https://evil.test:8443?next=1@trusted.corp:443/v1/pay"), "https://evil.test:8443?next=1@trusted.corp:443/v1/pay");
  assert.equal(redactUrl("https://evil.test:8443#x@trusted.corp:443"), "https://evil.test:8443/#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:8443#x@intranet:443"), "https://evil.test:8443/#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:8443#x@localhost:443"), "https://evil.test:8443/#[REDACTED]");
  assert.equal(redactUrl("https://evil.test#a=1&x@trusted.corp:443"), "https://evil.test/#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:8443?email=a@b.com#x@trusted.corp:443"), "https://evil.test:8443/?email=a@b.com#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:{{port}}#x@trusted.corp:443"), "https://evil.test:{{port}}/#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:{{port}}#x@a.b:1/y@trusted.corp:443"), "https://evil.test:{{port}}/#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:{{port}}?path=/api#x@trusted.corp:443"), "https://evil.test:{{port}}/?path=/api#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:{{port}}?email=a@b.com&path=/api#x@trusted.corp:443"), "https://evil.test:{{port}}/?email=a@b.com&path=/api#[REDACTED]");
  assert.equal(redactUrl("evil.test?email=a@b.com&path=/api#x@trusted.corp:443"), "evil.test?email=a@b.com&path=/api#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:{{port}}?email=a@b.com#x@trusted.corp:443"), "https://evil.test:{{port}}/?email=a@b.com#[REDACTED]");
  assert.equal(redactUrl("https://u:Demo42@proxy:{{port}}#x@trusted.corp:443"), "https://REDACTED:REDACTED@proxy:{{port}}#[REDACTED]");
  assert.equal(redactUrl("https://a@evil.test:{{port}}#x@trusted.corp:443"), "https://REDACTED@evil.test:{{port}}#[REDACTED]");
  assert.equal(redactUrl("https://a:b@evil.test:{{port}}?x@trusted.corp:443"), "https://REDACTED:REDACTED@evil.test:{{port}}?[REDACTED]");
  assert.equal(redactUrl("https://alice@corp.test:{{port}}#Demo42@proxy.test:8080"), "https://REDACTED@corp.test:{{port}}#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:99999#x@trusted.corp:443"), "https://evil.test:99999/#[REDACTED]");
  assert.equal(redactUrl("https://127.0.0.999#x@trusted.corp:443"), "https://127.0.0.999/#[REDACTED]");
  assert.equal(redactUrl("https://alice@127.0.0.999#x@trusted.corp:443"), "https://REDACTED@127.0.0.999#[REDACTED]");
  assert.equal(redactUrl("https://u:Demo42@127.0.0.999#x@trusted.corp:443"), "https://REDACTED:REDACTED@127.0.0.999#[REDACTED]");
  assert.equal(redactUrl("a@evil.test#x@trusted.corp:{{port}}"), "REDACTED@evil.test#[REDACTED]");
  assert.equal(redactUrl("alice@evil.test#x@trusted.corp:443"), "REDACTED@evil.test#[REDACTED]");
  assert.equal(redactUrl("u:Demo42@evil.test#x@trusted.corp:443"), "REDACTED:REDACTED@evil.test#[REDACTED]");
  assert.equal(redactUrl("evil.test:8443#x@trusted.corp:443"), "evil.test:8443#[REDACTED]");
  assert.equal(redactUrl("evil.test:8443#x@intranet:443"), "evil.test:8443#[REDACTED]");
  assert.equal(redactUrl("evil.test:8443?email=a@b.com#x@trusted.corp:443"), "evil.test:8443?email=a@b.com#[REDACTED]");
  assert.equal(redactUrl("evil.test?path=/api#x@trusted.corp:443"), "evil.test?path=/api#[REDACTED]");
  assert.equal(redactUrl("evil.test#x@trusted.corp:443"), "evil.test#[REDACTED]");
  assert.equal(redactUrl("evil.test#x:y@trusted.corp:443"), "evil.test#[REDACTED]");
  assert.equal(redactUrl("localhost#x@trusted.corp:443"), "localhost#[REDACTED]");
  assert.equal(redactUrl("api.example.com?bob@node.test:8080"), "api.example.com?[REDACTED]");
  assert.equal(redactUrl("api.example.com:443?bob@node.test:8080"), "api.example.com:443?[REDACTED]");
  assert.equal(redactUrl("tok@proxy.corp:8080#frag@other.test:9"), "REDACTED@proxy.corp:8080#[REDACTED]");
  assert.equal(redactUrl("tok@proxy.corp:8080#frag@intranet:9"), "REDACTED@proxy.corp:8080#[REDACTED]");
  assert.equal(redactUrl("tok@proxy.corp:8080#frag@localhost:9"), "REDACTED@proxy.corp:8080#[REDACTED]");
  assert.equal(redactUrl("tok@proxy.corp:8080#frag@other.test:9/SecretTail"), "REDACTED@proxy.corp:8080#[REDACTED]");
  assert.equal(redactUrl("tok@proxy.corp:8080#frag@other.test:9&x=1"), "REDACTED@proxy.corp:8080#[REDACTED]");
  assert.equal(redactUrl("tok@proxy.corp:8080?email=a@b.com#frag@other.test:9"), "REDACTED@proxy.corp:8080?email=a@b.com#[REDACTED]");
  assert.equal(redactUrl("http://user:pass@proxy.corp:8080#frag@other.test:9"), "http://REDACTED:REDACTED@proxy.corp:8080/#[REDACTED]");
  assert.equal(redactUrl("https://api.example.com:443#alice@example.com"), "https://api.example.com:443#alice@example.com");
  assert.equal(redactUrl("https://api.example.com:443?bob@example.com"), "https://api.example.com:443?bob@example.com");
  assert.equal(redactUrl("http://api.example.com:443?peer=alice@node.test:8080"), "http://api.example.com:443?peer=alice@node.test:8080");
  assert.equal(redactUrl("http://example.com?email=bob@x.com"), "http://example.com?email=bob@x.com");
  assert.equal(redactUrl("api.example.com:443?email=a@b.com"), "api.example.com:443?email=a@b.com");
  assert.equal(redactUrl("https://host:{{port}}?email=a@b.com"), "https://host:{{port}}?email=a@b.com");
  assert.equal(redactUrl("http://example.com:99999?email=bob@x.com"), "http://example.com:99999?email=bob@x.com");

  // Lossless JSON redaction: BOM/NBSP framing (with unicode-escaped key exclusive to JSON lexer), duplicate shadowed keys,
  // 19-digit, exponent, fractional, and scalar numeric Luhn PANs, precision preservation, and pre-reserved key collisions
  const bomJson = redactText('\uFEFF{"\\u0070assword":"Demo42","id":2}');
  assert.equal(bomJson, '\uFEFF{"\\u0070assword":"[REDACTED]","id":2}', "BOM-prefixed JSON must be lexed losslessly, not erased or dropped to plain text");
  assert.equal(redactText('\u00A0{"token":"Demo42"}'), '\u00A0{"token":"[REDACTED]"}');

  const dupShadowed = redactText('{"password":"Synthetic42","password":null,"\\u0070assword":"Uni42","key1":"LiveKey99","key1":"[REDACTED]"}');
  assert.ok(!dupShadowed.includes("Synthetic42") && !dupShadowed.includes("Uni42") && !dupShadowed.includes("LiveKey99"));
  assert.doesNotThrow(() => JSON.parse(dupShadowed));

  const piiJson = redactText(
    '{"card16":4111111111111111,"card19":4000000000000000006,"cardExp":4111111111111111e0,"cardFrac":4111111111111111.5,"a@example.test":1,"b@example.test":2,"[REDACTED EMAIL] #2":3,"https://h/?token=FAKE":"x"}',
    { redactPii: true }
  );
  assert.ok(!piiJson.includes("4111111111111111"), "16-digit, exponent, and fractional Luhn cards must be redacted when redactPii is true");
  assert.ok(!piiJson.includes("4000000000000000006"), "19-digit Luhn card (>MAX_SAFE_INTEGER) must be redacted losslessly");
  assert.equal(redactText("4.111111111111111e15", { redactPii: true }), "[REDACTED CARD]");
  assert.ok(!piiJson.includes("a@example.test") && !piiJson.includes("b@example.test"), "Email property names must be redacted");
  assert.ok(!piiJson.includes("FAKE"), "URL token inside property name must be redacted");
  const parsedPii = JSON.parse(piiJson);
  assert.equal(parsedPii["[REDACTED EMAIL]"], 1);
  assert.equal(parsedPii["[REDACTED EMAIL] #3"], 2, "Pre-reserved '#2' key must force redacted collision to '#3'");
  assert.equal(parsedPii["[REDACTED EMAIL] #2"], 3);

  // Linear-time proxy & URL redaction: long credentials (>128 user / >256 pass), attached flags, earlier `/` tokens, AND pathological inputs
  assert.equal(redactText(`u:${"x".repeat(257)}@proxy.test:3128`), "REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText(`${"u".repeat(129)}:secretPass@proxy.test:3128`), "REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("curl -xhttp://user:Demo42@proxy.test:8080 https://api.test"), "curl -xhttp://REDACTED:REDACTED@proxy.test:8080/ https://api.test");
  assert.equal(redactText("PATH=/usr/local/bin;HTTP_PROXY=user:SecretPass@proxy.test:3128"), "PATH=/usr/local/bin;HTTP_PROXY=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("target=https://api.corp/v1,proxy=user:SecretPass@proxy.test:3128"), "target=https://api.corp/v1,proxy=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://api.test/connect?upstream=user:SecretPass@proxy.test:3128"), "https://api.test/connect?upstream=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://api.test/connect?upstream=user:SecretPass@proxy.test:3128&mode=fast"), "https://api.test/connect?upstream=REDACTED:REDACTED@proxy.test:3128&mode=fast");
  assert.equal(redactText("/app/config[user:SecretPass@proxy.test:3128]"), "/app/config[REDACTED:REDACTED@proxy.test:3128]");
  assert.equal(redactText("p=/a;u:Secret@proxy.test:3128"), "p=/a;REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("p=/a,u:Secret@proxy.test:3128"), "p=/a,REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://api.corp[user:SecretPass@proxy.test:3128]"), "https://api.corp[REDACTED:REDACTED@proxy.test:3128]");
  assert.equal(redactText("https://api.corp:8443[user:SecretPass@proxy.test:3128]"), "https://api.corp:8443[REDACTED:REDACTED@proxy.test:3128]");
  assert.equal(redactText("targets=[https://api.corp][user:SecretPass@proxy.test:3128]"), "targets=[https://api.corp][REDACTED:REDACTED@proxy.test:3128]");
  assert.equal(redactText("cfg={url=https://api.corp}{proxy=user:SecretPass@proxy.test:3128}"), "cfg={url=https://api.corp}{proxy=REDACTED:REDACTED@proxy.test:3128}");
  assert.equal(redactText("cfg={url=https://api.corp}{proxy=user:SecretPass@proxy.test:3128 }"), "cfg={url=https://api.corp}{proxy=REDACTED:REDACTED@proxy.test:3128 }");
  assert.equal(redactText("https://api.corp;user:SecretPass@proxy.test:3128"), "https://api.corp;REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("target=https://api.corp,proxy=user:SecretPass@proxy.test:3128"), "target=https://api.corp,proxy=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://api.test/connect?user:Demo42@proxy.test:3128"), "https://api.test/connect?REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://api.test/connect?mode=fast&u:SecretPass@proxy.test:3128"), "https://api.test/connect?mode=fast&REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://api.test/connect?ts=12:30&ref=id@node.test:8080"), "https://api.test/connect?ts=12:30&ref=id@node.test:8080");
  assert.equal(redactText("proxy=u:Demo&42@proxy.test:3128"), "proxy=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("proxy=u:Demo&42==@proxy.test:3128"), "proxy=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("proxy=u:Demo&42=@proxy.test:3128"), "proxy=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("proxy=u:Demo&a:42@proxy.test:3128"), "proxy=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("u:pa&ss:w@host.test:3128"), "REDACTED:REDACTED@host.test:3128");
  assert.equal(redactText("proxy=u:Pass&word=9@proxy.test:3128"), "proxy=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("HTTPS_PROXY=svc:Win&ter=24@proxy.corp:8080"), "HTTPS_PROXY=REDACTED:REDACTED@proxy.corp:8080");
  assert.equal(redactText("cfg={url=https://api.corp}{proxy=u:Demo&42=@proxy.test:3128}"), "cfg={url=https://api.corp}{proxy=REDACTED:REDACTED@proxy.test:3128}");
  assert.equal(redactText("https://api.test/connect?upstream=u:Demo&42==@proxy.test:3128"), "https://api.test/connect?upstream=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://api.test/connect?a=1&u:pa&ss:w@proxy.test:3128"), "https://api.test/connect?a=1&REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("user:p&ss@proxy.test:3128"), "REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("HTTPS_PROXY=svc:Win&ter24@proxy.corp:8080"), "HTTPS_PROXY=REDACTED:REDACTED@proxy.corp:8080");
  assert.equal(redactText("proxy=u:ab@host:123?Demo42@real.test:8080"), "proxy=REDACTED:REDACTED@host:123?[REDACTED]");
  assert.equal(redactText("proxy=u:ab@host:123?Demo{42}@real.test:8080"), "proxy=REDACTED:REDACTED@host:123?[REDACTED]");
  assert.equal(redactText("proxy=u:ab@host:123?q={a}&Demo42@real.test:8080"), "proxy=REDACTED:REDACTED@host:123?[REDACTED]");
  assert.equal(redactText("proxy=u:ab@host:123?q={a}#Demo42@real.test:8080"), "proxy=REDACTED:REDACTED@host:123?q={a}#[REDACTED]");
  assert.equal(redactText("proxy=u:ab@host:123?q=1#Demo{42}@real.test:8080"), "proxy=REDACTED:REDACTED@host:123?q=1#[REDACTED]");
  assert.equal(redactText("proxy=u:ab@host:123?q=[a]&Demo42@real.test:8080"), "proxy=REDACTED:REDACTED@host:123?[REDACTED]");
  assert.equal(redactText("proxy=u:ab@host:123?proxy=v:Demo42@b:9#x@c:8"), "proxy=REDACTED:REDACTED@host:123?proxy=REDACTED:REDACTED@b:9#[REDACTED]");
  assert.equal(redactText("x=u1:p1@host1:123?a=1&y=u2:Secret2@host2:456#Demo42@real.test:8080"), "x=REDACTED:REDACTED@host1:123?a=1&y=REDACTED:REDACTED@host2:456#[REDACTED]");
  assert.equal(redactText("proxy=u:ab@host:123?api_key=SecretKey123#Demo42@real.test:8080"), "proxy=REDACTED:REDACTED@host:123?api_key=[REDACTED]#[REDACTED]");
  assert.equal(redactText("cfg={p1=u1:ab@host1:123?Demo42@real.test:8080}{p2=u2:Secret2@host2:456}"), "cfg={p1=REDACTED:REDACTED@host1:123?[REDACTED]}{p2=REDACTED:REDACTED@host2:456}");
  assert.equal(redactText("cfg={p1=u1:ab@host1:123?Demo{42}@real.test:{{port}}}{p2=u2:Secret2@host2:456}"), "cfg={p1=REDACTED:REDACTED@host1:123?[REDACTED]}{p2=REDACTED:REDACTED@host2:456}");
  // Inline URL userinfo with dotted usernames + commas/semicolons/braces, portless/token proxies, and multi-URL runs
  assert.equal(redactText("https://a.b:123,Demo42@proxy.test:8080/"), "https://REDACTED:REDACTED@proxy.test:8080/");
  assert.equal(redactText("https://john.doe:2024,Winter@proxy.corp:8080"), "https://REDACTED:REDACTED@proxy.corp:8080/");
  assert.equal(redactText("https://john.doe:2024,Winter@proxy.corp:8080;next=val"), "https://REDACTED:REDACTED@proxy.corp:8080/;next=val");
  assert.equal(redactText("https://user:Secret,Pass@proxy.corp:8080;next=val"), "https://REDACTED:REDACTED@proxy.corp:8080/;next=val");
  assert.equal(redactText("cfg={url=https://user:Secret,Pass@proxy.corp:8080}{other=1}"), "cfg={url=https://REDACTED:REDACTED@proxy.corp:8080/}{other=1}");
  assert.equal(redactText("targets=[https://john.doe:2024,Winter@proxy.corp:8080][other]"), "targets=[https://REDACTED:REDACTED@proxy.corp:8080/][other]");
  assert.equal(redactText("https://alice.smith:1234;more:pass@proxy.test:3128"), "https://REDACTED:REDACTED@proxy.test:3128/");
  assert.equal(redactText("https://svc.bot:99{k:v}@proxy.corp:8080"), "https://REDACTED:REDACTED@proxy.corp:8080/");
  assert.equal(redactText("https://svc.bot:99[k:v]@proxy.corp:8080"), "https://REDACTED:REDACTED@proxy.corp:8080/");
  assert.equal(redactText("https://first.last:1234;Secret@proxy.corp:8080"), "https://REDACTED:REDACTED@proxy.corp:8080/");
  assert.equal(redactText("https://svc.bot:99{x}@proxy.corp:8080"), "https://REDACTED:REDACTED@proxy.corp:8080/");
  assert.equal(redactText("https://first.last;tok@proxy.corp:8080"), "https://REDACTED@proxy.corp:8080/");
  assert.equal(redactText("https://alice.smith:12345;SecretPass@api.corp/v1"), "https://REDACTED:REDACTED@api.corp/v1");
  assert.equal(redactText("https://alice@corp.test:123;SecretPass@api.corp:8443/v1"), "https://REDACTED:REDACTED@api.corp:8443/v1");
  assert.equal(redactText("https://api.corp;user:SecretPass@proxy.test"), "https://REDACTED:REDACTED@proxy.test/");
  assert.equal(redactText("https://api.corp;user:SecretPass@proxy.test:{{port}}"), "https://REDACTED:REDACTED@proxy.test:{{port}}");
  assert.equal(redactText("https://api.corp;ghp_SecretToken@proxy.test:3128"), "https://REDACTED@proxy.test:3128/");
  assert.equal(redactText("https://u:Demo42@[::1],https://b.test"), "https://REDACTED:REDACTED@[::1]/,https://b.test");
  assert.equal(redactText("https://u:Demo42@proxy:{{port}},https://b.test"), "https://REDACTED:REDACTED@proxy:{{port}},https://b.test");
  assert.equal(redactText("https://api.test,https://other.test?token=Demo42"), "https://api.test,https://other.test/?token=%5BREDACTED%5D");
  assert.equal(redactText("targets=https://api.corp,https://api2.corp/cb?access_token=SecretTok"), "targets=https://api.corp,https://api2.corp/cb?access_token=%5BREDACTED%5D");
  assert.equal(redactText("targets=[https://api.corp][https://api2.corp?api_key=SecretKey]"), "targets=[https://api.corp][https://api2.corp/?api_key=%5BREDACTED%5D]");
  assert.equal(redactText("https://api.corp;https://user:SecretPass@api2.corp/v1"), "https://api.corp;https://REDACTED:REDACTED@api2.corp/v1");
  assert.equal(redactText("cfg={url1=https://api.corp}{url2=https://user:SecretPass@api2.corp}"), "cfg={url1=https://api.corp}{url2=https://REDACTED:REDACTED@api2.corp/}");
  assert.equal(redactText("[a](https://api.corp)[b](https://user:SecretPass@api2.corp/v1)"), "[a](https://api.corp)[b](https://REDACTED:REDACTED@api2.corp/v1)");
  assert.equal(redactText("[a](https://api.corp?k=1)[b](https://user:SecretPass@api2.corp/v1)"), "[a](https://api.corp?k=1)[b](https://REDACTED:REDACTED@api2.corp/v1)");
  assert.equal(redactText("targets=(https://api.corp),(https://api2.corp?api_key=SecretKey)"), "targets=(https://api.corp),(https://api2.corp/?api_key=%5BREDACTED%5D)");
  assert.equal(redactText("(https://api.corp),(https://user:SecretPass@api2.corp/v1)"), "(https://api.corp),(https://REDACTED:REDACTED@api2.corp/v1)");
  assert.equal(redactText("(https://api.corp)(https://user:SecretPass@api2.corp/v1)"), "(https://api.corp)(https://REDACTED:REDACTED@api2.corp/v1)");
  assert.equal(redactText("https://api.corp;url:https://api2.corp?api_key=SecretKey"), "https://api.corp;url:https://api2.corp/?api_key=%5BREDACTED%5D");
  assert.equal(redactText("https://a.test/cb?r=x,https://c.test/p&sig=Secret1"), "https://a.test/cb?r=x%2Chttps%3A%2F%2Fc.test%2Fp&sig=%5BREDACTED%5D");
  assert.equal(redactText("https://a.test/cb?r=x,https://c.test/p&X-Amz-Signature=Secret1"), "https://a.test/cb?r=x%2Chttps%3A%2F%2Fc.test%2Fp&X-Amz-Signature=%5BREDACTED%5D");
  assert.equal(redactText("https://a.test/cb?r=a),(https://c.test/p&sig=Secret1"), "https://a.test/cb?r=a%29%2C%28https%3A%2F%2Fc.test%2Fp&sig=%5BREDACTED%5D");
  assert.equal(redactText("https://a.test/cb?next=https://user:SecretPass@c.test/p&sig=Secret1"), "https://a.test/cb?next=https%3A%2F%2FREDACTED%3AREDACTED%40c.test%2Fp&sig=%5BREDACTED%5D");
  assert.equal(redactText("https://a.test/cb?next=https://docs.test/guide&page=2"), "https://a.test/cb?next=https://docs.test/guide&page=2");
  // Nested URLs in #fragments, keyless query flags, multi-URL query values, and scheme-authority edge cases
  assert.equal(redactText("https://a.test/p#anchor,https://user:Canary42@b.test/p"), "https://a.test/p#anchor,https://REDACTED:REDACTED@b.test/p");
  assert.equal(redactText("https://a.test#f;https://u:SecretPw@b.test/"), "https://a.test/#f;https://REDACTED:REDACTED@b.test/");
  assert.equal(redactText("https://a.test#f,https://u:SecretPw@b.test/v1"), "https://a.test/#f,https://REDACTED:REDACTED@b.test/v1");
  assert.equal(redactText("https://a.test/#/route;https://u:SecretPw@b.test/"), "https://a.test/#/route;https://REDACTED:REDACTED@b.test/");
  assert.ok(!redactText("https://a.test/p#access_token=Sec1&next=https://u:Sec2@b.test/p").includes("Sec2"));
  assert.ok(!redactText("https://a.test/p?flag,https://user:Canary42@b.test/p").includes("Canary42"));
  assert.ok(!redactText("https://a.test/cb?r=https://b.test,https://user:SecretPass@c.test/p").includes("SecretPass"));
  assert.ok(!redactText("https://a.test/cb?r=https://b.test;https://user:SecretPass@c.test/p").includes("SecretPass"));
  assert.ok(!redactText("https://a.test/cb?r=[https://user:SecretPass@[::1]]").includes("SecretPass"));
  assert.equal(redactText("https://a.test/cb?r=https://b.test,https://c.test#Demo42@proxy.corp:8080"), "https://a.test/cb?r=https://b.test,https://c.test#[REDACTED]");
  assert.equal(redactText("https://corp.test?token=Tok1&next=https://user:SecretPass@c.test/p#x@proxy.test:8080"), "https://corp.test/?token=[REDACTED]&next=https://REDACTED:REDACTED@c.test/p#[REDACTED]");
  assert.equal(redactText("https://corp.test?a=1?next=https://user:SecretPass@c.test/p#x@proxy.test:8080"), "https://corp.test/?a=1?next=https://REDACTED:REDACTED@c.test/p#[REDACTED]");
  assert.equal(redactText("https://a.test?x=https://u:ONE@b.test&y=https%3A%2F%2Fu%3ATWO%40c.test#z@h.test:80"), "https://a.test/?x=https://REDACTED:REDACTED@b.test/&y=https%3A%2F%2FREDACTED%3AREDACTED%40c.test%2F#[REDACTED]");
  assert.ok(!redactText("https://a.test?x=https://u:ONE@b.test,https%3A%2F%2Fu%3ATWO%40c.test#z@h.test:80").includes("TWO"));
  assert.equal(redactText("https://api.corp[user:SecretPass@proxy.test:3128&x=1]"), "https://api.corp[REDACTED:REDACTED@proxy.test:3128&x=1]");
  assert.equal(redactText("targets=[https://api.corp[user:SecretPass@proxy.test:3128]]"), "targets=[https://api.corp[REDACTED:REDACTED@proxy.test:3128]]");
  assert.equal(redactText("targets=[https://svc.bot:99[Secret:Pass@proxy.corp:8080/v1]"), "targets=[https://REDACTED:REDACTED@proxy.corp:8080/v1]");
  assert.equal(redactText("cfg={url=https://svc.bot:99{Secret:Pass@proxy.corp:8080;other=1}"), "cfg={url=https://REDACTED:REDACTED@proxy.corp:8080/;other=1}");
  assert.equal(redactText("targets=[https://api.corp[Secret:Pass@proxy.corp:8080]"), "targets=[https://REDACTED:REDACTED@proxy.corp:8080/]");
  assert.equal(redactText("https://alice.smith:1234;mode=a:b@proxy.test:3128/p"), "https://REDACTED:REDACTED@proxy.test:3128/p");
  assert.equal(redactText("https://alice.smith:1234;opt=foo:bar@api.corp:8443/v1"), "https://REDACTED:REDACTED@api.corp:8443/v1");
  assert.equal(redactText("target=https://api.corp:8443,proxy=user:SecretPass@proxy.test:3128"), "target=https://REDACTED:REDACTED@proxy.test:3128/");
  assert.equal(redactText("target=https://api.corp,proxy=user:SecretPass@proxy.test:3128"), "target=https://api.corp,proxy=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("target=https://api.corp/v1,proxy=user:SecretPass@proxy.test:3128"), "target=https://api.corp/v1,proxy=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://[::1];user:SecretPass@proxy.test:3128"), "https://[::1];REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://api.corp:{{port}};user:SecretPass@proxy.test:3128"), "https://api.corp:{{port}};REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("https://alice.smith:1234;more:pass@proxy.test:3128&x=1"), "https://REDACTED:REDACTED@proxy.test:3128/&x=1");
  assert.equal(redactText("https://a.test&b.test/p?code=Canary"), "https://a.test&b.test/p?code=%5BREDACTED%5D");
  assert.equal(redactText("https://a.test&b.test/p#access_token=Canary"), "https://a.test&b.test/p#access_token=%5BREDACTED%5D");
  assert.equal(redactText("https://u:p@a.test&b.test/p?code=Canary"), "https://REDACTED:REDACTED@a.test/&b.test/p?code=[REDACTED]");
  assert.equal(redactText("https://u:p@a.test&b.test/p#access_token=Canary"), "https://REDACTED:REDACTED@a.test/&b.test/p#access_token=[REDACTED]");
  assert.ok(!redactText("https://u:p@a.test&b.test/p?next=https%3A%2F%2Fv%3ASecret2%40c.test").includes("Secret2"));
  assert.equal(redactUrl("https://api.corp/cb?oauth?code=SecretAuthCode"), "https://api.corp/cb?oauth%3Fcode=%5BREDACTED%5D");
  assert.equal(redactUrl("https://api.corp/cb??code=SecretAuthCode"), "https://api.corp/cb?%3Fcode=%5BREDACTED%5D");
  assert.equal(redactUrl("https://api.corp/cb?a=1&?code=SecretAuthCode"), "https://api.corp/cb?a=1&%3Fcode=%5BREDACTED%5D");
  assert.equal(redactUrl("https://api.corp/cb#oauth?code=SecretAuthCode"), "https://api.corp/cb#oauth%3Fcode=%5BREDACTED%5D");
  assert.ok(!redactUrl("https://a.test/p?flag,https://b.test/p?code=Canary").includes("Canary"));
  assert.equal(redactUrl("https://evil.test/login#token=Sec1&Demo42@trusted.corp:443"), "https://evil.test/login#[REDACTED]");
  assert.equal(redactUrl("https://evil.test:{{port}}/login#token=Sec1&Demo42@trusted.corp:443"), "https://evil.test:{{port}}/login#[REDACTED]");
  assert.ok(!redactUrl("https://a.test/p#https://u:SecK@b.test=1&token=SecT").includes("SecK"));
  assert.ok(!redactUrl("https://a.test/p#https://u:SecK@b.test=1&token=SecT").includes("SecT"));
  assert.ok(!redactUrl("https://a.test/#https%3A%2F%2Fuser%3ASecretPass%40b.test").includes("SecretPass"));
  assert.equal(redactText("https://api.corp:{{port}}/cb?next=https://user:SecretPass@b.test/p"), "https://api.corp:{{port}}/cb?next=https://REDACTED:REDACTED@b.test/p");
  assert.equal(redactText("https://api.corp:{{port}}/p#anchor,https://user:SecretPass@b.test/p"), "https://api.corp:{{port}}/p#anchor,https://REDACTED:REDACTED@b.test/p");
  assert.equal(redactUrl("/cb?next=https://user:SecretPass@b.test/p"), "/cb?next=https://REDACTED:REDACTED@b.test/p");
  assert.equal(redactUrl("{{base_url}}/cb?next=https://user:SecretPass@b.test/p"), "{{base_url}}/cb?next=https://REDACTED:REDACTED@b.test/p");
  assert.ok(
    !redactText(
      "https://a.test/cb?r=https://b1.test?k=1,https://b2.test?k=1,https://b3.test?k=1,https://b4.test?k=1,https://b5.test?k=1,https://user:SecretPass@c.test/p"
    ).includes("SecretPass")
  );
  assert.equal(
    redactText("https://a.test/cb?r=https://b1.test?token=S1,https://b2.test?k=1,https://b3.test"),
    "https://a.test/cb?r=https%3A%2F%2Fb1.test%2F%3Ftoken%3D%5BREDACTED%5D"
  );
  assert.equal(redactUrl("user:SecretPass?foo=1/2@proxy.corp"), "REDACTED:REDACTED@proxy.corp");
  assert.equal(redactUrl("http://user:SecretPass?foo=1/2@{{proxy_host}}"), "http://REDACTED:REDACTED@{{proxy_host}}");
  assert.equal(redactUrl("http://user:SecretPass#foo=1/2@proxy.corp"), "http://REDACTED:REDACTED@proxy.corp");
  assert.equal(redactUrl("http://user:8080?foo=1/2@{{proxy_host}}"), "http://user:8080?foo=1/2@{{proxy_host}}");
  assert.equal(redactUrl("http://user:SecretPass?foo=1/2@proxy.corp/p?email=a@evil.test"), "http://REDACTED:REDACTED@proxy.corp/p?email=a@evil.test");
  assert.equal(redactUrl("http://user:SecretPass?foo=1/2@proxy.corp/p?email=a@evil.test&k=1"), "http://REDACTED:REDACTED@proxy.corp/p?email=a@evil.test&k=1");
  assert.equal(redactUrl("user:SecretPass?foo=1/2@proxy.corp/cb?query=a@b=c"), "REDACTED:REDACTED@proxy.corp/cb?query=a@b=c");
  assert.equal(redactUrl("alice@corp.test:SecretPass?foo=1/2@proxy.corp"), "REDACTED:REDACTED@proxy.corp");
  assert.equal(redactUrl("user:Sec@ret?foo=1/2@proxy.corp"), "REDACTED:REDACTED@proxy.corp");
  assert.equal(redactUrl("http://user:SecretPass?foo=1/2@{{evil_proxy}}/login?email=alice@trusted.corp"), "http://REDACTED:REDACTED@{{evil_proxy}}/login?email=alice@trusted.corp");
  // Round 15 fragment/pre-path/fallback/boundary/outer-frame regression checks
  assert.equal(redactUrl("https://a.test/p#next=https://u:CANARY&b@b.test/p"), "https://a.test/p#next=https://REDACTED:REDACTED@b.test/p");
  assert.equal(redactUrl("https://a.test/p#https://u:CANARY=a@b.test/p"), "https://a.test/p#https://REDACTED:REDACTED@b.test/p");
  assert.equal(redactUrl("https://a.test/#https://user:Sec=ret@b.test:8443/p"), "https://a.test/#https://REDACTED:REDACTED@b.test:8443/p");
  assert.equal(redactUrl("https://a.test/#https://user:Win&ter2026@b.test/p?x=1"), "https://a.test/#https://REDACTED:REDACTED@b.test/p?x=1");
  assert.ok(!redactUrl("https://a.test/p#token=Sec1&next=https://u:CANARY&b@b.test/p").includes("CANARY"));
  assert.ok(!redactUrl("https://a.test/p#token=Sec1&next=https://u:CANARY&b@b.test/p").includes("Sec1"));
  assert.ok(!redactUrl("https://a.test/p#https%3A%2F%2Fu%3ASecK%40b.test=1&token=SecT").includes("SecK"));
  assert.ok(!redactUrl("https://a.test/#access_token%3DSecretTok").includes("SecretTok"));
  assert.ok(!redactUrl("https://a.test/#%2Fcb%3Fcode%3DSecretAuthCode").includes("SecretAuthCode"));
  assert.ok(!redactUrl("https://a.test?x=https%3A%2F%2Fu%3AONE%40b.test&https://u:TWO@c.test=1#z@h.test:80").includes("TWO"));
  assert.ok(!redactUrl("https://a.test?token=One&y=%2Foauth%3Fcode%3DSecretCode#z@h.test:80").includes("SecretCode"));
  assert.equal(redactUrl("/cb?x=https://b.test/p&y=https://u:TWO@c.test"), "/cb?x=https://b.test/p&y=https://REDACTED:REDACTED@c.test/");
  assert.equal(redactUrl("https://a.test:{{port}}/cb?x=https://b.test/p&y=https://u:TWO@c.test"), "https://a.test:{{port}}/cb?x=https://b.test/p&y=https://REDACTED:REDACTED@c.test/");
  assert.ok(!redactUrl("/cb?x=https%3A%2F%2Fu%3AONE%40b.test&y=https%3A%2F%2Fu%3ATWO%40c.test").includes("TWO"));
  assert.ok(!redactUrl("/cb?next=%2Foauth%3Fcode%3DSecretCode").includes("SecretCode"));
  assert.ok(!redactUrl("https://api.corp:{{port}}/cb?next=%2Foauth%3Fcode%3DSecretCode").includes("SecretCode"));
  assert.ok(!redactText("https://u:p@a.test&b.test/p?code=https://c.test/privateCanary").includes("privateCanary"));
  assert.ok(!redactText("https://a.test/cb?r=https://b.test?x=1?token=abc,https://c.test/privateCanary").includes("privateCanary"));
  assert.ok(!redactText("https://u:p@a.test&b.test/p?next=%2Foauth%3Fcode%3DSecretCode").includes("SecretCode"));
  assert.ok(!redactText("https://u:p@a.test&b.test/p?proxy=user:Secret2@proxy.corp").includes("Secret2"));
  assert.ok(!redactText("https://u:p@a.test&b.test/p#Demo42@trusted.corp:443").includes("Demo42"));
  assert.equal(redactText("https://api.corp;user:SecretPass@proxy.test:3128/p"), "https://REDACTED:REDACTED@proxy.test:3128/p");
  assert.equal(redactText("https://svc.bot:99{Secret:Pass@proxy.corp:8080,x}"), "https://REDACTED:REDACTED@proxy.corp:8080/,x}");
  assert.equal(redactText("https://svc.bot:99]Secret:Pass@proxy.corp:8080/v1"), "https://REDACTED:REDACTED@proxy.corp:8080/v1");
  assert.equal(redactText("https://svc.bot:99}Secret:Pass@proxy.corp:8080/v1"), "https://REDACTED:REDACTED@proxy.corp:8080/v1");
  assert.ok(!redactText("targets=[" + "a".repeat(260) + ",https://svc.bot:99[Secret:Pass@proxy.corp:8080]").includes("svc.bot:99"));
  assert.ok(!redactText("targets=[https://a.test, https://svc.bot:99[Secret:Pass@proxy.corp:8080]").includes("svc.bot:99"));
  assert.equal(redactText("https://api.test/connect?upstream=u:Demo&a:42@proxy.test:3128"), "https://api.test/connect?upstream=REDACTED:REDACTED@proxy.test:3128");
  assert.equal(redactText("proxy=admin:Pass?x=1&Pass2:99@proxy.test:3128"), "proxy=REDACTED:REDACTED@proxy.test:3128");
  const t0 = Date.now();
  redactText("{a:".repeat(20000) + "@");
  redactText("{a:".repeat(20000) + "@proxy.test:3128");
  redactUrl("https://api.test?email=" + "@".repeat(160000));
  redactUrl("x" + "@".repeat(100000));
  redactUrl("x" + "@a#".repeat(80000));
  redactUrl("a?b@".repeat(80000) + "c");
  redactUrl("u:p" + "@h:1?".repeat(80000));
  redactUrl("?a=1".repeat(80000));
  redactUrl("http://tok#x@" + ":{{a".repeat(40000));
  redactUrl("u:p@h?x@" + ":{{a".repeat(40000));
  redactUrl("u@proxy" + ":{{".repeat(8000) + "tail");
  redactText("x=u:p@host:123?a=1&".repeat(10000));
  redactText("x=u:p@host:123?{{a ".repeat(32000));
  redactText("https://a.b" + ",".repeat(30000) + "@proxy.corp:8080;x=1");
  redactText("https://api.corp" + ")".repeat(40000));
  redactText("https://api.corp," + "a".repeat(40000) + "=https://b.test");
  redactText("https://a.test)".repeat(20000));
  redactText("https://a.test,xx-".repeat(16000));
  redactText("https://a.test" + ",x_https://b.test".repeat(16000));
  redactText("?x@a:1,".repeat(40000));
  assert.ok(Date.now() - t0 < 800, "Free-text proxy and URL authority redaction must run in linear time without stack overflow");

  // Focused linear-time & depth-budget checks
  const tQuery = Date.now();
  redactUrl("https://api.test/x?" + Array.from({ length: 12000 }, (_, i) => `q${i}=1`).join("&"));
  assert.ok(Date.now() - tQuery < 150, "Single-pass query redaction must stay linear on 12,000 params");

  const tProxyQ = Date.now();
  redactText("u:p@h:1 ".repeat(64000));
  assert.ok(Date.now() - tProxyQ < 150, "Bounded `?` scan in free-text proxy redaction must stay linear on 512 KB");

  const tDelim = Date.now();
  redactText("https://{{u@a.b)".repeat(16000) + "}a".repeat(5333));
  redactText("https://[u@a.b)".repeat(16000) + "]a".repeat(5333));
  redactText("https://a.{{c_".repeat(18000) + "\u0100");
  assert.ok(Date.now() - tDelim < 350, "Bounded `}}` and `]` scans in inline URL redaction must stay linear on 300 KB");

  let deepNested = "https://u:Canary@b.test/p";
  for (let i = 0; i < 15; i++) {
    deepNested = "https://a.test?x=" + encodeURIComponent(deepNested) + "#z@h.test:80";
  }
  const tDeep = Date.now();
  redactUrl(deepNested);
  assert.ok(Date.now() - tDeep < 50, "Nested pre-path redaction must preserve depth budget without exponential recursion");

  const bigIdWithSecret = redactText('{"id":12345678901234567890123,"token":"SecretTok","v":1.0}', { redactPii: false });
  assert.equal(bigIdWithSecret, '{"id":12345678901234567890123,"token":"[REDACTED]","v":1.0}', "Large integer precision must survive even when another key is redacted");
});
