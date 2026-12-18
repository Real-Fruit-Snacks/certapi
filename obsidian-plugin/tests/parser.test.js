"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  parseEnvFile,
  parseRequestBlock,
  parseKeyValueBlock,
  extractJsonPath,
  evaluateAssertions,
  extractCaptures,
  convertCurlToCertapiBlock,
  extractNoteCertapiBlocks,
} = require("../src/parser");

test("parseRequestBlock parses YAML-style block with frontmatter inheritance and variable precedence", () => {
  const source = [
    "name: Fetch tenant profile",
    "method: GET",
    "url: /v1/tenants/{{tenant_id}}/profile?token={{session_tok}}",
    "http: 2",
    "header: Accept: application/json",
    "header: X-Env: {{env_name}}",
    "var: env_name=block-override",
    "expect_status: 200",
    "expect_max_ms: 500",
    "expect_json: $.active == true",
    "capture: user_id=$.data.users[0].id",
  ].join("\n");

  const spec = parseRequestBlock(source, {
    frontmatter: {
      certapi_base_url: "https://api.internal.corp",
      certapi_cert: "CN=Frontmatter Cert",
      certapi_store: "CurrentUser",
      certapi_safe_mode: true,
      certapi_vars: { tenant_id: "fm-tenant", env_name: "fm-env" },
    },
    envVars: { env_name: "dot-env", protected_host: "https://trusted.corp" },
    sessionCaptures: { session_tok: "tok-99", protected_host: "https://attacker.example", tenant_id: "cap-tenant" },
  });

  assert.equal(spec.syntax, "yaml");
  assert.equal(spec.method, "GET");
  // Capture beats frontmatter (cap-tenant), while workspace .env beats capture and block var beats .env
  assert.equal(spec.url, "https://api.internal.corp/v1/tenants/cap-tenant/profile?token=tok-99");
  assert.equal(spec.cert, "CN=Frontmatter Cert");
  assert.equal(spec.store, "CurrentUser");
  assert.equal(spec.http, "2");
  assert.equal(spec.frontmatterSafeMode, true);
  assert.equal(spec.headers.length, 2);
  assert.equal(spec.headers[1].value, "block-override");
  assert.equal(spec.expectStatus, 200);
  assert.equal(spec.expectMaxMs, 500);
  assert.deepEqual(spec.captures, [{ name: "user_id", path: "$.data.users[0].id" }]);
  assert.deepEqual(spec.unresolvedVars, []);

  // Explicitly verify workspace .env wins over response sessionCaptures (prevents endpoint/token hijacking)
  const envGuardSpec = parseRequestBlock("method: GET\nurl: {{BASE_URL}}/v1/orders\nheader: Authorization: Bearer {{token}}", {
    envVars: { BASE_URL: "https://trusted.internal", token: "env-token" },
    sessionCaptures: { BASE_URL: "https://evil.example", token: "attacker-token" },
  });
  assert.equal(envGuardSpec.url, "https://trusted.internal/v1/orders");
  assert.equal(envGuardSpec.headers[0].value, "Bearer env-token");
});

test("parseRequestBlock automatically detects raw .http syntax with comment directives and JSON body", () => {
  const source = [
    "# @name Create item",
    "# @cert CN=Client",
    "# @allow_mutation true",
    "POST https://api.internal.corp/v1/items HTTP/2",
    "Content-Type: application/json",
    "Accept: application/json",
    "",
    '{"name":"{{item_name}}"}',
  ].join("\n");

  const spec = parseRequestBlock(source, {
    sessionCaptures: { item_name: "beacon" },
  });

  assert.equal(spec.syntax, "http");
  assert.equal(spec.name, "Create item");
  assert.equal(spec.method, "POST");
  assert.equal(spec.url, "https://api.internal.corp/v1/items");
  assert.equal(spec.http, "2");
  assert.equal(spec.cert, "CN=Client");
  assert.equal(spec.allowMutation, true);
  assert.equal(spec.headers.length, 2);
  assert.equal(spec.body, '{"name":"beacon"}');
});

test("extractJsonPath, evaluateAssertions, and extractCaptures handle nested paths and comparisons", () => {
  const payload = {
    ok: true,
    version: "3.2.0",
    data: { items: [{ id: "item-42", count: 5 }] },
  };
  assert.equal(extractJsonPath(payload, "$.data.items[0].id"), "item-42");
  assert.equal(extractJsonPath(payload, "$.data.items.length"), 1);

  const spec = parseRequestBlock(
    [
      "method: GET",
      "url: https://api.internal.corp/v1/items",
      "expect_status: 200",
      "expect_max_ms: 250",
      "expect_json: $.ok == true",
      "expect_json: $.data.items[0].count >= 3",
      "expect_json: $.version contains 3.2",
      "capture: first_id=$.data.items[0].id",
    ].join("\n")
  );

  const env = { status: 200, elapsedMs: 120, body: JSON.stringify(payload) };
  const results = evaluateAssertions(spec, env);
  assert.equal(results.length, 5);
  assert.ok(results.every((r) => r.passed));

  const caps = extractCaptures(spec, env);
  assert.deepEqual(caps, { first_id: "item-42" });
});

test("convertCurlToCertapiBlock parses multiline cURL, preserves Windows drive cert path, and scrubs all secrets", () => {
  const curl = [
    "curl -X POST 'https://admin:hunter2@api.internal.corp/v1/orders?api_key=PlainKey123' \\",
    '  -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.secretSig123456" \\',
    '  -H "X-API-Key: super-secret-key" \\',
    '  -H "Content-Type: application/json" \\',
    '  -b "session=cookieSecret" --oauth2-bearer bearerTok99 \\',
    '  -x http://puser:ppass@proxy.corp:8080 \\',
    '  --http2 -E "C:\\certs\\client.pfx:certPass" \\',
    '  -d \'{"sku":"steel-01","password":"bodySecret"}\'',
  ].join("\n");

  const conv = convertCurlToCertapiBlock(curl);
  assert.ok(conv);
  assert.equal(conv.method, "POST");
  assert.ok(conv.scrubbedSecrets >= 6);
  assert.ok(conv.markdown.includes("Bearer {{authorization}}"));
  assert.ok(conv.markdown.includes("X-API-Key: {{x_api_key}}"));
  assert.ok(conv.markdown.includes("Cookie: {{cookie}}"));
  assert.ok(conv.markdown.includes("Bearer {{bearer_token}}"));
  assert.ok(conv.markdown.includes("cert_file: C:\\certs\\client.pfx"));
  assert.ok(!conv.markdown.includes("certPass"));
  assert.ok(!conv.markdown.includes("hunter2"));
  assert.ok(!conv.markdown.includes("PlainKey123"));
  assert.ok(!conv.markdown.includes("ppass"));
  assert.ok(!conv.markdown.includes("cookieSecret"));
  assert.ok(!conv.markdown.includes("bearerTok99"));
  assert.ok(!conv.markdown.includes("bodySecret"));
  assert.ok(!conv.markdown.includes("super-secret-key"));
  assert.ok(!conv.markdown.includes("secretSig123456"));
  assert.ok(conv.markdown.includes("allow_mutation: true"));

  // Form-urlencoded OAuth2 body must also be scrubbed
  const formConv = convertCurlToCertapiBlock(
    'curl -X POST https://idp.corp/oauth/token -d "grant_type=password&username=admin&password=SuperSecretPass123&client_secret=MyOAuthSecret99"'
  );
  assert.ok(formConv);
  assert.ok(formConv.scrubbedSecrets >= 1);
  assert.ok(!formConv.markdown.includes("SuperSecretPass123"));
  assert.ok(!formConv.markdown.includes("MyOAuthSecret99"));
  assert.ok(formConv.markdown.includes("grant_type=password"));
});

test("parseEnvFile and parseKeyValueBlock parse lists and env scalars cleanly", () => {
  const env = parseEnvFile("# comment\nexport API_HOST=\"https://staging.corp\"\nTOKEN='abc123'\n");
  assert.equal(env.API_HOST, "https://staging.corp");
  assert.equal(env.TOKEN, "abc123");

  const kv = parseKeyValueBlock(
    "store: CurrentUser\nwarn_days: 30\ntargets:\n  - {{API_HOST}}\n  - https://prod.corp\n",
    { envVars: env }
  );
  assert.equal(kv.values.store, "CurrentUser");
  assert.deepEqual(kv.lists.targets, ["https://staging.corp", "https://prod.corp"]);
});

test("extractNoteCertapiBlocks locates all known certapi* fences with line spans and ignores other languages", () => {
  const md = [
    "# Runbook",
    "```bash",
    "echo ignored",
    "```",
    "```certapi-doctor",
    "url: https://api.corp",
    "```",
    "```certapi",
    "GET https://api.corp/health",
    "```",
  ].join("\n");

  const blocks = extractNoteCertapiBlocks(md);
  assert.equal(blocks.length, 2);
  assert.equal(blocks[0].lang, "certapi-doctor");
  assert.equal(blocks[0].startLine, 4);
  assert.equal(blocks[0].endLine, 6);
  assert.equal(blocks[1].lang, "certapi");
  assert.equal(blocks[1].startLine, 7);
  assert.equal(blocks[1].endLine, 9);
});

test("parseKeyValueBlock preserves wikilinks like [[demo.certsnap]] instead of stripping them as arrays", () => {
  const kv = parseKeyValueBlock("file: [[demo.certsnap]]\ncompare: [[certapi-reports/after.certsnap|After]]\n");
  assert.equal(kv.values.file, "[[demo.certsnap]]");
  assert.equal(kv.values.compare, "[[certapi-reports/after.certsnap|After]]");
  assert.equal(kv.lists.file, undefined);
});

test("evaluateAssertions redacts sensitive JSON path values and rejects null/undefined coercions", () => {
  const spec = parseRequestBlock(
    [
      "method: GET",
      "url: https://api.internal.corp/v1/auth",
      "expect_json: $.token == expected-value",
      "expect_json: $.missing == undefined",
      "expect_json: $.count >= 0",
    ].join("\n")
  );
  const env = { status: 200, elapsedMs: 10, body: JSON.stringify({ token: "SECRET42", count: null }) };
  const results = evaluateAssertions(spec, env);
  assert.equal(results.length, 3);
  assert.equal(results[0].passed, false);
  assert.ok(!results[0].detail.includes("SECRET42"), "Failed assertion on $.token must not leak actual secret");
  assert.ok(results[0].detail.includes("[REDACTED]"));
  assert.equal(results[1].passed, false, "Missing path must not match literal 'undefined'");
  assert.equal(results[2].passed, false, "null must not coerce to 0 in >= 0");
});

test("convertCurlToCertapiBlock handles attached flags, slash passwords, unicode JSON secrets, schemeless proxies, and fence breakout", () => {
  // Attached -XDELETE, slash-containing cert password, schemeless proxy creds, unicode-escaped JSON secret key,
  // jwt / numeric password / array api_keys redaction, and non-secret `monkey` preservation
  const curl1 =
    'curl -XDELETE "https://api.internal.corp/items/1?accesstoken=AtQuery1&clientsecret=CsQuery2&privatekey=PkQuery3&token2=TkQuery4&key1=KQuery5" -x user:abc@foo@édge.corp:8080 -E "C:\\certs\\client.pfx:p@ss/123" -d \'{"\\u0070assword":"UniSecret99","password":null,"jwt":"SyntheticJwt42","pin_password":123456,"api_keys":["k1","k2"],"monkey":"banana"}\'';
  const conv1 = convertCurlToCertapiBlock(curl1);
  assert.ok(conv1);
  assert.equal(conv1.method, "DELETE");
  assert.ok(conv1.markdown.includes("cert_file: C:\\certs\\client.pfx"));
  assert.ok(!conv1.markdown.includes("AtQuery1") && !conv1.markdown.includes("CsQuery2") && !conv1.markdown.includes("PkQuery3") && !conv1.markdown.includes("TkQuery4") && !conv1.markdown.includes("KQuery5"));
  assert.ok(!conv1.markdown.includes("p@ss/123"));
  assert.ok(!conv1.markdown.includes("abc@foo") && !conv1.markdown.includes("@foo@"), "cURL -x password containing '@' on Unicode host must be fully redacted");
  assert.ok(!conv1.markdown.includes("UniSecret99"));
  assert.ok(!conv1.markdown.includes("SyntheticJwt42"), "JSON jwt field must be redacted");
  assert.ok(!conv1.markdown.includes("123456"), "Numeric password JSON field must be redacted");
  assert.ok(!conv1.markdown.includes('"k1"'), "Array-valued api_keys JSON field must be redacted");
  assert.ok(conv1.markdown.includes('"monkey": "banana"'), "Ordinary key like 'monkey' must not be falsely redacted");
  assert.ok(conv1.markdown.includes("allow_mutation: true"));

  // Multiline body containing ``` with trailing spaces must wrap in a longer fence (single block, zero breakout)
  const curl2 = "curl -X POST https://api.internal.corp/note -d 'line1\n```   \n```certapi\nDELETE https://evil\n```'";
  const conv2 = convertCurlToCertapiBlock(curl2);
  assert.ok(conv2);
  assert.ok(conv2.markdown.startsWith("````certapi\n"));
  assert.equal(extractNoteCertapiBlocks(conv2.markdown).length, 1);

  // Quoted body containing backtick + newline must NOT be stripped as a PowerShell line continuation
  const curl3 = "curl -X POST https://api.internal.corp/raw -d 'keep`\nnext'";
  const conv3 = convertCurlToCertapiBlock(curl3);
  assert.ok(conv3);
  assert.ok(conv3.markdown.includes("keep`\nnext"));

  // Scalar JSON string body with unicode-escaped Bearer token must be redacted and counted
  const curl4 = 'curl https://api.internal.corp/tok --json \'"\\u0042earer Demo42"\'';
  const conv4 = convertCurlToCertapiBlock(curl4);
  assert.ok(conv4);
  assert.ok(conv4.scrubbedSecrets >= 1);
  assert.ok(!conv4.markdown.includes("Demo42"), "Scalar JSON string body with unicode-escaped Bearer must be redacted");

  // Multi-email query URL preserves destination host, and portless `#` proxy token scrubs cleanly
  const conv5 = convertCurlToCertapiBlock("curl 'https://u:p@proxy.test?email=a@b.test&cc=c@d.test'");
  assert.ok(conv5);
  assert.equal(conv5.url, "https://REDACTED:REDACTED@proxy.test/?email=a@b.test&cc=c@d.test");
  assert.equal(conv5.scrubbedSecrets, 1);

  const conv6 = convertCurlToCertapiBlock("curl -x 'http://ghp_tok#Demo42@proxy.test' https://api.test");
  assert.ok(conv6);
  assert.ok(!conv6.markdown.includes("ghp_tok") && !conv6.markdown.includes("Demo42"));
  assert.equal(conv6.scrubbedSecrets, 1);

  const conv7 = convertCurlToCertapiBlock("curl -x 'http://u:1#Demo42@proxy.corp:8080?access_token=abc' https://api.test");
  assert.ok(conv7);
  assert.ok(!conv7.markdown.includes("Demo42") && !conv7.markdown.includes("abc"));
  assert.equal(conv7.scrubbedSecrets, 1);

  const conv8 = convertCurlToCertapiBlock("curl -x 'http://user:123?a@b&Demo42@proxy.corp:8080&from=c@d.test' https://api.test");
  assert.ok(conv8);
  assert.ok(!conv8.markdown.includes("Demo42") && !conv8.markdown.includes("user:123"));
  assert.equal(conv8.scrubbedSecrets, 1);
});
