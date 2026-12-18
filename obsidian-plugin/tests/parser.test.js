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
    envVars: { env_name: "dot-env" },
    sessionCaptures: { session_tok: "tok-99" },
  });

  assert.equal(spec.syntax, "yaml");
  assert.equal(spec.method, "GET");
  assert.equal(spec.url, "https://api.internal.corp/v1/tenants/fm-tenant/profile?token=tok-99");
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
