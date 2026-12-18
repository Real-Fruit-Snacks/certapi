"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const { CertapiRunner } = require("../src/cli");
const { parseRequestBlock, evaluateAssertions, extractCaptures } = require("../src/parser");

const REPO_ROOT = path.resolve(__dirname, "..", "..");

function findBuiltCertapi() {
  if (process.env.CERTAPI_BIN) {
    if (!fs.existsSync(process.env.CERTAPI_BIN)) {
      throw new Error(`CERTAPI_BIN points to a missing binary: ${process.env.CERTAPI_BIN}`);
    }
    return process.env.CERTAPI_BIN;
  }
  const candidates = [
    path.join(REPO_ROOT, "src", "ApiTester.Cli", "bin", "Release", "net10.0-windows", "certapi.exe"),
    path.join(REPO_ROOT, "src", "ApiTester.Cli", "bin", "Release", "net10.0", "certapi"),
    path.join(REPO_ROOT, "src", "ApiTester.Cli", "bin", "Debug", "net10.0-windows", "certapi.exe"),
  ];
  return candidates.find((p) => fs.existsSync(p)) || "";
}

test("live integration against compiled certapi binary (GET, POST body, cassette, graphql, doctor, audit, diff-env, inspect, wiki, studio, mcp)", async (t) => {
  const bin = findBuiltCertapi();
  if (!bin) {
    t.skip("Compiled certapi binary not found; set CERTAPI_BIN or run dotnet build first.");
    return;
  }

  const vaultTmp = fs.mkdtempSync(path.join(os.tmpdir(), "certapi-obs-live-"));
  const runner = new CertapiRunner(
    () => ({
      binaryPath: bin,
      timeoutSeconds: 20,
      safeMode: true,
      useWarmDaemon: false,
    }),
    (rel) => ({ fullPath: path.resolve(vaultTmp, rel), vaultPath: rel })
  );

  // 1. Version probe
  const ver = await runner.probeVersion(true);
  assert.equal(ver.ok, true, `probeVersion failed: ${ver.error}`);
  assert.match(ver.version, /^\d+\.\d+\.\d+/);

  // 2. Local loopback HTTP server supporting GET, POST echo, and GraphQL
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      if (req.url === "/graphql" && req.method === "POST") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: { ping: "pong" } }));
        return;
      }
      if (req.url === "/graphql-500" && req.method === "POST") {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ message: "internal boom" }));
        return;
      }
      if (req.url === "/echo" && req.method === "POST") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, echoed: rawBody }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json", "X-Certapi-Test": "obsidian-ok" });
      res.end(JSON.stringify({ ok: true, service: "loopback", token: "ephemeral-42" }));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const healthUrl = `${baseUrl}/health`;

  try {
    // 2a. GET + assertions + capture + --timing + --cassette recording
    const cassettePath = path.join(vaultTmp, "recorded.certsnap");
    const getSpec = parseRequestBlock(
      [
        "method: GET",
        `url: ${healthUrl}`,
        "expect_status: 200",
        "expect_json: $.ok == true",
        "capture: tok=$.token",
      ].join("\n")
    );
    const sendRes = await runner.runRequest(getSpec, { safeMode: true, recordCassette: cassettePath });
    assert.equal(sendRes.ok, true, `send GET+cassette failed: ${sendRes.errorMessage}`);
    assert.equal(sendRes.json.status, 200);
    assert.equal(typeof sendRes.json.elapsedMs, "number");
    if (sendRes.json.timing !== undefined) {
      assert.equal(typeof sendRes.json.timing.reused, "boolean");
    }
    assert.ok(evaluateAssertions(getSpec, sendRes.json).every((a) => a.passed));
    assert.deepEqual(extractCaptures(getSpec, sendRes.json), { tok: "ephemeral-42" });
    assert.ok(fs.existsSync(cassettePath), "--cassette must write a real .certsnap file");

    // 2b. Inspect the recorded cassette
    const casRes = await runner.runCassette("inspect", cassettePath, { safeMode: true });
    assert.equal(casRes.ok, true, `cassette inspect failed: ${casRes.errorMessage}`);
    assert.equal(casRes.json.entries.length, 1);

    // 2c. POST with JSON body via temp file (proves body transmission works end-to-end without @-)
    const postSpec = parseRequestBlock(
      [
        "method: POST",
        `url: ${baseUrl}/echo`,
        "allow_mutation: true",
        "header: Content-Type: application/json",
        "",
        '{"hello":"world"}',
      ].join("\n")
    );
    const postRes = await runner.runRequest(postSpec, { safeMode: false });
    assert.equal(postRes.ok, true, `send POST body failed: ${postRes.errorMessage}`);
    assert.equal(postRes.json.status, 200);
    const postBody = JSON.parse(postRes.json.body);
    assert.equal(postBody.echoed, '{"hello":"world"}');

    // 2d. GraphQL query over stdin with inline JSON variables
    const gqlSpec = parseRequestBlock(
      [
        "graphql: true",
        `url: ${baseUrl}/graphql`,
        'variables: {"k":"v"}',
        "",
        "query { ping }",
      ].join("\n")
    );
    const gqlRes = await runner.runRequest(gqlSpec, { safeMode: true });
    assert.equal(gqlRes.ok, true, `graphql query failed: ${gqlRes.errorMessage}`);
    assert.equal(gqlRes.json.data.ping, "pong");

    // 2d-ii. Multi-operation GraphQL document with explicit read-only operation succeeds under --safe-mode
    const multiOpSpec = parseRequestBlock(
      [
        "graphql: true",
        `url: ${baseUrl}/graphql`,
        "operation: Read",
        "",
        "query Read { ping }\nmutation Drop { wipe }",
      ].join("\n")
    );
    const multiOpRes = await runner.runRequest(multiOpSpec, { safeMode: true });
    assert.equal(multiOpRes.ok, true, `named read-only multi-op GraphQL query must pass --safe-mode: ${multiOpRes.errorMessage}`);
    assert.equal(multiOpRes.json.data.ping, "pong");

    // 2e. GraphQL HTTP 500 JSON (no errors[] array, empty stderr) MUST fail without leaking -H secrets/argv
    const gqlErrSpec = parseRequestBlock(
      [
        "graphql: true",
        `url: ${baseUrl}/graphql-500`,
        "header: X-Api-Key: LIVE_SECRET_KEY_42",
        "header: Cookie: sid=LIVE_COOKIE_99",
        "",
        "query { ping }",
      ].join("\n")
    );
    const gqlErrRes = await runner.runRequest(gqlErrSpec, { safeMode: true });
    assert.equal(gqlErrRes.ok, false, "GraphQL HTTP 500 must return ok: false");
    assert.ok(!gqlErrRes.errorMessage.includes("LIVE_SECRET_KEY_42"), "errorMessage must never leak -H X-Api-Key");
    assert.ok(!gqlErrRes.errorMessage.includes("LIVE_COOKIE_99"), "errorMessage must never leak -H Cookie");
    assert.ok(!gqlErrRes.errorMessage.includes("Command failed:"), "errorMessage must never expose raw Node execFile argv");

    // 2f. Large (~2 MB) stdin write to fast-failing CLI invocation must not crash with unhandled EOF/EPIPE
    const bigQuery = "query { " + "a".repeat(2 * 1024 * 1024) + " }";
    const bigFailRes = await runner.exec(["graphql", "query", `${baseUrl}/graphql`, "@-", "--json", "--store", "BogusStoreName"], {
      stdin: bigQuery,
      parseJson: true,
      safeMode: true,
    });
    assert.equal(bigFailRes.ok, false);

    // 3. Doctor JSON probe
    const docRes = await runner.runDoctor({ url: healthUrl });
    assert.equal(docRes.ok, true, `doctor failed: ${docRes.errorMessage}`);
    assert.equal(docRes.json.ok, true);
    assert.ok(Array.isArray(docRes.json.stages) && docRes.json.stages.length >= 4);

    // 4. Audit JSON probe (with safeMode: true and without unsupported --proxy)
    const auditRes = await runner.runAudit({ url: healthUrl, safeMode: true });
    assert.ok(auditRes.json && Array.isArray(auditRes.json.findings), `audit failed: ${auditRes.errorMessage}`);

    // 5. diff-env JSON probe (comparing loopback against itself -> 0 breaking)
    const diffRes = await runner.runDiffEnv({
      leftUrl: baseUrl,
      rightUrl: baseUrl,
      paths: ["GET /health"],
    });
    assert.equal(diffRes.ok, true, `diff-env failed: ${diffRes.errorMessage}`);
    assert.equal(diffRes.json.breakingCount, 0);

    // 6. Offline JWT inspection over stdin
    const jwt =
      Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url") +
      "." +
      Buffer.from(JSON.stringify({ sub: "obsidian-user", iss: "https://idp.internal" })).toString("base64url") +
      ".fakeSig0000";
    const inspRes = await runner.runInspect(jwt, "jwt");
    assert.equal(inspRes.ok, true, `inspect failed: ${inspRes.errorMessage}`);
    assert.ok(String(inspRes.json.kind).toLowerCase().includes("jwt"));

    // 7. Offline wiki list, flag-shaped search (`--safe-mode`), and Obsidian vault export
    const wikiList = await runner.runWikiList();
    assert.equal(wikiList.ok, true);
    assert.ok(wikiList.json.count >= 37);

    const wikiSearch = await runner.runWikiSearch("--safe-mode", 5);
    assert.equal(wikiSearch.ok, true, `flag-shaped wiki search failed: ${wikiSearch.errorMessage}`);
    assert.ok(wikiSearch.json.count > 0);

    const exportDir = path.join(vaultTmp, "handbook");
    const expRes = await runner.runWikiExport(exportDir, true);
    assert.equal(expRes.ok, true, `wiki export failed: ${expRes.errorMessage}`);
    assert.ok(fs.existsSync(path.join(exportDir, "00-MOC-Certapi-Handbook.md")));
    assert.ok(fs.existsSync(path.join(exportDir, "36-Obsidian-Plugin.md")));
    const tocText = fs.readFileSync(path.join(exportDir, "00-Table-of-Contents.md"), "utf8");
    assert.ok(tocText.includes("[[01-Introduction\\|Introduction]]"), "Table wikilinks must escape pipe");

    // 8. MCP --preset safe --self-check and --http --print-config
    const mcpCheck = await runner.exec(["mcp", "--preset", "safe", "--allow", "127.0.0.1", "--self-check"]);
    assert.equal(mcpCheck.ok, true, `mcp self-check failed: ${mcpCheck.stderr || mcpCheck.stdout}`);

    const mcpCfg = await runner.exec([
      "mcp", "--preset", "safe", "--http", "8787", "--allow", "127.0.0.1", "--print-config", "claude",
    ]);
    assert.equal(mcpCfg.ok, true, `mcp --http --print-config failed: ${mcpCfg.stderr}`);
    assert.ok(mcpCfg.stdout.includes("http://127.0.0.1:8787/mcp"));

    // 9. CertAPI Studio launch URL parsing (`Launch URL: http://127.0.0.1:<port>/#token=...`)
    let launchUrl = "";
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for Studio Launch URL")), 10000);
      runner.spawnManaged("studio-test", ["ui", "--port", "0", "--no-browser"], {
        onStdoutLine: (line) => {
          const m = line.match(/Launch URL:\s*(http:\/\/127\.0\.0\.1:\d+\/#token=[^\s]+)/i);
          if (m) {
            launchUrl = m[1];
            clearTimeout(timer);
            resolve();
          }
        },
        onError: (msg) => {
          clearTimeout(timer);
          reject(new Error(msg));
        },
      });
    });
    assert.match(launchUrl, /^http:\/\/127\.0\.0\.1:\d+\/#token=[A-Za-z0-9_-]+/);
    runner.stopManaged("studio-test");
  } finally {
    server.close();
    runner.disposeAll();
    fs.rmSync(vaultTmp, { recursive: true, force: true });
  }
});
