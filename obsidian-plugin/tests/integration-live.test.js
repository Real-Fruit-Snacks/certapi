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
  if (process.env.CERTAPI_BIN && fs.existsSync(process.env.CERTAPI_BIN)) {
    return process.env.CERTAPI_BIN;
  }
  const candidates = [
    path.join(REPO_ROOT, "src", "ApiTester.Cli", "bin", "Release", "net10.0-windows", "certapi.exe"),
    path.join(REPO_ROOT, "src", "ApiTester.Cli", "bin", "Release", "net10.0", "certapi"),
    path.join(REPO_ROOT, "src", "ApiTester.Cli", "bin", "Debug", "net10.0-windows", "certapi.exe"),
  ];
  return candidates.find((p) => fs.existsSync(p)) || "";
}

test("live integration against compiled certapi binary (send, doctor, inspect, wiki export, mcp self-check)", async (t) => {
  const bin = findBuiltCertapi();
  if (!bin) {
    t.skip("Compiled certapi binary not found; set CERTAPI_BIN or run dotnet build first.");
    return;
  }

  const runner = new CertapiRunner(() => ({
    binaryPath: bin,
    timeoutSeconds: 20,
    safeMode: true,
    useWarmDaemon: false,
  }));

  // 1. Version probe
  const ver = await runner.probeVersion(true);
  assert.equal(ver.ok, true, `probeVersion failed: ${ver.error}`);
  assert.match(ver.version, /^\d+\.\d+\.\d+/);

  // 2. Local loopback HTTP server for real `send` and `doctor` calls
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json", "X-Certapi-Test": "obsidian-ok" });
    res.end(JSON.stringify({ ok: true, service: "loopback", token: "ephemeral-42" }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const url = `http://127.0.0.1:${port}/health`;

  try {
    const spec = parseRequestBlock(
      [
        "method: GET",
        `url: ${url}`,
        "expect_status: 200",
        "expect_json: $.ok == true",
        "capture: tok=$.token",
      ].join("\n")
    );
    const sendRes = await runner.runRequest(spec, { safeMode: true });
    assert.equal(sendRes.ok, true, `send failed: ${sendRes.errorMessage}`);
    assert.equal(sendRes.json.status, 200);
    assert.ok(evaluateAssertions(spec, sendRes.json).every((a) => a.passed));
    assert.deepEqual(extractCaptures(spec, sendRes.json), { tok: "ephemeral-42" });

    // 3. Doctor JSON probe
    const docRes = await runner.runDoctor({ url });
    assert.equal(docRes.ok, true, `doctor failed: ${docRes.errorMessage}`);
    assert.equal(docRes.json.ok, true);
    assert.ok(Array.isArray(docRes.json.stages) && docRes.json.stages.length >= 4);

    // 4. Offline JWT inspection over stdin
    const jwt =
      Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url") +
      "." +
      Buffer.from(JSON.stringify({ sub: "obsidian-user", iss: "https://idp.internal" })).toString("base64url") +
      ".fakeSig0000";
    const inspRes = await runner.runInspect(jwt, "jwt");
    assert.equal(inspRes.ok, true, `inspect failed: ${inspRes.errorMessage}`);
    assert.ok(String(inspRes.json.kind).toLowerCase().includes("jwt"));

    // 5. Offline wiki list, search, and Obsidian vault export
    const wikiList = await runner.runWikiList();
    assert.equal(wikiList.ok, true);
    assert.ok(wikiList.json.count >= 36);

    const exportDir = fs.mkdtempSync(path.join(os.tmpdir(), "certapi-obsidian-wiki-"));
    try {
      const expRes = await runner.runWikiExport(exportDir, true);
      assert.equal(expRes.ok, true, `wiki export failed: ${expRes.errorMessage}`);
      assert.ok(fs.existsSync(path.join(exportDir, "00-MOC-Certapi-Handbook.md")));
      assert.ok(fs.existsSync(path.join(exportDir, "36-Obsidian-Plugin.md")));
    } finally {
      fs.rmSync(exportDir, { recursive: true, force: true });
    }

    // 6. MCP --preset safe --self-check
    const mcpCheck = await runner.exec(["mcp", "--preset", "safe", "--allow", "127.0.0.1", "--self-check"]);
    assert.equal(mcpCheck.ok, true, `mcp self-check failed: ${mcpCheck.stderr || mcpCheck.stdout}`);
  } finally {
    server.close();
    runner.disposeAll();
  }
});
