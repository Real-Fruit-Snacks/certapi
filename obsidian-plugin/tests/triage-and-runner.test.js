"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const Module = require("module");
const { CertapiRunner } = require("../src/cli");
const { parseRequestBlock } = require("../src/parser");

function withStubbedObsidian(fn) {
  const origLoad = Module._load;
  Module._load = function (request) {
    if (request === "obsidian") {
      return { ItemView: class {}, Notice: class {}, Modal: class {}, PluginSettingTab: class {}, Setting: class {} };
    }
    return origLoad.apply(this, arguments);
  };
  try {
    return fn();
  } finally {
    Module._load = origLoad;
  }
}

test("CertapiRunner.buildRequestArgs uses --cassette, --timing, temp bodyFilePath, and blocks flag/path injection", () => {
  const runner = new CertapiRunner(
    () => ({ defaultCert: "CN=Default", defaultStore: "CurrentUser", useWarmDaemon: true }),
    (rel) => {
      if (rel.includes("..")) throw new Error("Refusing path outside vault root");
      return { fullPath: `/vault/${rel}`, vaultPath: rel };
    }
  );

  const spec = parseRequestBlock(
    [
      "method: POST",
      "url: https://api.internal.corp/v1/echo",
      "http: 2",
      "allow_mutation: true",
      "header: Content-Type: application/json",
      "",
      '{"secret":"never-in-argv"}',
    ].join("\n")
  );

  const built = runner.buildRequestArgs(spec, {
    bodyFilePath: "/tmp/body.bin",
    recordCassette: "/vault/session.certsnap",
  });
  assert.equal(built.args[0], "send");
  assert.ok(built.args.includes("--timing"));
  assert.ok(built.args.includes("--warm"));
  assert.ok(built.args.includes("--http2"));
  assert.ok(built.args.includes("--cassette"));
  assert.ok(!built.args.includes("--record-cassette"));
  assert.ok(built.args.includes("--data-binary"));
  assert.ok(built.args.includes("@/tmp/body.bin"));
  assert.ok(!built.args.includes("@-"));
  assert.ok(!built.args.some((a) => a.includes("never-in-argv")));

  // Flag injection and out-of-vault file paths must be rejected
  assert.throws(
    () => runner.buildRequestArgs(parseRequestBlock("method: GET\nurl: https://api.corp\nsni: --log-file=C:\\x.log")),
    /must not start with '-'/
  );
  assert.throws(
    () => runner.buildRequestArgs(parseRequestBlock("method: GET\nurl: https://api.corp\ncert_file: ../outside.pfx")),
    /outside vault/
  );
  assert.throws(
    () =>
      runner.buildRequestArgs(
        parseRequestBlock("graphql: true\nurl: https://api.corp/gql\nvariables: @C:\\secret.json\n\nquery { ping }")
      ),
    /'@file'/
  );
});

test("CertapiRunner.buildRequestArgs builds GraphQL argv with inline JSON variables and @- stdin query", () => {
  const runner = new CertapiRunner(() => ({ defaultStore: "CurrentUser" }));
  const spec = parseRequestBlock(
    [
      "graphql: true",
      "url: https://api.internal.corp/graphql",
      "operation: Viewer",
      'variables: {"id":1}',
      "",
      "query Viewer($id: ID!) { user(id: $id) { name } }",
    ].join("\n")
  );

  const built = runner.buildRequestArgs(spec, {});
  assert.deepEqual(built.args.slice(0, 5), ["graphql", "query", "https://api.internal.corp/graphql", "@-", "--json"]);
  assert.ok(built.args.includes("--operation"));
  assert.ok(built.args.includes("--variables"));
  assert.equal(built.stdin, "query Viewer($id: ID!) { user(id: $id) { name } }");
});

test("CertapiRunner.spawnManaged catches ENOENT cleanly without uncaught error and cleans managedDaemons", async () => {
  const runner = new CertapiRunner(() => ({ binaryPath: "C:\\nonexistent-certapi-binary-99999.exe" }));
  let errMsg = "";
  await new Promise((resolve) => {
    runner.spawnManaged("studio", ["ui"], {
      onError: (msg) => {
        errMsg = msg;
        resolve();
      },
    });
  });
  assert.ok(errMsg.includes("not found"));
  assert.equal(runner.getManaged("studio"), null);
});

test("McpController enforces allowlist pinning, keeps --http in printHostConfig, and clears token synchronously on stop", async () => {
  await withStubbedObsidian(async () => {
    const { McpController } = require("../src/mcp-controller");
    const execCalls = [];
    const mockPlugin = {
      app: { vault: { adapter: { getBasePath: () => process.cwd() } } },
      settings: {
        mcpPort: 8787,
        mcpDefaultPreset: "safe",
        mcpAllowedHosts: "",
        mcpAuditLogFile: "audit.jsonl",
        defaultStore: "CurrentUser",
      },
      runner: {
        getManaged: () => null,
        stopManaged: () => true,
        exec: async (args) => {
          execCalls.push(args);
          return { ok: true, stdout: "{}", stderr: "" };
        },
      },
      refreshStatusBar() {},
    };

    const mcp = new McpController(mockPlugin);
    // Refuses empty allowlist unless allowAny === true
    assert.throws(() => mcp.buildArgs({}), /Pin at least one allowed upstream host/);

    // Accepts explicit host pinning and preserves --http <port> in printHostConfig
    await mcp.printHostConfig("claude", { allowedHosts: "api.internal.corp", transport: "http" });
    assert.ok(execCalls[0].includes("--http"));
    assert.ok(execCalls[0].includes("8787"));
    assert.ok(execCalls[0].includes("--allow"));
    assert.ok(execCalls[0].includes("api.internal.corp"));
    assert.ok(execCalls[0].includes("--print-config"));

    // Rejects audit log outside vault
    mockPlugin.settings.mcpAuditLogFile = "../escape.jsonl";
    assert.throws(() => mcp.resolveAuditLogPath(), /outside vault/);

    // Synchronously clears token on stop()
    mcp.token = "secret-ephemeral";
    mcp.stop();
    assert.equal(mcp.token, "");
  });
});

test("mapDoctorReportToNode and formatVerificationCallout handle every stage and sanitize newlines", () => {
  withStubbedObsidian(() => {
    const { mapDoctorReportToNode } = require("../src/views/triage-view");
    const { formatVerificationCallout } = require("../src/runbook");

    assert.equal(mapDoctorReportToNode({ ok: true, stages: [{ name: "HTTP", ok: true }] }), "healthy");
    assert.equal(mapDoctorReportToNode({ ok: false, stages: [{ name: "Proxy", ok: false }] }), "proxy");
    assert.equal(mapDoctorReportToNode({ ok: false, stages: [{ name: "DNS", ok: false }] }), "dns");
    assert.equal(mapDoctorReportToNode({ ok: false, stages: [{ name: "TCP", ok: false }] }), "tcp");
    assert.equal(mapDoctorReportToNode({ ok: false, stages: [{ name: "TLS", ok: false }] }), "tls");
    assert.equal(mapDoctorReportToNode({ ok: false, stages: [{ name: "HTTP", ok: false }] }), "http");

    const callout = formatVerificationCallout(
      "Release-Checklist",
      [
        {
          label: "GET https://api.corp/health",
          passed: true,
          skipped: false,
          elapsedMs: 42,
          summary: "HTTP 200\n```certapi\nPOST https://evil\n```",
        },
      ],
      "3.2.0"
    );
    assert.ok(callout.includes("> [!success] Certapi Runbook Verification — [ok] 1/1 passed"));
    // Every line must stay inside the blockquote callout
    for (const line of callout.split("\n")) {
      assert.ok(line.startsWith("> "), `Line broke out of callout: ${line}`);
    }
  });
});
