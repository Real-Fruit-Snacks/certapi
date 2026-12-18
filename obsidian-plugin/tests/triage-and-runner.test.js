"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const os = require("os");
const path = require("path");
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

test("buildRequestArgs suppresses defaultCert when cert_file is set, and runCertHealth rejects @file/flag targets", async () => {
  const runner = new CertapiRunner(
    () => ({
      binaryPath: "certapi",
      defaultCert: "CN=DefaultStoreCert",
      defaultStore: "CurrentUser",
    }),
    (rel) => ({ fullPath: path.resolve("/vault", rel), vaultPath: rel })
  );

  // --cert and --cert-file are mutually exclusive in CliCert.Resolve
  const built = runner.buildRequestArgs({
    method: "GET",
    url: "https://api.internal.corp/health",
    cert: "CN=InheritedFrontmatterCert",
    certFile: "certs/client.pfx",
    headers: [],
  });
  assert.ok(built.args.includes("--cert-file"));
  assert.ok(!built.args.includes("--cert"), "Must not pass both --cert and --cert-file");
  assert.ok(!built.args.includes("--store"), "Must not pass --store alongside --cert-file");

  // runCertHealth must validate targets against @file and flag injection
  const badFile = await runner.runCertHealth({ targets: ["@/etc/passwd"] });
  assert.equal(badFile.ok, false);
  assert.match(badFile.errorMessage, /@file|not allowed/i);

  const badFlag = await runner.runCertHealth({ targets: ["--log-file=pwn.log"] });
  assert.equal(badFlag.ok, false);
  assert.match(badFlag.errorMessage, /flag-shaped|must not start with '-'|http\(s\):\/\//i);
});

test("buildSnapshotCallout redacts secrets split across byte 4000 before truncating and prevents fence breakout", () => {
  withStubbedObsidian(() => {
    const { buildSnapshotCallout } = require("../src/blocks/request-block");
    const pad = "a".repeat(3970);
    // PEM secret starts at byte 3970 and ends past byte 4030; truncating before redacting would leak it!
    const pemSplit = `${pad}-----BEGIN RSA PRIVATE KEY-----\nSUPERSECRETKEYBODY\n-----END RSA PRIVATE KEY-----\n\`\`\`\n> breakout`;
    const callout = buildSnapshotCallout(
      { method: "GET", url: "https://api.corp/secret?token=urlTok" },
      { stdout: "" },
      { body: pemSplit, contentType: "text/plain", tlsProtocol: "TLS 1.3", clientCertPresented: true },
      { statusLabel: "200 OK", elapsedMs: 12, timestamp: "2026-12-18T00:00:00Z" }
    );
    assert.ok(!callout.includes("SUPERSECRETKEYBODY"));
    assert.ok(!callout.includes("BEGIN RSA PRIVATE KEY"));
    assert.ok(!callout.includes("urlTok"));
    assert.ok(callout.includes("[REDACTED PRIVATE KEY]"));
    for (const line of callout.split("\n")) {
      assert.ok(line.startsWith("> "), `Snapshot line escaped callout: ${line}`);
    }
  });
});

test("runActiveNoteRunbook confirms session-captured GraphQL mutations, confirms insecure TLS, and formats GraphQL errors", async () => {
  const modalPrompts = [];
  const origLoad = Module._load;
  Module._load = function (request) {
    if (request === "obsidian") {
      return {
        ItemView: class {},
        Modal: class {},
        Notice: class {},
        MarkdownView: class {},
      };
    }
    return origLoad.apply(this, arguments);
  };
  try {
    const { ConfirmMutationModal } = require("../src/views/modals");
    const origAsk = ConfirmMutationModal.ask;
    const { runActiveNoteRunbook } = require("../src/runbook");

    const noteContent = [
      "```certapi",
      "method: GET",
      "url: https://api.internal.corp/step1",
      "capture: gql_kw=$.kw",
      "```",
      "",
      "```certapi",
      "graphql: true",
      "url: https://api.internal.corp/graphql",
      "allow_mutation: true",
      "",
      "{{gql_kw}} { deleteAll }",
      "```",
      "",
      "```certapi",
      "method: GET",
      "url: https://self-signed.internal.corp/health",
      "insecure: true",
      "```",
    ].join("\n");

    const executedSpecs = [];
    const mockPlugin = {
      app: {
        workspace: { getActiveFile: () => ({ path: "runbook.md", basename: "runbook" }) },
        vault: {
          read: async () => noteContent,
          modify: async () => {},
          adapter: { getBasePath: () => os.tmpdir() },
        },
        metadataCache: { getCache: () => ({ frontmatter: {} }) },
      },
      settings: { safeMode: true, confirmMutations: true },
      sessionCaptures: Object.create(null),
      runner: {
        runRequest: async (spec) => {
          executedSpecs.push(spec);
          if (spec.url.includes("/step1")) {
            return { ok: true, exitCode: 0, json: { status: 200, elapsedMs: 5, body: '{"kw":"mutation"}' } };
          }
          if (spec.graphql) {
            // Match real GraphQlCommand.cs: exits 1 (ok: false) with errorMessage containing binary path when errors[] is non-empty
            return {
              ok: false,
              exitCode: 1,
              errorMessage: "Command failed: C:\\Users\\secretuser\\certapi.exe --safe-mode graphql query",
              json: { errors: [{ message: "Forbidden" }] },
            };
          }
          return {
            ok: false,
            exitCode: 1,
            errorMessage: "Command failed: C:\\Users\\secretuser\\certapi.exe send",
            json: { error: { kind: "TlsHandshake", message: "Untrusted root" } },
          };
        },
      },
    };

    ConfirmMutationModal.ask = async (_app, title, detail) => {
      modalPrompts.push({ title, detail });
      // Allow pre-pass insecure confirmation, reject dynamic captured GraphQL mutation
      return title.includes("confirmed step(s)");
    };

    try {
      const run1 = await runActiveNoteRunbook(mockPlugin, { stampCallout: false });
      assert.ok(modalPrompts.some((p) => p.detail.includes("INSECURE TLS")), "Must confirm insecure: true step");
      assert.ok(modalPrompts.some((p) => p.detail.includes("mutating operation")), "Must dynamically confirm captured GraphQL mutation");
      assert.equal(executedSpecs.some((s) => s.graphql), false, "Declined captured GraphQL mutation must not execute");
      assert.equal(run1.results.length, 3);
      assert.equal(run1.results[1].skipped, true);
      assert.equal(run1.results[2].summary, "TlsHandshake: Untrusted root");
      assert.ok(!run1.callout.includes("secretuser"), "Must not leak local binary path into verification callout");

      // Now allow dynamic confirmation and verify GraphQL HTTP 200 { errors } summary even when CLI exits 1
      modalPrompts.length = 0;
      ConfirmMutationModal.ask = async (_app, title, detail) => {
        modalPrompts.push({ title, detail });
        return true;
      };
      const run2 = await runActiveNoteRunbook(mockPlugin, { stampCallout: false });
      assert.equal(run2.results[1].passed, false);
      assert.match(run2.results[1].summary, /200 · 1 GraphQL error\(s\)/);
      assert.ok(!run2.callout.includes("secretuser"), "Must not leak local binary path on GraphQL error");
    } finally {
      ConfirmMutationModal.ask = origAsk;
    }
  } finally {
    Module._load = origLoad;
  }
});
