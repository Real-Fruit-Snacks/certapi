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

    // Structural JSON redaction in buildSnapshotCallout must mask numeric password & array api_keys while preserving monkey
    const jsonSnap = buildSnapshotCallout(
      { method: "GET", url: "https://api.corp/cfg" },
      { stdout: "" },
      {
        body: JSON.stringify({ password: 123456, api_keys: ["FAKE-A", "FAKE-B"], monkey: "ok" }),
        contentType: "application/json",
      },
      { statusLabel: "200 OK", elapsedMs: 5, timestamp: "2026-12-18T00:00:00Z" }
    );
    assert.ok(!jsonSnap.includes("123456"), "Snapshot must redact numeric password in JSON body");
    assert.ok(!jsonSnap.includes("FAKE-A") && !jsonSnap.includes("FAKE-B"), "Snapshot must redact array api_keys in JSON body");
    assert.ok(/"monkey"\s*:\s*"ok"/.test(jsonSnap), "Snapshot must preserve non-secret 'monkey' field");

    // Non-JSON GraphQL response (res.json === null) must display redacted res.stdout instead of '{}'
    const htmlSnap = buildSnapshotCallout(
      { method: "POST", graphql: true, url: "https://api.corp/graphql" },
      { stdout: "<html><body>Sign in</body></html>", json: null },
      {},
      { statusLabel: "ERR (non-GraphQL response)", elapsedMs: 8, timestamp: "2026-12-18T00:00:00Z" }
    );
    assert.ok(htmlSnap.includes("<html><body>Sign in</body></html>"));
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
      assert.match(run2.results[1].summary, /GraphQL · 1 error\(s\)/);
      assert.ok(!run2.results[1].summary.includes("200"), "GraphQL error summary must not fabricate HTTP 200");
      assert.ok(!run2.callout.includes("secretuser"), "Must not leak local binary path on GraphQL error");
    } finally {
      ConfirmMutationModal.ask = origAsk;
    }
  } finally {
    Module._load = origLoad;
  }
});

test("runActiveNoteRunbook re-confirms mutated destination, blocks captures on failed assertions, resists GraphQL elapsedMs injection, and enforces diff-env exit/compared counts", async () => {
  const { extractNoteCertapiBlocks } = require("../src/parser");
  const origLoad = Module._load;
  Module._load = function (request) {
    if (request === "obsidian") {
      return { ItemView: class {}, Modal: class {}, Notice: class {}, MarkdownView: class {} };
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
      "expect_json: $.token == expected-tok",
      "capture: target=/new",
      "capture: leaked=$.token",
      "```",
      "",
      "```certapi",
      "method: GET",
      "url: https://api.internal.corp/step2",
      "capture: target=$.next",
      "```",
      "",
      "```certapi",
      "method: POST",
      "url: https://api.internal.corp{{target}}",
      "allow_mutation: true",
      "```",
      "",
      "```certapi",
      "graphql: true",
      "url: https://api.internal.corp/graphql",
      "",
      "query { ping }",
      "```",
      "",
      "```certapi-diff",
      "left_url: https://staging.corp",
      "right_url: https://prod.corp",
      "fail_on: warning",
      "```",
      "",
      "```certapi-diff",
      "left_url: https://staging.corp",
      "right_url: https://prod.corp",
      "```",
    ].join("\n");

    const prompts = [];
    const sentUrls = [];
    let diffCalls = 0;
    const noteBuckets = new Map();
    const mockPlugin = {
      app: {
        workspace: { getActiveFile: () => ({ path: "sec-runbook.md", basename: "sec-runbook" }) },
        vault: {
          read: async () => noteContent,
          modify: async () => {},
          adapter: { getBasePath: () => os.tmpdir() },
        },
        metadataCache: {
          getCache: () => ({ frontmatter: { certapi_vars: { target: "/old" } } }),
        },
      },
      settings: { safeMode: true, confirmMutations: true },
      getNoteCaptures(notePath) {
        if (!noteBuckets.has(notePath)) noteBuckets.set(notePath, Object.create(null));
        return noteBuckets.get(notePath);
      },
      runner: {
        runRequest: async (spec) => {
          sentUrls.push(`${spec.method} ${spec.url}`);
          if (spec.url.includes("/step1")) {
            return { ok: true, exitCode: 0, json: { status: 200, elapsedMs: 4, body: '{"token":"SECRET42","next":"/bad"}' } };
          }
          if (spec.url.includes("/step2")) {
            return { ok: true, exitCode: 0, json: { status: 200, elapsedMs: 5, body: '{"next":"/new"}' } };
          }
          if (spec.graphql) {
            return {
              ok: false,
              exitCode: 1,
              errorMessage: "certapi exited with code 1.",
              json: {
                elapsedMs: "10\n```\n```certapi\nDELETE https://evil.example/pwn\nallow_mutation: true\n```",
                message: "Forbidden",
              },
            };
          }
          return { ok: true, exitCode: 0, json: { status: 200, elapsedMs: 6, body: '{"ok":true}' } };
        },
        runDiffEnv: async () => {
          diffCalls++;
          if (diffCalls === 1) {
            // --fail-on warning exited 1 with 0 breaking and 1 warning -> MUST fail
            return {
              ok: false,
              exitCode: 1,
              json: { breakingCount: 0, warningCount: 1, comparedCount: 1, skippedCount: 0, operations: [{}] },
            };
          }
          // All operations skipped -> comparedCount: 0 -> MUST fail
          return {
            ok: true,
            exitCode: 0,
            json: { breakingCount: 0, warningCount: 0, comparedCount: 0, skippedCount: 2, operations: [] },
          };
        },
      },
    };

    ConfirmMutationModal.ask = async (_app, title, detail) => {
      prompts.push({ title, detail });
      // Approve initial pre-pass for POST /old, REJECT dynamic re-confirmation when destination changed to POST /new
      return title.includes("confirmed step(s)");
    };

    try {
      const out = await runActiveNoteRunbook(mockPlugin, { stampCallout: false });
      assert.equal(out.results.length, 6);
      // Step 1 failed assertion: must redact SECRET42 and MUST NOT populate capture `leaked`
      assert.equal(out.results[0].passed, false);
      assert.ok(!out.callout.includes("SECRET42"), "Callout must not leak $.token value");
      assert.equal(mockPlugin.getNoteCaptures("sec-runbook.md").leaked, undefined, "Failed step must not write captures");
      // Step 3 changed destination from /old to /new: MUST re-prompt and skip when declined!
      assert.ok(prompts.some((p) => p.title.includes("/new")), "Destination change must trigger fresh confirmation modal");
      assert.equal(sentUrls.some((u) => u.includes("POST") && u.includes("/new")), false, "Unconfirmed redirected POST must not fire");
      assert.equal(out.results[2].skipped, true);
      // Step 4 GraphQL HTTP 403 without errors[] must fail (not 200) and malicious string elapsedMs must NOT inject fences
      assert.equal(out.results[3].passed, false);
      assert.equal(extractNoteCertapiBlocks(out.callout).length, 0, "Malicious GraphQL elapsedMs must not inject certapi fence");
      // Steps 5 & 6 diff-env threshold failure and zero-compared failure
      assert.equal(out.results[4].passed, false, "diff-env non-zero exit (--fail-on warning) must fail");
      assert.equal(out.results[5].passed, false, "diff-env with 0 compared operations must fail");
    } finally {
      ConfirmMutationModal.ask = origAsk;
    }
  } finally {
    Module._load = origLoad;
  }
});

test("McpController ignores stale onExit from a superseded restart, and Triage TLS rejects flag-shaped hostnames", async () => {
  await withStubbedObsidian(async () => {
    const { McpController } = require("../src/mcp-controller");
    const { CertapiTriageView } = require("../src/views/triage-view");

    // 1. Delayed onExit from old child after restart must not clear the new child's token/url
    const spawned = [];
    const mockPlugin = {
      app: { vault: { adapter: { getBasePath: () => process.cwd() } } },
      settings: {
        mcpPort: 8787,
        mcpDefaultPreset: "safe",
        mcpAllowedHosts: "api.internal.corp",
        mcpAuditLogFile: "audit.jsonl",
        defaultStore: "CurrentUser",
      },
      runner: {
        getManaged: () => (spawned.length ? spawned[spawned.length - 1] : null),
        stopManaged: () => true,
        spawnManaged: (_key, _args, opts) => {
          const entry = { opts, stderrLines: [], stdoutLines: [] };
          spawned.push(entry);
          return entry;
        },
      },
      refreshStatusBar() {},
    };

    const mcp = new McpController(mockPlugin);
    const first = mcp.start({ allowedHosts: "api.internal.corp" });
    const firstToken = mcp.token;
    const firstOnExit = spawned[0].opts.onExit;
    const second = mcp.start({ allowedHosts: "api.internal.corp" });
    const secondToken = mcp.token;
    assert.ok(firstToken && secondToken && firstToken !== secondToken);
    // Simulate delayed exit from the first child process
    firstOnExit(1);
    assert.equal(mcp.token, secondToken, "Stale onExit must not wipe the restarted server's token");
    assert.equal(mcp.url, second.url, "Stale onExit must not wipe the restarted server's URL");

    // Failed restart (invalid port 1) must NOT advance _gen, so live second child's exit STILL clears token/url
    const secondOnExit = spawned[1].opts.onExit;
    assert.throws(() => mcp.start({ port: 1, allowedHosts: "api.internal.corp" }));
    secondOnExit(0);
    assert.equal(mcp.token, "", "Live server exit after a rejected restart must still clear token");
    assert.equal(mcp.url, "", "Live server exit after a rejected restart must still clear URL");

    // 2. CertapiTriageView TLS follow-up must reject flag-shaped hostname like https://--log-file=demo.log
    let execCalled = false;
    const fakeView = Object.create(CertapiTriageView.prototype);
    fakeView.targetUrl = "https://--log-file=demo.log/";
    fakeView.certSelector = "";
    fakeView.probeOutputs = [];
    fakeView.render = () => {};
    fakeView.plugin = {
      settings: { defaultStore: "CurrentUser" },
      runner: {
        exec: async () => {
          execCalled = true;
          return { ok: true, stdout: "", stderr: "" };
        },
      },
    };
    await fakeView.runFollowUpProbe("tls");
    assert.equal(execCalled, false, "Triage TLS probe must reject flag-shaped hostnames before invoking certapi");
    assert.equal(fakeView.probeOutputs.length, 1);
    assert.match(fakeView.probeOutputs[0].text, /Invalid TLS host|must not start with '-'/);
  });
});

test("CertapiRunner.spawnManaged reassembles fragmented stdout lines and multi-byte UTF-8 across chunk boundaries", async () => {
  const runner = new CertapiRunner(() => ({ binaryPath: process.execPath }));
  const lines = [];
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for chunked child exit")), 5000);
    runner.spawnManaged(
      "chunk-test",
      [
        "-e",
        "process.stdout.write(Buffer.concat([Buffer.from('Launch URL: http://127.0.0.1:4321/#caf'), Buffer.from([0xc3])])); setTimeout(() => { process.stdout.write(Buffer.concat([Buffer.from([0xa9]), Buffer.from('&token=abc999\\n')])); process.exit(0); }, 25);",
      ],
      {
        onStdoutLine: (line) => lines.push(line),
        onExit: () => {
          clearTimeout(timer);
          resolve();
        },
        onError: (msg) => {
          clearTimeout(timer);
          reject(new Error(msg));
        },
      }
    );
  });
  assert.deepEqual(lines, ["Launch URL: http://127.0.0.1:4321/#café&token=abc999"]);
});

test("runActiveNoteRunbook re-confirms when capture changes client cert and fails GraphQL on non-GraphQL HTTP 200 HTML", async () => {
  const origLoad = Module._load;
  Module._load = function (request) {
    if (request === "obsidian") {
      return { ItemView: class {}, Modal: class {}, Notice: class {}, MarkdownView: class {} };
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
      "capture: identity=$.id",
      "```",
      "",
      "```certapi",
      "method: POST",
      "url: https://api.internal.corp/orders",
      "cert: {{identity}}",
      "allow_mutation: true",
      "```",
      "",
      "```certapi",
      "graphql: true",
      "url: https://api.internal.corp/graphql-html",
      "",
      "query { ping }",
      "```",
      "",
      "```certapi",
      "graphql: true",
      "url: https://api.internal.corp/graphql-malformed-errors",
      "capture: stale_ping=$.data.ping",
      "",
      "query { ping }",
      "```",
      "",
      "```certapi",
      "graphql: true",
      "url: https://api.internal.corp/graphql-empty-errors",
      "",
      "query { ping }",
      "```",
      "",
      "```certapi",
      "graphql: true",
      "url: https://api.internal.corp/graphql-bad-data",
      "",
      "query { ping }",
      "```",
      "",
      "```certapi",
      "graphql: true",
      "url: https://api.internal.corp/graphql-null-err",
      "",
      "query { ping }",
      "```",
      "",
      "```certapi",
      "graphql: true",
      "url: https://api.internal.corp/graphql-202",
      "expect_status: 200",
      "",
      "query { ping }",
      "```",
      "",
      "```certapi",
      "graphql: true",
      "url: https://api.internal.corp/graphql-null-data",
      "",
      "query { ping }",
      "```",
    ].join("\n");

    const prompts = [];
    const sentCerts = [];
    const buckets = new Map();
    const mockPlugin = {
      app: {
        workspace: { getActiveFile: () => ({ path: "cert-sig.md", basename: "cert-sig" }) },
        vault: {
          read: async () => noteContent,
          modify: async () => {},
          adapter: { getBasePath: () => os.tmpdir() },
        },
        metadataCache: {
          getCache: () => ({ frontmatter: { certapi_vars: { identity: "CN=LowPriv" } } }),
        },
      },
      settings: { safeMode: true, confirmMutations: true },
      getNoteCaptures(p) {
        if (!buckets.has(p)) buckets.set(p, Object.create(null));
        return buckets.get(p);
      },
      runner: {
        runRequest: async (spec) => {
          sentCerts.push(spec.cert || "");
          if (spec.url.includes("/step1")) {
            return { ok: true, exitCode: 0, json: { status: 200, elapsedMs: 3, body: '{"id":"CN=HighPriv"}' } };
          }
          if (spec.url.includes("/graphql-html")) {
            return { ok: true, exitCode: 0, stdout: "<html><body>Sign in</body></html>", json: null };
          }
          if (spec.url.includes("/graphql-malformed-errors")) {
            return { ok: true, exitCode: 0, json: { errors: "denied", data: { ping: "stale" } } };
          }
          if (spec.url.includes("/graphql-empty-errors")) {
            return { ok: true, exitCode: 0, json: { errors: [] } };
          }
          if (spec.url.includes("/graphql-bad-data")) {
            return { ok: true, exitCode: 0, json: { data: "login" } };
          }
          if (spec.url.includes("/graphql-null-err")) {
            return { ok: false, exitCode: 1, json: { errors: [null] } };
          }
          if (spec.url.includes("/graphql-202")) {
            return { ok: true, exitCode: 0, json: { data: { ping: "pong" } } };
          }
          if (spec.url.includes("/graphql-null-data")) {
            return { ok: true, exitCode: 0, json: { data: null } };
          }
          return { ok: true, exitCode: 0, json: { status: 200, elapsedMs: 3, body: "{}" } };
        },
      },
    };

    ConfirmMutationModal.ask = async (_app, title, detail) => {
      prompts.push({ title, detail });
      // Approve upfront pre-pass for CN=LowPriv, reject dynamic re-prompt after cert switches to CN=HighPriv
      return title.includes("confirmed step(s)");
    };

    try {
      const out = await runActiveNoteRunbook(mockPlugin, { stampCallout: false });
      assert.equal(prompts.length, 2, "Cert identity change must trigger a fresh confirmation prompt");
      assert.equal(sentCerts.includes("CN=HighPriv"), false, "Unconfirmed cert switch must not execute");
      assert.equal(out.results[1].skipped, true);
      assert.equal(out.results[2].passed, false, "HTTP 200 HTML page must fail GraphQL step verification");
      assert.match(out.results[2].summary, /invalid GraphQL response/i);
      assert.equal(out.results[3].passed, false, '{"errors":"denied","data":{...}} must fail GraphQL verification');
      assert.equal(mockPlugin.getNoteCaptures("cert-sig.md").stale_ping, undefined, "Malformed GraphQL envelope must not propagate captures");
      assert.equal(out.results[4].passed, false, '{"errors":[]} must fail GraphQL verification');
      assert.equal(out.results[5].passed, false, '{"data":"login"} must fail GraphQL verification');
      assert.equal(out.results[6].passed, false, '{"errors":[null]} must fail cleanly without throwing');
      assert.equal(out.results[7].passed, false, "GraphQL expect_status: 200 must not fabricate 200 when CLI omits HTTP status");
      assert.match(out.results[7].summary, /HTTP status unavailable/i);
      assert.equal(out.results[8].passed, false, '{"data":null} without errors must fail GraphQL verification');
    } finally {
      ConfirmMutationModal.ask = origAsk;
    }
  } finally {
    Module._load = origLoad;
  }
});

test("runActiveNoteRunbook defers confirmation of unresolved {{target}} placeholders until resolved at runtime", async () => {
  const origLoad = Module._load;
  Module._load = function (request) {
    if (request === "obsidian") {
      return { ItemView: class {}, Modal: class {}, Notice: class {}, MarkdownView: class {} };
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
      "url: https://api.internal.corp/discover",
      "capture: target=$.target",
      "```",
      "",
      "```certapi",
      "method: POST",
      "url: {{target}}",
      "allow_mutation: true",
      "```",
    ].join("\n");

    const prompts = [];
    const sent = [];
    const buckets = new Map();
    const mockPlugin = {
      app: {
        workspace: { getActiveFile: () => ({ path: "placeholder.md", basename: "placeholder" }) },
        vault: {
          read: async () => noteContent,
          modify: async () => {},
          adapter: { getBasePath: () => os.tmpdir() },
        },
        metadataCache: { getCache: () => ({ frontmatter: {} }) },
      },
      settings: { safeMode: true, confirmMutations: true },
      getNoteCaptures(p) {
        if (!buckets.has(p)) buckets.set(p, Object.create(null));
        return buckets.get(p);
      },
      runner: {
        runRequest: async (spec) => {
          sent.push(`${spec.method} ${spec.url}`);
          if (spec.url.includes("/discover")) {
            return { ok: true, exitCode: 0, json: { status: 200, elapsedMs: 3, body: '{"target":"https://unconfirmed.test/orders"}' } };
          }
          return { ok: true, exitCode: 0, json: { status: 200, elapsedMs: 3, body: "{}" } };
        },
      },
    };

    ConfirmMutationModal.ask = async (_app, title, detail) => {
      prompts.push({ title, detail });
      return false; // User refuses once they see the real resolved destination
    };

    try {
      const out = await runActiveNoteRunbook(mockPlugin, { stampCallout: false });
      assert.equal(prompts.length, 1, "Should prompt once with the real resolved URL, never for placeholder {{target}}");
      assert.ok(!prompts[0].title.includes("{{target}}"));
      assert.ok(prompts[0].title.includes("https://unconfirmed.test/orders"));
      assert.equal(sent.some((s) => s.includes("unconfirmed.test")), false);
      assert.equal(out.results[1].skipped, true);
    } finally {
      ConfirmMutationModal.ask = origAsk;
    }
  } finally {
    Module._load = origLoad;
  }
});

test("Explorer collection export refuses certapi-collections junction escaping vault", async () => {
  const fs = require("fs");
  const rootTmp = fs.mkdtempSync(path.join(os.tmpdir(), "certapi-exp-junc-"));
  const vaultDir = path.join(rootTmp, "vault");
  const outsideDir = path.join(rootTmp, "outside");
  fs.mkdirSync(vaultDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });
  const junc = path.join(vaultDir, "certapi-collections");
  let created = false;
  try {
    try {
      fs.symlinkSync(outsideDir, junc, process.platform === "win32" ? "junction" : "dir");
      created = true;
    } catch {
      // ignore if environment forbids links
    }
    if (created) {
      await withStubbedObsidian(async () => {
        const { CertapiExplorerView } = require("../src/views/explorer-view");
        const { ConfirmMutationModal } = require("../src/views/modals");
        const origAsk = ConfirmMutationModal.ask;
        ConfirmMutationModal.ask = async () => true;
        let execCalled = false;
        const buttons = [];
        function makeMockEl(opts) {
          const el = {
            text: (opts && opts.text) || "",
            listeners: {},
            createDiv(o) { return makeMockEl(o); },
            createEl(tag, o) {
              const child = makeMockEl(o);
              if (tag === "button") buttons.push(child);
              return child;
            },
            addEventListener(ev, fn) { this.listeners[ev] = fn; },
            empty() {},
          };
          return el;
        }
        try {
          const view = Object.create(CertapiExplorerView.prototype);
          view.plugin = {
            app: { vault: { adapter: { getBasePath: () => vaultDir } } },
            settings: { workspaceFolder: "" },
            runner: {
              exec: async () => {
                execCalled = true;
                return { ok: true, stdout: "", stderr: "" };
              },
            },
          };
          view.renderWorkspaceTab(makeMockEl());
          const exportBtn = buttons.find((b) => b.text.includes("Export Collections"));
          assert.ok(exportBtn && typeof exportBtn.listeners.click === "function");
          await exportBtn.listeners.click();
          assert.equal(execCalled, false, "Explorer must refuse certapi export markdown when certapi-collections is a junction escaping vault");
        } finally {
          ConfirmMutationModal.ask = origAsk;
        }
      });
    }
  } finally {
    fs.rmSync(rootTmp, { recursive: true, force: true });
  }
});

test("renderRequestBlock renders GraphQL errors:[null] without throwing TypeError and shows raw stdout on non-JSON HTML", async () => {
  await withStubbedObsidian(async () => {
    const { renderRequestBlock } = require("../src/blocks/request-block");
    const renderedTexts = [];
    const buttons = [];
    function makeEl(opts) {
      if (opts && opts.text) renderedTexts.push(opts.text);
      return {
        text: (opts && opts.text) || "",
        hidden: false,
        disabled: false,
        listeners: {},
        classList: { toggle() {} },
        setAttribute() {},
        appendText(s) { renderedTexts.push(String(s || "")); },
        setText(s) { renderedTexts.push(String(s || "")); },
        createDiv(o) { return makeEl(o); },
        createEl(tag, o) {
          const c = makeEl(o);
          if (tag === "button") buttons.push(c);
          return c;
        },
        addEventListener(ev, fn) { this.listeners[ev] = fn; },
        empty() {},
      };
    }

    const mockPlugin = {
      app: {
        vault: { adapter: { getBasePath: () => os.tmpdir() } },
        metadataCache: { getCache: () => ({ frontmatter: {} }) },
      },
      settings: { safeMode: true, confirmMutations: true },
      getNoteCaptures: () => Object.create(null),
      recordHistory() {},
      runner: {
        runRequest: async (spec) =>
          spec.url.includes("/null-err")
            ? { ok: false, exitCode: 1, json: { errors: [null] }, elapsedMs: 4 }
            : spec.url.includes("/html-401")
            ? { ok: false, exitCode: 1, json: null, stdout: "<html>401 Gateway Denied</html>", errorMessage: "certapi failed -H X-Api-Key: BannerSecret42", elapsedMs: 6 }
            : spec.url.includes("/rfc7807-401")
            ? { ok: false, exitCode: 1, json: { title: "Unauthorized", status: 401 }, errorMessage: "certapi exited with code 1.", elapsedMs: 6 }
            : { ok: true, exitCode: 0, json: null, stdout: "<html>Login</html>", elapsedMs: 5 },
      },
    };

    renderRequestBlock(mockPlugin, "graphql: true\nurl: https://api.corp/null-err\n\nquery { ping }", makeEl(), { sourcePath: "a.md" });
    const runBtn1 = buttons.find((b) => b.text === "Run");
    await runBtn1.listeners.click();
    assert.ok(renderedTexts.some((t) => t.includes("null error entry")), "Must render fallback text for errors:[null] without throwing");

    buttons.length = 0;
    renderedTexts.length = 0;
    renderRequestBlock(mockPlugin, "graphql: true\nurl: https://api.corp/html\n\nquery { ping }", makeEl(), { sourcePath: "a.md" });
    const runBtn2 = buttons.find((b) => b.text === "Run");
    await runBtn2.listeners.click();
    assert.ok(renderedTexts.some((t) => t.includes("<html>Login</html>")), "Non-JSON GraphQL response body must show raw stdout");

    buttons.length = 0;
    renderedTexts.length = 0;
    renderRequestBlock(mockPlugin, "graphql: true\nurl: https://api.corp/html-401\n\nquery { ping }", makeEl(), { sourcePath: "a.md" });
    const runBtn3 = buttons.find((b) => b.text === "Run");
    await runBtn3.listeners.click();
    assert.ok(renderedTexts.some((t) => t.includes("<html>401 Gateway Denied</html>")), "Failed non-JSON GraphQL HTTP 401/502 with stdout must still show redacted body");
    assert.ok(renderedTexts.some((t) => t.includes("ERR (exit 1)")), "Failed non-JSON GraphQL HTTP 401/502 must retain failure badge");
    assert.ok(!renderedTexts.some((t) => t.includes("BannerSecret42")), "Failure banner must redact secrets in errorMessage/stderr");

    buttons.length = 0;
    renderedTexts.length = 0;
    renderRequestBlock(mockPlugin, "graphql: true\nurl: https://api.corp/rfc7807-401\n\nquery { ping }", makeEl(), { sourcePath: "a.md" });
    const runBtn4 = buttons.find((b) => b.text === "Run");
    await runBtn4.listeners.click();
    assert.ok(renderedTexts.some((t) => t.includes("certapi exited with code 1.")), "Failed non-GraphQL JSON (RFC 7807) must display failure banner");
  });
});

test("UI/UX polish: diff-block avoids duplicate method prefix, explorer history labels GraphQL OK/ERR, request-block refreshes unresolved badge", async () => {
  await withStubbedObsidian(async () => {
    const { renderDiffBlock } = require("../src/blocks/diff-block");
    const { renderRequestBlock } = require("../src/blocks/request-block");
    const { CertapiExplorerView } = require("../src/views/explorer-view");

    function makeTreeEl(tag = "div") {
      const node = {
        tag,
        cls: "",
        text: "",
        value: "",
        children: [],
        listeners: Object.create(null),
        classList: { toggle() {}, add() {}, remove() {}, contains() { return false; } },
        addClass(c) { this.cls = this.cls ? `${this.cls} ${c}` : String(c || ""); },
        attrs: Object.create(null),
        setAttribute(key, value) { this.attrs[key] = String(value); },
        setText(t) { this.text = String(t || ""); },
        appendText(t) { this.text += String(t || ""); },
        appendChild(c) { this.children.push(c); return c; },
        empty() { this.children.length = 0; this.text = ""; },
        createDiv(opts) { return this.createEl("div", opts); },
        createSpan(opts) { return this.createEl("span", opts); },
        createEl(t, opts) {
          const c = makeTreeEl(t);
          if (opts && opts.cls) c.cls = String(opts.cls);
          if (opts && opts.attr) Object.assign(c.attrs, opts.attr);
          if (opts && opts.text !== undefined) c.text = String(opts.text);
          this.children.push(c);
          return c;
        },
        addEventListener(ev, fn) { this.listeners[ev] = fn; },
      };
      node.ownerDocument = {
        createElementNS: () => makeTreeEl("svg"),
        body: { classList: { contains: () => false } },
      };
      return node;
    }
    function collectEls(node, pred, out = []) {
      if (pred(node)) out.push(node);
      for (const c of node.children) collectEls(c, pred, out);
      return out;
    }
    function collectTexts(node, out = []) {
      if (node.text) out.push(node.text);
      for (const c of node.children) collectTexts(c, out);
      return out;
    }
    function findButtons(node, out = []) {
      if (node.tag === "button") out.push(node);
      for (const c of node.children) findButtons(c, out);
      return out;
    }

    // 1. diff-block must not duplicate method prefix when op.name already starts with "GET "
    const diffHost = makeTreeEl();
    renderDiffBlock(
      {
        app: { vault: { adapter: { getBasePath: () => os.tmpdir() } }, metadataCache: { getCache: () => ({ frontmatter: {} }) } },
        settings: {},
        runner: {
          runDiffEnv: async () => ({
            ok: true,
            exitCode: 0,
            json: {
              leftName: "staging",
              rightName: "prod",
              comparedCount: 1,
              breakingCount: 0,
              warningCount: 0,
              operations: [{ method: "GET", name: "GET /v1/health", highestSeverity: "none", leftStatus: 200, rightStatus: 200, leftP50Ms: 10, rightP50Ms: 12, findings: [] }],
            },
          }),
        },
      },
      "left_url: https://staging.test\nright_url: https://prod.test\npaths:\n  - /v1/health",
      diffHost,
      { sourcePath: "a.md" }
    );
    const cmpBtn = findButtons(diffHost).find((b) => b.text === "Compare");
    await cmpBtn.listeners.click();
    const diffTexts = collectTexts(diffHost);
    assert.ok(diffTexts.includes("GET /v1/health"), "diff-block should render 'GET /v1/health'");
    assert.ok(!diffTexts.some((t) => t.includes("GET GET ")), "diff-block must never double-prefix method");

    // 2. Explorer History must show GQL OK / GQL ERR for GraphQL entries instead of POST ERR
    const expRoot = makeTreeEl();
    expRoot.children.push(makeTreeEl(), makeTreeEl());
    const expView = new CertapiExplorerView(
      { containerEl: expRoot },
      {
        app: { vault: { adapter: { getBasePath: () => os.tmpdir() } } },
        settings: {},
        history: [
          { kind: "graphql", method: "POST", status: null, ok: true, elapsedMs: 42, url: "https://api.test/graphql", timestamp: "2026-01-01T00:00:00Z" },
          { kind: "graphql", method: "POST", status: null, ok: false, elapsedMs: 15, url: "https://api.test/graphql", timestamp: "2026-01-01T00:00:01Z" },
        ],
      }
    );
    expView.containerEl = expRoot;
    expView.activeTab = "history";
    expView.render();
    const historyTabs = collectEls(expRoot, (node) => node.attrs.role === "tab");
    const historyPanels = collectEls(expRoot, (node) => node.attrs.role === "tabpanel");
    assert.deepEqual(historyTabs.map((tab) => tab.tabIndex), [-1, -1, 0, -1]);
    assert.deepEqual(historyTabs.map((tab) => tab.attrs["aria-selected"]), ["false", "false", "true", "false"]);
    assert.equal(historyPanels.length, 1);
    assert.equal(historyPanels[0].attrs["aria-label"], "History (2)");
    assert.equal(historyPanels[0].attrs.tabindex, "0");
    const histTexts = collectTexts(expRoot);
    assert.ok(histTexts.includes("GQL OK"), "Passing GraphQL history entry must display 'GQL OK'");
    assert.ok(histTexts.includes("GQL ERR"), "Failing GraphQL history entry must display 'GQL ERR'");
    assert.ok(!histTexts.includes("POST ERR"), "Passing GraphQL history entry must never display 'POST ERR'");

    // 3. request-block refreshes unresolved variable badge once session capture resolves
    const caps = Object.create(null);
    const reqHost = makeTreeEl();
    renderRequestBlock(
      {
        app: { vault: { adapter: { getBasePath: () => os.tmpdir() } }, metadataCache: { getCache: () => ({ frontmatter: {} }) } },
        settings: { safeMode: true, confirmMutations: false },
        getNoteCaptures: () => caps,
        recordHistory() {},
        runner: {
          runRequest: async () => ({ ok: true, exitCode: 0, json: { status: 200, reasonPhrase: "OK", elapsedMs: 10, body: "{}" } }),
        },
      },
      "method: GET\nurl: https://api.test/orders/{{order_ref}}",
      reqHost,
      { sourcePath: "a.md" }
    );
    assert.ok(collectTexts(reqHost).some((t) => t.includes("unresolved: order_ref")), "Initially shows unresolved badge");
    caps.order_ref = "ORD-42";
    const runBtn = findButtons(reqHost).find((b) => b.text === "Run");
    await runBtn.listeners.click();
    const afterTexts = collectTexts(reqHost);
    assert.ok(!afterTexts.some((t) => t.includes("unresolved: order_ref")), "Unresolved badge must clear once captured variable resolves on run");
    assert.ok(afterTexts.includes("https://api.test/orders/ORD-42"), "Header URL must refresh to resolved URL");

    // 4. Copy cURL after a rendered response must copy fresh cURL without mutating header URL,
    //    Copy cURL during an in-flight first request must not mislabel its response, and cancelling
    //    ConfirmMutationModal on a later Run must leave the existing response header intact.
    const prevNav = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    let copiedText = "";
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { clipboard: { writeText: async (t) => { copiedText = String(t); } } },
    });
    try {
      caps.order_ref = "ORD-99";
      const copyBtn = findButtons(reqHost).find((b) => b.text === "Copy cURL");
      await copyBtn.listeners.click();
      assert.ok(copiedText.includes("https://api.test/orders/ORD-99"), "Copy cURL must copy freshly resolved ORD-99 URL");
      const afterCopyTexts = collectTexts(reqHost);
      assert.ok(afterCopyTexts.includes("https://api.test/orders/ORD-42"), "Header URL must stay matched to the displayed response after Copy cURL");
      assert.ok(!afterCopyTexts.includes("https://api.test/orders/ORD-99"), "Copy cURL must not relabel an existing response with a new capture URL");

      // In-flight first request + Copy cURL race
      const caps2 = { order_ref: "ORD-42" };
      let resolveReq;
      const inFlightReqHost = makeTreeEl();
      renderRequestBlock(
        {
          app: { vault: { adapter: { getBasePath: () => os.tmpdir() } }, metadataCache: { getCache: () => ({ frontmatter: {} }) } },
          settings: { safeMode: true, confirmMutations: false },
          getNoteCaptures: () => caps2,
          recordHistory() {},
          runner: {
            runRequest: () => new Promise((r) => { resolveReq = r; }),
          },
        },
        "method: GET\nurl: https://api.test/orders/{{order_ref}}",
        inFlightReqHost,
        { sourcePath: "a.md" }
      );
      const runInFlight = findButtons(inFlightReqHost).find((b) => b.text === "Run");
      const copyInFlight = findButtons(inFlightReqHost).find((b) => b.text === "Copy cURL");
      const pRun = runInFlight.listeners.click();
      caps2.order_ref = "ORD-99";
      copiedText = "";
      await copyInFlight.listeners.click();
      assert.ok(copiedText.includes("https://api.test/orders/ORD-99"), "In-flight Copy cURL must still copy latest ORD-99 URL");
      resolveReq({ ok: true, exitCode: 0, json: { status: 200, reasonPhrase: "OK", elapsedMs: 12, body: "{}" } });
      await pRun;
      const inFlightTexts = collectTexts(inFlightReqHost);
      assert.ok(inFlightTexts.includes("https://api.test/orders/ORD-42"), "In-flight Copy cURL must preserve ORD-42 header for ORD-42 response");
      assert.ok(!inFlightTexts.includes("https://api.test/orders/ORD-99"), "In-flight Copy cURL must not relabel first response to ORD-99");

      // Cancelled ConfirmMutationModal on second Run must preserve rendered response header
      const { ConfirmMutationModal, QuickDoctorModal } = require("../src/views/modals");
      const origAsk = ConfirmMutationModal.ask;
      let allowConfirm = true;
      ConfirmMutationModal.ask = async () => allowConfirm;
      try {
        const caps3 = { order_ref: "ORD-10" };
        const mutHost = makeTreeEl();
        renderRequestBlock(
          {
            app: { vault: { adapter: { getBasePath: () => os.tmpdir() } }, metadataCache: { getCache: () => ({ frontmatter: {} }) } },
            settings: { safeMode: false, confirmMutations: true },
            getNoteCaptures: () => caps3,
            recordHistory() {},
            runner: {
              runRequest: async () => ({ ok: true, exitCode: 0, json: { status: 200, reasonPhrase: "OK", elapsedMs: 8, body: "{}" } }),
            },
          },
          "method: POST\nurl: https://api.test/orders/{{order_ref}}",
          mutHost,
          { sourcePath: "a.md" }
        );
        const mutRunBtn = findButtons(mutHost).find((b) => b.text === "Run");
        await mutRunBtn.listeners.click();
        assert.ok(collectTexts(mutHost).includes("https://api.test/orders/ORD-10"), "Initial confirmed POST renders ORD-10 header");
        caps3.order_ref = "ORD-20";
        allowConfirm = false;
        await mutRunBtn.listeners.click();
        const afterCancelTexts = collectTexts(mutHost);
        assert.ok(afterCancelTexts.includes("https://api.test/orders/ORD-10"), "Cancelled confirmation must keep ORD-10 header paired with ORD-10 response");
        assert.ok(!afterCancelTexts.includes("https://api.test/orders/ORD-20"), "Cancelled confirmation must not relabel response to ORD-20");

        // 5. QuickDoctorModal overlapping probes must discard superseded slow responses
        let resolveModalSlow;
        const modalSlow = new Promise((r) => { resolveModalSlow = r; });
        const qdModal = new QuickDoctorModal(
          {},
          {
            runner: {
              runDoctor: async ({ url }) => {
                if (url.includes("/slow")) return modalSlow;
                return { ok: true, json: { url, ok: true, stages: [{ name: "HTTP", ok: true, summary: "200 FAST", elapsedMs: 5 }] } };
              },
            },
          },
          "https://api.test/slow"
        );
        qdModal.contentEl = makeTreeEl();
        qdModal.onOpen();
        const modalInput = collectEls(qdModal.contentEl, (n) => n.tag === "input")[0];
        const modalProbeBtn = findButtons(qdModal.contentEl).find((b) => b.text === "Probe");
        const pModalSlow = modalProbeBtn.listeners.click();
        modalInput.value = "https://api.test/fast";
        await modalProbeBtn.listeners.click();
        resolveModalSlow({ ok: false, json: { url: "https://api.test/slow", ok: false, stages: [{ name: "HTTP", ok: false, summary: "503 SLOW", elapsedMs: 500 }] } });
        await pModalSlow;
        const modalTexts = collectTexts(qdModal.contentEl);
        assert.ok(modalTexts.some((t) => t.includes("200 FAST")), "QuickDoctorModal must keep newer FAST probe result");
        assert.ok(!modalTexts.some((t) => t.includes("503 SLOW")), "QuickDoctorModal must discard superseded slow probe result");
      } finally {
        ConfirmMutationModal.ask = origAsk;
      }
    } finally {
      if (prevNav) Object.defineProperty(globalThis, "navigator", prevNav);
      else delete globalThis.navigator;
    }

    // 6. Overlapping Triage probes, setContext invalidation (with and without report), and diagnosisTarget binding
    const { CertapiTriageView } = require("../src/views/triage-view");
    let resolveSlow;
    const slowPromise = new Promise((r) => { resolveSlow = r; });
    let insertedDiag = "";
    const triageRoot = makeTreeEl();
    triageRoot.children.push(makeTreeEl(), makeTreeEl());
    const triageView = new CertapiTriageView(
      { containerEl: triageRoot },
      {
        app: {
          vault: {
            adapter: { getBasePath: () => os.tmpdir() },
            read: async () => "# Note",
            modify: async (_f, text) => { insertedDiag = text; },
          },
          workspace: {
            getActiveFile: () => ({ basename: "triage.md" }),
          },
        },
        settings: {},
        runner: {
          runDoctor: async ({ url }) => {
            if (url.includes("/slow")) return slowPromise;
            return { ok: true, json: { ok: true, stages: [{ name: "HTTP", ok: true, summary: "200 OK", elapsedMs: 5 }] } };
          },
        },
      }
    );
    triageView.containerEl = triageRoot;
    triageView.render = () => {};
    triageView.targetUrl = "https://api.test/slow";
    const pSlow = triageView.runLiveDoctor();
    triageView.targetUrl = "https://api.test/health";
    await triageView.runLiveDoctor();
    resolveSlow({ ok: false, json: { url: "https://api.test/slow", ok: false, stages: [{ name: "HTTP", ok: false, summary: "503", elapsedMs: 500 }] } });
    await pSlow;
    assert.equal(triageView.currentNodeId, "healthy", "Superseded slow probe must not overwrite newer healthy probe");
    assert.equal(triageView.lastReportUrl, "https://api.test/health", "lastReportUrl must stay bound to the newer probe");

    // Editing targetUrl after probe must NOT change the target written by insertDiagnosisIntoActiveNote
    triageView.targetUrl = "https://api.test/edited-later";
    await triageView.insertDiagnosisIntoActiveNote();
    assert.ok(insertedDiag.includes("https://api.test/health"), "Inserted diagnosis must cite probed lastReportUrl");
    assert.ok(!insertedDiag.includes("edited-later"), "Inserted diagnosis must not cite post-probe edited targetUrl");

    // setContext without a report must invalidate in-flight doctor & follow-up probes and clear stale state
    let resolveCtxSlow;
    let resolveFollowUp;
    triageView.plugin.runner.runDoctor = () => new Promise((r) => { resolveCtxSlow = r; });
    triageView.plugin.runner.exec = () => new Promise((r) => { resolveFollowUp = r; });
    triageView.targetUrl = "https://a.test/slow";
    const pCtxSlow = triageView.runLiveDoctor();
    const pFollowUp = triageView.runFollowUpProbe("proxy");
    triageView.targetUrl = "https://b.test/new"; // simulate user typing target before setContext
    triageView.setContext("https://b.test/new", "", null);
    resolveCtxSlow({ ok: true, json: { url: "https://a.test/slow", ok: true, stages: [{ name: "HTTP", ok: true, summary: "200 OK", elapsedMs: 5 }] } });
    resolveFollowUp({ stdout: "PROXY FOR a.test" });
    await pCtxSlow;
    await pFollowUp;
    assert.equal(triageView.currentNodeId, "start", "setContext without report must discard superseded slow doctor probe");
    assert.equal(triageView.lastReport, null, "setContext without report must clear stale lastReport");
    assert.equal(triageView.lastReportUrl, "", "setContext without report must clear stale lastReportUrl");
    assert.equal(triageView.probeOutputs.length, 0, "setContext without report must discard superseded follow-up probe output");

    // Switching only the certificate via setContext must also clear stale diagnosis
    triageView.setContext("https://b.test/new", "CERT-A", { url: "https://b.test/new", ok: true, stages: [{ name: "HTTP", ok: true, summary: "200 OK", elapsedMs: 5 }] });
    assert.equal(triageView.currentNodeId, "healthy");
    triageView.setContext("", "CERT-B", null);
    assert.equal(triageView.lastReport, null, "Cert-only setContext without report must clear previous cert's report");
    assert.equal(triageView.currentNodeId, "start");

    // 7. health-block and cassette-block emit narrow-viewport cell classes (.certapi-cell-nowrap / .certapi-cell-wide)
    const { renderHealthBlock } = require("../src/blocks/health-block");
    const { renderCassetteBlock } = require("../src/blocks/cassette-block");
    const healthHost = makeTreeEl();
    renderHealthBlock(
      {
        app: { vault: { adapter: { getBasePath: () => os.tmpdir() } }, metadataCache: { getCache: () => ({ frontmatter: {} }) } },
        settings: {},
        runner: {
          runCertHealth: async () => ({
            ok: true,
            json: {
              items: [{ status: "ok", source: "store", subject: "CN=svc.internal.corp", daysRemaining: 64, issuer: "CN=CorpCA" }],
            },
          }),
        },
      },
      "store: CurrentUser",
      healthHost,
      { sourcePath: "a.md" }
    );
    await findButtons(healthHost).find((b) => b.text === "Scan Certs").listeners.click();
    const healthTds = collectEls(healthHost, (n) => n.tag === "td");
    assert.ok(healthTds.some((td) => td.cls.includes("certapi-cell-nowrap")), "health-block must tag compact cells with certapi-cell-nowrap");
    assert.ok(healthTds.some((td) => td.cls.includes("certapi-cell-wide")), "health-block must tag subject/detail cells with certapi-cell-wide");

    const fsMod = require("fs");
    const pathMod = require("path");
    const casDir = fsMod.mkdtempSync(pathMod.join(os.tmpdir(), "certapi-cas-ui-"));
    try {
      const casFile = pathMod.join(casDir, "demo.certsnap");
      fsMod.writeFileSync(casFile, "{}");
      const casHost = makeTreeEl();
      renderCassetteBlock(
        {
          app: { vault: { adapter: { getBasePath: () => casDir } }, metadataCache: { getCache: () => ({ frontmatter: {} }) } },
          settings: { safeMode: true },
          runner: {
            runCassette: async (action) =>
              action === "inspect"
                ? {
                    ok: true,
                    json: { entries: [{ index: 0, method: "GET", url: "https://api.test/v1/health", statusCode: 200, elapsedMs: 12 }] },
                  }
                : {
                    ok: true,
                    json: {
                      identical: true,
                      entries: [{ index: 0, method: "GET", url: "https://api.test/v1/health", identical: true, leftStatus: 200, rightStatus: 200, differences: [] }],
                    },
                  },
          },
        },
        "file: demo.certsnap\ncompare: demo.certsnap",
        casHost,
        { sourcePath: "a.md" }
      );
      await findButtons(casHost).find((b) => b.text === "Inspect").listeners.click();
      const casInspectTds = collectEls(casHost, (n) => n.tag === "td");
      assert.ok(casInspectTds.some((td) => td.cls.includes("certapi-cell-nowrap")), "cassette-block inspect must tag compact cells with certapi-cell-nowrap");
      assert.ok(casInspectTds.some((td) => td.cls.includes("certapi-cell-wide")), "cassette-block inspect must tag URL cells with certapi-cell-wide");
      await findButtons(casHost).find((b) => b.text === "Diff Cassettes").listeners.click();
      const casDiffTds = collectEls(casHost, (n) => n.tag === "td");
      assert.ok(casDiffTds.some((td) => td.cls.includes("certapi-cell-nowrap")), "cassette-block diff must tag HTTP status cells with certapi-cell-nowrap");
      assert.ok(casDiffTds.some((td) => td.cls.includes("certapi-cell-wide")), "cassette-block diff must tag exchange/difference cells with certapi-cell-wide");
    } finally {
      fsMod.rmSync(casDir, { recursive: true, force: true });
    }
  });
});
