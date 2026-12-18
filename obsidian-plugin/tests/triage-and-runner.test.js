"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { CertapiRunner } = require("../src/cli");
const { parseRequestBlock } = require("../src/parser");

test("CertapiRunner.buildRequestArgs builds zero-shell argv and pipes body over stdin", () => {
  const runner = new CertapiRunner(() => ({
    defaultCert: "CN=Default",
    defaultStore: "CurrentUser",
    useWarmDaemon: true,
  }));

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

  const built = runner.buildRequestArgs(spec, {});
  assert.equal(built.args[0], "send");
  assert.equal(built.args[1], "https://api.internal.corp/v1/echo");
  assert.ok(built.args.includes("--warm"));
  assert.ok(built.args.includes("--http2"));
  assert.ok(built.args.includes("--cert"));
  assert.ok(built.args.includes("CN=Default"));
  assert.ok(built.args.includes("--data-binary"));
  assert.ok(built.args.includes("@-"));
  assert.ok(!built.args.some((a) => a.includes("never-in-argv")), "Body must go via stdin, never argv");
  assert.equal(built.stdin, '{"secret":"never-in-argv"}');
});

test("CertapiRunner.buildRequestArgs builds GraphQL argv with @- stdin query", () => {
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
  assert.ok(built.args.includes("Viewer"));
  assert.equal(built.stdin, "query Viewer($id: ID!) { user(id: $id) { name } }");
});

test("mapDoctorReportToNode routes every failing stage cleanly without Obsidian runtime", () => {
  // Stub require('obsidian') minimally so views/triage-view can be imported in Node unit tests
  const Module = require("module");
  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "obsidian") {
      return { ItemView: class {}, Notice: class {}, Modal: class {}, PluginSettingTab: class {}, Setting: class {} };
    }
    return origLoad.apply(this, arguments);
  };
  try {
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
        { label: "doctor https://api.corp", passed: true, skipped: false, elapsedMs: 85, summary: "all stages healthy" },
        { label: "GET https://api.corp/health", passed: true, skipped: false, elapsedMs: 42, summary: "HTTP 200" },
      ],
      "3.2.0"
    );
    assert.ok(callout.includes("> [!success] Certapi Runbook Verification — [ok] 2/2 passed"));
    assert.ok(callout.includes("certapi 3.2.0"));
  } finally {
    Module._load = origLoad;
  }
});
