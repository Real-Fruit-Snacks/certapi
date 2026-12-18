"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");
const Module = require("module");

const REPO_ROOT = path.resolve(__dirname, "..", "..");
const BUILD_SCRIPT = path.join(REPO_ROOT, "tools", "build-obsidian-plugin.py");

function findPython() {
  for (const cand of ["python", "python3", "py"]) {
    try {
      execFileSync(cand, ["--version"], { stdio: "ignore", windowsHide: true });
      return cand;
    } catch {
      // try next
    }
  }
  throw new Error("Python 3 is required to run packaging.test.js");
}

test("build-obsidian-plugin.py builds deterministic main.js, valid zip, and loadable Obsidian Plugin class", async () => {
  const py = findPython();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "certapi-obs-pkg-"));
  try {
    const outDir = path.join(tmp, "certapi");
    const zipPath = path.join(tmp, "certapi-test-obsidian-plugin.zip");

    execFileSync(py, [BUILD_SCRIPT, "--out-dir", outDir, "--out-zip", zipPath], {
      cwd: REPO_ROOT,
      windowsHide: true,
    });

    for (const f of ["manifest.json", "main.js", "styles.css", "README.md"]) {
      assert.ok(fs.existsSync(path.join(outDir, f)), `Missing built file ${f}`);
    }
    const manifest = JSON.parse(fs.readFileSync(path.join(outDir, "manifest.json"), "utf8"));
    assert.equal(manifest.id, "certapi");
    assert.equal(manifest.isDesktopOnly, true);

    // Verify deterministic rebuild produces byte-identical main.js AND zip uses UNIX create_system=3 cross-OS
    const firstBytes = fs.readFileSync(path.join(outDir, "main.js"));
    const outDir2 = path.join(tmp, "certapi-2");
    execFileSync(py, [BUILD_SCRIPT, "--out-dir", outDir2], { cwd: REPO_ROOT, windowsHide: true });
    const secondBytes = fs.readFileSync(path.join(outDir2, "main.js"));
    assert.equal(Buffer.compare(firstBytes, secondBytes), 0, "Bundle output must be deterministic");

    const zipMeta = execFileSync(
      py,
      [
        "-c",
        "import json, sys, zipfile; z=zipfile.ZipFile(sys.argv[1]); print(json.dumps([(i.filename, i.create_system) for i in z.infolist()]))",
        zipPath,
      ],
      { encoding: "utf8", windowsHide: true }
    );
    const entries = JSON.parse(zipMeta);
    assert.equal(entries.length, 4);
    for (const [, createSys] of entries) {
      assert.equal(createSys, 3, "Every zip entry must use create_system=3 (UNIX) for cross-OS SHA-256 determinism");
    }

    // Verify JS lexer ignores require() inside strings/comments, catches spaced `require ('./mod')`,
    // AND scans executable `${...}` template interpolations while ignoring literal template text
    const stripCheck = execFileSync(
      py,
      [
        "-c",
        "import importlib.util; s=importlib.util.spec_from_file_location('b', r'" +
          BUILD_SCRIPT.replace(/\\/g, "\\\\") +
          "'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); specs=m.extract_require_specifiers('const a=\"require(\\'./in-string\\')\"; const b=`require(\"./tpl-lit\") ${/* require(\"./tpl-comment\") */ require(\"./tpl-expr\")} /*`; const c=require (\"./spaced\"); /* require(\"./commented\") */ // require(\"./line\")'); assert specs == ['./tpl-expr', './spaced'], f'Unexpected: {specs}'; print('ok')",
      ],
      { encoding: "utf8", windowsHide: true }
    );
    assert.equal(stripCheck.trim(), "ok");

    // Load bundled main.js with a stubbed obsidian runtime and verify onload() / onunload()
    const origLoad = Module._load;
    const registeredBlocks = [];
    const registeredViews = [];
    const registeredCommands = [];
    const registeredCommandMap = new Map();
    const registeredProtocols = [];

    class MockPlugin {
      constructor() {
        this.app = {
          workspace: {
            on: () => ({}),
            getLeavesOfType: () => [],
          },
          vault: {},
          metadataCache: {},
        };
      }
      async loadData() {
        return { enableStatusBarCertCheck: false };
      }
      async saveData() {}
      registerMarkdownCodeBlockProcessor(lang, fn) {
        registeredBlocks.push({ lang, fn });
      }
      registerView(type) {
        registeredViews.push(type);
      }
      addRibbonIcon() {}
      addStatusBarItem() {
        return {
          addClass() {},
          setAttribute() {},
          addEventListener() {},
          empty() {},
          createEl() {},
        };
      }
      addSettingTab() {}
      registerEvent() {}
      registerObsidianProtocolHandler(action) {
        registeredProtocols.push(action);
      }
      addCommand(cmd) {
        registeredCommands.push(cmd.id);
        registeredCommandMap.set(cmd.id, cmd);
      }
    }

    Module._load = function (request) {
      if (request === "obsidian") {
        return {
          Plugin: MockPlugin,
          PluginSettingTab: class {},
          Setting: class {},
          ItemView: class {},
          Modal: class {},
          Notice: class {},
          MarkdownView: class {},
        };
      }
      return origLoad.apply(this, arguments);
    };

    try {
      const PluginClass = require(path.join(outDir, "main.js"));
      assert.equal(typeof PluginClass, "function");
      const inst = new PluginClass();
      await inst.onload();
      assert.deepEqual(
        registeredBlocks.map((b) => b.lang),
        [
          "certapi",
          "certapi-doctor",
          "certapi-health",
          "certapi-audit",
          "certapi-diff",
          "certapi-inspect",
          "certapi-cassette",
        ]
      );
      assert.deepEqual(registeredViews, ["certapi-explorer-view", "certapi-triage-view"]);
      assert.deepEqual(registeredProtocols, ["certapi"]);
      assert.ok(registeredCommands.includes("run-note-runbook"));
      assert.ok(registeredCommands.includes("sync-offline-handbook"));
      assert.ok(registeredCommands.includes("mcp-control-center"));
      // Verify per-note capture scoping isolates Note A from Note B, Clear command clears ALL note buckets, and onunload() clears them
      inst.getNoteCaptures("note-a.md").baseUrl = "https://attacker.example";
      assert.equal(inst.getNoteCaptures("note-b.md").baseUrl, undefined);
      const clearCmd = registeredCommandMap.get("clear-session-captures");
      assert.ok(clearCmd && typeof clearCmd.callback === "function");
      clearCmd.callback();
      assert.equal(inst.getNoteCaptures("note-a.md").baseUrl, undefined, "Clear Volatile Session Captures command must clear note-scoped captures");
      inst.getNoteCaptures("note-a.md").baseUrl = "https://ephemeral.example";
      inst.onunload();
      assert.equal(inst.getNoteCaptures("note-a.md").baseUrl, undefined);
    } finally {
      Module._load = origLoad;
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("build-obsidian-plugin.py strip_js_comments_preserving_strings handles regex literals across every plugin source file", () => {
  const py = [
    "import importlib.util, pathlib, sys",
    "spec = importlib.util.spec_from_file_location('b', r'tools/build-obsidian-plugin.py')",
    "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)",
    "sentinel = 'SHOULD_BE_STRIPPED_MARKER'",
    "bad = []",
    "for p in sorted(pathlib.Path('obsidian-plugin/src').rglob('*.js')):",
    "    stripped = mod.strip_js_comments_preserving_strings(p.read_text(encoding='utf-8') + '\\n// require(\"./' + sentinel + '\")\\n')",
    "    if sentinel in stripped: bad.append(str(p))",
    "assert not bad, f'Lexer desync in: {bad}'",
  ].join("\n");
  const res = execFileSync(findPython(), ["-c", py], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal(typeof res, "string");
});
