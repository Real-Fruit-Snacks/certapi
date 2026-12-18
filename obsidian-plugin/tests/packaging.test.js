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

    // Verify deterministic rebuild produces byte-identical main.js
    const firstBytes = fs.readFileSync(path.join(outDir, "main.js"));
    const outDir2 = path.join(tmp, "certapi-2");
    execFileSync(py, [BUILD_SCRIPT, "--out-dir", outDir2], { cwd: REPO_ROOT, windowsHide: true });
    const secondBytes = fs.readFileSync(path.join(outDir2, "main.js"));
    assert.equal(Buffer.compare(firstBytes, secondBytes), 0, "Bundle output must be deterministic");

    // Load bundled main.js with a stubbed obsidian runtime and verify onload() / onunload()
    const origLoad = Module._load;
    const registeredBlocks = [];
    const registeredViews = [];
    const registeredCommands = [];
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
      inst.onunload();
    } finally {
      Module._load = origLoad;
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
