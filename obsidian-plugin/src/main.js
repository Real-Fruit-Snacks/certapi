"use strict";

const { Plugin, Notice, MarkdownView } = require("obsidian");
const { mergeSettings, CertapiSettingTab } = require("./settings");
const { CertapiRunner } = require("./cli");
const { validateProtocolParams } = require("./guardrails");
const { resolveInsideVault } = require("./ui-helpers");
const { renderRequestBlock } = require("./blocks/request-block");
const { renderDoctorBlock } = require("./blocks/doctor-block");
const { renderHealthBlock } = require("./blocks/health-block");
const { renderAuditBlock } = require("./blocks/audit-block");
const { renderDiffBlock } = require("./blocks/diff-block");
const { renderInspectBlock } = require("./blocks/inspect-block");
const { renderCassetteBlock } = require("./blocks/cassette-block");
const { runActiveNoteRunbook } = require("./runbook");
const { syncHandbookToVault } = require("./handbook-sync");
const { McpController } = require("./mcp-controller");
const { TEMPLATES, registerEditorMenuActions } = require("./editor-actions");
const { VIEW_TYPE_EXPLORER, CertapiExplorerView } = require("./views/explorer-view");
const { VIEW_TYPE_TRIAGE, CertapiTriageView } = require("./views/triage-view");
const {
  ConfirmMutationModal,
  CertPickerModal,
  OfflineInspectorModal,
  QuickDoctorModal,
  SdkExportModal,
  HandbookSearchModal,
  McpControlModal,
} = require("./views/modals");

class CertapiPlugin extends Plugin {
  async onload() {
    this.settings = mergeSettings(await this.loadData());
    this.runner = new CertapiRunner(
      () => this.settings,
      (p) => resolveInsideVault(this.app, p)
    );
    this.mcpController = new McpController(this);
    this.sessionCapturesByNote = new Map();
    this.sessionCaptures = Object.create(null);
    this.history = [];
    this.expiringCertCount = null;
    this.statusBarEl = null;

    this.applyThemeClass();

    // Register 7 executable Markdown code block processors
    this.registerMarkdownCodeBlockProcessor("certapi", (src, el, ctx) =>
      renderRequestBlock(this, src, el, ctx)
    );
    this.registerMarkdownCodeBlockProcessor("certapi-doctor", (src, el, ctx) =>
      renderDoctorBlock(this, src, el, ctx)
    );
    this.registerMarkdownCodeBlockProcessor("certapi-health", (src, el, ctx) =>
      renderHealthBlock(this, src, el, ctx)
    );
    this.registerMarkdownCodeBlockProcessor("certapi-audit", (src, el, ctx) =>
      renderAuditBlock(this, src, el, ctx)
    );
    this.registerMarkdownCodeBlockProcessor("certapi-diff", (src, el, ctx) =>
      renderDiffBlock(this, src, el, ctx)
    );
    this.registerMarkdownCodeBlockProcessor("certapi-inspect", (src, el, ctx) =>
      renderInspectBlock(this, src, el, ctx)
    );
    this.registerMarkdownCodeBlockProcessor("certapi-cassette", (src, el, ctx) =>
      renderCassetteBlock(this, src, el, ctx)
    );

    // Register Explorer & Live Triage Views
    this.registerView(VIEW_TYPE_EXPLORER, (leaf) => new CertapiExplorerView(leaf, this));
    this.registerView(VIEW_TYPE_TRIAGE, (leaf) => new CertapiTriageView(leaf, this));

    // Ribbon icon
    this.addRibbonIcon("shield-check", "Open Certapi Explorer", () => this.openExplorerView());

    // Status bar widget (keyboard accessible)
    this.statusBarEl = this.addStatusBarItem();
    this.statusBarEl.addClass("certapi-status-bar");
    this.statusBarEl.setAttribute("role", "button");
    this.statusBarEl.setAttribute("tabindex", "0");
    this.statusBarEl.setAttribute("aria-label", "Open Certapi MCP Control Center");
    const openMcp = () => new McpControlModal(this.app, this).open();
    this.statusBarEl.addEventListener("click", openMcp);
    this.statusBarEl.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        openMcp();
      }
    });
    this.refreshStatusBar();

    // Settings tab
    this.addSettingTab(new CertapiSettingTab(this.app, this));

    // Right-click editor actions
    registerEditorMenuActions(this);

    // Register safe read-only obsidian://certapi?... URI handler
    this.registerObsidianProtocolHandler("certapi", async (params) => {
      if (this.settings.enableProtocolHandler === false) {
        new Notice("[!] obsidian://certapi protocol links are disabled in Settings.");
        return;
      }
      const check = validateProtocolParams(params);
      if (!check.ok) {
        new Notice(`[x] ${check.error}`);
        return;
      }
      if (check.action === "inspect") {
        new OfflineInspectorModal(this.app, this, "").open();
        return;
      }
      const confirmed = await ConfirmMutationModal.ask(
        this.app,
        `Run read-only certapi ${check.action}`,
        `An external obsidian://certapi link requested a read-only ${check.action} probe against:\n${check.url}`,
        "Run Probe"
      );
      if (!confirmed) return;

      if (check.action === "doctor") {
        new QuickDoctorModal(this.app, this, check.url, true).open();
      } else if (check.action === "triage") {
        await this.openTriageView(check.url, "", null);
      } else if (check.action === "audit") {
        const res = await this.runner.runAudit({ url: check.url, safeMode: true });
        if (res.json) {
          const count = Array.isArray(res.json.findings) ? res.json.findings.length : 0;
          new Notice(`[ok] Audit complete for ${check.url}: ${count} finding(s)`);
        } else {
          new Notice(`[x] ${res.errorMessage || "Audit failed"}`);
        }
      }
    });

    // Commands
    this.addCommand({
      id: "open-explorer",
      name: "Open Certapi Explorer",
      callback: () => this.openExplorerView(),
    });
    this.addCommand({
      id: "open-live-triage",
      name: "Open Live mTLS Failure Triage Tree",
      callback: () => this.openTriageView("", "", null),
    });
    this.addCommand({
      id: "run-note-runbook",
      name: "Run All Certapi Blocks in Active Note (Runbook Runner)",
      callback: () => runActiveNoteRunbook(this, { stampCallout: true }),
    });
    this.addCommand({
      id: "quick-doctor",
      name: "Quick Doctor Probe",
      callback: () => new QuickDoctorModal(this.app, this, "", false).open(),
    });
    this.addCommand({
      id: "offline-inspector",
      name: "Open Offline Auth & PKI Inspector (JWT / SAML / X.509 / SPNEGO)",
      callback: () => new OfflineInspectorModal(this.app, this, "").open(),
    });
    this.addCommand({
      id: "pick-client-cert",
      name: "Pick Windows Store Client Certificate for Active Note",
      callback: () =>
        new CertPickerModal(this.app, this, (cert) => {
          this.setActiveNoteFrontmatterCert(cert.thumbprint || cert.subject);
        }).open(),
    });
    this.addCommand({
      id: "mcp-control-center",
      name: "Open Vault-Scoped MCP Control Center",
      callback: () => new McpControlModal(this.app, this).open(),
    });
    this.addCommand({
      id: "sync-offline-handbook",
      name: "Sync Offline Handbook into Vault (37 chapters + MOC)",
      callback: () => syncHandbookToVault(this, {}),
    });
    this.addCommand({
      id: "search-offline-handbook",
      name: "Search Offline Certapi Handbook",
      callback: () => new HandbookSearchModal(this.app, this).open(),
    });
    this.addCommand({
      id: "export-typed-sdk",
      name: "Generate Typed mTLS SDK from Vault Cassette / OpenAPI / Proto",
      callback: () => new SdkExportModal(this.app, this, "").open(),
    });
    this.addCommand({
      id: "clear-session-captures",
      name: "Clear Volatile Session Captures",
      callback: () => {
        if (this.sessionCapturesByNote) this.sessionCapturesByNote.clear();
        this.sessionCaptures = Object.create(null);
        new Notice("[ok] Cleared volatile session captures");
      },
    });

    // Quick-insert template commands
    const templateCommands = [
      ["insert-template-request", "Insert Template: mTLS Request Block", TEMPLATES.request],
      ["insert-template-doctor", "Insert Template: Doctor Concentric Seal Block", TEMPLATES.doctor],
      ["insert-template-health", "Insert Template: Fleet Certificate Health Radar", TEMPLATES.health],
      ["insert-template-audit", "Insert Template: Security Posture Audit Block", TEMPLATES.audit],
      ["insert-template-diff", "Insert Template: Staging vs Prod Drift Block", TEMPLATES.diff],
      ["insert-template-inspect", "Insert Template: Offline Auth/PKI Inspector Block", TEMPLATES.inspect],
      ["insert-template-cassette", "Insert Template: Cassette .certsnap Replay Block", TEMPLATES.cassette],
      ["insert-template-runbook", "Insert Template: Full Incident Verification Runbook", TEMPLATES.runbook],
    ];
    for (const [id, name, snippet] of templateCommands) {
      this.addCommand({
        id,
        name,
        editorCallback: (editor) => {
          editor.replaceSelection(`${snippet}\n`);
        },
      });
    }

    // Background version & optional expiring-cert telemetry check (non-blocking)
    this.probeStartupTelemetry();
  }

  getNoteCaptures(notePath) {
    const key = String(notePath || "");
    if (!key) return this.sessionCaptures || Object.create(null);
    if (!this.sessionCapturesByNote) this.sessionCapturesByNote = new Map();
    let bucket = this.sessionCapturesByNote.get(key);
    if (!bucket) {
      bucket = Object.create(null);
      this.sessionCapturesByNote.set(key, bucket);
    }
    return bucket;
  }

  onunload() {
    if (typeof document !== "undefined" && document.body) {
      document.body.classList.remove("certapi-blend-theme");
    }
    if (this.mcpController) {
      this.mcpController.stop();
    }
    if (this.runner) {
      this.runner.disposeAll();
    }
    if (this.sessionCapturesByNote) {
      this.sessionCapturesByNote.clear();
    }
    this.sessionCaptures = Object.create(null);
  }

  async saveSettings() {
    await this.saveData(this.settings);
  }

  applyThemeClass() {
    if (typeof document === "undefined" || !document.body) return;
    document.body.classList.toggle("certapi-blend-theme", this.settings.blendWithObsidianTheme === true);
  }

  async probeStartupTelemetry() {
    await this.runner.probeVersion(false);
    if (this.settings.enableStatusBarCertCheck !== false && this.runner.cachedVersion) {
      const warn = Number(this.settings.certWarnDays) || 30;
      const res = await this.runner.exec(["certs", "--expiring-within", String(warn), "--json"], {
        safeMode: true,
        parseJson: true,
        timeoutMs: 10000,
      });
      if (res.ok && Array.isArray(res.json)) {
        this.expiringCertCount = res.json.length;
      }
    }
    this.refreshStatusBar();
  }

  refreshStatusBar() {
    if (!this.statusBarEl) return;
    this.statusBarEl.empty();
    const ver = this.runner && this.runner.cachedVersion ? `v${this.runner.cachedVersion}` : "cli?";
    const mcpState = this.mcpController && this.mcpController.isRunning() ? "mcp:on" : "mcp:off";
    const warmState = this.settings.useWarmDaemon ? "warm" : "direct";
    const certState =
      this.expiringCertCount === null
        ? "certs:?"
        : this.expiringCertCount > 0
        ? `certs:${this.expiringCertCount}!`
        : "certs:ok";
    this.statusBarEl.createEl("span", { cls: "k", text: "[certapi]" });
    this.statusBarEl.createEl("span", { text: `${ver} · ${warmState} · ${certState} · ${mcpState}` });
  }

  recordHistory(entry) {
    this.history.unshift(entry);
    if (this.history.length > 50) this.history.pop();
    const leaves = this.app.workspace.getLeavesOfType(VIEW_TYPE_EXPLORER);
    for (const leaf of leaves) {
      if (leaf.view && typeof leaf.view.render === "function") leaf.view.render();
    }
  }

  async openExplorerView() {
    const { workspace } = this.app;
    let leaf = workspace.getLeavesOfType(VIEW_TYPE_EXPLORER)[0];
    if (!leaf) {
      leaf = workspace.getRightLeaf(false);
      await leaf.setViewState({ type: VIEW_TYPE_EXPLORER, active: true });
    }
    workspace.revealLeaf(leaf);
  }

  async openTriageView(url, cert, report) {
    const { workspace } = this.app;
    let leaf = workspace.getLeavesOfType(VIEW_TYPE_TRIAGE)[0];
    if (!leaf) {
      leaf = workspace.getRightLeaf(false);
      await leaf.setViewState({ type: VIEW_TYPE_TRIAGE, active: true });
    }
    workspace.revealLeaf(leaf);
    if (leaf.view && typeof leaf.view.setContext === "function") {
      leaf.view.setContext(url, cert, report);
    }
  }

  insertMarkdownIntoActiveEditor(markdown) {
    const view = this.app.workspace.getActiveViewOfType(MarkdownView);
    if (!view || !view.editor) {
      new Notice("[!] Focus a Markdown note editor to insert content.");
      return false;
    }
    view.editor.replaceSelection(markdown);
    return true;
  }

  async setActiveNoteFrontmatterCert(certSelector) {
    const file = this.app.workspace.getActiveFile();
    if (!file) {
      new Notice("[!] Open a Markdown note first.");
      return;
    }
    if (this.app.fileManager && typeof this.app.fileManager.processFrontMatter === "function") {
      await this.app.fileManager.processFrontMatter(file, (fm) => {
        fm.certapi_cert = certSelector;
      });
      new Notice(`[ok] Set certapi_cert in ${file.basename} frontmatter`);
    } else {
      new Notice("[!] Frontmatter API unavailable");
    }
  }
}

module.exports = CertapiPlugin;
