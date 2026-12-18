"use strict";

const fs = require("fs");
const path = require("path");
const { ItemView, Notice } = require("obsidian");
const { scanWorkspaceSyncSafety } = require("../guardrails");
const {
  createToken,
  createBanner,
  getVaultBasePath,
  resolveInsideVault,
} = require("../ui-helpers");
const { ConfirmMutationModal, CertDetailsModal } = require("./modals");

const VIEW_TYPE_EXPLORER = "certapi-explorer-view";

function collectHttpFiles(dir, maxDepth, depth, out) {
  if (depth > maxDepth || out.length >= 200 || !fs.existsSync(dir)) return;
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    if (e.name.startsWith(".") || e.name === "node_modules") continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) collectHttpFiles(full, maxDepth, depth + 1, out);
    else if (e.isFile() && e.name.toLowerCase().endsWith(".http")) out.push(full);
  }
}

/**
 * 4-tab Certapi Explorer Sidebar View:
 * - Certs: live Windows store & CNG/PKCS#11 hardware providers
 * - Workspace: bound vault folder (.http files, sync-guard, init, export markdown)
 * - History: ephemeral session runs with copy-as-block
 * - Studio: launch/stop 10-panel `certapi ui` loopback server
 */
class CertapiExplorerView extends ItemView {
  constructor(leaf, plugin) {
    super(leaf);
    this.plugin = plugin;
    this.activeTab = "certs";
    this.certsCache = null;
    this.providersCache = null;
    this.studioUrl = "";
  }

  getViewType() {
    return VIEW_TYPE_EXPLORER;
  }

  getDisplayText() {
    return "Certapi Explorer";
  }

  getIcon() {
    return "shield-check";
  }

  async onOpen() {
    this.render();
  }

  render() {
    const container = this.containerEl.children[1];
    if (!container) return;
    container.empty();
    container.addClass("certapi-explorer");

    const head = container.createDiv({ cls: "certapi-explorer-head" });
    head.createEl("strong", { text: "Certapi Explorer" });

    const tabs = container.createDiv({ cls: "certapi-tabs" });
    const tabDefs = [
      { id: "certs", label: "Certs" },
      { id: "workspace", label: "Workspace" },
      { id: "history", label: `History (${this.plugin.history.length})` },
      { id: "studio", label: "Studio" },
    ];
    for (const def of tabDefs) {
      const btn = tabs.createEl("button", {
        cls: `certapi-tab${this.activeTab === def.id ? " is-active" : ""}`,
        text: def.label,
        attr: { type: "button" },
      });
      btn.addEventListener("click", () => {
        this.activeTab = def.id;
        this.render();
      });
    }

    const body = container.createDiv({ cls: "certapi-explorer-body" });
    if (this.activeTab === "certs") this.renderCertsTab(body);
    else if (this.activeTab === "workspace") this.renderWorkspaceTab(body);
    else if (this.activeTab === "history") this.renderHistoryTab(body);
    else if (this.activeTab === "studio") this.renderStudioTab(body);
  }

  async renderCertsTab(body) {
    const bar = body.createDiv({ cls: "certapi-actions" });
    const refreshBtn = bar.createEl("button", {
      cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
      text: "Refresh Store",
      attr: { type: "button" },
    });
    const provBtn = bar.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Hardware Providers",
      attr: { type: "button" },
    });

    const listEl = body.createDiv();
    const renderCertCards = (certs) => {
      listEl.empty();
      if (certs.length === 0) {
        createBanner(listEl, "", "[i] No client certificates found in store.");
        return;
      }
      for (const c of certs) {
        const card = listEl.createDiv({ cls: "certapi-item-card" });
        card.createDiv({ cls: "certapi-item-title", text: c.subject || "(unnamed)" });
        card.createDiv({
          cls: "certapi-item-sub",
          text: `${c.thumbprint || ""}\nIssuer: ${c.issuer || ""}\nExpires: ${c.notAfter || ""}`,
        });
        const row = card.createDiv({ cls: "certapi-actions" });
        createToken(row, c.expired ? "[x]" : "[ok]", c.expired ? "expired" : "valid", c.expired ? "is-fail" : "is-ok");

        const copyBtn = row.createEl("button", {
          cls: "certapi-btn certapi-btn-sm",
          text: "Copy Thumbprint",
          attr: { type: "button" },
        });
        copyBtn.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(c.thumbprint || "");
            new Notice("[ok] Copied thumbprint");
          } catch {
            new Notice("[!] Clipboard unavailable");
          }
        });

        const fmBtn = row.createEl("button", {
          cls: "certapi-btn certapi-btn-sm",
          text: "Set Note Cert",
          attr: { type: "button" },
        });
        fmBtn.addEventListener("click", () => this.plugin.setActiveNoteFrontmatterCert(c.thumbprint || c.subject));

        const inspBtn = row.createEl("button", {
          cls: "certapi-btn certapi-btn-sm",
          text: "Inspect",
          attr: { type: "button" },
        });
        inspBtn.addEventListener("click", async () => {
          const det = await this.plugin.runner.inspectCert(c.thumbprint, this.plugin.settings.defaultStore);
          if (det.ok && det.json) {
            new CertDetailsModal(this.plugin.app, det.json).open();
          } else {
            new Notice(`[x] ${det.errorMessage || "Inspect failed"}`);
          }
        });
      }
    };

    const loadCerts = async () => {
      listEl.empty();
      createBanner(listEl, "", "[i] Reading Windows / local certificate store...");
      const res = await this.plugin.runner.listCerts(this.plugin.settings.defaultStore);
      if (!res.ok || !Array.isArray(res.json)) {
        listEl.empty();
        createBanner(listEl, "is-fail", `[x] ${res.errorMessage || res.stderr || "Unable to list certificates"}`);
        return;
      }
      this.certsCache = res.json;
      renderCertCards(this.certsCache);
    };

    refreshBtn.addEventListener("click", loadCerts);
    provBtn.addEventListener("click", async () => {
      listEl.empty();
      const res = await this.plugin.runner.listCertProviders();
      if (!res.ok || !Array.isArray(res.json)) {
        createBanner(listEl, "is-fail", `[x] ${res.errorMessage || res.stderr || "Provider probe failed"}`);
        return;
      }
      this.providersCache = res.json;
      for (const p of this.providersCache) {
        const card = listEl.createDiv({ cls: "certapi-item-card" });
        card.createDiv({ cls: "certapi-item-title", text: `${p.displayName} (${p.platform})` });
        card.createDiv({ cls: "certapi-item-sub", text: p.statusDetail || "" });
        createToken(card, p.available ? "[ok]" : "[i]", p.available ? "available" : "unavailable", p.available ? "is-ok" : "");
      }
    });

    if (this.certsCache) {
      renderCertCards(this.certsCache);
    } else {
      loadCerts();
    }
  }

  renderWorkspaceTab(body) {
    const base = getVaultBasePath(this.plugin.app);
    const relWs = this.plugin.settings.workspaceFolder || "";
    const resolved = relWs ? resolveInsideVault(this.plugin.app, relWs) : base ? { fullPath: base, vaultPath: "." } : null;

    const bar = body.createDiv({ cls: "certapi-actions" });
    const initBtn = bar.createEl("button", {
      cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
      text: "Init Workspace",
      attr: { type: "button" },
    });
    const exportMdBtn = bar.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Export Collections -> Notes",
      attr: { type: "button" },
    });

    initBtn.addEventListener("click", async () => {
      if (!resolved) return;
      const res = await this.plugin.runner.exec(["workspace", "init", resolved.fullPath]);
      new Notice(res.ok ? `[ok] Initialized certapi workspace at ${resolved.vaultPath}` : `[x] ${res.errorMessage || res.stderr}`);
      this.render();
    });

    exportMdBtn.addEventListener("click", async () => {
      if (!base) return;
      const res = await this.plugin.runner.exec(["export", "markdown", "-o", base, "--into", "certapi-collections", "--index"]);
      new Notice(res.ok ? "[ok] Exported saved collections to certapi-collections/" : `[x] ${res.errorMessage || res.stderr}`);
    });

    if (!resolved) {
      createBanner(body, "is-warn", "[!] Vault base path is unavailable.");
      return;
    }

    // Vault Sync Guard check
    const scan = scanWorkspaceSyncSafety(resolved.fullPath, base);
    if (scan.ok) {
      createBanner(body, "is-ok", `[ok] Vault Sync Guard: ${scan.checkedFiles} file(s) scanned in '${resolved.vaultPath}' — zero unignored secrets/keys.`);
    } else {
      for (const w of scan.warnings) {
        createBanner(body, "is-fail", `[!] Sync Guard: ${w.message}`);
      }
    }

    const httpFiles = [];
    collectHttpFiles(resolved.fullPath, 3, 0, httpFiles);
    if (httpFiles.length === 0) {
      createBanner(body, "", `[i] No .http files found in '${resolved.vaultPath}'. Set Workspace Folder in Settings or click Init Workspace.`);
      return;
    }

    for (const fullFile of httpFiles) {
      const relPath = path.relative(resolved.fullPath, fullFile).split(path.sep).join("/");
      const card = body.createDiv({ cls: "certapi-item-card" });
      card.createDiv({ cls: "certapi-item-title", text: relPath });

      const btn = card.createEl("button", {
        cls: "certapi-btn certapi-btn-sm",
        text: "Insert as certapi Block",
        attr: { type: "button" },
      });
      btn.addEventListener("click", () => {
        try {
          const text = fs.readFileSync(fullFile, "utf8").trim();
          this.plugin.insertMarkdownIntoActiveEditor(`\`\`\`certapi\n${text}\n\`\`\`\n`);
        } catch (err) {
          new Notice(`[x] Could not read ${relPath}: ${err.message}`);
        }
      });
    }
  }

  renderHistoryTab(body) {
    const bar = body.createDiv({ cls: "certapi-actions" });
    const clearBtn = bar.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Clear History",
      attr: { type: "button" },
    });
    clearBtn.addEventListener("click", async () => {
      if (this.plugin.history.length === 0) return;
      const ok = await ConfirmMutationModal.ask(
        this.plugin.app,
        "Clear session request history",
        `Remove all ${this.plugin.history.length} ephemeral history entries from this session?`,
        "Clear"
      );
      if (!ok) return;
      this.plugin.history = [];
      this.render();
    });

    if (this.plugin.history.length === 0) {
      createBanner(body, "", "[i] No requests executed in this Obsidian session yet.");
      return;
    }

    for (const entry of this.plugin.history) {
      const card = body.createDiv({ cls: "certapi-item-card" });
      const row = card.createDiv({ cls: "certapi-actions" });
      createToken(row, entry.ok ? "[ok]" : "[x]", `${entry.method} ${entry.status ?? "ERR"}`, entry.ok ? "is-ok" : "is-fail");
      row.createEl("span", { cls: "certapi-muted", text: `${entry.elapsedMs ?? 0} ms` });
      card.createDiv({ cls: "certapi-item-title", text: entry.url });
      card.createDiv({ cls: "certapi-item-sub", text: entry.timestamp });

      if (entry.sourceBlock) {
        const insBtn = card.createEl("button", {
          cls: "certapi-btn certapi-btn-sm",
          text: "Insert Block in Note",
          attr: { type: "button" },
        });
        insBtn.addEventListener("click", () => {
          this.plugin.insertMarkdownIntoActiveEditor(`\`\`\`certapi\n${entry.sourceBlock}\n\`\`\`\n`);
        });
      }
    }
  }

  renderStudioTab(body) {
    const running = this.plugin.runner.getManaged("studio");
    const statusRow = body.createDiv({ cls: "certapi-meta-strip" });
    createToken(
      statusRow,
      running ? "[ok]" : "[i]",
      running ? "STUDIO RUNNING" : "STUDIO STOPPED",
      running ? "is-ok" : ""
    );

    const actions = body.createDiv({ cls: "certapi-actions" });
    if (!running) {
      const startBtn = actions.createEl("button", {
        cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
        text: "Launch Certapi Studio",
        attr: { type: "button" },
      });
      startBtn.addEventListener("click", () => {
        const args = ["ui", "--port", "0", "--no-browser"];
        const relWs = this.plugin.settings.workspaceFolder || "";
        if (relWs) {
          try {
            const resolved = resolveInsideVault(this.plugin.app, relWs);
            if (resolved) args.push("--workspace", resolved.fullPath);
          } catch {
            // ignore invalid workspace setting
          }
        }
        this.studioUrl = "";
        this.plugin.runner.spawnManaged("studio", args, {
          onStdoutLine: (line) => {
            const m = line.match(/(http:\/\/127\.0\.0\.1:\d+[^\s]*)/i);
            if (m && !this.studioUrl) {
              this.studioUrl = m[1];
              this.render();
            }
          },
          onExit: () => {
            this.studioUrl = "";
            this.render();
          },
        });
        new Notice("[i] Starting local 10-panel Certapi Studio...");
        this.render();
      });
    } else {
      const stopBtn = actions.createEl("button", {
        cls: "certapi-btn certapi-btn-fault certapi-btn-sm",
        text: "Stop Studio",
        attr: { type: "button" },
      });
      stopBtn.addEventListener("click", () => {
        this.plugin.runner.stopManaged("studio");
        this.studioUrl = "";
        new Notice("[ok] Stopped Certapi Studio");
        this.render();
      });
    }

    if (this.studioUrl) {
      createBanner(body, "is-ok", `[ok] Studio listening at ${this.studioUrl}`);
      const openBtn = body.createEl("button", {
        cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
        text: "Open Studio in Browser",
        attr: { type: "button" },
      });
      openBtn.addEventListener("click", () => {
        window.open(this.studioUrl, "_blank", "noopener");
      });
    } else if (running) {
      createBanner(body, "", "[i] Waiting for Certapi Studio loopback URL...");
    } else {
      createBanner(
        body,
        "",
        "[i] Launch the full 10-panel Cyclorama Dawn Certapi Studio bound to this vault's workspace folder. Stops automatically when Obsidian closes."
      );
    }
  }
}

module.exports = {
  VIEW_TYPE_EXPLORER,
  CertapiExplorerView,
};
