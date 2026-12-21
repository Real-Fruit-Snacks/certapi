"use strict";

const fs = require("fs");
const path = require("path");
const { ItemView, Notice } = require("obsidian");
const { scanWorkspaceSyncSafety } = require("../guardrails");
const { formatSafeCodeFence } = require("../redact");
const {
  connectTabs,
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
    this.studioLaunchUrl = "";
    this.studioDisplayUrl = "";
    this.studioError = "";
  }

  getViewType() {
    return VIEW_TYPE_EXPLORER;
  }

  getDisplayText() {
    return "CertAPI Explorer";
  }

  getIcon() {
    return "shield-check";
  }

  async onOpen() {
    this.render();
  }

  render(focusTab = false) {
    const container = this.containerEl.children[1];
    if (!container) return;
    container.empty();
    container.addClass("certapi-explorer");

    const head = container.createDiv({ cls: "certapi-explorer-head" });
    head.createEl("strong", { text: "CertAPI Explorer" });

    const tabs = container.createDiv({ cls: "certapi-tabs", attr: { role: "tablist" } });
    connectTabs(tabs, "Explorer");
    const tabDefs = [
      { id: "certs", label: "Certs" },
      { id: "workspace", label: "Workspace" },
      { id: "history", label: `History (${this.plugin.history.length})` },
      { id: "studio", label: "Studio" },
    ];
    let panelLabel = "Explorer";
    let activeButton;
    for (const def of tabDefs) {
      const active = this.activeTab === def.id;
      if (active) panelLabel = def.label;
      const btn = tabs.createEl("button", {
        cls: `certapi-tab${active ? " is-active" : ""}`,
        text: def.label,
        attr: { type: "button", role: "tab", "aria-selected": active ? "true" : "false" },
      });
      btn.tabIndex = active ? 0 : -1;
      btn.addEventListener("click", () => {
        this.activeTab = def.id;
        this.render(true);
      });
      if (active) activeButton = btn;
    }
    // Focus only after all four buttons exist. A partial grid can make
    // WebKit choose a different row layout during keyboard navigation.
    if (focusTab) activeButton?.focus({ preventScroll: true });

    const body = container.createDiv({
      cls: "certapi-explorer-body",
      attr: { role: "tabpanel", tabindex: "0", "aria-label": panelLabel },
    });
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

    const listEl = body.createDiv({ cls: "certapi-list-stack" });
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
    let resolved = null;
    let resolveErr = "";
    try {
      resolved = relWs ? resolveInsideVault(this.plugin.app, relWs) : base ? { fullPath: base, vaultPath: "." } : null;
    } catch (err) {
      resolveErr = err.message;
    }

    if (resolveErr) {
      createBanner(body, "is-fail", `[x] ${resolveErr}`);
      return;
    }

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
      const confirmed = await ConfirmMutationModal.ask(
        this.plugin.app,
        "Export collections to certapi-collections/",
        "Exporting saved collections writes and overwrites generated notes inside 'certapi-collections/' in this vault. Continue?",
        "Export"
      );
      if (!confirmed) return;
      // Validate certapi-collections inside the vault root (blocks junction/symlink redirects outside vault)
      try {
        const exportTarget = resolveInsideVault(this.plugin.app, "certapi-collections");
        if (!exportTarget) throw new Error("Unable to resolve certapi-collections inside vault.");
      } catch (err) {
        new Notice(`[x] ${err.message}`);
        return;
      }
      const args = ["export", "markdown", "-o", base, "--into", "certapi-collections", "--index"];
      if (resolved && fs.existsSync(resolved.fullPath)) {
        const st = fs.statSync(resolved.fullPath);
        const isJsonWs = st.isFile() && resolved.fullPath.toLowerCase().endsWith(".json");
        const isFolderWs = st.isDirectory() && fs.existsSync(path.join(resolved.fullPath, "certapi-workspace.json"));
        if (isJsonWs || isFolderWs) {
          args.push("--workspace", resolved.fullPath);
        }
      }
      const res = await this.plugin.runner.exec(args);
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
          this.plugin.insertMarkdownIntoActiveEditor(`${formatSafeCodeFence("certapi", text)}\n`);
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
      const badgeLabel =
        entry.kind === "graphql"
          ? `GQL ${entry.ok ? "OK" : "ERR"}`
          : `${entry.method} ${entry.status ?? "ERR"}`;
      createToken(row, entry.ok ? "[ok]" : "[x]", badgeLabel, entry.ok ? "is-ok" : "is-fail");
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
          this.plugin.insertMarkdownIntoActiveEditor(`${formatSafeCodeFence("certapi", entry.sourceBlock)}\n`);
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
            // `certapi ui --workspace` expects a JSON state file, not a folder workspace directory or .http/.md file
            if (resolved && fs.existsSync(resolved.fullPath)) {
              const st = fs.statSync(resolved.fullPath);
              if (st.isFile() && resolved.fullPath.toLowerCase().endsWith(".json")) {
                args.push("--workspace", resolved.fullPath);
              }
            }
          } catch {
            // ignore invalid workspace setting
          }
        }
        this.studioLaunchUrl = "";
        this.studioDisplayUrl = "";
        this.studioError = "";
        this.plugin.runner.spawnManaged("studio", args, {
          onStdoutLine: (line) => {
            // Line 2 carries the authenticated Launch URL with #token=...; never stop on Line 1's bare BaseUrl
            const launchMatch = line.match(/Launch URL:\s*(http:\/\/127\.0\.0\.1:\d+\/#token=[^\s]+)/i);
            if (launchMatch) {
              this.studioLaunchUrl = launchMatch[1];
              this.studioDisplayUrl = launchMatch[1].replace(/#token=.+$/, "");
              this.render();
              return;
            }
            const baseMatch = line.match(/(http:\/\/127\.0\.0\.1:\d+)(?:\/|\s|$)/i);
            if (baseMatch && !this.studioDisplayUrl) {
              this.studioDisplayUrl = baseMatch[1];
            }
          },
          onError: (msg) => {
            this.studioError = msg;
            this.studioLaunchUrl = "";
            this.studioDisplayUrl = "";
            new Notice(`[x] ${msg}`);
            this.render();
          },
          onExit: () => {
            this.studioLaunchUrl = "";
            this.studioDisplayUrl = "";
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
        this.studioLaunchUrl = "";
        this.studioDisplayUrl = "";
        new Notice("[ok] Stopped Certapi Studio");
        this.render();
      });
    }

    if (this.studioError) {
      createBanner(body, "is-fail", `[x] ${this.studioError}`);
    } else if (this.studioLaunchUrl) {
      createBanner(body, "is-ok", `[ok] Studio listening at ${this.studioDisplayUrl} (authenticated launch link ready)`);
      const openBtn = body.createEl("button", {
        cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
        text: "Open Studio in Browser",
        attr: { type: "button" },
      });
      openBtn.addEventListener("click", () => {
        window.open(this.studioLaunchUrl, "_blank", "noopener");
      });
    } else if (running) {
      createBanner(body, "", "[i] Waiting for Certapi Studio authenticated launch URL...");
    } else {
      createBanner(
        body,
        "",
        "[i] Launch the full 10-panel Cyclorama Dawn Certapi Studio locally. Stops automatically when Obsidian closes."
      );
    }
  }
}

module.exports = {
  VIEW_TYPE_EXPLORER,
  CertapiExplorerView,
};
