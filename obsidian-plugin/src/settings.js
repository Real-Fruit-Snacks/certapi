"use strict";

const { PluginSettingTab, Setting, Notice } = require("obsidian");

const DEFAULT_SETTINGS = {
  binaryPath: "",
  defaultCert: "",
  defaultStore: "CurrentUser",
  timeoutSeconds: 30,
  safeMode: true,
  confirmMutations: true,
  redactPii: false,
  useWarmDaemon: false,
  autoRunInspect: false,
  autoRunHealth: false,
  blendWithObsidianTheme: false,
  workspaceFolder: "",
  handbookFolder: "certapi-handbook",
  attachmentsFolder: "certapi-reports",
  certWarnDays: 30,
  certFailDays: 7,
  mcpDefaultPreset: "safe",
  mcpAllowedHosts: "",
  mcpAuditLogFile: "certapi-mcp-audit.jsonl",
  mcpPort: 8787,
  enableStatusBarCertCheck: true,
  enableProtocolHandler: true,
};

function mergeSettings(loaded) {
  return Object.assign({}, DEFAULT_SETTINGS, loaded || {});
}

class CertapiSettingTab extends PluginSettingTab {
  constructor(app, plugin) {
    super(app, plugin);
    this.plugin = plugin;
  }

  display() {
    const { containerEl } = this;
    containerEl.empty();
    containerEl.addClass("certapi-settings-root");

    const header = containerEl.createDiv({ cls: "certapi-settings-header" });
    header.createEl("h2", { text: "Certapi — Cyclorama Dawn mTLS Workbench" });
    header.createEl("p", {
      cls: "certapi-muted",
      text: "Local-first Windows Certificate Store mTLS, diagnostics, offline auth decoding, and MCP control powered by your local certapi binary.",
    });

    // Binary & engine
    containerEl.createEl("h3", { text: "Binary & Engine" });

    new Setting(containerEl)
      .setName("certapi binary path")
      .setDesc("Leave blank to auto-detect on PATH, Scoop shims, or LocalAppData.")
      .addText((text) =>
        text
          .setPlaceholder("Auto-detect (certapi.exe / certapi)")
          .setValue(this.plugin.settings.binaryPath)
          .onChange(async (val) => {
            this.plugin.settings.binaryPath = val.trim();
            await this.plugin.saveSettings();
          })
      )
      .addButton((btn) =>
        btn.setButtonText("Test binary").onClick(async () => {
          const probe = await this.plugin.runner.probeVersion(true);
          if (probe.ok) {
            new Notice(`[ok] certapi ${probe.version} (${probe.binary})`);
          } else {
            new Notice(`[x] ${probe.error || "certapi binary not found"}`);
          }
          this.plugin.refreshStatusBar();
        })
      );

    new Setting(containerEl)
      .setName("Default client certificate")
      .setDesc("Thumbprint or subject substring (overridden by note frontmatter or block cert:).")
      .addText((text) =>
        text
          .setPlaceholder("CN=My Client Cert or SHA-1 thumbprint")
          .setValue(this.plugin.settings.defaultCert)
          .onChange(async (val) => {
            this.plugin.settings.defaultCert = val.trim();
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Default Windows certificate store")
      .setDesc("CurrentUser works with zero admin rights; LocalMachine searches both stores.")
      .addDropdown((dd) =>
        dd
          .addOption("CurrentUser", "CurrentUser (zero admin)")
          .addOption("LocalMachine", "LocalMachine (+ CurrentUser)")
          .setValue(this.plugin.settings.defaultStore)
          .onChange(async (val) => {
            this.plugin.settings.defaultStore = val;
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Request timeout (seconds)")
      .setDesc("Maximum execution time per certapi CLI command.")
      .addText((text) =>
        text
          .setValue(String(this.plugin.settings.timeoutSeconds))
          .onChange(async (val) => {
            const parsed = Number.parseInt(val, 10);
            if (Number.isFinite(parsed) && parsed >= 3 && parsed <= 300) {
              this.plugin.settings.timeoutSeconds = parsed;
              await this.plugin.saveSettings();
            }
          })
      );

    new Setting(containerEl)
      .setName("Use warm mTLS daemon (--warm)")
      .setDesc("Reuse pooled TLS connections via `certapi daemon` for faster repeat sends.")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.useWarmDaemon).onChange(async (val) => {
          this.plugin.settings.useWarmDaemon = val;
          await this.plugin.saveSettings();
          this.plugin.refreshStatusBar();
        })
      );

    // Security & vault sync
    containerEl.createEl("h3", { text: "Vault-Sync Security & Execution Policy" });

    new Setting(containerEl)
      .setName("Global --safe-mode default (read-only)")
      .setDesc("Blocks POST/PUT/PATCH/DELETE unless a block explicitly sets allow_mutation: true.")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.safeMode).onChange(async (val) => {
          this.plugin.settings.safeMode = val;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Confirm mutating requests in a modal")
      .setDesc("Opens a Cancel-focused confirmation dialog before running mutating verbs.")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.confirmMutations).onChange(async (val) => {
          this.plugin.settings.confirmMutations = val;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Redact PII in Markdown writebacks")
      .setDesc("Additionally masks email addresses, SSNs, Luhn card numbers, and non-loopback IPv4s before inserting snapshots.")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.redactPii).onChange(async (val) => {
          this.plugin.settings.redactPii = val;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Allow opt-in auto-run on offline inspect blocks")
      .setDesc("When enabled, ```certapi-inspect``` blocks marked auto_run: true decode locally on note open (zero network traffic).")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.autoRunInspect).onChange(async (val) => {
          this.plugin.settings.autoRunInspect = val;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Allow opt-in auto-refresh on read-only health blocks")
      .setDesc("When enabled, ```certapi-health``` blocks marked auto_refresh: true run on note open.")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.autoRunHealth).onChange(async (val) => {
          this.plugin.settings.autoRunHealth = val;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Enable read-only obsidian://certapi URI handler")
      .setDesc("Allows external read-only links (doctor, audit, inspect, triage) with confirmation.")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.enableProtocolHandler).onChange(async (val) => {
          this.plugin.settings.enableProtocolHandler = val;
          await this.plugin.saveSettings();
        })
      );

    // Appearance
    containerEl.createEl("h3", { text: "Appearance" });

    new Setting(containerEl)
      .setName("Blend cards with active Obsidian theme surfaces")
      .setDesc("Off by default (strict Cyclorama Dawn LX 263 / LX 512 cards). Enable to inherit your theme background while keeping Cyclorama Dawn accents and terminal tokens.")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.blendWithObsidianTheme).onChange(async (val) => {
          this.plugin.settings.blendWithObsidianTheme = val;
          await this.plugin.saveSettings();
          this.plugin.applyThemeClass();
        })
      );

    // Vault Folders & Telemetry
    containerEl.createEl("h3", { text: "Vault Folders, Health Radar & MCP" });

    new Setting(containerEl)
      .setName("Bound certapi workspace folder (vault-relative)")
      .setDesc("Folder containing .http collections, .env, and gitignored .env.local.")
      .addText((text) =>
        text
          .setPlaceholder("api")
          .setValue(this.plugin.settings.workspaceFolder)
          .onChange(async (val) => {
            this.plugin.settings.workspaceFolder = val.trim();
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Offline handbook sync folder (vault-relative)")
      .setDesc("Target folder for `Certapi: Sync Offline Handbook into Vault`.")
      .addText((text) =>
        text
          .setPlaceholder("certapi-handbook")
          .setValue(this.plugin.settings.handbookFolder)
          .onChange(async (val) => {
            this.plugin.settings.handbookFolder = val.trim() || "certapi-handbook";
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Saved HTML / SARIF / cassette folder (vault-relative)")
      .setDesc("Where offline diagnostic HTML reports, SARIF files, and recorded .certsnap cassettes are stored.")
      .addText((text) =>
        text
          .setPlaceholder("certapi-reports")
          .setValue(this.plugin.settings.attachmentsFolder)
          .onChange(async (val) => {
            this.plugin.settings.attachmentsFolder = val.trim() || "certapi-reports";
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Certificate expiry thresholds (warn / fail days)")
      .setDesc("Used by default in ```certapi-health``` blocks and status-bar checks.")
      .addText((text) =>
        text
          .setPlaceholder("30")
          .setValue(String(this.plugin.settings.certWarnDays))
          .onChange(async (val) => {
            const n = Number.parseInt(val, 10);
            if (Number.isFinite(n) && n >= 0) {
              this.plugin.settings.certWarnDays = n;
              await this.plugin.saveSettings();
            }
          })
      )
      .addText((text) =>
        text
          .setPlaceholder("7")
          .setValue(String(this.plugin.settings.certFailDays))
          .onChange(async (val) => {
            const n = Number.parseInt(val, 10);
            if (Number.isFinite(n) && n >= 0) {
              this.plugin.settings.certFailDays = n;
              await this.plugin.saveSettings();
            }
          })
      );

    new Setting(containerEl)
      .setName("MCP allowed upstream hosts (comma-separated)")
      .setDesc("Pinned --allow host list for the vault-scoped loopback MCP server.")
      .addText((text) =>
        text
          .setPlaceholder("api.internal.corp, staging.internal.corp")
          .setValue(this.plugin.settings.mcpAllowedHosts)
          .onChange(async (val) => {
            this.plugin.settings.mcpAllowedHosts = val.trim();
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("MCP loopback HTTP port")
      .setDesc("Port bound strictly on 127.0.0.1 when starting MCP Control Center.")
      .addText((text) =>
        text
          .setPlaceholder("8787")
          .setValue(String(this.plugin.settings.mcpPort))
          .onChange(async (val) => {
            const n = Number.parseInt(val, 10);
            if (Number.isFinite(n) && n >= 1024 && n <= 65535) {
              this.plugin.settings.mcpPort = n;
              await this.plugin.saveSettings();
            }
          })
      );
  }
}

module.exports = {
  DEFAULT_SETTINGS,
  mergeSettings,
  CertapiSettingTab,
};
