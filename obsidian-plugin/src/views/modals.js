"use strict";

const { Modal, Notice } = require("obsidian");
const { redactUrl, redactText, sanitizeCalloutInline } = require("../redact");
const { buildDoctorSealSvg } = require("../seal-svg");
const { MCP_HOSTS } = require("../mcp-controller");
const {
  isLightTheme,
  createToken,
  createCodeCard,
  createBanner,
  resolveInsideVault,
} = require("../ui-helpers");

/**
 * Branded Cancel-focused confirmation modal for mutating or destructive actions.
 * Strictly replaces window.confirm() per RFS brand rules.
 */
class ConfirmMutationModal extends Modal {
  constructor(app, title, message, confirmLabel, onResolve) {
    super(app);
    this.titleText = title;
    this.messageText = message;
    this.confirmLabel = confirmLabel || "Confirm";
    this.onResolve = onResolve;
    this.resolved = false;
  }

  static ask(app, title, message, confirmLabel) {
    return new Promise((resolve) => {
      new ConfirmMutationModal(app, title, message, confirmLabel, resolve).open();
    });
  }

  finish(val) {
    if (this.resolved) return;
    this.resolved = true;
    this.close();
    this.onResolve(val);
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass("certapi-modal");

    const head = contentEl.createDiv({ cls: "certapi-actions" });
    createToken(head, "[!]", "confirm action", "is-warn");
    contentEl.createEl("h3", { text: this.titleText });
    contentEl.createEl("p", { cls: "certapi-muted", text: this.messageText });

    const footer = contentEl.createDiv({ cls: "certapi-modal-footer" });
    const cancelBtn = footer.createEl("button", {
      cls: "certapi-btn",
      text: "Cancel",
      attr: { type: "button" },
    });
    const confirmBtn = footer.createEl("button", {
      cls: "certapi-btn certapi-btn-fault",
      text: this.confirmLabel,
      attr: { type: "button" },
    });

    cancelBtn.addEventListener("click", () => this.finish(false));
    confirmBtn.addEventListener("click", () => this.finish(true));

    // Focus Cancel by default so Enter never triggers a destructive action accidentally
    setTimeout(() => cancelBtn.focus(), 0);
  }

  onClose() {
    if (!this.resolved) {
      this.resolved = true;
      this.onResolve(false);
    }
    this.contentEl.empty();
  }
}

/**
 * Live Windows Certificate Store picker modal (zero admin rights for CurrentUser).
 */
class CertPickerModal extends Modal {
  constructor(app, plugin, onSelect) {
    super(app);
    this.plugin = plugin;
    this.onSelect = onSelect;
  }

  async onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass("certapi-modal");
    contentEl.createEl("h3", { text: "Select Client Certificate" });

    const controls = contentEl.createDiv({ cls: "certapi-actions" });
    const filterInput = controls.createEl("input", {
      cls: "certapi-input",
      attr: { type: "text", placeholder: "Filter by subject, issuer, or thumbprint..." },
    });

    const listEl = contentEl.createDiv({ cls: "certapi-panel certapi-list-stack" });
    createBanner(listEl, "", "[i] Loading certificates from local store...");

    const res = await this.plugin.runner.listCerts(this.plugin.settings.defaultStore);
    const certs = Array.isArray(res.json) ? res.json : [];

    const renderList = (query) => {
      listEl.empty();
      if (!res.ok) {
        createBanner(listEl, "is-fail", `[x] ${res.errorMessage || res.stderr || "Failed to list certificates"}`);
        return;
      }
      const q = String(query || "").trim().toLowerCase();
      const filtered = certs.filter((c) => {
        if (!q) return true;
        return (
          String(c.subject || "").toLowerCase().includes(q) ||
          String(c.issuer || "").toLowerCase().includes(q) ||
          String(c.thumbprint || "").toLowerCase().includes(q)
        );
      });
      if (filtered.length === 0) {
        createBanner(listEl, "", "[i] No matching client certificates found.");
        return;
      }
      for (const c of filtered) {
        const card = listEl.createDiv({ cls: "certapi-item-card" });
        card.createDiv({ cls: "certapi-item-title", text: c.subject || "(unnamed)" });
        card.createDiv({
          cls: "certapi-item-sub",
          text: `${c.thumbprint || ""} · expires ${c.notAfter || "n/a"}`,
        });
        const row = card.createDiv({ cls: "certapi-actions" });
        createToken(row, c.expired ? "[x]" : "[ok]", c.expired ? "expired" : "valid", c.expired ? "is-fail" : "is-ok");
        if (c.clientAuthEku) createToken(row, "[eku]", "ClientAuth");

        const pickBtn = row.createEl("button", {
          cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
          text: "Use Certificate",
          attr: { type: "button" },
        });
        pickBtn.addEventListener("click", () => {
          this.close();
          if (this.onSelect) this.onSelect(c);
        });
      }
    };

    filterInput.addEventListener("input", () => renderList(filterInput.value));
    renderList("");
  }

  onClose() {
    this.contentEl.empty();
  }
}

/**
 * 100% offline JWT / SAML 2.0 / X.509 / SPNEGO / NTLM / OIDC Inspector Modal.
 */
class OfflineInspectorModal extends Modal {
  constructor(app, plugin, initialPayload, onInsert) {
    super(app);
    this.plugin = plugin;
    this.initialPayload = initialPayload || "";
    this.onInsert = onInsert || null;
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass("certapi-modal");
    contentEl.createEl("h3", { text: "Offline Auth & PKI Inspector" });
    contentEl.createEl("p", {
      cls: "certapi-muted",
      text: "Decodes JWT, SAML 2.0, X.509 PEM, CRL/OCSP/ASN.1, SPNEGO/NTLM, or OIDC JSON locally via stdin (0 network calls).",
    });

    const ta = contentEl.createEl("textarea", {
      cls: "certapi-textarea",
      attr: { placeholder: "Paste JWT, SAML XML/Base64, PEM cert, or SPNEGO token..." },
    });
    ta.value = this.initialPayload;

    const actions = contentEl.createDiv({ cls: "certapi-actions" });
    const decodeBtn = actions.createEl("button", {
      cls: "certapi-btn certapi-btn-primary",
      text: "Decode Offline",
      attr: { type: "button" },
    });
    const outEl = contentEl.createDiv();

    const runDecode = async () => {
      const payload = ta.value.trim();
      if (!payload) {
        outEl.empty();
        createBanner(outEl, "is-warn", "[!] Paste a token or certificate first.");
        return;
      }
      decodeBtn.disabled = true;
      outEl.empty();
      const res = await this.plugin.runner.runInspect(payload, "auto");
      decodeBtn.disabled = false;
      if (!res.json) {
        createBanner(outEl, "is-fail", `[x] ${res.errorMessage || res.stderr || "Could not decode input"}`);
        return;
      }

      const data = res.json;
      const bar = outEl.createDiv({ cls: "certapi-meta-strip" });
      createToken(bar, "[ok]", data.kind || "decoded", "is-ok");
      if (data.summary) bar.createEl("span", { text: data.summary });

      if (this.onInsert) {
        const insertBtn = bar.createEl("button", {
          cls: "certapi-btn certapi-btn-sm",
          text: "Insert Redacted Breakdown",
          attr: { type: "button" },
        });
        insertBtn.addEventListener("click", () => {
          const fields = Array.isArray(data.fields) ? data.fields : [];
          const md = [
            `> [!info] Offline Inspection — ${sanitizeCalloutInline(data.kind || "artifact")}`,
            ...(data.summary ? [`> ${sanitizeCalloutInline(data.summary)}`] : []),
            ...fields.map((f) => `> - **${sanitizeCalloutInline(f.name)}**: \`${sanitizeCalloutInline(f.value)}\``),
          ].join("\n");
          this.onInsert(redactText(md, { redactPii: this.plugin.settings.redactPii === true }));
          this.close();
        });
      }

      for (const w of data.warnings || []) {
        createBanner(outEl, "is-warn", `[!] ${w}`);
      }

      if (Array.isArray(data.fields) && data.fields.length > 0) {
        const tbl = outEl.createDiv({ cls: "certapi-table-wrap" }).createEl("table", { cls: "certapi-table" });
        const hr = tbl.createEl("tr");
        hr.createEl("th", { text: "Field" });
        hr.createEl("th", { text: "Value" });
        for (const f of data.fields) {
          const tr = tbl.createEl("tr");
          tr.createEl("td", { text: f.name || "" });
          tr.createEl("td", { text: f.value || "" });
        }
      }
      if (data.rawJson) createCodeCard(outEl, "json", data.rawJson);
    };

    decodeBtn.addEventListener("click", runDecode);
    if (this.initialPayload.trim()) runDecode();
  }

  onClose() {
    this.contentEl.empty();
  }
}

/**
 * Quick Doctor Modal with live interactive Concentric Seal SVG.
 */
class QuickDoctorModal extends Modal {
  constructor(app, plugin, initialUrl, autoRun) {
    super(app);
    this.plugin = plugin;
    this.initialUrl = initialUrl || "";
    this.autoRun = Boolean(autoRun);
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass("certapi-modal");
    contentEl.createEl("h3", { text: "Certapi Doctor — Quick Probe" });

    const row = contentEl.createDiv({ cls: "certapi-actions" });
    const urlInput = row.createEl("input", {
      cls: "certapi-input",
      attr: { type: "url", placeholder: "https://api.internal.corp/health" },
    });
    urlInput.value = this.initialUrl;

    const runBtn = row.createEl("button", {
      cls: "certapi-btn certapi-btn-primary",
      text: "Probe",
      attr: { type: "button" },
    });

    const outEl = contentEl.createDiv();
    let probeGen = 0;

    const execute = async () => {
      const targetUrl = urlInput.value.trim();
      if (!targetUrl) return;
      const gen = ++probeGen;
      runBtn.disabled = true;
      outEl.empty();
      createBanner(outEl, "", `[i] Probing ${redactUrl(targetUrl)}...`);

      const res = await this.plugin.runner.runDoctor({ url: targetUrl });
      if (gen !== probeGen) return;
      runBtn.disabled = false;
      outEl.empty();

      if (!res.json) {
        createBanner(outEl, "is-fail", `[x] ${res.errorMessage || res.stderr || "Probe failed"}`);
        return;
      }

      const report = res.json;
      const stages = Array.isArray(report.stages) ? report.stages : [];
      const grid = outEl.createDiv({ cls: "certapi-doctor-grid" });
      const sealWrap = grid.createDiv({ cls: "certapi-seal-wrap" });
      const list = grid.createDiv({ cls: "certapi-stage-list" });

      sealWrap.appendChild(
        buildDoctorSealSvg(sealWrap.ownerDocument || document, report, {
          size: 210,
          lightTheme: isLightTheme(contentEl),
        })
      );

      const triageBtn = sealWrap.createEl("button", {
        cls: "certapi-btn certapi-btn-sm",
        text: "Open Live Triage",
        attr: { type: "button" },
      });
      triageBtn.addEventListener("click", () => {
        this.close();
        this.plugin.openTriageView(targetUrl, "", report);
      });

      for (const s of stages) {
        const card = list.createDiv({ cls: "certapi-stage-row" });
        const h = card.createDiv({ cls: "certapi-stage-row-head" });
        createToken(h, s.ok ? "[ok]" : "[x]", s.name, s.ok ? "is-ok" : "is-fail");
        h.createEl("span", { cls: "certapi-muted", text: `${s.elapsedMs ?? 0} ms` });
        card.createDiv({ cls: "certapi-item-sub", text: s.summary || "" });
      }
    };

    runBtn.addEventListener("click", execute);
    urlInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        execute();
      }
    });
    if (this.autoRun && this.initialUrl) execute();
  }

  onClose() {
    this.contentEl.empty();
  }
}

/**
 * Typed mTLS SDK snippet generator (`certapi export sdk csharp|typescript|python`).
 */
class SdkExportModal extends Modal {
  constructor(app, plugin, vaultSourcePath) {
    super(app);
    this.plugin = plugin;
    this.vaultSourcePath = vaultSourcePath || "";
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass("certapi-modal");
    contentEl.createEl("h3", { text: "Generate Typed mTLS SDK" });

    const sourceInput = contentEl.createEl("input", {
      cls: "certapi-input",
      attr: { type: "text", placeholder: "Vault path to .certsnap, OpenAPI .json, .proto, or .har" },
    });
    sourceInput.value = this.vaultSourcePath;

    const langRow = contentEl.createDiv({ cls: "certapi-actions" });
    const outEl = contentEl.createDiv();

    const runGen = async (lang) => {
      const rawPath = sourceInput.value.trim();
      if (!rawPath) {
        outEl.empty();
        createBanner(outEl, "is-warn", "[!] Enter a vault path to a .certsnap, OpenAPI JSON, .proto, or .har file.");
        return;
      }
      let resolved;
      try {
        resolved = resolveInsideVault(this.plugin.app, rawPath);
        if (!resolved) throw new Error("Unable to resolve vault path.");
      } catch (err) {
        outEl.empty();
        createBanner(outEl, "is-fail", `[x] ${err.message}`);
        return;
      }

      const lower = resolved.fullPath.toLowerCase();
      const flag = lower.endsWith(".certsnap")
        ? "--from-cassette"
        : lower.endsWith(".proto")
        ? "--from-proto"
        : lower.endsWith(".har")
        ? "--from-har"
        : "--from-openapi";

      outEl.empty();
      createBanner(outEl, "", `[i] Generating ${lang} mTLS SDK from ${resolved.vaultPath}...`);
      const res = await this.plugin.runner.runExportSdk(lang, flag, resolved.fullPath);
      outEl.empty();

      if (!res.ok) {
        createBanner(outEl, "is-fail", `[x] ${res.errorMessage || res.stderr || "SDK generation failed"}`);
        return;
      }
      createCodeCard(outEl, lang, res.stdout);
    };

    for (const lang of ["csharp", "typescript", "python"]) {
      const btn = langRow.createEl("button", {
        cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
        text: `Generate ${lang}`,
        attr: { type: "button" },
      });
      btn.addEventListener("click", () => runGen(lang));
    }
  }

  onClose() {
    this.contentEl.empty();
  }
}

/**
 * Offline Handbook Quick-Lookup Modal powered by `certapi wiki search` / `read`.
 */
class HandbookSearchModal extends Modal {
  constructor(app, plugin) {
    super(app);
    this.plugin = plugin;
  }

  async onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass("certapi-modal");
    contentEl.createEl("h3", { text: "Search Offline Certapi Handbook" });

    const row = contentEl.createDiv({ cls: "certapi-actions" });
    const queryInput = row.createEl("input", {
      cls: "certapi-input",
      attr: { type: "text", placeholder: "Search flags, mTLS errors, MCP, cassettes, GraphQL..." },
    });
    const searchBtn = row.createEl("button", {
      cls: "certapi-btn certapi-btn-primary",
      text: "Search",
      attr: { type: "button" },
    });

    const outEl = contentEl.createDiv({ cls: "certapi-panel certapi-list-stack" });

    const renderChapterPreview = async (slug) => {
      outEl.empty();
      createBanner(outEl, "", `[i] Loading chapter ${slug}...`);
      const res = await this.plugin.runner.runWikiRead(slug);
      outEl.empty();
      if (!res.ok || !res.json) {
        createBanner(outEl, "is-fail", `[x] ${res.errorMessage || "Unable to read chapter"}`);
        return;
      }
      createCodeCard(outEl, "markdown", res.json.markdown || "");
    };

    const runSearch = async () => {
      const q = queryInput.value.trim();
      outEl.empty();
      if (!q) {
        const res = await this.plugin.runner.runWikiList();
        const chapters = (res.json && res.json.chapters) || [];
        for (const ch of chapters.slice(0, 20)) {
          const card = outEl.createDiv({ cls: "certapi-item-card" });
          card.createDiv({ cls: "certapi-item-title", text: `${ch.slug} — ${ch.title}` });
          if (ch.summary) card.createDiv({ cls: "certapi-item-sub", text: ch.summary });
          const btn = card.createEl("button", {
            cls: "certapi-btn certapi-btn-sm",
            text: "Read Chapter",
            attr: { type: "button" },
          });
          btn.addEventListener("click", () => renderChapterPreview(ch.slug));
        }
        return;
      }

      const res = await this.plugin.runner.runWikiSearch(q, 10);
      const hits = (res.json && res.json.hits) || [];
      if (hits.length === 0) {
        createBanner(outEl, "", `[i] No handbook matches for '${q}'.`);
        return;
      }
      for (const hit of hits) {
        const card = outEl.createDiv({ cls: "certapi-item-card" });
        card.createDiv({ cls: "certapi-item-title", text: `${hit.slug} — ${hit.title} (${hit.section})` });
        card.createDiv({ cls: "certapi-item-sub", text: hit.snippet || "" });
        const btn = card.createEl("button", {
          cls: "certapi-btn certapi-btn-sm",
          text: "Read Chapter",
          attr: { type: "button" },
        });
        btn.addEventListener("click", () => renderChapterPreview(hit.slug));
      }
    };

    searchBtn.addEventListener("click", runSearch);
    queryInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") runSearch();
    });
    runSearch();
  }

  onClose() {
    this.contentEl.empty();
  }
}

/**
 * Vault-Scoped Loopback MCP Control Center Modal.
 */
class McpControlModal extends Modal {
  constructor(app, plugin) {
    super(app);
    this.plugin = plugin;
    this.allowAnyChecked = false;
    this.configTransport = "http";
  }

  onOpen() {
    this.render();
  }

  render() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass("certapi-modal");
    contentEl.createEl("h3", { text: "Certapi MCP Control Center" });

    const mcp = this.plugin.mcpController;
    const status = mcp.getStatus();

    const bar = contentEl.createDiv({ cls: "certapi-meta-strip" });
    createToken(bar, status.running ? "[ok]" : "[i]", status.running ? "MCP RUNNING" : "MCP STOPPED", status.running ? "is-ok" : "");
    createToken(bar, "[preset]", this.plugin.settings.mcpDefaultPreset || "safe");
    if (status.running) createToken(bar, "[url]", status.url);

    if (status.lastError) {
      createBanner(contentEl, "is-fail", `[x] ${status.lastError}`);
    }

    // Inline allowlist input + explicit opt-in for --allow-any
    const hostInput = contentEl.createEl("input", {
      cls: "certapi-input",
      attr: { type: "text", placeholder: "Pinned allowed hosts (comma-separated, e.g. api.internal.corp)" },
    });
    hostInput.value = this.plugin.settings.mcpAllowedHosts || "";
    hostInput.addEventListener("change", async () => {
      this.plugin.settings.mcpAllowedHosts = hostInput.value.trim();
      await this.plugin.saveSettings();
    });

    const allowAnyWrap = contentEl.createDiv({ cls: "certapi-actions" });
    const allowAnyLabel = allowAnyWrap.createEl("label", { cls: "certapi-muted" });
    const allowAnyBox = allowAnyLabel.createEl("input", { attr: { type: "checkbox" } });
    allowAnyBox.checked = this.allowAnyChecked;
    allowAnyBox.addEventListener("change", () => {
      this.allowAnyChecked = allowAnyBox.checked;
    });
    allowAnyLabel.appendText(" Allow any upstream host (--allow-any; only when allowlist is empty)");

    const currentOpts = () => ({
      allowedHosts: hostInput.value.trim(),
      allowAny: this.allowAnyChecked,
    });

    const actions = contentEl.createDiv({ cls: "certapi-actions" });
    const toggleBtn = actions.createEl("button", {
      cls: status.running ? "certapi-btn certapi-btn-fault" : "certapi-btn certapi-btn-primary",
      text: status.running ? "Stop MCP Server" : "Start Safe Loopback MCP",
      attr: { type: "button" },
    });
    let outEl = null;

    toggleBtn.addEventListener("click", () => {
      if (mcp.isRunning()) {
        mcp.stop();
        new Notice("[ok] Stopped certapi MCP server");
        this.render();
      } else {
        try {
          mcp.start(currentOpts());
          new Notice(`[ok] Started safe loopback MCP on ${mcp.url}`);
          this.render();
        } catch (err) {
          outEl.empty();
          createBanner(outEl, "is-warn", `[!] ${err.message}`);
        }
      }
    });

    if (status.running && status.hasToken) {
      const copyTokBtn = actions.createEl("button", {
        cls: "certapi-btn",
        text: "Copy Ephemeral Token",
        attr: { type: "button" },
      });
      copyTokBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(mcp.token);
          new Notice("[ok] Copied ephemeral CERTAPI_MCP_TOKEN (never written to vault)");
        } catch {
          new Notice("[!] Clipboard unavailable");
        }
      });
    }

    const selfCheckBtn = actions.createEl("button", {
      cls: "certapi-btn",
      text: "Run --self-check",
      attr: { type: "button" },
    });
    selfCheckBtn.addEventListener("click", async () => {
      outEl.empty();
      const res = await mcp.runSelfCheck(currentOpts());
      createBanner(outEl, res.ok ? "is-ok" : "is-fail", res.ok ? "[ok] MCP self-check passed" : "[x] MCP self-check failed");
      createCodeCard(outEl, "text", (res.stdout || res.stderr || res.errorMessage || "").trim());
    });

    const verifyAuditBtn = actions.createEl("button", {
      cls: "certapi-btn",
      text: "Verify Audit Chain",
      attr: { type: "button" },
    });
    verifyAuditBtn.addEventListener("click", async () => {
      outEl.empty();
      const res = await mcp.verifyAuditLog();
      createBanner(
        outEl,
        res.ok ? "is-ok" : "is-fail",
        res.ok ? "[ok] Audit JSONL SHA-256 hash chain intact" : `[x] ${res.stderr || res.errorMessage || "Audit check failed"}`
      );
      if (res.stdout) createCodeCard(outEl, "text", res.stdout.trim());
    });

    const cfgHead = contentEl.createDiv({ cls: "certapi-actions" });
    cfgHead.createEl("h4", { text: "Copy Secret-Safe Host Config (--print-config)" });
    for (const mode of ["http", "stdio"]) {
      const mBtn = cfgHead.createEl("button", {
        cls: `certapi-btn certapi-btn-sm${this.configTransport === mode ? " certapi-btn-primary" : ""}`,
        text: mode === "http" ? "Loopback HTTP" : "Stdio",
        attr: { type: "button" },
      });
      mBtn.addEventListener("click", () => {
        this.configTransport = mode;
        this.render();
      });
    }

    const hostRow = contentEl.createDiv({ cls: "certapi-actions" });
    for (const host of MCP_HOSTS) {
      const btn = hostRow.createEl("button", {
        cls: "certapi-btn certapi-btn-sm",
        text: host.label,
        attr: { type: "button" },
      });
      btn.addEventListener("click", async () => {
        outEl.empty();
        const res = await mcp.printHostConfig(
          host.id,
          Object.assign({}, currentOpts(), { transport: this.configTransport })
        );
        if (!res.ok) {
          createBanner(outEl, "is-fail", `[x] ${res.errorMessage || res.stderr}`);
          return;
        }
        createCodeCard(outEl, host.id === "codex" ? "toml" : "json", res.stdout);
      });
    }

    outEl = contentEl.createDiv({ cls: "certapi-panel certapi-list-stack" });
    if (status.recentLogs.length > 0) {
      createCodeCard(outEl, "log", status.recentLogs.join("\n"));
    }
  }

  onClose() {
    this.contentEl.empty();
  }
}

/**
 * Structured Windows Store Certificate Details Modal (`certapi certs --inspect <thumb> --json`).
 * Matches ApiTester.Core.CertificateDetails exact PascalCase schema.
 */
class CertDetailsModal extends Modal {
  constructor(app, details) {
    super(app);
    this.details = details || {};
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass("certapi-modal");
    contentEl.createEl("h3", { text: "Certificate Details" });

    const d = this.details;
    const keyBits = d.KeySizeBits ?? d.keySizeBits;
    const daysLeft = d.DaysRemaining ?? d.daysRemaining;
    const rows = [
      ["Subject", d.Subject || d.subject || ""],
      ["Issuer", d.Issuer || d.issuer || ""],
      ["SHA-1 Thumbprint", d.ThumbprintSha1 || d.thumbprintSha1 || ""],
      ["SHA-256 Thumbprint", d.ThumbprintSha256 || d.thumbprintSha256 || ""],
      ["Serial Number", d.SerialNumber || d.serialNumber || ""],
      ["Not Before (UTC)", d.NotBeforeUtc || d.notBeforeUtc || ""],
      ["Not After (UTC)", d.NotAfterUtc || d.notAfterUtc || ""],
      ["Days Remaining", daysLeft !== undefined ? `${daysLeft} d` : ""],
      ["Key Algorithm", d.KeyAlgorithm || d.keyAlgorithm || ""],
      ["Key Size", keyBits !== undefined ? `${keyBits} bits` : ""],
      ["Key Provider", d.KeyProvider || d.keyProvider || ""],
      ["Hardware Backed", d.IsHardwareBacked !== undefined ? String(d.IsHardwareBacked) : ""],
      ["Has Private Key", d.HasPrivateKey !== undefined ? String(d.HasPrivateKey) : ""],
      ["Chain Valid", d.ChainValid !== undefined ? String(d.ChainValid) : ""],
    ];

    const tbl = contentEl.createDiv({ cls: "certapi-table-wrap" }).createEl("table", { cls: "certapi-table" });
    for (const [k, v] of rows) {
      if (v === "" || v === undefined || v === null) continue;
      const tr = tbl.createEl("tr");
      tr.createEl("th", { text: k });
      tr.createEl("td", { text: String(v) });
    }

    const sans = d.SubjectAlternativeNames || d.subjectAlternativeNames || [];
    if (Array.isArray(sans) && sans.length > 0) {
      contentEl.createEl("h4", { text: "Subject Alternative Names" });
      createCodeCard(contentEl, "text", sans.join("\n"));
    }

    const ekus = d.EnhancedKeyUsages || d.enhancedKeyUsages || [];
    if (Array.isArray(ekus) && ekus.length > 0) {
      contentEl.createEl("h4", { text: "Enhanced Key Usages" });
      createCodeCard(contentEl, "text", ekus.join("\n"));
    }

    const chain = d.ChainStatus || d.chainStatus || [];
    if (Array.isArray(chain) && chain.length > 0) {
      contentEl.createEl("h4", { text: "Chain Status" });
      createCodeCard(contentEl, "text", chain.join("\n"));
    }

    createCodeCard(contentEl, "json", JSON.stringify(d, null, 2));
  }

  onClose() {
    this.contentEl.empty();
  }
}

module.exports = {
  ConfirmMutationModal,
  CertPickerModal,
  CertDetailsModal,
  OfflineInspectorModal,
  QuickDoctorModal,
  SdkExportModal,
  HandbookSearchModal,
  McpControlModal,
};
