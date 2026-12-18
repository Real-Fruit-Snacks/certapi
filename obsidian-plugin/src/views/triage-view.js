"use strict";

const { ItemView, Notice } = require("obsidian");
const { redactUrl, redactText, sanitizeCalloutInline } = require("../redact");
const { assertHttpUrl, assertSafeOptionValue } = require("../guardrails");
const { buildDoctorSealSvg } = require("../seal-svg");
const { isLightTheme, createToken, createCodeCard, createBanner } = require("../ui-helpers");

const VIEW_TYPE_TRIAGE = "certapi-triage-view";

const TRIAGE_NODES = {
  start: {
    title: "Live mTLS & Connectivity Triage",
    summary: "Run a live certapi doctor probe against a failing URL to automatically jump to the failing stage, or choose a symptom below.",
    checks: [],
    remediation: "Start with `certapi doctor <url>` to isolate URL, Proxy, DNS, TCP, TLS, Accepted CAs, and HTTP.",
  },
  url: {
    title: "Stage 1 Fault — Malformed URL or Unsupported Scheme",
    summary: "The URL could not be parsed or uses an unsupported scheme.",
    checks: [],
    remediation: "Confirm the URL starts with https:// or http:// and check for unresolved {{variables}} in frontmatter or .env.",
  },
  proxy: {
    title: "Stage 2 Fault — Corporate Proxy / PAC Resolution",
    summary: "WinHTTP / PAC auto-proxy resolution failed or requires proxy credentials / NO_PROXY bypass.",
    checks: [{ label: "Inspect Machine Proxy", cmd: "proxy" }],
    remediation: "Run `certapi proxy <url>` to inspect system proxy & PAC rules, or override with `proxy:` / `--noproxy`.",
  },
  dns: {
    title: "Stage 3 Fault — DNS Resolution Failure",
    summary: "The hostname could not be resolved by the OS resolver (VPN split-DNS, missing internal suffix, or typo).",
    checks: [{ label: "Check Proxy Config", cmd: "proxy" }],
    remediation: "Verify VPN / internal DNS connectivity, or pin a test IP via `--resolve host:443:10.x.x.x`.",
  },
  tcp: {
    title: "Stage 4 Fault — TCP Connect Refused or Timed Out",
    summary: "DNS resolved, but the TCP handshake on the target port failed (firewall, dead service, or proxy required).",
    checks: [{ label: "Inspect Machine Proxy", cmd: "proxy" }],
    remediation: "Check whether the host requires a corporate proxy (`certapi proxy <url>`) or if the service port is listening.",
  },
  tls: {
    title: "Stage 5 Fault — TLS Handshake / Server Trust / Client mTLS Certificate",
    summary: "The server rejected the client certificate, the server chain is untrusted, or protocol/cipher negotiation failed.",
    checks: [
      { label: "Inspect Server TLS & Accepted CAs", cmd: "tls" },
      { label: "List Local Client Certs", cmd: "certs" },
    ],
    remediation: "Inspect the server's accepted client CA list (`certapi tls <host>`) and verify your certificate's EKU, expiry, and issuer (`certapi certs`).",
  },
  http: {
    title: "Stage 6 Fault — HTTP Status / Auth / CORS Rejection",
    summary: "TCP and mTLS succeeded, but the upstream API returned an HTTP 4xx/5xx error.",
    checks: [{ label: "Check Browser CORS Preflight", cmd: "cors" }],
    remediation: "For 401/403 check client cert subject mapping or bearer token (`certapi inspect`); for browser errors check `certapi cors <url>`.",
  },
  healthy: {
    title: "All Diagnostic Stages Healthy",
    summary: "URL, Proxy, DNS, TCP, TLS/mTLS, and HTTP all passed cleanly.",
    checks: [{ label: "Run Security Audit", cmd: "audit" }],
    remediation: "If a browser client still fails while certapi passes, test CORS preflight or inspect captured headers.",
  },
};

function mapDoctorReportToNode(report) {
  if (!report || !Array.isArray(report.stages)) return "start";
  if (report.ok) return "healthy";
  const failed = report.stages.find((s) => !s.ok);
  if (!failed) return "healthy";
  const name = String(failed.name || "").toLowerCase();
  if (name.includes("url")) return "url";
  if (name.includes("proxy")) return "proxy";
  if (name.includes("dns")) return "dns";
  if (name.includes("tcp")) return "tcp";
  if (name.includes("tls") || name.includes("cert") || name.includes("ca")) return "tls";
  if (name.includes("http")) return "http";
  return "tls";
}

class CertapiTriageView extends ItemView {
  constructor(leaf, plugin) {
    super(leaf);
    this.plugin = plugin;
    this.targetUrl = "";
    this.cert = "";
    this.currentNodeId = "start";
    this.lastReport = null;
    this.lastReportUrl = "";
    this.probeOutputs = [];
    this._probeGen = 0;
  }

  getViewType() {
    return VIEW_TYPE_TRIAGE;
  }

  getDisplayText() {
    return "Certapi Triage";
  }

  getIcon() {
    return "stethoscope";
  }

  setContext(url, cert, report) {
    const prevUrl = this.targetUrl;
    const prevCert = this.cert;
    this.targetUrl = url || this.targetUrl;
    this.cert = cert || this.cert;
    if (report || this.targetUrl !== prevUrl || this.cert !== prevCert) {
      this._probeGen = (this._probeGen || 0) + 1;
    }
    if (report) {
      this.lastReport = report;
      this.lastReportUrl = url || (report && report.url) || this.targetUrl;
      this.currentNodeId = mapDoctorReportToNode(report);
    } else if (url && url !== prevUrl) {
      this.lastReport = null;
      this.lastReportUrl = "";
      this.currentNodeId = "start";
      this.probeOutputs = [];
    }
    this.render();
  }

  async onOpen() {
    this.render();
  }

  async runLiveDoctor() {
    const probeUrl = this.targetUrl.trim();
    if (!probeUrl) {
      new Notice("[!] Enter a target URL to probe.");
      return;
    }
    const gen = ++this._probeGen;
    this.probeOutputs = [];
    const res = await this.plugin.runner.runDoctor({
      url: probeUrl,
      cert: this.cert.trim(),
    });
    if (gen !== this._probeGen) return;
    if (res.json) {
      this.lastReport = res.json;
      this.lastReportUrl = probeUrl;
      this.currentNodeId = mapDoctorReportToNode(res.json);
    } else {
      this.probeOutputs.push({ label: "doctor error", text: res.errorMessage || res.stderr });
    }
    this.render();
  }

  async runFollowUpProbe(cmd) {
    const rawUrl = this.targetUrl.trim();
    if (!rawUrl && cmd !== "certs") {
      new Notice("[!] Enter a URL first.");
      return;
    }
    let res;
    try {
      if (cmd === "proxy") {
        res = await this.plugin.runner.exec(["proxy", assertHttpUrl("url", rawUrl)], { safeMode: true });
      } else if (cmd === "tls") {
        const u = new URL(assertHttpUrl("url", rawUrl));
        if (!u.hostname || u.hostname.startsWith("-") || u.hostname.includes("=")) {
          throw new Error(`Invalid TLS host '${u.hostname || rawUrl}'.`);
        }
        const host = assertSafeOptionValue("host", u.port ? `${u.hostname}:${u.port}` : u.hostname);
        res = await this.plugin.runner.exec(["tls", host], { safeMode: true });
      } else if (cmd === "cors") {
        res = await this.plugin.runner.exec(["cors", assertHttpUrl("url", rawUrl), "--origin", "https://localhost"], { safeMode: true });
      } else if (cmd === "certs") {
        res = await this.plugin.runner.exec(["certs"], { safeMode: true });
      } else if (cmd === "audit") {
        res = await this.plugin.runner.exec(["audit", assertHttpUrl("url", rawUrl)], { safeMode: true });
      }
    } catch (err) {
      this.probeOutputs.unshift({ label: `certapi ${cmd}`, text: `[x] ${err.message}` });
      this.render();
      return;
    }
    if (res) {
      this.probeOutputs.unshift({
        label: `certapi ${cmd}`,
        text: (res.stdout || res.stderr || res.errorMessage || "").trim(),
      });
      this.render();
    }
  }

  async insertDiagnosisIntoActiveNote() {
    const file = this.plugin.app.workspace.getActiveFile();
    if (!file) {
      new Notice("[!] Open a note to insert the triage diagnosis.");
      return;
    }
    const node = TRIAGE_NODES[this.currentNodeId] || TRIAGE_NODES.start;
    const stages = (this.lastReport && this.lastReport.stages) || [];
    const diagnosisTarget =
      (this.lastReport && this.lastReport.url) || this.lastReportUrl || this.targetUrl;
    const lines = [
      `> [!${this.currentNodeId === "healthy" ? "success" : "failure"}] Certapi Live Triage — ${sanitizeCalloutInline(node.title)}`,
      `> Target: \`${sanitizeCalloutInline(redactUrl(diagnosisTarget))}\` · Timestamp: \`${new Date().toISOString()}\``,
      `> Diagnosis: ${sanitizeCalloutInline(node.summary)}`,
      `> Next step: ${sanitizeCalloutInline(node.remediation)}`,
      ...stages.map(
        (s) =>
          `> - \`${s.ok ? "[ok]" : "[x]"}\` **${sanitizeCalloutInline(s.name)}** (${s.elapsedMs ?? 0} ms): ${sanitizeCalloutInline(s.summary || "")}`
      ),
    ];
    const redacted = redactText(lines.join("\n"), { redactPii: this.plugin.settings.redactPii === true });
    const existing = await this.plugin.app.vault.read(file);
    await this.plugin.app.vault.modify(file, `${existing.trimEnd()}\n\n${redacted}\n`);
    new Notice(`[ok] Inserted triage diagnosis into ${file.basename}`);
  }

  render() {
    const container = this.containerEl.children[1];
    if (!container) return;
    container.empty();
    container.addClass("certapi-triage");

    const head = container.createDiv({ cls: "certapi-triage-head" });
    head.createEl("strong", { text: "Live mTLS Failure Triage" });

    const body = container.createDiv({ cls: "certapi-triage-body" });

    // Input controls (Enter runs live doctor probe immediately)
    const runOnEnter = (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        this.runLiveDoctor();
      }
    };
    const urlInput = body.createEl("input", {
      cls: "certapi-input",
      attr: { type: "url", placeholder: "https://failing-api.corp.internal/health" },
    });
    urlInput.value = this.targetUrl;
    urlInput.addEventListener("input", () => {
      this.targetUrl = urlInput.value;
    });
    urlInput.addEventListener("keydown", runOnEnter);

    const certInput = body.createEl("input", {
      cls: "certapi-input",
      attr: { type: "text", placeholder: "Optional client cert thumbprint or CN=..." },
    });
    certInput.value = this.cert;
    certInput.addEventListener("input", () => {
      this.cert = certInput.value;
    });
    certInput.addEventListener("keydown", runOnEnter);

    const btnRow = body.createDiv({ cls: "certapi-actions" });
    const probeBtn = btnRow.createEl("button", {
      cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
      text: "Run Live Probe",
      attr: { type: "button" },
    });
    probeBtn.addEventListener("click", () => this.runLiveDoctor());

    const insertBtn = btnRow.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Insert Diagnosis to Note",
      attr: { type: "button" },
    });
    insertBtn.addEventListener("click", () => this.insertDiagnosisIntoActiveNote());

    // Manual stage selector chips
    body.createDiv({ cls: "certapi-section-label", text: "Jump to diagnostic stage" });
    const navRow = body.createDiv({ cls: "certapi-actions" });
    for (const id of ["start", "url", "proxy", "dns", "tcp", "tls", "http", "healthy"]) {
      const btn = navRow.createEl("button", {
        cls: `certapi-btn certapi-btn-sm${this.currentNodeId === id ? " certapi-btn-primary" : ""}`,
        text: id.toUpperCase(),
        attr: { type: "button" },
      });
      btn.addEventListener("click", () => {
        this.currentNodeId = id;
        this.render();
      });
    }

    // Active diagnosis card
    const node = TRIAGE_NODES[this.currentNodeId] || TRIAGE_NODES.start;
    const card = body.createDiv({ cls: "certapi-item-card" });
    createToken(
      card,
      this.currentNodeId === "healthy" ? "[ok]" : this.currentNodeId === "start" ? "[i]" : "[x]",
      this.currentNodeId.toUpperCase(),
      this.currentNodeId === "healthy" ? "is-ok" : this.currentNodeId === "start" ? "" : "is-fail"
    );
    card.createEl("h4", { text: node.title });
    card.createEl("p", { text: node.summary });
    createBanner(card, "is-warn", `[i] Remediation: ${node.remediation}`);

    if (node.checks.length > 0) {
      const checkRow = card.createDiv({ cls: "certapi-actions" });
      for (const chk of node.checks) {
        const b = checkRow.createEl("button", {
          cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
          text: chk.label,
          attr: { type: "button" },
        });
        b.addEventListener("click", () => this.runFollowUpProbe(chk.cmd));
      }
    }

    if (this.lastReport) {
      const sealBox = body.createDiv({ cls: "certapi-seal-wrap" });
      sealBox.appendChild(
        buildDoctorSealSvg(sealBox.ownerDocument || document, this.lastReport, {
          size: 196,
          lightTheme: isLightTheme(container),
        })
      );
    }

    for (const out of this.probeOutputs) {
      createCodeCard(body, out.label, out.text);
    }
  }
}

module.exports = {
  VIEW_TYPE_TRIAGE,
  TRIAGE_NODES,
  mapDoctorReportToNode,
  CertapiTriageView,
};
