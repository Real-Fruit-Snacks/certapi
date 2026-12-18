"use strict";

const { parseKeyValueBlock } = require("../parser");
const { redactUrl, sanitizeCalloutInline } = require("../redact");
const {
  createToken,
  createBanner,
  getFrontmatterForContext,
  loadWorkspaceEnvVars,
  allocateVaultReportPath,
  insertTextAfterBlock,
} = require("../ui-helpers");

/**
 * ```certapi-audit``` live TLS / mTLS / CORS / Security Headers / PQ security audit block.
 */
function renderAuditBlock(plugin, source, el, ctx) {
  const root = el.createDiv({ cls: "certapi-root" });
  const frontmatter = getFrontmatterForContext(plugin.app, ctx && ctx.sourcePath);
  const envVars = loadWorkspaceEnvVars(plugin, frontmatter);
  const parsed = parseKeyValueBlock(source, { frontmatter, envVars });
  const cfg = parsed.values;
  const fmSafeMode = parsed.frontmatter && parsed.frontmatter.safeMode === true;

  const head = root.createDiv({ cls: "certapi-card-header" });
  const titleRow = head.createDiv({ cls: "certapi-card-title-row" });
  createToken(titleRow, "[audit]", "posture scan", "is-orange");
  titleRow.createEl("span", {
    cls: "certapi-card-url",
    text: redactUrl(cfg.url || "") || "(missing url)",
  });

  const actions = head.createDiv({ cls: "certapi-actions" });
  const runBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
    text: "Run Audit",
    attr: { type: "button" },
  });
  const sarifBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-sm",
    text: "Save SARIF",
    attr: { type: "button" },
  });
  const htmlBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-sm",
    text: "Save HTML",
    attr: { type: "button" },
  });

  const progress = root.createEl("progress", { cls: "certapi-progress" });
  progress.hidden = true;
  const slot = root.createDiv();

  async function execute(exportMode) {
    if (!cfg.url) {
      slot.empty();
      createBanner(slot, "is-fail", "[x] Missing 'url' in certapi-audit block.");
      return;
    }

    let exportTarget = null;
    if (exportMode === "sarif" || exportMode === "html") {
      try {
        const host = new URL(cfg.url).hostname;
        exportTarget = allocateVaultReportPath(plugin, "audit", host, exportMode);
      } catch (err) {
        slot.empty();
        createBanner(slot, "is-fail", `[x] ${err.message}`);
        return;
      }
    }

    runBtn.disabled = true;
    sarifBtn.disabled = true;
    htmlBtn.disabled = true;
    progress.hidden = false;
    slot.empty();
    createBanner(slot, "", `[i] Auditing security posture for ${redactUrl(cfg.url)}...`);

    const res = await plugin.runner.runAudit({
      url: cfg.url,
      cert: cfg.cert,
      store: cfg.store,
      origin: cfg.origin,
      safeMode: fmSafeMode || plugin.settings.safeMode !== false,
      sarif: exportMode === "sarif" && exportTarget ? exportTarget.fullPath : undefined,
      htmlReport: exportMode === "html" && exportTarget ? exportTarget.fullPath : undefined,
    });

    runBtn.disabled = false;
    sarifBtn.disabled = false;
    htmlBtn.disabled = false;
    progress.hidden = true;
    slot.empty();

    if (!res.json) {
      createBanner(slot, "is-fail", `[x] ${res.errorMessage || res.stderr || "Security audit failed"}`);
      return;
    }

    const report = res.json;
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
    for (const f of findings) {
      const sev = String(f.severity || "Info");
      if (Object.prototype.hasOwnProperty.call(counts, sev)) counts[sev]++;
      else counts.Info++;
    }
    const severe = counts.Critical + counts.High;

    const bar = slot.createDiv({ cls: "certapi-meta-strip" });
    if (report.tlsProtocol) createToken(bar, "[tls]", report.tlsProtocol);
    if (report.baselineStatus) createToken(bar, "[http]", String(report.baselineStatus));
    createToken(bar, severe > 0 ? "[x]" : "[ok]", `${severe} high/crit`, severe > 0 ? "is-fail" : "is-ok");
    createToken(bar, counts.Medium > 0 ? "[!]" : "[i]", `${counts.Medium} med`, counts.Medium > 0 ? "is-warn" : "");
    createToken(bar, "[i]", `${counts.Low + counts.Info} low/info`);

    const stampBtn = bar.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Insert Findings",
      attr: { type: "button" },
    });
    stampBtn.addEventListener("click", async () => {
      const lines = [
        `> [!${severe > 0 ? "failure" : counts.Medium > 0 ? "warning" : "success"}] Certapi Security Audit — ${sanitizeCalloutInline(redactUrl(report.targetUrl || cfg.url))}`,
        `> Baseline: \`${sanitizeCalloutInline(report.baselineStatus ?? "n/a")}\` · TLS: \`${sanitizeCalloutInline(report.tlsProtocol || "n/a")}\` · Findings: \`${findings.length}\``,
        ...findings.map(
          (f) =>
            `> - **${sanitizeCalloutInline(f.severity)}** \`${sanitizeCalloutInline(f.ruleId)}\` — ${sanitizeCalloutInline(f.title)}: ${sanitizeCalloutInline(f.detail)} (Fix: ${sanitizeCalloutInline(f.recommendation)})`
        ),
      ];
      await insertTextAfterBlock(plugin, ctx, el, lines.join("\n"));
    });

    if (exportTarget) {
      createBanner(slot, "is-ok", `[ok] Saved ${exportMode.toUpperCase()} report to [[${exportTarget.vaultPath}]]`);
    }

    if (findings.length === 0) {
      createBanner(slot, "is-ok", "[ok] Zero security findings reported.");
      return;
    }

    const panel = slot.createDiv({ cls: "certapi-panel" });
    const wrap = panel.createDiv({ cls: "certapi-table-wrap" });
    const tbl = wrap.createEl("table", { cls: "certapi-table" });
    const hr = tbl.createEl("tr");
    ["Severity", "Rule", "Finding", "Recommendation"].forEach((h) => hr.createEl("th", { text: h }));

    for (const f of findings) {
      const tr = tbl.createEl("tr");
      const sev = String(f.severity || "Info");
      const tdS = tr.createEl("td");
      const tone = sev === "Critical" || sev === "High" ? "is-fail" : sev === "Medium" ? "is-warn" : "";
      const prefix = sev === "Critical" || sev === "High" ? "[x]" : sev === "Medium" ? "[!]" : "[i]";
      createToken(tdS, prefix, sev, tone);
      tr.createEl("td", { cls: "certapi-cell-nowrap", text: f.ruleId || "" });
      const tdF = tr.createEl("td", { cls: "certapi-cell-wide" });
      tdF.createEl("strong", { text: f.title || "" });
      if (f.detail) tdF.createDiv({ cls: "certapi-muted", text: f.detail });
      tr.createEl("td", { cls: "certapi-cell-wide", text: f.recommendation || "" });
    }
  }

  runBtn.addEventListener("click", () => execute(""));
  sarifBtn.addEventListener("click", () => execute("sarif"));
  htmlBtn.addEventListener("click", () => execute("html"));
}

module.exports = { renderAuditBlock };
