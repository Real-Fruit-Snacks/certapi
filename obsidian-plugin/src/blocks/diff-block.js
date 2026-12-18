"use strict";

const { parseKeyValueBlock } = require("../parser");
const { redactUrl, sanitizeCalloutInline } = require("../redact");
const {
  createToken,
  createBanner,
  getFrontmatterForContext,
  loadWorkspaceEnvVars,
  resolveInsideVault,
  allocateVaultReportPath,
  insertTextAfterBlock,
} = require("../ui-helpers");

/**
 * ```certapi-diff``` live Staging vs Production contract drift & latency radar block.
 */
function renderDiffBlock(plugin, source, el, ctx) {
  const root = el.createDiv({ cls: "certapi-root" });
  const frontmatter = getFrontmatterForContext(plugin.app, ctx && ctx.sourcePath);
  const envVars = loadWorkspaceEnvVars(plugin, frontmatter);
  const parsed = parseKeyValueBlock(source, { frontmatter, envVars });
  const cfg = parsed.values;

  const leftUrl = cfg.left_url || (cfg.left && /^https?:\/\//i.test(cfg.left) ? cfg.left : "");
  const rightUrl = cfg.right_url || (cfg.right && /^https?:\/\//i.test(cfg.right) ? cfg.right : "");
  const leftEnv = cfg.left && !/^https?:\/\//i.test(cfg.left) ? cfg.left : "";
  const rightEnv = cfg.right && !/^https?:\/\//i.test(cfg.right) ? cfg.right : "";
  const workspaceRel =
    cfg.workspace ||
    (parsed.frontmatter && parsed.frontmatter.workspace) ||
    plugin.settings.workspaceFolder ||
    "";
  const pathsList =
    parsed.lists.paths ||
    parsed.lists.path ||
    (cfg.paths ? cfg.paths.split(",").map((s) => s.trim()).filter(Boolean) : []);

  const head = root.createDiv({ cls: "certapi-card-header" });
  const titleRow = head.createDiv({ cls: "certapi-card-title-row" });
  createToken(titleRow, "[diff-env]", "contract drift");
  titleRow.createEl("span", {
    cls: "certapi-card-url",
    text: `${redactUrl(leftUrl || leftEnv || "?")} vs ${redactUrl(rightUrl || rightEnv || "?")}`,
  });

  const actions = head.createDiv({ cls: "certapi-actions" });
  const runBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
    text: "Compare",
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

  async function execute(saveHtml) {
    if ((!leftUrl && !leftEnv) || (!rightUrl && !rightEnv)) {
      slot.empty();
      createBanner(
        slot,
        "is-fail",
        "[x] Specify both left_url:/right_url: (or both left:/right: workspace environments) in certapi-diff."
      );
      return;
    }

    let htmlTarget = null;
    if (saveHtml) {
      try {
        htmlTarget = allocateVaultReportPath(plugin, "diff-env", leftEnv || "compare", "html");
      } catch (err) {
        slot.empty();
        createBanner(slot, "is-fail", `[x] ${err.message}`);
        return;
      }
    }

    let openapiFull;
    if (cfg.openapi) {
      try {
        const r = resolveInsideVault(plugin.app, cfg.openapi);
        if (!r) throw new Error("Unable to resolve OpenAPI path inside vault.");
        openapiFull = r.fullPath;
      } catch (err) {
        slot.empty();
        createBanner(slot, "is-fail", `[x] ${err.message}`);
        return;
      }
    }

    let workspaceFull;
    if (workspaceRel && (leftEnv || rightEnv || cfg.workspace)) {
      try {
        const wr = resolveInsideVault(plugin.app, workspaceRel);
        if (!wr) throw new Error("Unable to resolve workspace path inside vault.");
        workspaceFull = wr.fullPath;
      } catch (err) {
        slot.empty();
        createBanner(slot, "is-fail", `[x] ${err.message}`);
        return;
      }
    }

    runBtn.disabled = true;
    htmlBtn.disabled = true;
    progress.hidden = false;
    slot.empty();
    createBanner(slot, "", "[i] Comparing environments for schema, header, TLS, and latency drift...");

    const res = await plugin.runner.runDiffEnv({
      workspace: workspaceFull,
      leftUrl,
      rightUrl,
      left: leftEnv,
      right: rightEnv,
      openapi: openapiFull,
      paths: openapiFull || (leftEnv && rightEnv && workspaceFull && pathsList.length === 0)
        ? []
        : pathsList.length > 0
        ? pathsList
        : ["/"],
      cert: cfg.cert,
      leftCert: cfg.left_cert,
      rightCert: cfg.right_cert,
      origin: cfg.origin,
      samples: cfg.samples,
      failOn: cfg.fail_on,
      htmlReport: htmlTarget ? htmlTarget.fullPath : undefined,
    });

    runBtn.disabled = false;
    htmlBtn.disabled = false;
    progress.hidden = true;
    slot.empty();

    if (!res.json) {
      createBanner(slot, "is-fail", `[x] ${res.errorMessage || res.stderr || "diff-env failed"}`);
      return;
    }

    const report = res.json;
    const ops = Array.isArray(report.operations) ? report.operations : [];
    const breaking = Number(report.breakingCount || 0);
    const warnings = Number(report.warningCount || 0);
    const skippedCount = Number(report.skippedCount || 0);
    const comparedCount = Number.isFinite(Number(report.comparedCount))
      ? Number(report.comparedCount)
      : ops.filter((o) => !o.skipped).length;
    const failed = !res.ok || breaking > 0 || comparedCount === 0;
    const statusPrefix = failed ? "[x]" : warnings > 0 ? "[!]" : "[ok]";
    const statusLabel =
      breaking > 0
        ? `${breaking} breaking`
        : comparedCount === 0
        ? `0 compared${skippedCount > 0 ? ` (${skippedCount} skipped)` : ""}`
        : !res.ok
        ? `${warnings > 0 ? `${warnings} warning` : "drift threshold failed"} (exit ${res.exitCode})`
        : warnings > 0
        ? `${warnings} warning`
        : "zero drift";
    const statusTone = failed ? "is-fail" : warnings > 0 ? "is-warn" : "is-ok";
    const calloutKind = failed ? "failure" : warnings > 0 ? "warning" : "success";

    const bar = slot.createDiv({ cls: "certapi-meta-strip" });
    createToken(bar, statusPrefix, statusLabel, statusTone);
    createToken(bar, "[ops]", `${comparedCount} compared${skippedCount > 0 ? ` · ${skippedCount} skipped` : ""}`);

    const formatOpLabel = (op) => {
      const m = String(op.method || "GET").trim().toUpperCase();
      const n = String(op.name || "").trim();
      if (!n) return m;
      return n.toUpperCase().startsWith(`${m} `) ? n : `${m} ${n}`;
    };

    const stampBtn = bar.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Stamp Drift Summary",
      attr: { type: "button" },
    });
    stampBtn.addEventListener("click", async () => {
      const lines = [
        `> [!${calloutKind}] Environment Drift — ${sanitizeCalloutInline(report.leftName || "left")} vs ${sanitizeCalloutInline(report.rightName || "right")}`,
        `> Breaking: \`${breaking}\` · Warning: \`${warnings}\` · Compared: \`${comparedCount}\`${skippedCount > 0 ? ` · Skipped: \`${skippedCount}\`` : ""}`,
        ...ops.map(
          (o) =>
            `> - \`${sanitizeCalloutInline(o.highestSeverity || "none")}\` **${sanitizeCalloutInline(formatOpLabel(o))}**: ${sanitizeCalloutInline(o.leftStatus ?? "-")} -> ${sanitizeCalloutInline(o.rightStatus ?? "-")} (p50 ${Math.round(o.leftP50Ms || 0)} ms -> ${Math.round(o.rightP50Ms || 0)} ms)`
        ),
      ];
      await insertTextAfterBlock(plugin, ctx, el, lines.join("\n"));
    });

    if (htmlTarget) {
      createBanner(slot, "is-ok", `[ok] Saved offline drift report to [[${htmlTarget.vaultPath}]]`);
    }

    const panel = slot.createDiv({ cls: "certapi-panel" });
    const wrap = panel.createDiv({ cls: "certapi-table-wrap" });
    const tbl = wrap.createEl("table", { cls: "certapi-table" });
    const hr = tbl.createEl("tr");
    ["Severity", "Operation", "Status", "Latency (p50)", "Findings"].forEach((h) =>
      hr.createEl("th", { text: h })
    );

    for (const op of ops) {
      const tr = tbl.createEl("tr");
      const sev = String(op.highestSeverity || "none").toLowerCase();
      const tdS = tr.createEl("td");
      const tone = sev === "breaking" ? "is-fail" : sev === "warning" ? "is-warn" : "is-ok";
      const prefix = sev === "breaking" ? "[x]" : sev === "warning" ? "[!]" : "[ok]";
      createToken(tdS, prefix, sev, tone);
      tr.createEl("td", { cls: "certapi-cell-nowrap", text: formatOpLabel(op) });
      tr.createEl("td", { cls: "certapi-cell-nowrap", text: `${op.leftStatus ?? "-"} -> ${op.rightStatus ?? "-"}` });
      tr.createEl("td", { cls: "certapi-cell-nowrap", text: `${Math.round(op.leftP50Ms || 0)} ms -> ${Math.round(op.rightP50Ms || 0)} ms` });
      const findings = Array.isArray(op.findings) ? op.findings : [];
      tr.createEl("td", {
        cls: "certapi-cell-wide",
        text: findings.length > 0 ? findings.map((f) => `${f.category}: ${f.message}`).join(" | ") : "none",
      });
    }
  }

  runBtn.addEventListener("click", () => execute(false));
  htmlBtn.addEventListener("click", () => execute(true));
}

module.exports = { renderDiffBlock };
