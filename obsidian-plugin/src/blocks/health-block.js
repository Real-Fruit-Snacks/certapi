"use strict";

const { parseKeyValueBlock, parseBool } = require("../parser");
const {
  createToken,
  createBanner,
  getFrontmatterForContext,
  loadWorkspaceEnvVars,
  allocateVaultReportPath,
  insertTextAfterBlock,
} = require("../ui-helpers");

/**
 * ```certapi-health``` live Fleet & Windows Store Certificate Expiry Radar block.
 * Manual Run by default; supports opt-in `auto_refresh: true` when enabled in Settings.
 */
function renderHealthBlock(plugin, source, el, ctx) {
  const root = el.createDiv({ cls: "certapi-root" });
  const frontmatter = getFrontmatterForContext(plugin.app, ctx && ctx.sourcePath);
  const envVars = loadWorkspaceEnvVars(plugin, frontmatter);
  const parsed = parseKeyValueBlock(source, { frontmatter, envVars });
  const cfg = parsed.values;
  const targets = parsed.lists.targets || parsed.lists.target || (cfg.target ? [cfg.target] : []);
  const warnDays = cfg.warn_days || plugin.settings.certWarnDays || 30;
  const failDays = cfg.fail_days || plugin.settings.certFailDays || 7;
  const store = cfg.store || plugin.settings.defaultStore || "CurrentUser";

  const head = root.createDiv({ cls: "certapi-card-header" });
  const titleRow = head.createDiv({ cls: "certapi-card-title-row" });
  createToken(titleRow, "[health]", "cert expiry radar");
  titleRow.createEl("span", {
    cls: "certapi-muted",
    text: `store: ${store} · targets: ${targets.length} · warn ${warnDays}d / fail ${failDays}d`,
  });

  const actions = head.createDiv({ cls: "certapi-actions" });
  const runBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
    text: "Scan Certs",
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
    let htmlTarget = null;
    if (saveHtml) {
      try {
        htmlTarget = allocateVaultReportPath(plugin, "cert-health", store, "html");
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
    createBanner(slot, "", "[i] Scanning local certificate store and remote TLS targets...");

    const res = await plugin.runner.runCertHealth({
      store,
      targets,
      warnDays,
      failDays,
      htmlReport: htmlTarget ? htmlTarget.fullPath : undefined,
    });

    runBtn.disabled = false;
    htmlBtn.disabled = false;
    progress.hidden = true;
    slot.empty();

    if (!res.json) {
      createBanner(slot, "is-fail", `[x] ${res.errorMessage || res.stderr || "Cert health scan failed"}`);
      return;
    }

    const report = res.json;
    const items = Array.isArray(report.items) ? report.items.slice() : [];
    items.sort((a, b) => {
      const da = typeof a.daysRemaining === "number" ? a.daysRemaining : 99999;
      const db = typeof b.daysRemaining === "number" ? b.daysRemaining : 99999;
      return da - db;
    });

    const summaryBar = slot.createDiv({ cls: "certapi-meta-strip" });
    createToken(summaryBar, "[ok]", `${report.okCount ?? 0} ok`, "is-ok");
    createToken(summaryBar, "[!]", `${report.warnCount ?? 0} warn`, (report.warnCount || 0) > 0 ? "is-warn" : "");
    createToken(summaryBar, "[x]", `${report.failCount ?? 0} fail`, (report.failCount || 0) > 0 ? "is-fail" : "");

    const stampBtn = summaryBar.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Insert Table",
      attr: { type: "button" },
    });
    stampBtn.addEventListener("click", async () => {
      const lines = [
        `> [!${(report.failCount || 0) > 0 ? "failure" : (report.warnCount || 0) > 0 ? "warning" : "success"}] Certificate Health Radar (${new Date().toISOString()})`,
        `> Summary: \`[ok] ${report.okCount ?? 0}\` · \`[!] ${report.warnCount ?? 0}\` · \`[x] ${report.failCount ?? 0}\``,
        "> | Status | Source | Subject / Target | Days Left |",
        "> | :--- | :--- | :--- | ---: |",
        ...items.slice(0, 30).map((it) => {
          const days = typeof it.daysRemaining === "number" ? `${Math.floor(it.daysRemaining)}d` : "n/a";
          return `> | ${it.status} | ${it.source} | ${it.name || it.subject || ""} | ${days} |`;
        }),
      ];
      await insertTextAfterBlock(plugin, ctx, el, lines.join("\n"));
    });

    if (htmlTarget) {
      createBanner(slot, "is-ok", `[ok] Saved offline health dashboard to [[${htmlTarget.vaultPath}]]`);
    }

    if (items.length === 0) {
      createBanner(slot, "", "[i] No certificates found for the configured store/targets.");
      return;
    }

    const panel = slot.createDiv({ cls: "certapi-panel" });
    const wrap = panel.createDiv({ cls: "certapi-table-wrap" });
    const tbl = wrap.createEl("table", { cls: "certapi-table" });
    const headRow = tbl.createEl("tr");
    ["Status", "Source", "Subject / Target", "Days Left", "Detail"].forEach((h) =>
      headRow.createEl("th", { text: h })
    );

    for (const item of items) {
      const tr = tbl.createEl("tr");
      const st = String(item.status || "").toLowerCase();
      const tdStatus = tr.createEl("td");
      const tone = st === "ok" ? "is-ok" : st === "warn" ? "is-warn" : "is-fail";
      const prefix = st === "ok" ? "[ok]" : st === "warn" ? "[!]" : "[x]";
      createToken(tdStatus, prefix, st || "info", tone);
      tr.createEl("td", { text: item.source || "" });
      tr.createEl("td", { text: item.name || item.subject || "" });
      const daysText =
        typeof item.daysRemaining === "number" ? `${Math.floor(item.daysRemaining)} d` : "n/a";
      tr.createEl("td", { text: daysText });
      tr.createEl("td", { text: item.detail || item.issuer || "" });
    }
  }

  runBtn.addEventListener("click", () => execute(false));
  htmlBtn.addEventListener("click", () => execute(true));

  // Opt-in auto-refresh ONLY when explicitly allowed in BOTH settings and block
  if (plugin.settings.autoRunHealth === true && parseBool(cfg.auto_refresh, false)) {
    execute(false);
  }
}

module.exports = { renderHealthBlock };
