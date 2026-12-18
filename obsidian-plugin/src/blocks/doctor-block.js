"use strict";

const { Notice } = require("obsidian");
const { parseKeyValueBlock } = require("../parser");
const { redactUrl, sanitizeCalloutInline } = require("../redact");
const { buildDoctorSealSvg } = require("../seal-svg");
const {
  isLightTheme,
  createToken,
  createBanner,
  getFrontmatterForContext,
  loadWorkspaceEnvVars,
  allocateVaultReportPath,
  insertTextAfterBlock,
} = require("../ui-helpers");

/**
 * ```certapi-doctor``` live 6-stage connection & mTLS diagnostic block with an
 * interactive native-SVG Cyclorama Dawn concentric seal.
 */
function renderDoctorBlock(plugin, source, el, ctx) {
  const root = el.createDiv({ cls: "certapi-root" });
  const frontmatter = getFrontmatterForContext(plugin.app, ctx && ctx.sourcePath);
  const envVars = loadWorkspaceEnvVars(plugin, frontmatter);
  const noteCaps =
    typeof plugin.getNoteCaptures === "function"
      ? plugin.getNoteCaptures(ctx && ctx.sourcePath)
      : plugin.sessionCaptures;
  const parsed = parseKeyValueBlock(source, {
    frontmatter,
    envVars,
    sessionCaptures: noteCaps,
  });
  const cfg = parsed.values;

  const head = root.createDiv({ cls: "certapi-card-header" });
  const titleRow = head.createDiv({ cls: "certapi-card-title-row" });
  createToken(titleRow, "[doctor]", "stage probe", "is-orange");
  titleRow.createEl("span", {
    cls: "certapi-card-url",
    text: redactUrl(cfg.url || "") || "(missing url)",
  });

  const actions = head.createDiv({ cls: "certapi-actions" });
  const runBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
    text: "Run Doctor",
    attr: { type: "button" },
  });
  const htmlBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-sm",
    text: "Save HTML Report",
    attr: { type: "button" },
  });
  const triageBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-sm",
    text: "Open Triage",
    attr: { type: "button" },
  });

  if (cfg.proxy || cfg.sni || cfg.http === "2") {
    const meta = root.createDiv({ cls: "certapi-meta-strip" });
    if (cfg.proxy) createToken(meta, "[!]", `proxy: ${redactUrl(cfg.proxy)}`, "is-warn");
    if (cfg.sni) createToken(meta, "[i]", "sni ignored by doctor CLI");
    if (cfg.http === "2") createToken(meta, "[i]", "http: 2 ignored (doctor accepts http: 3)");
  }

  const progress = root.createEl("progress", { cls: "certapi-progress" });
  progress.hidden = true;

  const bodySlot = root.createDiv();
  let lastReport = null;

  triageBtn.addEventListener("click", () => {
    plugin.openTriageView(cfg.url || "", cfg.cert || "", lastReport);
  });

  async function execute(saveHtml) {
    if (!cfg.url) {
      bodySlot.empty();
      createBanner(bodySlot, "is-fail", "[x] Missing 'url' in certapi-doctor block.");
      return;
    }

    let htmlTarget = null;
    if (saveHtml) {
      try {
        const host = new URL(cfg.url).hostname;
        htmlTarget = allocateVaultReportPath(plugin, "doctor", host, "html");
      } catch (err) {
        bodySlot.empty();
        createBanner(bodySlot, "is-fail", `[x] ${err.message}`);
        return;
      }
    }

    runBtn.disabled = true;
    htmlBtn.disabled = true;
    progress.hidden = false;
    bodySlot.empty();
    createBanner(bodySlot, "", `[i] Probing ${redactUrl(cfg.url)} stage by stage...`);

    const res = await plugin.runner.runDoctor({
      url: cfg.url,
      cert: cfg.cert,
      store: cfg.store,
      proxy: cfg.proxy,
      caFile: cfg.ca_file,
      http: cfg.http,
      htmlReport: htmlTarget ? htmlTarget.fullPath : undefined,
    });

    runBtn.disabled = false;
    htmlBtn.disabled = false;
    progress.hidden = true;
    bodySlot.empty();

    if (!res.json) {
      createBanner(bodySlot, "is-fail", `[x] ${res.errorMessage || res.stderr || "Doctor probe failed"}`);
      return;
    }

    const report = res.json;
    lastReport = report;
    const stages = Array.isArray(report.stages) ? report.stages : [];

    if (htmlTarget) {
      createBanner(bodySlot, "is-ok", `[ok] Saved offline Cyclorama Dawn report to [[${htmlTarget.vaultPath}]]`);
    }

    const grid = bodySlot.createDiv({ cls: "certapi-doctor-grid" });
    const sealWrap = grid.createDiv({ cls: "certapi-seal-wrap" });
    const stageList = grid.createDiv({ cls: "certapi-stage-list" });
    let selectedIdx = Math.max(
      0,
      stages.findIndex((s) => !s.ok)
    );

    const rowEls = [];
    function selectStage(idx) {
      selectedIdx = idx;
      rowEls.forEach((item, i) => {
        const active = i === idx;
        item.row.classList.toggle("is-selected", active);
        item.row.setAttribute("aria-expanded", active ? "true" : "false");
        item.detail.hidden = !active;
      });
    }

    const svg = buildDoctorSealSvg(sealWrap.ownerDocument || document, report, {
      size: 236,
      lightTheme: isLightTheme(root),
      onSelectStage: (_stage, idx) => selectStage(idx),
    });
    sealWrap.appendChild(svg);
    sealWrap.createDiv({
      cls: "certapi-muted certapi-seal-hint",
      text: "Click any concentric ring to inspect stage detail",
    });

    const stampBtn = sealWrap.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Insert Diagnosis Callout",
      attr: { type: "button" },
    });
    stampBtn.addEventListener("click", async () => {
      const lines = [
        `> [!${report.ok ? "success" : "failure"}] Certapi Doctor — ${sanitizeCalloutInline(redactUrl(report.url || cfg.url))} (${new Date().toISOString()})`,
        ...stages.map(
          (s) =>
            `> - \`${s.ok ? "[ok]" : "[x]"}\` **${sanitizeCalloutInline(s.name)}** (${Math.max(0, Math.round(Number(s.elapsedMs) || 0))} ms): ${sanitizeCalloutInline(s.summary || "")}`
        ),
      ];
      if (htmlTarget) lines.push(`> - Offline Report: [[${sanitizeCalloutInline(htmlTarget.vaultPath)}]]`);
      await insertTextAfterBlock(plugin, ctx, el, lines.join("\n"));
    });

    stages.forEach((stage, idx) => {
      const row = stageList.createDiv({
        cls: "certapi-stage-row",
        attr: { role: "button", tabindex: "0", "aria-expanded": "false" },
      });
      const rowHead = row.createDiv({ cls: "certapi-stage-row-head" });
      const left = rowHead.createDiv({ cls: "certapi-actions" });
      createToken(
        left,
        stage.ok ? "[ok]" : "[x]",
        stage.name,
        stage.ok ? "is-ok" : "is-fail"
      );
      left.createEl("span", { text: stage.summary || "" });
      rowHead.createEl("span", { cls: "certapi-muted certapi-stage-ms", text: `${stage.elapsedMs ?? 0} ms` });

      const detailLines = Array.isArray(stage.detail) ? stage.detail : [];
      const detail = row.createDiv({
        cls: "certapi-stage-detail",
        text: detailLines.length > 0 ? detailLines.join("\n") : stage.summary || "(no extra detail)",
      });
      detail.hidden = true;
      row.addEventListener("click", () => selectStage(idx));
      row.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectStage(idx);
        }
      });
      rowEls.push({ row, detail });
    });

    if (rowEls.length > 0) selectStage(selectedIdx);

    if (!report.ok) {
      new Notice(`[!] Doctor detected a fault on ${redactUrl(cfg.url)} — click Open Triage for guided recovery.`);
    }
  }

  runBtn.addEventListener("click", () => execute(false));
  htmlBtn.addEventListener("click", () => execute(true));
}

module.exports = { renderDoctorBlock };
