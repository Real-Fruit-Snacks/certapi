"use strict";

const { parseKeyValueBlock } = require("../parser");
const { redactUrl, sanitizeCalloutInline } = require("../redact");
const {
  createToken,
  createBanner,
  getFrontmatterForContext,
  loadWorkspaceEnvVars,
  resolveInsideVault,
  insertTextAfterBlock,
} = require("../ui-helpers");
const { ConfirmMutationModal } = require("../views/modals");

/**
 * ```certapi-cassette``` time-travel .certsnap inspect, replay, and golden-master diff block.
 * Resolves vault attachment paths (e.g. `file: [[incident.certsnap]]`) strictly inside the vault root.
 */
function renderCassetteBlock(plugin, source, el, ctx) {
  const root = el.createDiv({ cls: "certapi-root" });
  const frontmatter = getFrontmatterForContext(plugin.app, ctx && ctx.sourcePath);
  const envVars = loadWorkspaceEnvVars(plugin, frontmatter);
  const parsed = parseKeyValueBlock(source, { frontmatter, envVars });
  const cfg = parsed.values;
  const fmSafeMode = parsed.frontmatter && parsed.frontmatter.safeMode === true;

  const leftRef = cfg.file || cfg.left || "";
  const rightRef = cfg.compare || cfg.right || "";

  const head = root.createDiv({ cls: "certapi-card-header" });
  const titleRow = head.createDiv({ cls: "certapi-card-title-row" });
  createToken(titleRow, "[cassette]", ".certsnap", "is-orange");
  titleRow.createEl("span", {
    cls: "certapi-card-url",
    text: rightRef ? `${leftRef} vs ${rightRef}` : leftRef || "(missing file:)",
  });

  const actions = head.createDiv({ cls: "certapi-actions" });
  const inspectBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
    text: "Inspect",
    attr: { type: "button" },
  });
  const replayBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-sm",
    text: "Replay & Diff",
    attr: { type: "button" },
  });
  let diffBtn = null;
  if (rightRef) {
    diffBtn = actions.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Diff Cassettes",
      attr: { type: "button" },
    });
  }

  const progress = root.createEl("progress", { cls: "certapi-progress" });
  progress.hidden = true;
  const slot = root.createDiv();

  async function runAction(action) {
    if (!leftRef) {
      slot.empty();
      createBanner(slot, "is-fail", "[x] Missing 'file:' path in certapi-cassette block.");
      return;
    }

    let leftResolved;
    let rightResolved = null;
    try {
      leftResolved = resolveInsideVault(plugin.app, leftRef);
      if (!leftResolved) throw new Error("Could not resolve vault path.");
      if (action === "diff") {
        rightResolved = resolveInsideVault(plugin.app, rightRef);
        if (!rightResolved) throw new Error("Missing 'compare:' cassette path for diff.");
      }
    } catch (err) {
      slot.empty();
      createBanner(slot, "is-fail", `[x] ${err.message}`);
      return;
    }

    const effectiveSafeMode = fmSafeMode || plugin.settings.safeMode !== false;
    if (action === "replay" && !effectiveSafeMode && plugin.settings.confirmMutations !== false) {
      const ok = await ConfirmMutationModal.ask(
        plugin.app,
        `Replay cassette ${leftResolved.vaultPath}`,
        "Global Safe Mode is disabled; replaying this cassette may send mutating HTTP requests to live endpoints. Confirm?"
      );
      if (!ok) return;
    }

    inspectBtn.disabled = true;
    replayBtn.disabled = true;
    if (diffBtn) diffBtn.disabled = true;
    progress.hidden = false;
    slot.empty();
    createBanner(slot, "", `[i] Running certapi cassette ${action} on ${leftResolved.vaultPath}...`);

    const res = await plugin.runner.runCassette(action, leftResolved.fullPath, {
      rightFile: rightResolved ? rightResolved.fullPath : undefined,
      entry: cfg.entry,
      baseUrl: cfg.base_url,
      diff: action === "replay",
      safeMode: effectiveSafeMode,
    });

    inspectBtn.disabled = false;
    replayBtn.disabled = false;
    if (diffBtn) diffBtn.disabled = false;
    progress.hidden = true;
    slot.empty();

    if (!res.json) {
      createBanner(slot, "is-fail", `[x] ${res.errorMessage || res.stderr || "Cassette command failed"}`);
      return;
    }

    const data = res.json;
    if (action === "inspect") {
      const entries = Array.isArray(data.entries) ? data.entries : [];
      const bar = slot.createDiv({ cls: "certapi-meta-strip" });
      createToken(bar, "[ok]", `${entries.length} exchange(s)`, "is-ok");
      if (data.toolVersion) createToken(bar, "[ver]", data.toolVersion);
      createToken(bar, "[sec]", data.secretsIncluded ? "secrets included" : "redacted", data.secretsIncluded ? "is-warn" : "is-ok");

      const panel = slot.createDiv({ cls: "certapi-panel" });
      const wrap = panel.createDiv({ cls: "certapi-table-wrap" });
      const tbl = wrap.createEl("table", { cls: "certapi-table" });
      const hr = tbl.createEl("tr");
      ["#", "Method", "URL", "Status", "Elapsed"].forEach((h) => hr.createEl("th", { text: h }));
      for (const e of entries) {
        const tr = tbl.createEl("tr");
        tr.createEl("td", { cls: "certapi-cell-nowrap", text: String(e.index ?? "") });
        tr.createEl("td", { cls: "certapi-cell-nowrap", text: e.method || "" });
        tr.createEl("td", { cls: "certapi-cell-wide", text: redactUrl(e.url || "") });
        tr.createEl("td", { cls: "certapi-cell-nowrap", text: e.statusCode !== undefined ? String(e.statusCode) : "-" });
        tr.createEl("td", { cls: "certapi-cell-nowrap", text: e.elapsedMs !== undefined ? `${e.elapsedMs} ms` : "-" });
      }
      return;
    }

    // Diff or Replay-with-Diff report
    const entries = Array.isArray(data.entries) ? data.entries : [];
    const identical = Boolean(data.identical);
    const bar = slot.createDiv({ cls: "certapi-meta-strip" });
    createToken(bar, identical ? "[ok]" : "[!]", identical ? "IDENTICAL" : "DRIFT DETECTED", identical ? "is-ok" : "is-fail");
    createToken(bar, "[cmp]", `${data.totalCompared ?? entries.length} compared`);
    createToken(bar, "[diff]", `${data.differentCount ?? 0} changed`, (data.differentCount || 0) > 0 ? "is-fail" : "is-ok");

    const stampBtn = bar.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Insert Diff Summary",
      attr: { type: "button" },
    });
    stampBtn.addEventListener("click", async () => {
      const lines = [
        `> [!${identical ? "success" : "warning"}] Cassette ${sanitizeCalloutInline(action)} — [[${sanitizeCalloutInline(leftResolved.vaultPath)}]]`,
        `> Verdict: \`${identical ? "[ok] IDENTICAL" : "[!] DRIFT DETECTED"}\` (${data.identicalCount ?? 0} identical, ${data.differentCount ?? 0} different)`,
        ...entries.map(
          (e) =>
            `> - \`${e.identical ? "[ok]" : "[x]"}\` #${e.index} ${sanitizeCalloutInline(e.method)} ${sanitizeCalloutInline(redactUrl(e.url || ""))}: ${e.leftStatus ?? "-"} -> ${e.rightStatus ?? "-"}`
        ),
      ];
      await insertTextAfterBlock(plugin, ctx, el, lines.join("\n"));
    });

    const panel = slot.createDiv({ cls: "certapi-panel" });
    const wrap = panel.createDiv({ cls: "certapi-table-wrap" });
    const tbl = wrap.createEl("table", { cls: "certapi-table" });
    const hr = tbl.createEl("tr");
    ["Status", "Exchange", "HTTP", "Differences"].forEach((h) => hr.createEl("th", { text: h }));
    for (const e of entries) {
      const tr = tbl.createEl("tr");
      const tdS = tr.createEl("td");
      createToken(tdS, e.identical ? "[ok]" : "[x]", e.identical ? "match" : "diff", e.identical ? "is-ok" : "is-fail");
      tr.createEl("td", { cls: "certapi-cell-wide", text: `#${e.index} ${e.method} ${redactUrl(e.url || "")}` });
      tr.createEl("td", { cls: "certapi-cell-nowrap", text: `${e.leftStatus ?? "-"} -> ${e.rightStatus ?? "-"}` });
      tr.createEl("td", {
        cls: "certapi-cell-wide",
        text: Array.isArray(e.differences) && e.differences.length > 0 ? e.differences.join("; ") : "none",
      });
    }
  }

  inspectBtn.addEventListener("click", () => runAction("inspect"));
  replayBtn.addEventListener("click", () => runAction("replay"));
  if (diffBtn) diffBtn.addEventListener("click", () => runAction("diff"));
}

module.exports = { renderCassetteBlock };
