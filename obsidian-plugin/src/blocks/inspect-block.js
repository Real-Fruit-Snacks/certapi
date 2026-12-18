"use strict";

const { parseBool } = require("../parser");
const { sanitizeCalloutInline } = require("../redact");
const {
  createToken,
  createCodeCard,
  createBanner,
  insertTextAfterBlock,
} = require("../ui-helpers");

/**
 * ```certapi-inspect``` 100% offline JWT / SAML 2.0 / X.509 / CRL / OCSP / ASN.1 / SPNEGO / NTLM / OIDC decoder.
 * Pipes payload strictly over stdin to `certapi inspect - --json` (zero network traffic, zero argv leakage).
 * Manual Run by default; opt-in `auto_run: true` allowed only when Settings.autoRunInspect === true.
 */
function parseInspectSource(source) {
  const lines = String(source || "").replace(/\r\n/g, "\n").split("\n");
  let type = "auto";
  let autoRun = false;
  let startIdx = 0;

  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t) {
      startIdx = i + 1;
      break;
    }
    const mType = t.match(/^type\s*:\s*([A-Za-z0-9_-]+)$/i);
    if (mType) {
      type = mType[1].toLowerCase();
      startIdx = i + 1;
      continue;
    }
    const mAuto = t.match(/^auto_run\s*:\s*(.+)$/i);
    if (mAuto) {
      autoRun = parseBool(mAuto[1], false);
      startIdx = i + 1;
      continue;
    }
    break;
  }

  const payload = lines.slice(startIdx).join("\n").trim();
  return { type, autoRun, payload };
}

function renderInspectBlock(plugin, source, el, ctx) {
  const root = el.createDiv({ cls: "certapi-root" });
  const parsed = parseInspectSource(source);

  const head = root.createDiv({ cls: "certapi-card-header" });
  const titleRow = head.createDiv({ cls: "certapi-card-title-row" });
  createToken(titleRow, "[inspect]", `offline · ${parsed.type}`);
  titleRow.createEl("span", {
    cls: "certapi-muted",
    text: `${parsed.payload.length} chars · 0 network calls`,
  });

  const actions = head.createDiv({ cls: "certapi-actions" });
  const runBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
    text: "Decode Offline",
    attr: { type: "button" },
  });

  const progress = root.createEl("progress", { cls: "certapi-progress" });
  progress.hidden = true;
  const slot = root.createDiv();

  async function execute() {
    if (!parsed.payload) {
      slot.empty();
      createBanner(slot, "is-fail", "[x] Paste a JWT, SAML assertion, PEM certificate, SPNEGO token, or OIDC JSON inside the block.");
      return;
    }

    runBtn.disabled = true;
    progress.hidden = false;
    slot.empty();

    const res = await plugin.runner.runInspect(parsed.payload, parsed.type);
    runBtn.disabled = false;
    progress.hidden = true;
    slot.empty();

    if (!res.json) {
      createBanner(slot, "is-fail", `[x] ${res.errorMessage || res.stderr || "Offline inspection failed"}`);
      return;
    }

    const data = res.json;
    const bar = slot.createDiv({ cls: "certapi-meta-strip" });
    createToken(bar, "[ok]", data.kind || "decoded", "is-ok");
    if (data.summary) bar.createEl("span", { text: data.summary });

    const stampBtn = bar.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Insert Breakdown",
      attr: { type: "button" },
    });
    stampBtn.addEventListener("click", async () => {
      const fields = Array.isArray(data.fields) ? data.fields : [];
      const warnings = Array.isArray(data.warnings) ? data.warnings : [];
      const lines = [
        `> [!info] Offline Auth / PKI Inspection — ${sanitizeCalloutInline(data.kind || "artifact")}`,
        ...(data.summary ? [`> ${sanitizeCalloutInline(data.summary)}`] : []),
        ...fields.map((f) => `> - **${sanitizeCalloutInline(f.name)}**: \`${sanitizeCalloutInline(f.value)}\``),
        ...warnings.map((w) => `> - \`[!]\` ${sanitizeCalloutInline(w)}`),
      ];
      await insertTextAfterBlock(plugin, ctx, el, lines.join("\n"));
    });

    const warnings = Array.isArray(data.warnings) ? data.warnings : [];
    for (const w of warnings) {
      createBanner(slot, "is-warn", `[!] ${w}`);
    }

    const panel = slot.createDiv({ cls: "certapi-panel" });
    const fields = Array.isArray(data.fields) ? data.fields : [];
    if (fields.length > 0) {
      const wrap = panel.createDiv({ cls: "certapi-table-wrap" });
      const tbl = wrap.createEl("table", { cls: "certapi-table" });
      const hr = tbl.createEl("tr");
      hr.createEl("th", { text: "Field" });
      hr.createEl("th", { text: "Value" });
      for (const f of fields) {
        const tr = tbl.createEl("tr");
        tr.createEl("td", { text: f.name || "" });
        tr.createEl("td", { text: f.value || "" });
      }
    }

    if (Array.isArray(data.asn1Tree) && data.asn1Tree.length > 0) {
      const treeText = data.asn1Tree
        .map((n) => `${"  ".repeat(n.depth || 0)}${n.tag} (${n.length} B)${n.value ? ": " + n.value : ""}`)
        .join("\n");
      createCodeCard(panel, "asn1", treeText);
    }

    if (data.rawJson) {
      createCodeCard(panel, "json", data.rawJson);
    }
  }

  runBtn.addEventListener("click", execute);

  // Opt-in auto-run allowed ONLY for 100% offline inspect when explicitly opted into in settings + block
  if (plugin.settings.autoRunInspect === true && parsed.autoRun) {
    execute();
  }
}

module.exports = { parseInspectSource, renderInspectBlock };
