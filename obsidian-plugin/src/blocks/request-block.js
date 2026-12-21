"use strict";

const fs = require("fs");
const { Notice } = require("obsidian");
const {
  parseRequestBlock,
  evaluateAssertions,
  extractCaptures,
  inspectGraphQlResponse,
} = require("../parser");
const { evaluateRequestPolicy } = require("../guardrails");
const {
  redactUrl,
  redactHeaders,
  redactText,
  sanitizeCalloutInline,
  formatSafeCalloutCodeFence,
} = require("../redact");
const {
  connectTabs,
  createToken,
  createCodeCard,
  createBanner,
  getFrontmatterForContext,
  loadWorkspaceEnvVars,
  allocateVaultReportPath,
  insertTextAfterBlock,
  formatRedactedCurl,
  formatBytes,
} = require("../ui-helpers");
const { ConfirmMutationModal, SdkExportModal } = require("../views/modals");

/**
 * ```certapi``` live mTLS HTTP/1.1, HTTP/2, HTTP/3, and GraphQL request block processor.
 * Accepts both YAML-style key: value headers + body AND raw `.http` syntax.
 */
function renderRequestBlock(plugin, source, el, ctx) {
  const root = el.createDiv({ cls: "certapi-root" });
  const frontmatter = getFrontmatterForContext(plugin.app, ctx && ctx.sourcePath);
  const envVars = loadWorkspaceEnvVars(plugin, frontmatter);
  const getNoteCaps = () =>
    typeof plugin.getNoteCaptures === "function"
      ? plugin.getNoteCaptures(ctx && ctx.sourcePath)
      : plugin.sessionCaptures || Object.create(null);

  const spec = parseRequestBlock(source, {
    frontmatter,
    envVars,
    sessionCaptures: getNoteCaps(),
  });

  const policy = evaluateRequestPolicy(spec, plugin.settings, spec.frontmatterSafeMode);

  // Header bar
  const head = root.createDiv({ cls: "certapi-card-header" });
  const titleRow = head.createDiv({ cls: "certapi-card-title-row" });
  createToken(
    titleRow,
    spec.graphql ? "[gql]" : `[${spec.method}]`,
    spec.name || (spec.syntax === "http" ? ".http" : "certapi"),
    spec.graphql ? "is-orange" : ""
  );
  const urlSpan = titleRow.createEl("span", {
    cls: "certapi-card-url",
    text: redactUrl(spec.url) || "(missing url)",
  });

  const actions = head.createDiv({ cls: "certapi-actions" });
  const runBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-primary certapi-btn-sm",
    text: "Run",
    attr: { type: "button" },
  });
  const cancelBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-sm",
    text: "Cancel",
    attr: { type: "button" },
  });
  cancelBtn.hidden = true;
  const copyCurlBtn = actions.createEl("button", {
    cls: "certapi-btn certapi-btn-sm",
    text: "Copy cURL",
    attr: { type: "button" },
  });
  let recordBtn = null;
  if (!spec.graphql) {
    recordBtn = actions.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Record .certsnap",
      attr: { type: "button" },
    });
  }

  // Config & safety meta strip (always surfaces hidden proxy / insecure TLS flags and refreshes on run)
  const meta = root.createDiv({ cls: "certapi-meta-strip" });
  function renderConfigMeta(activeSpec, activePolicy) {
    meta.empty();
    urlSpan.setText(redactUrl(activeSpec.url) || "(missing url)");
    if (activeSpec.certFile) {
      createToken(meta, "[cert-file]", activeSpec.certFile);
    } else if (activeSpec.cert || plugin.settings.defaultCert) {
      createToken(meta, "[cert]", activeSpec.cert || plugin.settings.defaultCert);
    }
    if (activeSpec.http) {
      createToken(meta, "[http]", activeSpec.http);
    }
    if (activeSpec.proxy) {
      createToken(meta, "[!]", `proxy: ${redactUrl(activeSpec.proxy)}`, "is-warn");
    }
    if (activeSpec.insecure) {
      createToken(meta, "[!]", "insecure TLS", "is-fail");
    }
    if (activePolicy.isMutating && !activePolicy.allowed) {
      createToken(meta, "[!]", "safe-mode locked", "is-warn");
    } else if (activePolicy.isMutating) {
      createToken(meta, "[!]", "mutating", "is-warn");
    } else {
      createToken(meta, "[ok]", "read-only", "is-ok");
    }
    if (activeSpec.unresolvedVars.length > 0) {
      createToken(meta, "[!]", `unresolved: ${activeSpec.unresolvedVars.join(", ")}`, "is-warn");
    }
  }
  renderConfigMeta(spec, policy);

  const progress = root.createEl("progress", { cls: "certapi-progress" });
  progress.hidden = true;

  const outputSlot = root.createDiv({ cls: "certapi-output-slot" });
  let lastCassettePath = "";
  let activeController = null;
  let hasRenderedResponse = false;

  copyCurlBtn.addEventListener("click", async () => {
    const freshFm = getFrontmatterForContext(plugin.app, ctx && ctx.sourcePath);
    const freshEnv = loadWorkspaceEnvVars(plugin, freshFm);
    const freshSpec = parseRequestBlock(source, {
      frontmatter: freshFm,
      envVars: freshEnv,
      sessionCaptures: getNoteCaps(),
    });
    const freshPolicy = evaluateRequestPolicy(freshSpec, plugin.settings, freshSpec.frontmatterSafeMode);
    // Keep an already-rendered or in-flight request card paired with its URL; only refresh header when idle before first run.
    if (!hasRenderedResponse && !activeController) {
      renderConfigMeta(freshSpec, freshPolicy);
    }
    try {
      await navigator.clipboard.writeText(formatRedactedCurl(freshSpec));
      new Notice("[ok] Copied redacted cURL command");
    } catch {
      new Notice("[!] Clipboard unavailable");
    }
  });

  async function execute(recordCassette) {
    const freshFm = getFrontmatterForContext(plugin.app, ctx && ctx.sourcePath);
    const freshEnv = loadWorkspaceEnvVars(plugin, freshFm);
    const freshSpec = parseRequestBlock(source, {
      frontmatter: freshFm,
      envVars: freshEnv,
      sessionCaptures: getNoteCaps(),
    });
    const freshPolicy = evaluateRequestPolicy(freshSpec, plugin.settings, freshSpec.frontmatterSafeMode);

    if (!freshSpec.url) {
      hasRenderedResponse = false;
      renderConfigMeta(freshSpec, freshPolicy);
      outputSlot.empty();
      createBanner(outputSlot, "is-fail", "[x] Missing 'url' in certapi block.");
      return;
    }

    if (!freshPolicy.allowed) {
      hasRenderedResponse = false;
      renderConfigMeta(freshSpec, freshPolicy);
      outputSlot.empty();
      createBanner(outputSlot, "is-warn", `[!] ${freshPolicy.reason}`);
      return;
    }

    if (freshPolicy.requiresConfirmation || freshSpec.insecure) {
      const details = [];
      if (freshPolicy.isMutating) details.push("This request may modify remote server state.");
      if (freshSpec.insecure) details.push("TLS server certificate verification is DISABLED (insecure: true).");
      if (freshSpec.proxy) details.push(`Traffic will route through proxy: ${redactUrl(freshSpec.proxy)}`);
      const confirmed = await ConfirmMutationModal.ask(
        plugin.app,
        `${freshSpec.graphql ? "GraphQL" : freshSpec.method} ${redactUrl(freshSpec.url)}`,
        details.join(" ") + " Confirm execution?"
      );
      if (!confirmed) return;
    }

    let cassetteTarget = null;
    if (recordCassette && !freshSpec.graphql) {
      try {
        const host = new URL(freshSpec.url).hostname;
        cassetteTarget = allocateVaultReportPath(plugin, "session", host, "certsnap");
      } catch (err) {
        hasRenderedResponse = false;
        renderConfigMeta(freshSpec, freshPolicy);
        outputSlot.empty();
        createBanner(outputSlot, "is-fail", `[x] Could not allocate cassette path: ${err.message}`);
        return;
      }
    }

    renderConfigMeta(freshSpec, freshPolicy);
    activeController = new AbortController();
    runBtn.disabled = true;
    if (recordBtn) recordBtn.disabled = true;
    cancelBtn.hidden = false;
    progress.hidden = false;
    outputSlot.empty();
    createBanner(outputSlot, "", `[i] Running ${freshSpec.method} ${redactUrl(freshSpec.url)}...`);

    const res = await plugin.runner.runRequest(freshSpec, {
      signal: activeController.signal,
      safeMode: freshPolicy.enforceCliSafeMode,
      recordCassette: cassetteTarget ? cassetteTarget.fullPath : undefined,
    });

    activeController = null;
    runBtn.disabled = false;
    if (recordBtn) recordBtn.disabled = false;
    cancelBtn.hidden = true;
    progress.hidden = true;

    const cassetteWritten = Boolean(cassetteTarget && res.ok && fs.existsSync(cassetteTarget.fullPath));
    if (cassetteWritten) {
      lastCassettePath = cassetteTarget.vaultPath;
    }

    const envelope = res.json || {};
    const isGql = Boolean(freshSpec.graphql);
    const gqlCheck = isGql ? inspectGraphQlResponse(res) : null;
    const hasGqlEnvelope = !isGql || gqlCheck.valid;
    const gqlErrors = isGql ? gqlCheck.errors : [];
    const safeElapsedMs =
      !isGql && typeof envelope.elapsedMs === "number" && Number.isFinite(envelope.elapsedMs)
        ? Math.max(0, Math.round(envelope.elapsedMs))
        : Math.max(0, Math.round(Number(res.elapsedMs) || 0));
    const resolvedStatus = isGql
      ? null
      : typeof envelope.status === "number"
      ? envelope.status
      : null;
    const reqOk = isGql
      ? res.ok && hasGqlEnvelope && !envelope.error && gqlErrors.length === 0
      : res.ok && !envelope.error && resolvedStatus !== null && resolvedStatus >= 200 && resolvedStatus < 400;

    plugin.recordHistory({
      kind: isGql ? "graphql" : "request",
      method: freshSpec.method,
      url: redactUrl(freshSpec.url),
      status: resolvedStatus,
      elapsedMs: safeElapsedMs,
      ok: reqOk,
      sourceBlock: source,
      timestamp: new Date().toISOString(),
    });

    const assertions = evaluateAssertions(
      freshSpec,
      isGql ? { status: null, elapsedMs: safeElapsedMs, parsedJson: res.json } : envelope
    );
    const assertionsOk = assertions.every((a) => a.passed);

    // Only store volatile captures inside this note's bucket when request + assertions succeeded
    const captured =
      reqOk && assertionsOk
        ? extractCaptures(freshSpec, isGql ? { parsedJson: envelope } : envelope)
        : {};
    const capturedKeys = Object.keys(captured);
    if (capturedKeys.length > 0) {
      Object.assign(getNoteCaps(), captured);
    }

    renderOutput(freshSpec, res, capturedKeys, cassetteWritten ? cassetteTarget : null);
  }

  function renderOutput(activeSpec, res, capturedKeys, cassetteTarget) {
    hasRenderedResponse = true;
    outputSlot.empty();
    const hasGqlRawStdout = Boolean(activeSpec.graphql && res.stdout && String(res.stdout).trim());
    if (!res.ok && res.json == null && !hasGqlRawStdout) {
      createBanner(outputSlot, "is-fail", `[x] ${redactText(res.errorMessage || res.stderr || "Request failed", { redactPii: false })}`);
      return;
    }

    const env = res.json || {};
    const isGql = activeSpec.graphql;
    const gqlCheck = isGql ? inspectGraphQlResponse(res) : null;
    const hasGqlEnvelope = !isGql || gqlCheck.valid;
    const gqlErrors = isGql ? gqlCheck.errors : [];
    const status = isGql
      ? null
      : typeof env.status === "number"
      ? env.status
      : null;
    const elapsedMs =
      !isGql && typeof env.elapsedMs === "number" && Number.isFinite(env.elapsedMs)
        ? Math.max(0, Math.round(env.elapsedMs))
        : Math.max(0, Math.round(Number(res.elapsedMs) || 0));
    const hasErr = Boolean(env.error) || gqlErrors.length > 0 || !res.ok || !hasGqlEnvelope || (!isGql && status === null);
    const statusOk = isGql ? !hasErr : !hasErr && status >= 200 && status < 400;

    // Telemetry strip
    const bar = outputSlot.createDiv({ cls: "certapi-meta-strip" });
    const statusLabel = isGql && gqlErrors.length > 0
      ? `GraphQL · ${gqlErrors.length} error(s)`
      : isGql && !res.ok
      ? `ERR (exit ${res.exitCode})`
      : isGql && !hasGqlEnvelope
      ? "ERR (non-GraphQL response)"
      : isGql
      ? "GraphQL OK"
      : `${status ?? "ERR"} ${env.reasonPhrase || ""}`.trim();
    createToken(
      bar,
      statusOk ? "[ok]" : "[x]",
      statusLabel,
      statusOk ? "is-ok" : "is-fail"
    );
    createToken(bar, "[time]", `${elapsedMs} ms`);
    if (env.sizeBytes !== undefined) createToken(bar, "[size]", formatBytes(env.sizeBytes));
    if (env.tlsProtocol) createToken(bar, "[tls]", env.tlsProtocol);
    if (env.clientCertPresented) createToken(bar, "[mTLS]", "cert sent", "is-ok");
    if (capturedKeys.length > 0) {
      createToken(bar, "[cap]", capturedKeys.join(", "), "is-orange");
    }

    // Secondary actions after response
    const postActions = bar.createDiv({ cls: "certapi-actions" });
    const snapBtn = postActions.createEl("button", {
      cls: "certapi-btn certapi-btn-sm",
      text: "Insert Snapshot",
      attr: { type: "button" },
    });
    snapBtn.addEventListener("click", async () => {
      const callout = buildSnapshotCallout(activeSpec, res, env, {
        statusLabel,
        elapsedMs,
        lastCassettePath,
        redactPii: plugin.settings.redactPii === true,
      });
      await insertTextAfterBlock(plugin, ctx, el, callout);
    });

    if (lastCassettePath) {
      const sdkBtn = postActions.createEl("button", {
        cls: "certapi-btn certapi-btn-sm",
        text: "Generate SDK",
        attr: { type: "button" },
      });
      sdkBtn.addEventListener("click", () => {
        new SdkExportModal(plugin.app, plugin, lastCassettePath).open();
      });
    }

    if (cassetteTarget) {
      createBanner(outputSlot, "is-ok", `[ok] Recorded redacted cassette to [[${cassetteTarget.vaultPath}]]`);
    }

    if (env.error) {
      const errText =
        typeof env.error === "object"
          ? `${env.error.kind || "Error"}: ${env.error.message || ""}`
          : String(env.error);
      createBanner(outputSlot, "is-fail", `[x] ${redactText(errText, { redactPii: false })}`);
    }
    if (gqlErrors.length > 0) {
      const summary = redactText(gqlCheck.errorSummary, {
        redactPii: false,
      });
      createBanner(outputSlot, "is-fail", `[x] GraphQL error: ${summary}`);
    } else if (isGql && !res.ok && !env.error) {
      createBanner(outputSlot, "is-fail", `[x] ${redactText(res.errorMessage || res.stderr || `exit ${res.exitCode}`, { redactPii: false })}`);
    } else if (isGql && !hasGqlEnvelope && res.ok) {
      createBanner(outputSlot, "is-fail", `[x] ${gqlCheck.invalidReason}`);
    }

    const assertions = evaluateAssertions(
      activeSpec,
      isGql ? { status: null, elapsedMs, parsedJson: res.json } : env
    );

    // Tabbed result viewer with ARIA tablist roles
    const tabsBar = outputSlot.createDiv({ cls: "certapi-tabs", attr: { role: "tablist" } });
    connectTabs(tabsBar, "Response");
    const panel = outputSlot.createDiv({ cls: "certapi-panel", attr: { role: "tabpanel", tabindex: "0" } });
    const tabDefs = [
      { id: "body", label: "Body" },
      { id: "headers", label: `Headers (${Object.keys(env.headers || {}).length})` },
      { id: "tls", label: "TLS & Timing" },
    ];
    if (assertions.length > 0) {
      const passCount = assertions.filter((a) => a.passed).length;
      tabDefs.push({ id: "assert", label: `Assertions (${passCount}/${assertions.length})` });
    }

    const buttons = new Map();
    function selectTab(id) {
      for (const [tid, b] of buttons.entries()) {
        const active = tid === id;
        b.classList.toggle("is-active", active);
        b.tabIndex = active ? 0 : -1;
        if (active) panel.setAttribute("aria-label", b.textContent);
        b.setAttribute("aria-selected", active ? "true" : "false");
      }
      panel.empty();
      panel.scrollTop = 0;

      if (id === "body") {
        const hasGqlJson = isGql && res.json != null;
        const rawBody = hasGqlJson
          ? JSON.stringify(res.json, null, 2)
          : env.body !== undefined
          ? env.body
          : env.bodyBase64
          ? `[binary response: ${formatBytes(env.sizeBytes)}]`
          : res.stdout;
        const lang =
          hasGqlJson ||
          String(env.contentType || "").toLowerCase().includes("json") ||
          String(rawBody || "").trim().startsWith("{") ||
          String(rawBody || "").trim().startsWith("[")
            ? "json"
            : String(env.contentType || "").toLowerCase().includes("xml")
            ? "xml"
            : "text";
        createCodeCard(panel, lang, redactText(rawBody || "(empty body)", { redactPii: false }));
      } else if (id === "headers") {
        const safeHdrs = redactHeaders(env.headers || {});
        const entries = Object.entries(safeHdrs);
        if (entries.length === 0) {
          panel.createDiv({ cls: "certapi-muted", text: "No response headers returned." });
        } else {
          const wrap = panel.createDiv({ cls: "certapi-table-wrap" });
          const tbl = wrap.createEl("table", { cls: "certapi-table" });
          const trH = tbl.createEl("tr");
          trH.createEl("th", { text: "Header" });
          trH.createEl("th", { text: "Value (Redacted)" });
          for (const [k, v] of entries) {
            const tr = tbl.createEl("tr");
            tr.createEl("td", { text: k });
            tr.createEl("td", { text: Array.isArray(v) ? v.join(", ") : String(v) });
          }
        }
      } else if (id === "tls") {
        const t = env.timing;
        const rows = [
          ["TLS Protocol", env.tlsProtocol || "n/a"],
          ["Client Cert Presented", env.clientCertPresented ? "yes" : "no"],
          ["Revocation Mode", env.revocationMode || "n/a"],
          ["Revocation Status", env.revocationStatus || "n/a"],
          ["Elapsed", `${elapsedMs} ms`],
          ["Connection Reused", t && typeof t.reused === "boolean" ? (t.reused ? "yes" : "no") : "n/a"],
        ];
        if (t && typeof t === "object") {
          if (t.dnsMs != null) rows.push(["DNS", `${t.dnsMs} ms`]);
          if (t.connectMs != null) rows.push(["TCP Connect", `${t.connectMs} ms`]);
          if (t.tlsMs != null) rows.push(["TLS Handshake", `${t.tlsMs} ms`]);
          if (t.firstByteMs != null) rows.push(["First Byte", `${t.firstByteMs} ms`]);
          if (t.downloadMs != null) rows.push(["Download", `${t.downloadMs} ms`]);
        }
        const wrap = panel.createDiv({ cls: "certapi-table-wrap" });
        const tbl = wrap.createEl("table", { cls: "certapi-table" });
        for (const [k, v] of rows) {
          const tr = tbl.createEl("tr");
          tr.createEl("th", { text: k });
          tr.createEl("td", { text: v });
        }
      } else if (id === "assert") {
        const wrap = panel.createDiv({ cls: "certapi-table-wrap" });
        const tbl = wrap.createEl("table", { cls: "certapi-table" });
        const trH = tbl.createEl("tr");
        trH.createEl("th", { text: "Status" });
        trH.createEl("th", { text: "Rule" });
        trH.createEl("th", { text: "Detail" });
        for (const a of assertions) {
          const tr = tbl.createEl("tr");
          const tdS = tr.createEl("td");
          createToken(tdS, a.passed ? "[ok]" : "[x]", a.passed ? "pass" : "fail", a.passed ? "is-ok" : "is-fail");
          tr.createEl("td", { text: a.label });
          tr.createEl("td", { text: a.detail });
        }
      }
    }

    tabsBar.setAttribute("data-columns", String(tabDefs.length));
    for (const def of tabDefs) {
      const btn = tabsBar.createEl("button", {
        cls: "certapi-tab",
        text: def.label,
        attr: { type: "button", role: "tab", "aria-selected": "false" },
      });
      btn.addEventListener("click", () => selectTab(def.id));
      buttons.set(def.id, btn);
    }
    selectTab("body");
  }

  runBtn.addEventListener("click", () => execute(false));
  if (recordBtn) recordBtn.addEventListener("click", () => execute(true));
  cancelBtn.addEventListener("click", () => {
    if (activeController) activeController.abort();
  });
}

function buildSnapshotCallout(activeSpec, res, env, opts) {
  const o = opts || {};
  const isGql = Boolean(activeSpec && activeSpec.graphql);
  const hasGqlJson = isGql && Boolean(res && res.json !== null && res.json !== undefined);
  const rawBody = hasGqlJson
    ? JSON.stringify(res.json, null, 2)
    : env && env.body !== undefined
    ? env.body
    : env && env.bodyBase64
    ? `[binary ${formatBytes(env.sizeBytes)}]`
    : (res && res.stdout) || "";
  // Redact BEFORE truncating so split PEM keys or JSON secrets across byte 4000 are never leaked!
  const redactedBody = redactText(String(rawBody || ""), { redactPii: o.redactPii === true });
  const clipped = redactedBody.length > 4000 ? redactedBody.slice(0, 4000) + "\n... [truncated]" : redactedBody;
  const bodyLang =
    hasGqlJson ||
    String((env && env.contentType) || "").toLowerCase().includes("json") ||
    clipped.trim().startsWith("{") ||
    clipped.trim().startsWith("[")
      ? "json"
      : "text";
  const statusLabel = o.statusLabel || "ERR";
  const elapsedMs = Math.max(0, Math.round(Number(o.elapsedMs) || 0));
  return [
    `> [!info] Certapi Snapshot — ${sanitizeCalloutInline(activeSpec.method)} ${sanitizeCalloutInline(redactUrl(activeSpec.url))} (${sanitizeCalloutInline(o.timestamp || new Date().toISOString())})`,
    `> Status: \`${sanitizeCalloutInline(statusLabel)}\` · Elapsed: \`${elapsedMs} ms\` · TLS: \`${sanitizeCalloutInline((env && env.tlsProtocol) || "n/a")}\` · mTLS: \`${env && env.clientCertPresented ? "yes" : "no"}\``,
    ...(o.lastCassettePath ? [`> Cassette: [[${sanitizeCalloutInline(o.lastCassettePath)}]]`] : []),
    formatSafeCalloutCodeFence(bodyLang, clipped),
  ].join("\n");
}

module.exports = { renderRequestBlock, buildSnapshotCallout };
