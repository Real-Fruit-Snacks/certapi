"use strict";

const { Notice } = require("obsidian");
const {
  extractNoteCertapiBlocks,
  parseRequestBlock,
  parseKeyValueBlock,
  evaluateAssertions,
  extractCaptures,
} = require("./parser");
const { evaluateRequestPolicy } = require("./guardrails");
const { redactUrl, redactText, sanitizeCalloutInline } = require("./redact");
const { getFrontmatterForContext, loadWorkspaceEnvVars, resolveInsideVault } = require("./ui-helpers");
const { ConfirmMutationModal } = require("./views/modals");

/**
 * Whole-Note Runbook Runner:
 * Sequentially executes every certapi / certapi-doctor / certapi-health / certapi-audit / certapi-diff
 * block in the active Markdown note, propagates volatile in-memory captures across blocks,
 * evaluates assertions, and can stamp a redacted verification callout back into the note.
 */

function requestApprovalSignature(spec) {
  return JSON.stringify([
    String(spec.method || ""),
    String(spec.url || ""),
    String(spec.body || ""),
    String(spec.operation || ""),
    String(spec.variables || ""),
    String(spec.cert || ""),
    String(spec.certFile || ""),
    String(spec.store || ""),
    String(spec.caFile || ""),
    String(spec.http || ""),
    spec.timeout ?? "",
    String(spec.proxy || ""),
    String(spec.sni || ""),
    Array.isArray(spec.headers) ? spec.headers.map((h) => [String(h.name || ""), String(h.value || "")]) : [],
    Boolean(spec.graphql),
    Boolean(spec.insecure),
  ]);
}

function isValidGraphQlEnvelope(json) {
  return Boolean(
    json &&
      typeof json === "object" &&
      !Array.isArray(json) &&
      (Object.prototype.hasOwnProperty.call(json, "data") ||
        Object.prototype.hasOwnProperty.call(json, "errors"))
  );
}

function formatErrorObject(err) {
  if (!err) return "";
  if (typeof err === "object") {
    const kind = err.kind || "Error";
    const msg = err.message || "";
    return msg ? `${kind}: ${msg}` : String(kind);
  }
  return String(err);
}

function formatVerificationCallout(noteName, results, version) {
  const passed = results.filter((r) => r.passed).length;
  const total = results.length;
  const allOk = passed === total && total > 0;
  const lines = [
    `> [!${allOk ? "success" : "failure"}] Certapi Runbook Verification — ${allOk ? "[ok]" : "[x]"} ${passed}/${total} passed (${new Date().toISOString()})`,
    `> Note: \`${sanitizeCalloutInline(noteName)}\` · Engine: \`certapi ${sanitizeCalloutInline(version || "local")}\` · Safe Mode respected`,
  ];
  for (let i = 0; i < results.length; i++) {
    const r = results[i];
    const token = r.passed ? "[ok]" : r.skipped ? "[!]" : "[x]";
    const safeMs = Math.max(0, Math.round(Number(r.elapsedMs) || 0));
    lines.push(
      `> - \`${token}\` **#${i + 1} ${sanitizeCalloutInline(r.label)}** (${safeMs} ms) — ${sanitizeCalloutInline(r.summary)}`
    );
  }
  return lines.join("\n");
}

async function runActiveNoteRunbook(plugin, options) {
  const opts = options || {};
  const file = opts.file || (plugin.app.workspace && plugin.app.workspace.getActiveFile());
  if (!file) {
    new Notice("[!] Open a Markdown note containing certapi blocks first.");
    return null;
  }

  const content = await plugin.app.vault.read(file);
  const blocks = extractNoteCertapiBlocks(content).filter((b) =>
    ["certapi", "certapi-doctor", "certapi-health", "certapi-audit", "certapi-diff"].includes(b.lang)
  );
  if (blocks.length === 0) {
    new Notice("[i] No executable certapi blocks found in the active note.");
    return null;
  }

  const frontmatter = getFrontmatterForContext(plugin.app, file.path);
  const envVars = loadWorkspaceEnvVars(plugin, frontmatter);
  const noteCapturesBucket =
    typeof plugin.getNoteCaptures === "function"
      ? plugin.getNoteCaptures(file.path)
      : plugin.sessionCaptures || Object.create(null);
  const runCaptures = Object.assign(Object.create(null), noteCapturesBucket);

  // Pre-check if any static block is mutating or disables TLS verification; bind approval to exact resolved signature
  const mutatingSpecs = [];
  const preConfirmedMutationSigs = new Map();
  const preConfirmedInsecureSigs = new Map();
  for (let i = 0; i < blocks.length; i++) {
    const b = blocks[i];
    if (b.lang !== "certapi") continue;
    const spec = parseRequestBlock(b.source, { frontmatter, envVars, sessionCaptures: runCaptures });
    // Never pre-confirm steps with unresolved {{placeholders}} — defer confirmation to runtime once resolved
    if (spec.unresolvedVars && spec.unresolvedVars.length > 0) continue;
    const policy = evaluateRequestPolicy(spec, plugin.settings, spec.frontmatterSafeMode);
    const sig = requestApprovalSignature(spec);
    if (policy.allowed && policy.requiresConfirmation) {
      mutatingSpecs.push(`${spec.method} ${redactUrl(spec.url)}`);
      preConfirmedMutationSigs.set(i, sig);
    }
    if (policy.allowed && spec.insecure) {
      mutatingSpecs.push(`[!] INSECURE TLS: ${spec.method} ${redactUrl(spec.url)}`);
      preConfirmedInsecureSigs.set(i, sig);
    }
  }
  if (mutatingSpecs.length > 0 && opts.skipConfirm !== true) {
    const ok = await ConfirmMutationModal.ask(
      plugin.app,
      `Runbook with ${mutatingSpecs.length} confirmed step(s)`,
      `The following mutating or insecure-TLS step(s) will execute:\n${mutatingSpecs.join("\n")}`
    );
    if (!ok) return null;
  }

  new Notice(`[i] Running ${blocks.length} certapi block(s) in ${file.basename}...`);
  const results = [];

  for (let i = 0; i < blocks.length; i++) {
    const b = blocks[i];
    const started = Date.now();

    if (b.lang === "certapi") {
      const spec = parseRequestBlock(b.source, { frontmatter, envVars, sessionCaptures: runCaptures });
      const label = spec.name || `${spec.method} ${redactUrl(spec.url)}`;
      const policy = evaluateRequestPolicy(spec, plugin.settings, spec.frontmatterSafeMode);
      if (!spec.url) {
        results.push({ label: "certapi (missing url)", passed: false, skipped: false, elapsedMs: 0, summary: "missing url" });
        if (opts.stopOnFail) break;
        continue;
      }
      if (!policy.allowed) {
        results.push({ label, passed: false, skipped: true, elapsedMs: 0, summary: policy.reason });
        if (opts.stopOnFail) break;
        continue;
      }

      // Dynamic runtime re-check bound to the exact resolved request signature (re-confirms if a capture
      // turned a read-only block into a mutation OR changed the resolved URL/method/body of an approved mutation)
      const resolvedSig = requestApprovalSignature(spec);
      if (policy.requiresConfirmation && preConfirmedMutationSigs.get(i) !== resolvedSig && opts.skipConfirm !== true) {
        const ok = await ConfirmMutationModal.ask(
          plugin.app,
          `${spec.method} ${redactUrl(spec.url)}`,
          "Session capture changed or resolved this step into a mutating operation. Confirm to send, or cancel to skip."
        );
        if (!ok) {
          results.push({ label, passed: false, skipped: true, elapsedMs: 0, summary: "cancelled by user" });
          if (opts.stopOnFail) break;
          continue;
        }
      }
      if (spec.insecure && preConfirmedInsecureSigs.get(i) !== resolvedSig && opts.skipConfirm !== true) {
        const ok = await ConfirmMutationModal.ask(
          plugin.app,
          `Disable TLS verification for ${redactUrl(spec.url)}`,
          "This runbook step sets insecure: true and skips server certificate validation. Confirm to send anyway.",
          "Send Insecure"
        );
        if (!ok) {
          results.push({ label, passed: false, skipped: true, elapsedMs: 0, summary: "insecure TLS cancelled by user" });
          if (opts.stopOnFail) break;
          continue;
        }
      }

      const res = await plugin.runner.runRequest(spec, {
        safeMode: policy.enforceCliSafeMode,
      });
      const env = res.json || {};
      const hasGqlEnvelope = !spec.graphql || isValidGraphQlEnvelope(res.json);
      const gqlErrors = spec.graphql && Array.isArray(env.errors) ? env.errors : [];
      const status = spec.graphql
        ? res.ok && hasGqlEnvelope
          ? 200
          : null
        : typeof env.status === "number"
        ? env.status
        : null;
      const elapsedMs =
        !spec.graphql && typeof env.elapsedMs === "number" && Number.isFinite(env.elapsedMs)
          ? Math.max(0, Math.round(env.elapsedMs))
          : Math.max(0, Date.now() - started);
      const assertions = evaluateAssertions(spec, spec.graphql ? { status, elapsedMs, parsedJson: env } : env);
      const assertionsOk = assertions.every((a) => a.passed);
      const httpOk =
        res.ok &&
        hasGqlEnvelope &&
        !env.error &&
        gqlErrors.length === 0 &&
        status !== null &&
        status >= 200 &&
        status < 400;
      const passed = httpOk && assertionsOk;

      // Only propagate captures when the step actually passed (never from failed assertions or error bodies)
      if (passed) {
        const caps = extractCaptures(spec, spec.graphql ? { parsedJson: env } : env);
        Object.assign(runCaptures, caps);
        Object.assign(noteCapturesBucket, caps);
      }

      const failAssert = assertions.find((a) => !a.passed);
      const summary = env.error
        ? formatErrorObject(env.error)
        : gqlErrors.length > 0
        ? `GraphQL · ${gqlErrors.length} error(s)`
        : !res.ok
        ? res.errorMessage || `exit ${res.exitCode}`
        : !hasGqlEnvelope
        ? "invalid GraphQL response (missing data/errors)"
        : failAssert
        ? `assertion failed (${failAssert.label}: ${failAssert.detail})`
        : spec.graphql
        ? `GraphQL OK${assertions.length ? ` · ${assertions.length} assertion(s) ok` : ""}`
        : `HTTP ${status}${assertions.length ? ` · ${assertions.length} assertion(s) ok` : ""}`;

      results.push({ label, passed, skipped: false, elapsedMs, summary });
      if (!passed && opts.stopOnFail) break;
    } else if (b.lang === "certapi-doctor") {
      const kv = parseKeyValueBlock(b.source, { frontmatter, envVars, sessionCaptures: runCaptures }).values;
      const res = await plugin.runner.runDoctor({
        url: kv.url,
        cert: kv.cert,
        store: kv.store,
        proxy: kv.proxy,
        caFile: kv.ca_file,
        http: kv.http,
      });
      const ok = Boolean(res.json && res.json.ok);
      const failedStage = res.json && Array.isArray(res.json.stages) ? res.json.stages.find((s) => !s.ok) : null;
      results.push({
        label: `doctor ${redactUrl(kv.url || "")}`,
        passed: ok,
        skipped: false,
        elapsedMs: Date.now() - started,
        summary: ok ? "all stages healthy" : failedStage ? `failed at ${failedStage.name}: ${failedStage.summary}` : res.errorMessage || "probe failed",
      });
      if (!ok && opts.stopOnFail) break;
    } else if (b.lang === "certapi-health") {
      const parsed = parseKeyValueBlock(b.source, { frontmatter, envVars });
      const kv = parsed.values;
      const targets = parsed.lists.targets || parsed.lists.target || (kv.target ? [kv.target] : []);
      const res = await plugin.runner.runCertHealth({
        store: kv.store || plugin.settings.defaultStore,
        targets,
        warnDays: kv.warn_days || plugin.settings.certWarnDays,
        failDays: kv.fail_days || plugin.settings.certFailDays,
      });
      const ok = Boolean(res.json && (res.json.failCount || 0) === 0);
      results.push({
        label: `cert-health (${targets.length} target(s))`,
        passed: ok,
        skipped: false,
        elapsedMs: Date.now() - started,
        summary: res.json
          ? `${res.json.okCount ?? 0} ok, ${res.json.warnCount ?? 0} warn, ${res.json.failCount ?? 0} fail`
          : res.errorMessage || "scan failed",
      });
      if (!ok && opts.stopOnFail) break;
    } else if (b.lang === "certapi-audit") {
      const parsedAudit = parseKeyValueBlock(b.source, { frontmatter, envVars });
      const kv = parsedAudit.values;
      const fmSafe = parsedAudit.frontmatter && parsedAudit.frontmatter.safeMode === true;
      const res = await plugin.runner.runAudit({
        url: kv.url,
        cert: kv.cert,
        store: kv.store,
        origin: kv.origin,
        safeMode: fmSafe || plugin.settings.safeMode !== false,
      });
      const findings = (res.json && res.json.findings) || [];
      const severe = findings.filter((f) => f.severity === "High" || f.severity === "Critical").length;
      const ok = Boolean(res.json) && severe === 0;
      results.push({
        label: `audit ${redactUrl(kv.url || "")}`,
        passed: ok,
        skipped: false,
        elapsedMs: Date.now() - started,
        summary: res.json ? `${findings.length} finding(s), ${severe} high/critical` : res.errorMessage || "audit failed",
      });
      if (!ok && opts.stopOnFail) break;
    } else if (b.lang === "certapi-diff") {
      const parsed = parseKeyValueBlock(b.source, { frontmatter, envVars });
      const kv = parsed.values;
      const pathsList = parsed.lists.paths || parsed.lists.path || (kv.paths ? kv.paths.split(",").map((s) => s.trim()).filter(Boolean) : []);
      const leftUrl = kv.left_url || (kv.left && /^https?:\/\//i.test(kv.left) ? kv.left : "");
      const rightUrl = kv.right_url || (kv.right && /^https?:\/\//i.test(kv.right) ? kv.right : "");
      const leftEnv = kv.left && !/^https?:\/\//i.test(kv.left) ? kv.left : "";
      const rightEnv = kv.right && !/^https?:\/\//i.test(kv.right) ? kv.right : "";
      let openapiFull;
      let workspaceFull;
      try {
        if (kv.openapi) {
          const r = resolveInsideVault(plugin.app, kv.openapi);
          if (!r) throw new Error("OpenAPI path must resolve inside vault.");
          openapiFull = r.fullPath;
        }
        const wsRel = kv.workspace || (parsed.frontmatter && parsed.frontmatter.workspace) || plugin.settings.workspaceFolder || "";
        if (wsRel && (leftEnv || rightEnv || kv.workspace)) {
          const wr = resolveInsideVault(plugin.app, wsRel);
          if (!wr) throw new Error("Workspace path must resolve inside vault.");
          workspaceFull = wr.fullPath;
        }
      } catch (err) {
        results.push({ label: "diff-env", passed: false, skipped: false, elapsedMs: Date.now() - started, summary: err.message });
        if (opts.stopOnFail) break;
        continue;
      }
      const res = await plugin.runner.runDiffEnv({
        workspace: workspaceFull,
        leftUrl,
        rightUrl,
        left: leftEnv,
        right: rightEnv,
        paths: openapiFull || (leftEnv && rightEnv && workspaceFull && pathsList.length === 0) ? [] : pathsList.length > 0 ? pathsList : ["/"],
        openapi: openapiFull,
        cert: kv.cert,
        leftCert: kv.left_cert,
        rightCert: kv.right_cert,
        samples: kv.samples,
        failOn: kv.fail_on,
      });
      const breaking = res.json ? Number(res.json.breakingCount || 0) : 1;
      const warnings = res.json ? Number(res.json.warningCount || 0) : 0;
      const skippedCount = res.json ? Number(res.json.skippedCount || 0) : 0;
      const comparedCount = res.json
        ? Number(
            res.json.comparedCount ??
              (Array.isArray(res.json.operations)
                ? res.json.operations.filter((o) => !o.skipped).length
                : 0)
          )
        : 0;
      const ok = Boolean(res.ok && res.json) && breaking === 0 && comparedCount > 0;
      const diffSummary = !res.json
        ? res.errorMessage || "diff failed"
        : comparedCount === 0
        ? `0 compared (${skippedCount} skipped)`
        : !res.ok
        ? `${breaking} breaking, ${warnings} warning (exit ${res.exitCode})`
        : `${breaking} breaking, ${warnings} warning`;
      results.push({
        label: `diff-env ${redactUrl(kv.left_url || kv.left || "")}`,
        passed: ok,
        skipped: false,
        elapsedMs: Date.now() - started,
        summary: diffSummary,
      });
      if (!ok && opts.stopOnFail) break;
    }
  }

  const passedCount = results.filter((r) => r.passed).length;
  const ver = plugin.runner.cachedVersion || "";
  const callout = redactText(formatVerificationCallout(file.basename, results, ver), {
    redactPii: plugin.settings.redactPii === true,
  });

  if (opts.stampCallout !== false) {
    const fresh = await plugin.app.vault.read(file);
    await plugin.app.vault.modify(file, `${fresh.trimEnd()}\n\n${callout}\n`);
  }

  new Notice(`[${passedCount === results.length ? "ok" : "!"}] Runbook complete: ${passedCount}/${results.length} passed`);
  return { results, passedCount, total: results.length, callout };
}

module.exports = {
  formatVerificationCallout,
  runActiveNoteRunbook,
};
