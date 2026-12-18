"use strict";

const { Notice } = require("obsidian");
const { convertCurlToCertapiBlock } = require("./parser");
const { OfflineInspectorModal, QuickDoctorModal } = require("./views/modals");

const TEMPLATES = {
  request: [
    "```certapi",
    "method: GET",
    "url: https://api.internal.corp/v1/health",
    "# cert: CN=My Client Cert",
    "expect_status: 200",
    "expect_max_ms: 1500",
    "```",
  ].join("\n"),

  doctor: [
    "```certapi-doctor",
    "url: https://api.internal.corp/v1/health",
    "# cert: CN=My Client Cert",
    "```",
  ].join("\n"),

  health: [
    "```certapi-health",
    "store: CurrentUser",
    "warn_days: 30",
    "fail_days: 7",
    "targets:",
    "  - https://api.internal.corp",
    "```",
  ].join("\n"),

  audit: [
    "```certapi-audit",
    "url: https://api.internal.corp/v1/health",
    "origin: https://app.internal.corp",
    "```",
  ].join("\n"),

  diff: [
    "```certapi-diff",
    "left_url: https://staging.internal.corp",
    "right_url: https://prod.internal.corp",
    "paths:",
    "  - GET /v1/health",
    "  - GET /v1/version",
    "samples: 3",
    "```",
  ].join("\n"),

  inspect: [
    "```certapi-inspect",
    "type: auto",
    "",
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyJ9.sig",
    "```",
  ].join("\n"),

  cassette: [
    "```certapi-cassette",
    "file: [[certapi-reports/session.certsnap]]",
    "```",
  ].join("\n"),

  runbook: [
    "---",
    "certapi_base_url: https://api.internal.corp",
    "certapi_store: CurrentUser",
    "certapi_safe_mode: true",
    "tags:",
    "  - certapi",
    "  - runbook",
    "---",
    "",
    "# Incident & mTLS Verification Runbook",
    "",
    "## 1. Stage-by-Stage Doctor Probe",
    "",
    "```certapi-doctor",
    "url: /v1/health",
    "```",
    "",
    "## 2. Authenticated Health Check",
    "",
    "```certapi",
    "method: GET",
    "url: /v1/health",
    "expect_status: 200",
    "```",
    "",
    "## 3. Certificate Expiry Radar",
    "",
    "```certapi-health",
    "store: CurrentUser",
    "warn_days: 30",
    "fail_days: 7",
    "```",
  ].join("\n"),
};

function looksLikeInspectableArtifact(text) {
  const t = String(text || "").trim();
  if (t.length < 20) return false;
  if (/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(t)) return true;
  if (/-----BEGIN [A-Z0-9 ]+-----/.test(t)) return true;
  if (/<(?:samlp?:)?(?:Response|AuthnRequest|Assertion)\b/i.test(t)) return true;
  if (/^TlRMTVNTUA/i.test(t) || /^YII/i.test(t)) return true;
  return false;
}

function extractUrlFromText(text) {
  const m = String(text || "").match(/https?:\/\/[^\s"'<>)]+/i);
  return m ? m[0] : "";
}

function registerEditorMenuActions(plugin) {
  plugin.registerEvent(
    plugin.app.workspace.on("editor-menu", (menu, editor) => {
      const selection = (editor.getSelection() || "").trim();
      const lineText = editor.getLine(editor.getCursor().line) || "";
      const targetUrl = extractUrlFromText(selection) || extractUrlFromText(lineText);

      if (selection && /^\s*curl(?:\.exe)?\s+/i.test(selection)) {
        menu.addItem((item) => {
          item
            .setTitle("Certapi: Convert cURL to Executable Block")
            .setIcon("terminal")
            .onClick(() => {
              const conv = convertCurlToCertapiBlock(selection);
              if (!conv) {
                new Notice("[!] Could not parse selected cURL command.");
                return;
              }
              editor.replaceSelection(conv.markdown);
              const note =
                conv.scrubbedSecrets > 0
                  ? `[ok] Converted cURL to certapi block (scrubbed ${conv.scrubbedSecrets} secret header(s) into {{vars}})`
                  : "[ok] Converted cURL to executable certapi block";
              new Notice(note);
            });
        });
      }

      if (selection && looksLikeInspectableArtifact(selection)) {
        menu.addItem((item) => {
          item
            .setTitle("Certapi: Inspect Token / Cert Offline")
            .setIcon("search")
            .onClick(() => {
              new OfflineInspectorModal(plugin.app, plugin, selection, (md) => {
                editor.replaceSelection(`${selection}\n\n${md}\n`);
              }).open();
            });
        });
      }

      if (targetUrl) {
        menu.addItem((item) => {
          item
            .setTitle("Certapi: Run Doctor Probe on URL")
            .setIcon("stethoscope")
            .onClick(() => {
              new QuickDoctorModal(plugin.app, plugin, targetUrl, true).open();
            });
        });
      }
    })
  );
}

module.exports = {
  TEMPLATES,
  looksLikeInspectableArtifact,
  extractUrlFromText,
  registerEditorMenuActions,
};
