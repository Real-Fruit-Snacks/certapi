"use strict";

const fs = require("fs");
const { Notice } = require("obsidian");
const { resolveInsideVault } = require("./ui-helpers");
const { ConfirmMutationModal } = require("./views/modals");

/**
 * Syncs the version-matched offline Certapi Handbook (all 37 chapters + 00-MOC-Certapi-Handbook.md)
 * straight from the local `certapi` binary into the vault using `certapi wiki export --obsidian`.
 */
async function syncHandbookToVault(plugin, options) {
  const opts = options || {};
  const folder = opts.folder || plugin.settings.handbookFolder || "certapi-handbook";

  let target;
  try {
    target = resolveInsideVault(plugin.app, folder);
    if (!target) throw new Error("Unable to locate vault root directory.");
  } catch (err) {
    new Notice(`[x] ${err.message}`);
    return null;
  }

  let overwrite = Boolean(opts.overwrite);
  const existsAndNonEmpty =
    fs.existsSync(target.fullPath) &&
    fs.readdirSync(target.fullPath).some((name) => name.toLowerCase().endsWith(".md"));

  if (existsAndNonEmpty && !overwrite) {
    const confirmed = await ConfirmMutationModal.ask(
      plugin.app,
      `Overwrite synced handbook in '${target.vaultPath}'`,
      `The folder '${target.vaultPath}' already contains Markdown files. Replace them with the version-matched Certapi handbook?`,
      "Overwrite"
    );
    if (!confirmed) return null;
    overwrite = true;
  }

  new Notice(`[i] Exporting offline Certapi handbook into ${target.vaultPath}...`);
  const res = await plugin.runner.runWikiExport(target.fullPath, overwrite);
  if (!res.ok || !res.json) {
    new Notice(`[x] Handbook sync failed: ${res.errorMessage || res.stderr}`);
    return null;
  }

  new Notice(`[ok] Synced ${res.json.filesWritten} handbook notes to ${target.vaultPath} (v${res.json.version})`);
  return res.json;
}

module.exports = { syncHandbookToVault };
