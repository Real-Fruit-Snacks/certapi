"use strict";

const crypto = require("crypto");
const { assertSafeOptionValue } = require("./guardrails");
const { resolveInsideVault } = require("./ui-helpers");

const MCP_HOSTS = [
  { id: "claude", label: "Claude Desktop / Code" },
  { id: "cursor", label: "Cursor" },
  { id: "codex", label: "Codex CLI" },
  { id: "antigravity", label: "Antigravity" },
  { id: "vscode", label: "VS Code" },
  { id: "zed", label: "Zed" },
  { id: "windsurf", label: "Windsurf" },
];

/**
 * Manages a vault-scoped loopback Streamable HTTP `certapi mcp` server.
 * - Requires pinned --allow hosts unless opts.allowAny === true is explicitly chosen.
 * - Bearer token is generated via crypto.randomBytes(32) and passed strictly via
 *   CERTAPI_MCP_TOKEN env var (never argv or vault notes).
 * - Refuses audit log paths outside the vault root.
 */
class McpController {
  constructor(plugin) {
    this.plugin = plugin;
    this.token = "";
    this.port = 0;
    this.url = "";
    this.auditLogPath = "";
    this.lastError = "";
  }

  isRunning() {
    return Boolean(this.plugin.runner.getManaged("mcp"));
  }

  getStatus() {
    const entry = this.plugin.runner.getManaged("mcp");
    return {
      running: Boolean(entry),
      port: this.port,
      url: this.url,
      auditLogPath: this.auditLogPath,
      hasToken: Boolean(this.token),
      lastError: this.lastError,
      startedAt: entry ? entry.startedAt : "",
      recentLogs: entry ? entry.stderrLines.slice(-15) : [],
    };
  }

  resolveAuditLogPath() {
    const rel = this.plugin.settings.mcpAuditLogFile || "certapi-mcp-audit.jsonl";
    const resolved = resolveInsideVault(this.plugin.app, rel);
    if (!resolved || !resolved.fullPath) {
      throw new Error(`Audit log path '${rel}' must resolve inside the Obsidian vault.`);
    }
    return resolved.fullPath;
  }

  buildArgs(opts) {
    const o = opts || {};
    const s = this.plugin.settings;
    const port = Number(o.port) || Number(s.mcpPort) || 8787;
    if (!Number.isInteger(port) || port < 1024 || port > 65535) {
      throw new Error(`Invalid MCP loopback port '${port}' (must be 1024..65535).`);
    }
    const preset = assertSafeOptionValue("preset", o.preset || s.mcpDefaultPreset || "safe");
    const args = ["mcp", "--preset", preset];
    if (o.transport !== "stdio") {
      args.push("--http", String(port));
    }

    const cert = assertSafeOptionValue("cert", o.cert || s.defaultCert || "");
    if (cert) args.push("--cert", cert);
    if (s.defaultStore) args.push("--store", assertSafeOptionValue("store", s.defaultStore));

    const rawHosts = o.allowedHosts !== undefined ? o.allowedHosts : s.mcpAllowedHosts || "";
    const hosts = String(rawHosts)
      .split(",")
      .map((h) => h.trim())
      .filter(Boolean);
    if (hosts.length > 0) {
      for (const h of hosts) args.push("--allow", assertSafeOptionValue("allowed host", h));
    } else if (o.allowAny === true) {
      args.push("--allow-any");
    } else {
      throw new Error(
        "Pin at least one allowed upstream host (e.g. api.internal.corp) before starting MCP, or explicitly opt into --allow-any."
      );
    }

    const auditPath = o.skipAuditLog ? "" : o.auditLogPath || this.resolveAuditLogPath();
    if (auditPath) args.push("--audit-log", assertSafeOptionValue("audit-log", auditPath));

    return { args, port, auditPath };
  }

  start(opts) {
    this.lastError = "";
    // Validate args BEFORE advancing generation so a rejected restart never invalidates a live server's callbacks
    const { args, port, auditPath } = this.buildArgs(opts);
    this._gen = (this._gen || 0) + 1;
    const gen = this._gen;
    const token = crypto.randomBytes(32).toString("hex");
    this.token = token;
    this.port = port;
    this.url = `http://127.0.0.1:${port}/mcp`;
    this.auditLogPath = auditPath;

    this.plugin.runner.spawnManaged("mcp", args, {
      env: { CERTAPI_MCP_TOKEN: token },
      onError: (msg) => {
        if (gen !== this._gen) return;
        this.lastError = msg;
        this.token = "";
        this.url = "";
        if (this.plugin.refreshStatusBar) this.plugin.refreshStatusBar();
      },
      onExit: () => {
        if (gen !== this._gen) return;
        this.token = "";
        this.url = "";
        if (this.plugin.refreshStatusBar) this.plugin.refreshStatusBar();
      },
    });
    if (this.plugin.refreshStatusBar) this.plugin.refreshStatusBar();
    return this.getStatus();
  }

  stop() {
    this._gen = (this._gen || 0) + 1;
    const stopped = this.plugin.runner.stopManaged("mcp");
    this.token = "";
    this.url = "";
    if (this.plugin.refreshStatusBar) this.plugin.refreshStatusBar();
    return stopped;
  }

  async verifyAuditLog() {
    try {
      const auditPath = this.resolveAuditLogPath();
      return await this.plugin.runner.exec(["mcp", "--verify-audit", auditPath], { safeMode: true });
    } catch (err) {
      return { ok: false, exitCode: 2, stdout: "", stderr: err.message, errorMessage: err.message };
    }
  }

  async runSelfCheck(opts) {
    try {
      const { args } = this.buildArgs(Object.assign({}, opts, { transport: "stdio", skipAuditLog: true }));
      args.push("--self-check");
      return await this.plugin.runner.exec(args, { safeMode: true });
    } catch (err) {
      return { ok: false, exitCode: 2, stdout: "", stderr: err.message, errorMessage: err.message };
    }
  }

  /**
   * Prints host config via `certapi mcp --print-config <host>`.
   * Defaults to Streamable HTTP (`--http <port>`) matching the loopback server started by the modal,
   * or `transport: "stdio"` for direct stdio integration.
   */
  async printHostConfig(hostId, opts) {
    try {
      const safeHost = assertSafeOptionValue("mcp host", hostId);
      const { args } = this.buildArgs(Object.assign({ transport: "http" }, opts));
      args.push("--print-config", safeHost);
      return await this.plugin.runner.exec(args, { safeMode: true });
    } catch (err) {
      return { ok: false, exitCode: 2, stdout: "", stderr: err.message, errorMessage: err.message };
    }
  }
}

module.exports = {
  MCP_HOSTS,
  McpController,
};
