"use strict";

const crypto = require("crypto");
const path = require("path");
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
 * Bearer token is generated via crypto.randomBytes(32) and passed strictly via
 * CERTAPI_MCP_TOKEN env var (never argv or vault notes).
 */
class McpController {
  constructor(plugin) {
    this.plugin = plugin;
    this.token = "";
    this.port = 0;
    this.url = "";
    this.auditLogPath = "";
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
      startedAt: entry ? entry.startedAt : "",
      recentLogs: entry ? entry.stderrLines.slice(-15) : [],
    };
  }

  resolveAuditLogPath() {
    const rel = this.plugin.settings.mcpAuditLogFile || "certapi-mcp-audit.jsonl";
    const resolved = resolveInsideVault(this.plugin.app, rel);
    return resolved ? resolved.fullPath : path.resolve(rel);
  }

  buildArgs(opts) {
    const s = this.plugin.settings;
    const port = Number(opts && opts.port) || Number(s.mcpPort) || 8787;
    const args = ["mcp", "--preset", (opts && opts.preset) || s.mcpDefaultPreset || "safe", "--http", String(port)];

    const cert = (opts && opts.cert) || s.defaultCert || "";
    if (cert) args.push("--cert", cert);
    if (s.defaultStore) args.push("--store", s.defaultStore);

    const rawHosts = (opts && opts.allowedHosts) !== undefined ? opts.allowedHosts : s.mcpAllowedHosts || "";
    const hosts = String(rawHosts)
      .split(",")
      .map((h) => h.trim())
      .filter(Boolean);
    if (hosts.length > 0) {
      for (const h of hosts) args.push("--allow", h);
    } else {
      args.push("--allow-any");
    }

    const auditPath = (opts && opts.auditLogPath) || this.resolveAuditLogPath();
    if (auditPath) args.push("--audit-log", auditPath);

    return { args, port, auditPath };
  }

  start(opts) {
    const { args, port, auditPath } = this.buildArgs(opts);
    const token = crypto.randomBytes(32).toString("hex");
    this.token = token;
    this.port = port;
    this.url = `http://127.0.0.1:${port}/mcp`;
    this.auditLogPath = auditPath;

    this.plugin.runner.spawnManaged("mcp", args, {
      env: { CERTAPI_MCP_TOKEN: token },
      onExit: () => {
        this.token = "";
        this.url = "";
        if (this.plugin.refreshStatusBar) this.plugin.refreshStatusBar();
      },
    });
    if (this.plugin.refreshStatusBar) this.plugin.refreshStatusBar();
    return this.getStatus();
  }

  stop() {
    const stopped = this.plugin.runner.stopManaged("mcp");
    this.token = "";
    this.url = "";
    if (this.plugin.refreshStatusBar) this.plugin.refreshStatusBar();
    return stopped;
  }

  async verifyAuditLog() {
    const auditPath = this.resolveAuditLogPath();
    return this.plugin.runner.exec(["mcp", "--verify-audit", auditPath], { safeMode: true });
  }

  async runSelfCheck(opts) {
    const { args } = this.buildArgs(opts);
    // Replace --http <port> with --self-check
    const checkArgs = [];
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "--http") {
        i++;
        continue;
      }
      if (args[i] === "--audit-log") {
        i++;
        continue;
      }
      checkArgs.push(args[i]);
    }
    checkArgs.push("--self-check");
    return this.plugin.runner.exec(checkArgs, { safeMode: true });
  }

  async printHostConfig(hostId) {
    const { args } = this.buildArgs({});
    const cfgArgs = [];
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "--http") {
        i++;
        continue;
      }
      cfgArgs.push(args[i]);
    }
    cfgArgs.push("--print-config", hostId);
    return this.plugin.runner.exec(cfgArgs, { safeMode: true });
  }
}

module.exports = {
  MCP_HOSTS,
  McpController,
};
