"use strict";

const { execFile, spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

/**
 * Thin process orchestration layer around the local `certapi` binary.
 * - Uses child_process.execFile / spawn exclusively (zero shell, zero command injection).
 * - Sets windowsHide: true so Windows Electron never flashes console windows.
 * - Pipes bodies and sensitive tokens over stdin or scoped child env vars.
 * - Tracks every active child process for clean onunload() teardown.
 */

function candidateBinaryPaths(configuredPath) {
  const list = [];
  if (configuredPath && configuredPath.trim()) {
    list.push(configuredPath.trim());
  }

  const isWin = process.platform === "win32";
  const exeName = isWin ? "certapi.exe" : "certapi";
  const envPath = process.env.PATH || "";
  for (const dir of envPath.split(path.delimiter)) {
    if (!dir) continue;
    list.push(path.join(dir, exeName));
  }

  const home = os.homedir();
  if (isWin) {
    const localAppData = process.env.LOCALAPPDATA || path.join(home, "AppData", "Local");
    list.push(path.join(home, "scoop", "shims", "certapi.exe"));
    list.push(path.join(localAppData, "Programs", "certapi", "certapi.exe"));
    list.push(path.join(localAppData, "certapi", "certapi.exe"));
  } else {
    list.push("/usr/local/bin/certapi");
    list.push("/opt/homebrew/bin/certapi");
    list.push(path.join(home, ".local", "bin", "certapi"));
  }

  return Array.from(new Set(list));
}

function discoverBinary(configuredPath) {
  for (const cand of candidateBinaryPaths(configuredPath)) {
    try {
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        return cand;
      }
    } catch {
      // keep probing
    }
  }
  return configuredPath && configuredPath.trim()
    ? configuredPath.trim()
    : process.platform === "win32"
    ? "certapi.exe"
    : "certapi";
}

function tryParseJson(text) {
  if (!text || typeof text !== "string") return null;
  const trimmed = text.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    // Handle cases where leading non-JSON diagnostic lines appeared before JSON payload
    const firstObj = trimmed.indexOf("{");
    const firstArr = trimmed.indexOf("[");
    let start = -1;
    if (firstObj >= 0 && firstArr >= 0) start = Math.min(firstObj, firstArr);
    else start = Math.max(firstObj, firstArr);
    if (start > 0) {
      try {
        return JSON.parse(trimmed.slice(start));
      } catch {
        return null;
      }
    }
    return null;
  }
}

class CertapiRunner {
  constructor(getSettings) {
    this.getSettings = getSettings;
    this.activeChildren = new Set();
    this.managedDaemons = new Map(); // key -> { child, url, meta }
    this.cachedVersion = null;
    this.cachedBinary = null;
  }

  resolveBinary() {
    const settings = this.getSettings ? this.getSettings() : {};
    return discoverBinary(settings.binaryPath || "");
  }

  /**
   * Runs `certapi <args>` via execFile with windowsHide: true and optional stdin/signal/env.
   */
  exec(args, options) {
    const opts = options || {};
    const settings = this.getSettings ? this.getSettings() : {};
    const binary = opts.binaryPath || this.resolveBinary();
    const timeoutMs =
      typeof opts.timeoutMs === "number"
        ? opts.timeoutMs
        : (Number(settings.timeoutSeconds) || 30) * 1000;

    const childEnv = Object.assign({}, process.env, opts.env || {});
    childEnv.NO_COLOR = "1";

    const finalArgs = [];
    if (opts.safeMode === true && !args.includes("--safe-mode")) {
      finalArgs.push("--safe-mode");
    }
    finalArgs.push(...args);

    return new Promise((resolve) => {
      const startTime = Date.now();
      let settled = false;
      const done = (result) => {
        if (settled) return;
        settled = true;
        resolve(result);
      };

      let child;
      try {
        child = execFile(
          binary,
          finalArgs,
          {
            cwd: opts.cwd || undefined,
            env: childEnv,
            timeout: timeoutMs,
            maxBuffer: 16 * 1024 * 1024,
            windowsHide: true,
          },
          (error, stdout, stderr) => {
            this.activeChildren.delete(child);
            const elapsedMs = Date.now() - startTime;
            const outText = typeof stdout === "string" ? stdout : String(stdout || "");
            const errText = typeof stderr === "string" ? stderr : String(stderr || "");
            let exitCode = 0;
            if (error) {
              if (typeof error.code === "number") exitCode = error.code;
              else if (error.killed) exitCode = 124;
              else exitCode = 1;
            }
            done({
              ok: exitCode === 0,
              exitCode,
              stdout: outText,
              stderr: errText,
              json: opts.parseJson ? tryParseJson(outText) : null,
              elapsedMs,
              binary,
              args: finalArgs,
              errorMessage: error
                ? error.code === "ENOENT"
                  ? `certapi binary not found at '${binary}'. Set its path in Settings -> Certapi.`
                  : error.killed
                  ? `certapi timed out or was cancelled after ${elapsedMs} ms.`
                  : errText.trim() || error.message
                : "",
            });
          }
        );
      } catch (err) {
        done({
          ok: false,
          exitCode: 1,
          stdout: "",
          stderr: err.message,
          json: null,
          elapsedMs: Date.now() - startTime,
          binary,
          args: finalArgs,
          errorMessage: err.message,
        });
        return;
      }

      this.activeChildren.add(child);

      if (opts.signal) {
        const onAbort = () => {
          try {
            child.kill();
          } catch {
            // ignore
          }
        };
        if (opts.signal.aborted) onAbort();
        else opts.signal.addEventListener("abort", onAbort, { once: true });
      }

      if (opts.stdin !== undefined && opts.stdin !== null && child.stdin) {
        try {
          child.stdin.write(String(opts.stdin), "utf8");
          child.stdin.end();
        } catch {
          // ignore broken pipe on fast failure
        }
      } else if (child.stdin) {
        try {
          child.stdin.end();
        } catch {
          // ignore
        }
      }
    });
  }

  /**
   * Spawns a managed long-running child (`certapi ui`, `certapi mcp --http`, `certapi daemon`).
   */
  spawnManaged(key, args, options) {
    this.stopManaged(key);
    const opts = options || {};
    const binary = opts.binaryPath || this.resolveBinary();
    const childEnv = Object.assign({}, process.env, opts.env || {});
    childEnv.NO_COLOR = "1";

    const child = spawn(binary, args, {
      cwd: opts.cwd || undefined,
      env: childEnv,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const entry = {
      key,
      child,
      binary,
      args,
      startedAt: new Date().toISOString(),
      stdoutLines: [],
      stderrLines: [],
      meta: Object.assign({}, opts.meta || {}),
    };
    this.managedDaemons.set(key, entry);

    const captureLine = (bucket, chunk, cb) => {
      const text = chunk.toString("utf8");
      for (const line of text.split(/\r?\n/)) {
        if (!line) continue;
        bucket.push(line);
        if (bucket.length > 200) bucket.shift();
        if (cb) cb(line, entry);
      }
    };

    if (child.stdout) {
      child.stdout.on("data", (chunk) => captureLine(entry.stdoutLines, chunk, opts.onStdoutLine));
    }
    if (child.stderr) {
      child.stderr.on("data", (chunk) => captureLine(entry.stderrLines, chunk, opts.onStderrLine));
    }
    child.on("exit", (code) => {
      if (this.managedDaemons.get(key) === entry) {
        this.managedDaemons.delete(key);
      }
      if (opts.onExit) opts.onExit(code, entry);
    });

    return entry;
  }

  getManaged(key) {
    return this.managedDaemons.get(key) || null;
  }

  stopManaged(key) {
    const entry = this.managedDaemons.get(key);
    if (!entry) return false;
    this.managedDaemons.delete(key);
    try {
      entry.child.kill();
    } catch {
      // ignore
    }
    return true;
  }

  disposeAll() {
    for (const child of Array.from(this.activeChildren)) {
      try {
        child.kill();
      } catch {
        // ignore
      }
    }
    this.activeChildren.clear();
    for (const key of Array.from(this.managedDaemons.keys())) {
      this.stopManaged(key);
    }
  }

  async probeVersion(force) {
    const binary = this.resolveBinary();
    if (!force && this.cachedVersion && this.cachedBinary === binary) {
      return { ok: true, version: this.cachedVersion, binary };
    }
    const res = await this.exec(["--version"], { binaryPath: binary, timeoutMs: 8000 });
    if (res.ok) {
      const m = res.stdout.trim().match(/certapi\s+([0-9]+\.[0-9]+\.[0-9][^\s]*)/i);
      this.cachedVersion = m ? m[1] : res.stdout.trim();
      this.cachedBinary = binary;
      return { ok: true, version: this.cachedVersion, binary };
    }
    return { ok: false, version: "", binary, error: res.errorMessage };
  }

  /**
   * Builds exact argv for `certapi send` or `certapi graphql query` from a parsed request spec.
   */
  buildRequestArgs(spec, extraOpts) {
    const opts = extraOpts || {};
    const settings = this.getSettings ? this.getSettings() : {};
    const cert = spec.cert || settings.defaultCert || "";
    const store = spec.store || settings.defaultStore || "";
    const warm = settings.useWarmDaemon === true && !spec.graphql;

    if (spec.graphql) {
      const args = ["graphql", "query", spec.url, "@-", "--json"];
      if (spec.operation) args.push("--operation", spec.operation);
      if (spec.variables) args.push("--variables", spec.variables);
      if (cert) args.push("--cert", cert);
      if (store) args.push("--store", store);
      if (spec.certFile) args.push("--cert-file", spec.certFile);
      if (spec.proxy) args.push("--proxy", spec.proxy);
      if (spec.sni) args.push("--sni", spec.sni);
      if (spec.caFile) args.push("--ca-file", spec.caFile);
      if (spec.insecure) args.push("--insecure");
      for (const h of spec.headers || []) {
        args.push("-H", `${h.name}: ${h.value}`);
      }
      return { args, stdin: spec.body || "" };
    }

    const args = ["send", spec.url, "-X", spec.method || "GET", "--json"];
    if (warm) args.push("--warm");
    if (cert) args.push("--cert", cert);
    if (store) args.push("--store", store);
    if (spec.certFile) args.push("--cert-file", spec.certFile);
    if (spec.http === "1.1") args.push("--http1.1");
    else if (spec.http === "2") args.push("--http2");
    else if (spec.http === "3") args.push("--http3");
    if (spec.proxy) args.push("--proxy", spec.proxy);
    if (spec.sni) args.push("--sni", spec.sni);
    if (spec.caFile) args.push("--ca-file", spec.caFile);
    if (spec.insecure) args.push("--insecure");
    if (opts.recordCassette) args.push("--record-cassette", opts.recordCassette);
    for (const h of spec.headers || []) {
      args.push("-H", `${h.name}: ${h.value}`);
    }
    const hasBody = Boolean(spec.body && spec.body.length > 0);
    if (hasBody) {
      args.push("--data-binary", "@-");
    }
    return { args, stdin: hasBody ? spec.body : undefined };
  }

  async runRequest(spec, opts) {
    const { args, stdin } = this.buildRequestArgs(spec, opts);
    const runOpts = Object.assign({}, opts, {
      stdin,
      parseJson: true,
      timeoutMs: spec.timeout ? spec.timeout * 1000 : undefined,
    });
    return this.exec(args, runOpts);
  }

  async runDoctor(params, opts) {
    const settings = this.getSettings ? this.getSettings() : {};
    const args = ["doctor", params.url, "--json"];
    const cert = params.cert || settings.defaultCert || "";
    const store = params.store || settings.defaultStore || "";
    if (cert) args.push("--cert", cert);
    if (store) args.push("--store", store);
    if (params.proxy) args.push("--proxy", params.proxy);
    if (params.sni) args.push("--sni", params.sni);
    if (params.caFile) args.push("--ca-file", params.caFile);
    if (params.http === "2") args.push("--http2");
    else if (params.http === "3") args.push("--http3");
    if (params.htmlReport) args.push("--html-report", params.htmlReport);
    return this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async runCertHealth(params, opts) {
    const args = ["certs", "--health", "--json"];
    if (params.store) args.push("--store", params.store);
    if (params.warnDays !== undefined && params.warnDays !== null && params.warnDays !== "") {
      args.push("--warn-days", String(params.warnDays));
    }
    if (params.failDays !== undefined && params.failDays !== null && params.failDays !== "") {
      args.push("--fail-days", String(params.failDays));
    }
    for (const t of params.targets || []) {
      args.push("--target", t);
    }
    if (params.htmlReport) args.push("--html-report", params.htmlReport);
    return this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async listCerts(store, opts) {
    const args = ["certs", "--json"];
    if (store) args.push("--store", store);
    return this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async listCertProviders(opts) {
    return this.exec(["certs", "--providers", "--json"], Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async inspectCert(selector, store, opts) {
    const args = ["certs", "--inspect", selector, "--json"];
    if (store) args.push("--store", store);
    return this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async runAudit(params, opts) {
    const settings = this.getSettings ? this.getSettings() : {};
    const args = ["audit", params.url, "--json"];
    const cert = params.cert || settings.defaultCert || "";
    const store = params.store || settings.defaultStore || "";
    if (cert) args.push("--cert", cert);
    if (store) args.push("--store", store);
    if (params.origin) args.push("--origin", params.origin);
    if (params.proxy) args.push("--proxy", params.proxy);
    if (params.sarif) args.push("--sarif", params.sarif);
    if (params.htmlReport) args.push("--html-report", params.htmlReport);
    return this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: params.safeMode !== false }));
  }

  async runDiffEnv(params, opts) {
    const args = ["diff-env", "--json"];
    if (params.workspace) args.push("--workspace", params.workspace);
    if (params.openapi) args.push("--openapi", params.openapi);
    if (Array.isArray(params.paths) && params.paths.length > 0) {
      for (const p of params.paths) args.push("--path", p);
    } else if (params.paths && typeof params.paths === "string") {
      args.push("--paths", params.paths);
    }
    if (params.leftUrl) args.push("--left-url", params.leftUrl);
    if (params.rightUrl) args.push("--right-url", params.rightUrl);
    if (params.left) args.push("--left", params.left);
    if (params.right) args.push("--right", params.right);
    if (params.leftCert || params.cert) args.push("--left-cert", params.leftCert || params.cert);
    if (params.rightCert || params.cert) args.push("--right-cert", params.rightCert || params.cert);
    if (params.origin) args.push("--origin", params.origin);
    if (params.samples) args.push("--samples", String(params.samples));
    if (params.failOn) args.push("--fail-on", params.failOn);
    if (params.htmlReport) args.push("--html-report", params.htmlReport);
    return this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async runInspect(text, type, opts) {
    const args = ["inspect", "-", "--json"];
    if (type && type !== "auto") args.push("--type", type);
    return this.exec(args, Object.assign({}, opts, { stdin: text, parseJson: true, safeMode: true }));
  }

  async runCassette(action, filePath, params, opts) {
    const p = params || {};
    const args = ["cassette", action, filePath];
    if (action === "diff" && p.rightFile) args.push(p.rightFile);
    if (p.entry !== undefined && p.entry !== null && p.entry !== "") args.push("--entry", String(p.entry));
    if (p.baseUrl) args.push("--base-url", p.baseUrl);
    if (action === "replay" && p.diff) args.push("--diff");
    args.push("--json");
    return this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: p.safeMode !== false }));
  }

  async runWikiList(opts) {
    return this.exec(["wiki", "list", "--json"], Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async runWikiRead(slug, opts) {
    return this.exec(["wiki", "read", slug, "--json"], Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async runWikiSearch(query, limit, opts) {
    const args = ["wiki", "search", query, "--json"];
    if (limit) args.push("--limit", String(limit));
    return this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async runWikiExport(dir, overwrite, opts) {
    const args = ["wiki", "export", dir, "--obsidian", "--json"];
    if (overwrite) args.push("--overwrite");
    return this.exec(args, Object.assign({}, opts, { parseJson: true }));
  }

  async runExportSdk(language, sourceFlag, sourcePath, opts) {
    const args = ["export", "sdk", language, sourceFlag, sourcePath];
    return this.exec(args, Object.assign({}, opts, { safeMode: true }));
  }
}

module.exports = {
  candidateBinaryPaths,
  discoverBinary,
  tryParseJson,
  CertapiRunner,
};
