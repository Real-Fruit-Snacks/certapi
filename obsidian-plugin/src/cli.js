"use strict";

const { execFile, spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const {
  assertSafeOptionValue,
  assertHttpUrl,
  assertInlineJsonVariables,
} = require("./guardrails");
const { redactText } = require("./redact");

/**
 * Thin process orchestration layer around the local `certapi` binary.
 * - Uses child_process.execFile / spawn exclusively (zero shell, zero command injection).
 * - Sets windowsHide: true so Windows Electron never flashes console windows.
 * - Validates every untrusted URL/option value before assembling argv (prevents GlobalOptions injection).
 * - Writes HTTP bodies to an ephemeral 0o600 temp file deleted in finally (never in argv, never unsupported @-).
 * - Tracks every active child & managed server for clean process-tree teardown in onunload().
 */

const ALLOWED_HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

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

function killProcessTree(child) {
  if (!child) return;
  const pid = child.pid;
  // On Windows, Scoop shims spawn a child certapi.exe; invoke taskkill /T FIRST so the tree
  // is walked before the parent shim exits (falling back to child.kill() if taskkill errors).
  if (process.platform === "win32" && typeof pid === "number" && pid > 0) {
    try {
      execFile("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, timeout: 3000 }, (err) => {
        if (err) {
          try { child.kill(); } catch { /* ignore */ }
        }
      });
      return;
    } catch {
      // fall through to direct kill
    }
  }
  try {
    child.kill();
  } catch {
    // ignore
  }
}

function makeErrorResult(message, binary, args) {
  return {
    ok: false,
    exitCode: 2,
    stdout: "",
    stderr: message,
    json: null,
    elapsedMs: 0,
    binary: binary || "",
    args: args || [],
    errorMessage: message,
  };
}

class CertapiRunner {
  constructor(getSettings, resolveVaultPath) {
    this.getSettings = getSettings;
    this.resolveVaultPath = typeof resolveVaultPath === "function" ? resolveVaultPath : null;
    this.activeChildren = new Set();
    this.managedDaemons = new Map();
    this.cachedVersion = null;
    this.cachedBinary = null;
  }

  resolveBinary() {
    const settings = this.getSettings ? this.getSettings() : {};
    return discoverBinary(settings.binaryPath || "");
  }

  resolveOptionalVaultFile(label, rawPath) {
    if (!rawPath || !String(rawPath).trim()) return "";
    const str = assertSafeOptionValue(label, rawPath);
    if (this.resolveVaultPath) {
      const resolved = this.resolveVaultPath(str);
      if (!resolved || !resolved.fullPath) {
        throw new Error(`Invalid ${label}: path must resolve inside the Obsidian vault.`);
      }
      return resolved.fullPath;
    }
    if (/^\\\\|^\/\//.test(str)) {
      throw new Error(`Invalid ${label}: UNC paths are refused.`);
    }
    return str;
  }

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
                  : redactText(errText.trim(), { redactPii: false }) || `certapi exited with code ${exitCode}.`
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
        const onAbort = () => killProcessTree(child);
        if (opts.signal.aborted) onAbort();
        else opts.signal.addEventListener("abort", onAbort, { once: true });
      }

      if (child.stdin) {
        // Attach async error listener so early CLI exit during large stdin writes never emits unhandled EPIPE/EOF
        child.stdin.on("error", () => {});
        if (opts.stdin !== undefined && opts.stdin !== null) {
          try {
            child.stdin.write(String(opts.stdin), "utf8");
            child.stdin.end();
          } catch {
            // ignore broken pipe on fast failure
          }
        } else {
          try {
            child.stdin.end();
          } catch {
            // ignore
          }
        }
      }
    });
  }

  /**
   * Spawns a managed long-running child (`certapi ui`, `certapi mcp --http`).
   * Always attaches an `error` listener so ENOENT never crashes Electron or leaves stale entries.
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

    const attachLineReader = (stream, bucket, cb) => {
      if (!stream) return;
      if (typeof stream.setEncoding === "function") stream.setEncoding("utf8");
      let remainder = "";
      const emitLine = (rawLine) => {
        const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
        if (!line) return;
        bucket.push(line);
        if (bucket.length > 200) bucket.shift();
        if (cb) cb(line, entry);
      };
      stream.on("data", (chunk) => {
        remainder += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        const parts = remainder.split("\n");
        remainder = parts.pop() || "";
        for (const part of parts) emitLine(part);
      });
      stream.on("end", () => {
        if (remainder) {
          emitLine(remainder);
          remainder = "";
        }
      });
    };

    attachLineReader(child.stdout, entry.stdoutLines, opts.onStdoutLine);
    attachLineReader(child.stderr, entry.stderrLines, opts.onStderrLine);
    child.on("error", (err) => {
      const msg =
        err && err.code === "ENOENT"
          ? `certapi binary not found at '${binary}'. Set its path in Settings -> Certapi.`
          : redactText((err && err.message) || "Failed to start certapi process.", { redactPii: false });
      entry.stderrLines.push(msg);
      const isCurrent = this.managedDaemons.get(key) === entry;
      if (isCurrent) {
        this.managedDaemons.delete(key);
        if (opts.onError) opts.onError(msg, entry);
        else if (opts.onExit) opts.onExit(1, entry);
      }
    });
    child.on("exit", (code) => {
      const isCurrent = this.managedDaemons.get(key) === entry;
      if (isCurrent) {
        this.managedDaemons.delete(key);
        if (opts.onExit) opts.onExit(code, entry);
      }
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
    killProcessTree(entry.child);
    return true;
  }

  disposeAll() {
    for (const child of Array.from(this.activeChildren)) {
      killProcessTree(child);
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
   * Builds strictly validated argv for `certapi send` or `certapi graphql query`.
   * For HTTP bodies, accepts `opts.bodyFilePath` (created/cleaned up by runRequest)
   * so bodies never appear in argv and never rely on unsupported `--data-binary @-`.
   */
  buildRequestArgs(spec, extraOpts) {
    const opts = extraOpts || {};
    const settings = this.getSettings ? this.getSettings() : {};
    const url = assertHttpUrl("url", spec.url);
    const certFile = this.resolveOptionalVaultFile("cert_file", spec.certFile);
    // --cert and --cert-file are mutually exclusive in CliCert.Resolve; do not inherit defaultCert when cert_file is set
    const cert = certFile ? "" : assertSafeOptionValue("cert", spec.cert || settings.defaultCert || "");
    const store = certFile ? "" : assertSafeOptionValue("store", spec.store || settings.defaultStore || "");
    const caFile = this.resolveOptionalVaultFile("ca_file", spec.caFile);
    const proxy = spec.proxy ? assertHttpUrl("proxy", spec.proxy) : "";
    const sni = assertSafeOptionValue("sni", spec.sni);
    const warm = settings.useWarmDaemon === true && !spec.graphql;

    const safeHeaders = [];
    for (const h of spec.headers || []) {
      const hName = assertSafeOptionValue("header name", h.name);
      if (/[\r\n\0]/.test(String(h.value || ""))) {
        throw new Error(`Invalid header '${hName}': value contains control characters.`);
      }
      safeHeaders.push(`${hName}: ${h.value}`);
    }

    if (spec.graphql) {
      const args = ["graphql", "query", url, "@-", "--json"];
      if (spec.operation) args.push("--operation", assertSafeOptionValue("operation", spec.operation));
      if (spec.variables) args.push("--variables", assertInlineJsonVariables(spec.variables));
      if (cert) args.push("--cert", cert);
      if (store) args.push("--store", store);
      if (certFile) args.push("--cert-file", certFile);
      if (proxy) args.push("--proxy", proxy);
      if (sni) args.push("--sni", sni);
      if (caFile) args.push("--ca-file", caFile);
      if (spec.insecure) args.push("--insecure");
      for (const h of safeHeaders) args.push("-H", h);
      return { args, stdin: spec.body || "" };
    }

    const method = String(spec.method || "GET").toUpperCase();
    if (!ALLOWED_HTTP_METHODS.has(method)) {
      throw new Error(`Unsupported HTTP method '${method}'.`);
    }

    const args = ["send", url, "-X", method, "--json", "--timing"];
    if (warm) args.push("--warm");
    if (cert) args.push("--cert", cert);
    if (store) args.push("--store", store);
    if (certFile) args.push("--cert-file", certFile);
    if (spec.http === "1.1") args.push("--http1.1");
    else if (spec.http === "2") args.push("--http2");
    else if (spec.http === "3") args.push("--http3");
    if (proxy) args.push("--proxy", proxy);
    if (sni) args.push("--sni", sni);
    if (caFile) args.push("--ca-file", caFile);
    if (spec.insecure) args.push("--insecure");
    if (opts.recordCassette) args.push("--cassette", assertSafeOptionValue("cassette", opts.recordCassette));
    for (const h of safeHeaders) args.push("-H", h);
    if (opts.bodyFilePath) {
      args.push("--data-binary", `@${opts.bodyFilePath}`);
    }
    return { args, stdin: undefined };
  }

  async runRequest(spec, opts) {
    let tmpDir = "";
    let bodyFilePath = "";
    try {
      const hasHttpBody = !spec.graphql && Boolean(spec.body && spec.body.length > 0);
      if (hasHttpBody) {
        tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "certapi-obs-body-"));
        try { fs.chmodSync(tmpDir, 0o700); } catch { /* Windows ACL inherits user profile */ }
        bodyFilePath = path.join(tmpDir, "body.bin");
        fs.writeFileSync(bodyFilePath, spec.body, { encoding: "utf8", mode: 0o600 });
      }
      const { args, stdin } = this.buildRequestArgs(spec, Object.assign({}, opts, { bodyFilePath }));
      const runOpts = Object.assign({}, opts, {
        stdin,
        parseJson: true,
        timeoutMs: spec.timeout ? spec.timeout * 1000 : undefined,
      });
      return await this.exec(args, runOpts);
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    } finally {
      if (tmpDir) {
        try {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        } catch {
          // best effort
        }
      }
    }
  }

  async runDoctor(params, opts) {
    try {
      const settings = this.getSettings ? this.getSettings() : {};
      const url = assertHttpUrl("url", params.url);
      const args = ["doctor", url, "--json"];
      const cert = assertSafeOptionValue("cert", params.cert || settings.defaultCert || "");
      const store = assertSafeOptionValue("store", params.store || settings.defaultStore || "");
      const caFile = this.resolveOptionalVaultFile("ca_file", params.caFile);
      if (cert) args.push("--cert", cert);
      if (store) args.push("--store", store);
      if (params.proxy) args.push("--proxy", assertHttpUrl("proxy", params.proxy));
      if (caFile) args.push("--ca-file", caFile);
      // DoctorCommand accepts --http3 only (TransportFlags.ParseStreamSubset has no --sni or --http2)
      if (params.http === "3") args.push("--http3");
      if (params.htmlReport) args.push("--html-report", assertSafeOptionValue("htmlReport", params.htmlReport));
      return await this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async runCertHealth(params, opts) {
    try {
      const args = ["certs", "--health", "--json"];
      if (params.store) args.push("--store", assertSafeOptionValue("store", params.store));
      if (params.warnDays !== undefined && params.warnDays !== null && params.warnDays !== "") {
        args.push("--warn-days", assertSafeOptionValue("warn_days", params.warnDays));
      }
      if (params.failDays !== undefined && params.failDays !== null && params.failDays !== "") {
        args.push("--fail-days", assertSafeOptionValue("fail_days", params.failDays));
      }
      for (const t of params.targets || []) {
        args.push("--target", assertHttpUrl("target", t));
      }
      if (params.htmlReport) args.push("--html-report", assertSafeOptionValue("htmlReport", params.htmlReport));
      return await this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async listCerts(store, opts) {
    try {
      const args = ["certs", "--json"];
      if (store) args.push("--store", assertSafeOptionValue("store", store));
      return await this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async listCertProviders(opts) {
    return this.exec(["certs", "--providers", "--json"], Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async inspectCert(selector, store, opts) {
    try {
      const args = ["certs", "--inspect", assertSafeOptionValue("cert selector", selector), "--json"];
      if (store) args.push("--store", assertSafeOptionValue("store", store));
      return await this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async runAudit(params, opts) {
    try {
      const settings = this.getSettings ? this.getSettings() : {};
      const url = assertHttpUrl("url", params.url);
      const args = ["audit", url, "--json"];
      const cert = assertSafeOptionValue("cert", params.cert || settings.defaultCert || "");
      const store = assertSafeOptionValue("store", params.store || settings.defaultStore || "");
      if (cert) args.push("--cert", cert);
      if (store) args.push("--store", store);
      if (params.origin) args.push("--origin", assertHttpUrl("origin", params.origin));
      // AuditCommand does not support --proxy
      if (params.sarif) args.push("--sarif", assertSafeOptionValue("sarif", params.sarif));
      if (params.htmlReport) args.push("--html-report", assertSafeOptionValue("htmlReport", params.htmlReport));
      return await this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: params.safeMode !== false }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async runDiffEnv(params, opts) {
    try {
      const args = ["diff-env", "--json"];
      if (params.workspace) args.push("--workspace", this.resolveOptionalVaultFile("workspace", params.workspace));
      if (params.openapi) args.push("--openapi", this.resolveOptionalVaultFile("openapi", params.openapi));
      if (Array.isArray(params.paths) && params.paths.length > 0) {
        for (const p of params.paths) args.push("--path", assertSafeOptionValue("path", p));
      } else if (params.paths && typeof params.paths === "string") {
        args.push("--paths", assertSafeOptionValue("paths", params.paths));
      }
      if (params.leftUrl) args.push("--left-url", assertHttpUrl("left_url", params.leftUrl));
      if (params.rightUrl) args.push("--right-url", assertHttpUrl("right_url", params.rightUrl));
      if (params.left) args.push("--left", assertSafeOptionValue("left", params.left));
      if (params.right) args.push("--right", assertSafeOptionValue("right", params.right));
      const lc = assertSafeOptionValue("left_cert", params.leftCert || params.cert || "");
      const rc = assertSafeOptionValue("right_cert", params.rightCert || params.cert || "");
      if (lc) args.push("--left-cert", lc);
      if (rc) args.push("--right-cert", rc);
      if (params.origin) args.push("--origin", assertHttpUrl("origin", params.origin));
      if (params.samples) args.push("--samples", assertSafeOptionValue("samples", params.samples));
      if (params.failOn) args.push("--fail-on", assertSafeOptionValue("fail_on", params.failOn));
      if (params.htmlReport) args.push("--html-report", assertSafeOptionValue("htmlReport", params.htmlReport));
      return await this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async runInspect(text, type, opts) {
    try {
      const args = ["inspect", "-", "--json"];
      if (type && type !== "auto") args.push("--type", assertSafeOptionValue("type", type));
      return await this.exec(args, Object.assign({}, opts, { stdin: text, parseJson: true, safeMode: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async runCassette(action, filePath, params, opts) {
    try {
      const p = params || {};
      const safeAction = assertSafeOptionValue("cassette action", action);
      const args = ["cassette", safeAction, assertSafeOptionValue("cassette file", filePath)];
      if (safeAction === "diff" && p.rightFile) {
        args.push(assertSafeOptionValue("compare cassette", p.rightFile));
      }
      if (p.entry !== undefined && p.entry !== null && p.entry !== "") {
        args.push("--entry", assertSafeOptionValue("entry", p.entry));
      }
      if (p.baseUrl) args.push("--base-url", assertHttpUrl("base_url", p.baseUrl));
      if (safeAction === "replay" && p.diff) args.push("--diff");
      args.push("--json");
      return await this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: p.safeMode !== false }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async runWikiList(opts) {
    return this.exec(["wiki", "list", "--json"], Object.assign({}, opts, { parseJson: true, safeMode: true }));
  }

  async runWikiRead(slug, opts) {
    try {
      const safeSlug = assertSafeOptionValue("slug", slug);
      return await this.exec(["wiki", "read", safeSlug, "--json"], Object.assign({}, opts, { parseJson: true, safeMode: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async runWikiSearch(query, limit, opts) {
    try {
      const args = ["wiki", "search", "--json"];
      if (limit) args.push("--limit", assertSafeOptionValue("limit", limit));
      // End-of-options '--' so searching flags like '--safe-mode' or '--insecure' works cleanly
      args.push("--", String(query || ""));
      return await this.exec(args, Object.assign({}, opts, { parseJson: true, safeMode: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async runWikiExport(dir, overwrite, opts) {
    try {
      const args = ["wiki", "export", assertSafeOptionValue("export dir", dir), "--obsidian", "--json"];
      if (overwrite) args.push("--overwrite");
      return await this.exec(args, Object.assign({}, opts, { parseJson: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }

  async runExportSdk(language, sourceFlag, sourcePath, opts) {
    try {
      const safeLang = assertSafeOptionValue("language", language);
      const args = ["export", "sdk", safeLang, sourceFlag, assertSafeOptionValue("source path", sourcePath)];
      return await this.exec(args, Object.assign({}, opts, { safeMode: true }));
    } catch (err) {
      return makeErrorResult(err.message, this.resolveBinary(), []);
    }
  }
}

module.exports = {
  candidateBinaryPaths,
  discoverBinary,
  tryParseJson,
  CertapiRunner,
};
