/* certapi ui — External SPA controller (strict CSP, zero inline JS, zero window.alert/confirm) */
(() => {
  "use strict";

  let csrfToken = "";
  let cachedHistory = [];
  let cachedCerts = [];

  const $ = (id) => document.getElementById(id);

  function showToast(kind, text) {
    const region = $("toast-region");
    if (!region) return;
    const el = document.createElement("div");
    el.className = `rfs-toast is-${kind}`;
    el.textContent = text;
    region.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function confirmDestructive(title, message) {
    const dlg = $("confirm-dialog");
    const titleEl = $("confirm-title");
    const msgEl = $("confirm-message");
    const okBtn = $("confirm-ok");
    const cancelBtn = $("confirm-cancel");
    if (!dlg || typeof dlg.showModal !== "function") return Promise.resolve(false);
    titleEl.textContent = title;
    msgEl.textContent = message;
    return new Promise((resolve) => {
      const cleanup = (val) => {
        okBtn.removeEventListener("click", onOk);
        cancelBtn.removeEventListener("click", onCancel);
        dlg.removeEventListener("cancel", onCancel);
        if (dlg.open) dlg.close();
        resolve(val);
      };
      const onOk = () => cleanup(true);
      const onCancel = () => cleanup(false);
      okBtn.addEventListener("click", onOk);
      cancelBtn.addEventListener("click", onCancel);
      dlg.addEventListener("cancel", onCancel);
      dlg.showModal();
      cancelBtn.focus();
    });
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (csrfToken) headers["X-Certapi-Token"] = csrfToken;
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(path, {
      method: options.method || "GET",
      credentials: "same-origin",
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    const text = await resp.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = { error: text }; }
    if (!resp.ok) {
      throw new Error((data && data.error) || `HTTP ${resp.status}`);
    }
    return data;
  }

  function setAuthBadge(kind, text) {
    const el = $("auth-status");
    if (!el) return;
    el.className = `rfs-badge wb-auth-badge ${kind === "[ok]" ? "b-ok" : kind === "[x]" ? "b-fail" : "b-steel"}`;
    el.innerHTML = "";
    const k = document.createElement("span");
    k.className = "k";
    k.textContent = kind;
    el.appendChild(k);
    el.appendChild(document.createTextNode(" " + text));
  }

  async function bootstrapAuth() {
    let token = "";
    if (window.location.hash && window.location.hash.includes("token=")) {
      const params = new URLSearchParams(window.location.hash.slice(1));
      token = params.get("token") || "";
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }

    if (token) {
      const session = await apiFetch("/api/auth/session", { method: "POST", body: { token } });
      csrfToken = session.csrfToken || "";
      setAuthBadge("[ok]", "session active");
      return true;
    }

    // Check if an HttpOnly session cookie is already active (e.g., page reload)
    try {
      const session = await apiFetch("/api/auth/session", { method: "GET" });
      if (session && session.csrfToken) {
        csrfToken = session.csrfToken;
        setAuthBadge("[ok]", "session active");
        return true;
      }
    } catch {
      // Not authenticated yet
    }
    setAuthBadge("[x]", "token required");
    showToast("fail", "[x] Missing bootstrap token. Open the launch URL printed by 'certapi ui'.");
    return false;
  }

  function applyTheme(theme) {
    const isLight = theme === "light";
    document.documentElement.dataset.theme = isLight ? "light" : "dark";
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", isLight ? "light" : "dark");
    const btn = $("theme-toggle");
    const tag = $("theme-tag");
    const lbl = $("theme-label");
    if (btn) btn.setAttribute("aria-pressed", isLight ? "true" : "false");
    if (tag) tag.textContent = isLight ? "[LX 512]" : "[LX 263]";
    if (lbl) lbl.textContent = isLight ? "LIGHT" : "DARK";
    try { localStorage.setItem("certapi-ui-theme", isLight ? "light" : "dark"); } catch { }
  }

  function populateCertSelects(certs) {
    cachedCerts = certs || [];
    for (const id of ["req-cert", "doc-cert", "aud-cert", "bench-cert"]) {
      const sel = $(id);
      if (!sel) continue;
      const prev = sel.value;
      sel.innerHTML = "";
      const none = document.createElement("option");
      none.value = "";
      none.textContent = id === "req-cert" ? "None (anonymous TLS)" : "None";
      sel.appendChild(none);
      for (const c of cachedCerts) {
        const opt = document.createElement("option");
        opt.value = c.thumbprint;
        const shortThumb = (c.thumbprint || "").slice(0, 10);
        opt.textContent = `${c.subject} (${shortThumb} · exp ${c.notAfterUtc})`;
        sel.appendChild(opt);
      }
      if (prev) sel.value = prev;
    }
  }

  async function loadCerts() {
    try {
      const data = await apiFetch("/api/certs");
      populateCertSelects(data.certificates || []);
      showToast("info", `[i] Loaded ${(data.certificates || []).length} client certificate(s) from Windows store.`);
    } catch (err) {
      showToast("fail", `[x] Failed to load certificates: ${err.message}`);
    }
  }

  function renderHistory(ws) {
    const meta = $("ws-meta");
    const list = $("history-list");
    if (!meta || !list) return;
    cachedHistory = (ws && ws.history) || [];
    meta.textContent = `${(ws && ws.collectionCount) || 0} collection(s) · ${cachedHistory.length} recent request(s) · secrets redacted`;
    list.innerHTML = "";
    if (cachedHistory.length === 0) {
      const empty = document.createElement("li");
      empty.className = "wb-mute";
      empty.textContent = "No history entries recorded yet.";
      list.appendChild(empty);
      return;
    }
    for (const item of cachedHistory) {
      const li = document.createElement("li");
      li.className = "wb-list-item";
      const top = document.createElement("div");
      top.className = "wb-list-top";
      const m = document.createElement("span");
      m.textContent = `${item.method} · ${item.statusCode || "ERR"}`;
      const t = document.createElement("span");
      t.className = "wb-mute";
      t.textContent = `${Math.round(item.elapsedMs || 0)} ms`;
      top.append(m, t);
      const u = document.createElement("div");
      u.className = "wb-list-url";
      u.textContent = item.url || "";
      li.append(top, u);
      li.addEventListener("click", () => {
        $("req-method").value = item.method || "GET";
        $("req-url").value = item.url || "";
      });
      list.appendChild(li);
    }
  }

  async function loadWorkspace() {
    try {
      const ws = await apiFetch("/api/workspace");
      renderHistory(ws);
    } catch (err) {
      const meta = $("ws-meta");
      if (meta) meta.textContent = `[x] ${err.message}`;
    }
  }

  function parseHeaderLines(raw) {
    const out = [];
    for (const line of (raw || "").split(/\r?\n/)) {
      const idx = line.indexOf(":");
      if (idx <= 0) continue;
      const name = line.slice(0, idx).trim();
      const value = line.slice(idx + 1).trim();
      if (name) out.push({ name, value });
    }
    return out;
  }

  async function runSend() {
    const url = ($("req-url").value || "").trim();
    if (!url) {
      showToast("warn", "[!] Enter a target URL before sending.");
      return;
    }
    $("req-loading").hidden = false;
    $("btn-send").disabled = true;
    try {
      const payload = {
        method: $("req-method").value,
        url,
        certThumbprint: $("req-cert").value || null,
        httpVersion: $("req-proto").value,
        insecure: $("req-insecure").checked,
        noProxy: $("req-no-proxy").checked,
        headers: parseHeaderLines($("req-headers").value),
        body: $("req-body").value || null
      };
      const res = await apiFetch("/api/send", { method: "POST", body: payload });
      const badge = $("resp-status-badge");
      badge.innerHTML = "";
      const k = document.createElement("span");
      k.className = "k";
      if (res.error) {
        badge.className = "rfs-badge b-fail";
        k.textContent = "[x]";
        badge.append(k, document.createTextNode(" error"));
        $("resp-meta").textContent = `${res.elapsedMs} ms · ${res.error}`;
        $("resp-body").textContent = res.error;
        $("resp-ct").textContent = "error";
        $("resp-headers").textContent = "";
        $("resp-hdr-count").textContent = "0";
        $("btn-copy-resp").hidden = true;
        showToast("fail", `[x] Request failed: ${res.error}`);
      } else {
        const ok = res.statusCode >= 200 && res.statusCode < 400;
        badge.className = `rfs-badge ${ok ? "b-ok" : "b-warn"}`;
        k.textContent = ok ? "[ok]" : "[!]";
        badge.append(k, document.createTextNode(` ${res.statusCode} ${res.reasonPhrase || ""}`.trim()));
        const protoLabel = res.httpVersion && res.httpVersion !== "auto" ? `HTTP/${res.httpVersion}` : "HTTP";
        const tlsPart = res.tlsProtocol ? ` · ${res.tlsProtocol}` : "";
        $("resp-meta").textContent = `${protoLabel}${tlsPart} · ${res.elapsedMs} ms · ${res.bodyBytes || 0} B`;
        let pretty = res.body || "";
        if ((res.contentType || "").includes("json") && pretty) {
          try { pretty = JSON.stringify(JSON.parse(pretty), null, 2); } catch { }
        }
        $("resp-ct").textContent = res.contentType || "text/plain";
        $("resp-body").textContent = pretty || "(empty body)";
        const hdrs = res.headers || [];
        $("resp-hdr-count").textContent = String(hdrs.length);
        $("resp-headers").textContent = hdrs.map((h) => `${h.name}: ${h.value}`).join("\n");
        $("btn-copy-resp").hidden = !pretty;
        showToast(ok ? "ok" : "warn", `${ok ? "[ok]" : "[!]"} ${res.statusCode} in ${res.elapsedMs} ms`);
      }
      await loadWorkspace();
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("req-loading").hidden = true;
      $("btn-send").disabled = false;
    }
  }

  async function runDoctor() {
    const url = ($("doc-url").value || "").trim();
    if (!url) { showToast("warn", "[!] Enter a target URL for Doctor."); return; }
    $("doc-loading").hidden = false;
    $("btn-doctor").disabled = true;
    try {
      const res = await apiFetch("/api/doctor", {
        method: "POST",
        body: {
          url,
          certThumbprint: $("doc-cert").value || null,
          includeJa4: $("doc-ja4").checked,
          http3: $("doc-http3").checked,
          insecure: $("doc-insecure").checked
        }
      });
      const wrap = $("doc-stages");
      wrap.innerHTML = "";
      for (const st of (res.stages || [])) {
        const row = document.createElement("div");
        row.className = "wb-stage-row";
        const head = document.createElement("div");
        head.className = "wb-stage-head";
        const b = document.createElement("span");
        b.className = `rfs-badge ${st.passed ? "b-ok" : "b-fail"}`;
        const k = document.createElement("span");
        k.className = "k";
        k.textContent = st.passed ? "[ok]" : "[x]";
        b.append(k, document.createTextNode(` ${st.name}`));
        const ms = document.createElement("span");
        ms.className = "wb-mono wb-mute";
        ms.textContent = `${st.elapsedMs} ms`;
        head.append(b, ms);
        const sum = document.createElement("div");
        sum.textContent = st.summary || "";
        row.append(head, sum);
        if (st.details && st.details.length) {
          const pre = document.createElement("pre");
          pre.className = "wb-pre";
          pre.textContent = st.details.join("\n");
          row.appendChild(pre);
        }
        if (st.advice) {
          const adv = document.createElement("div");
          adv.className = "wb-mute";
          adv.textContent = `Advice: ${st.advice}`;
          row.appendChild(adv);
        }
        wrap.appendChild(row);
      }
      showToast(res.ok ? "ok" : "warn", res.ok ? "[ok] All doctor stages passed." : "[!] Doctor reported a stage failure.");
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("doc-loading").hidden = true;
      $("btn-doctor").disabled = false;
    }
  }

  async function runAudit() {
    const url = ($("aud-url").value || "").trim();
    if (!url) { showToast("warn", "[!] Enter a target URL for Audit."); return; }
    $("aud-loading").hidden = false;
    $("btn-audit").disabled = true;
    try {
      const res = await apiFetch("/api/audit", {
        method: "POST",
        body: {
          url,
          certThumbprint: $("aud-cert").value || null,
          probePq: $("aud-pq").checked,
          insecure: $("aud-insecure").checked
        }
      });
      const wrap = $("aud-summary");
      wrap.innerHTML = "";
      const headRow = document.createElement("div");
      headRow.className = "wb-stage-row";
      const baseMeta = [
        `Grade ${res.grade}`,
        `Score ${res.score}/100`,
        res.baselineStatus ? `HTTP ${res.baselineStatus}` : null,
        res.tlsProtocol || null,
        `${(res.findings || []).length} finding(s)`
      ].filter(Boolean).join(" · ");
      headRow.textContent = `[i] ${baseMeta}`;
      wrap.appendChild(headRow);
      for (const f of (res.findings || [])) {
        const row = document.createElement("div");
        row.className = "wb-stage-row";
        const head = document.createElement("div");
        head.className = "wb-stage-head";
        const b = document.createElement("span");
        const isHigh = f.severity === "Critical" || f.severity === "High";
        b.className = `rfs-badge ${isHigh ? "b-fail" : f.severity === "Medium" ? "b-warn" : "b-steel"}`;
        const k = document.createElement("span");
        k.className = "k";
        k.textContent = isHigh ? "[x]" : f.severity === "Medium" ? "[!]" : "[i]";
        b.append(k, document.createTextNode(` ${f.ruleId} · ${f.severity}`));
        head.append(b);
        const msg = document.createElement("div");
        msg.textContent = `${f.title}: ${f.detail}`;
        row.append(head, msg);
        if (f.recommendation) {
          const rec = document.createElement("div");
          rec.className = "wb-mute";
          rec.textContent = `Recommendation: ${f.recommendation}`;
          row.append(rec);
        }
        wrap.appendChild(row);
      }
      showToast("ok", `[ok] Audit finished (grade ${res.grade}, ${res.score}/100).`);
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("aud-loading").hidden = true;
      $("btn-audit").disabled = false;
    }
  }

  async function runBench() {
    const url = ($("bench-url").value || "").trim();
    if (!url) { showToast("warn", "[!] Enter a target URL for Bench."); return; }
    $("bench-loading").hidden = false;
    $("btn-bench").disabled = true;
    try {
      const res = await apiFetch("/api/bench", {
        method: "POST",
        body: {
          url,
          certThumbprint: $("bench-cert") ? ($("bench-cert").value || null) : null,
          count: parseInt($("bench-count").value, 10) || 50,
          concurrency: parseInt($("bench-conc").value, 10) || 4,
          streams: parseInt($("bench-streams").value, 10) || 1,
          rawEngine: $("bench-raw").checked,
          insecure: $("bench-insecure").checked
        }
      });
      const wrap = $("bench-output");
      wrap.innerHTML = "";
      const grid = document.createElement("div");
      grid.className = "wb-metrics-grid";
      const metrics = [
        ["Sent / OK", `${res.sent} / ${res.succeeded}`],
        ["RPS", `${Number(res.requestsPerSecond || 0).toFixed(1)}`],
        ["p50", `${Number(res.p50Ms || 0).toFixed(2)} ms`],
        ["p90", `${Number(res.p90Ms || 0).toFixed(2)} ms`],
        ["p99", `${Number(res.p99Ms || 0).toFixed(2)} ms`],
        ["Max", `${Number(res.maxMs || 0).toFixed(2)} ms`]
      ];
      for (const [label, val] of metrics) {
        const card = document.createElement("div");
        card.className = "wb-metric";
        const l = document.createElement("div");
        l.className = "wb-metric-label";
        l.textContent = label;
        const v = document.createElement("div");
        v.className = "wb-metric-val";
        v.textContent = val;
        card.append(l, v);
        grid.appendChild(card);
      }
      wrap.appendChild(grid);
      showToast("ok", `[ok] Bench completed: ${res.succeeded}/${res.sent} succeeded at ${Number(res.requestsPerSecond || 0).toFixed(1)} req/s.`);
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("bench-loading").hidden = true;
      $("btn-bench").disabled = false;
    }
  }

  async function loadPkiLedger() {
    const dir = ($("pki-dir").value || "./pki").trim();
    const wrap = $("pki-list");
    wrap.innerHTML = "";
    try {
      const res = await apiFetch(`/api/pki/list?dir=${encodeURIComponent(dir)}`);
      const head = document.createElement("div");
      head.className = "wb-stage-row";
      head.textContent = `[ok] Root CA: ${res.rootCn} · Intermediate: ${res.intermediateCn} · ${(res.issued || []).length} issued`;
      wrap.appendChild(head);
      for (const cert of (res.issued || [])) {
        const row = document.createElement("div");
        row.className = "wb-stage-row";
        const top = document.createElement("div");
        top.className = "wb-stage-head";
        const b = document.createElement("span");
        b.className = `rfs-badge ${cert.revoked ? "b-fail" : "b-ok"}`;
        const k = document.createElement("span");
        k.className = "k";
        k.textContent = cert.revoked ? "[x]" : "[ok]";
        b.append(k, document.createTextNode(` CN=${cert.commonName} · ${cert.serialHex}`));
        top.appendChild(b);
        if (!cert.revoked) {
          const revBtn = document.createElement("button");
          revBtn.type = "button";
          revBtn.className = "rfs-btn rfs-btn-fault";
          revBtn.textContent = "Revoke";
          revBtn.addEventListener("click", async () => {
            const ok = await confirmDestructive(
              "Revoke certificate",
              `Revoke CN=${cert.commonName} (serial ${cert.serialHex}) and rebuild the CRL?`
            );
            if (!ok) return;
            try {
              await apiFetch("/api/pki/revoke", { method: "POST", body: { directory: dir, serialHex: cert.serialHex } });
              showToast("warn", `[!] Revoked ${cert.serialHex} and rebuilt CRL.`);
              await loadPkiLedger();
            } catch (e) {
              showToast("fail", `[x] ${e.message}`);
            }
          });
          top.appendChild(revBtn);
        }
        row.appendChild(top);
        wrap.appendChild(row);
      }
    } catch (err) {
      const row = document.createElement("div");
      row.className = "wb-stage-row";
      row.textContent = `[i] ${err.message}`;
      wrap.appendChild(row);
    }
  }

  function wireTabs() {
    const tabs = document.querySelectorAll(".wb-tab");
    tabs.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        tabs.forEach((b) => {
          const active = b.dataset.tab === target;
          b.classList.toggle("is-active", active);
          b.setAttribute("aria-selected", active ? "true" : "false");
        });
        document.querySelectorAll(".wb-panel").forEach((p) => {
          p.classList.toggle("is-active", p.id === `panel-${target}`);
        });
      });
    });
  }

  async function init() {
    let savedTheme = "dark";
    try { savedTheme = localStorage.getItem("certapi-ui-theme") || "dark"; } catch { }
    applyTheme(savedTheme);

    $("theme-toggle").addEventListener("click", () => {
      const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
      applyTheme(next);
    });

    wireTabs();
    $("btn-refresh-certs").addEventListener("click", loadCerts);
    $("btn-send").addEventListener("click", runSend);
    $("btn-doctor").addEventListener("click", runDoctor);
    $("btn-audit").addEventListener("click", runAudit);
    $("btn-bench").addEventListener("click", runBench);
    $("btn-pki-list").addEventListener("click", loadPkiLedger);

    $("btn-pki-init").addEventListener("click", async () => {
      const dir = ($("pki-dir").value || "./pki").trim();
      try {
        await apiFetch("/api/pki/init", { method: "POST", body: { directory: dir } });
        showToast("ok", `[ok] Initialized local PKI in ${dir}.`);
        await loadPkiLedger();
      } catch (e) {
        showToast("fail", `[x] ${e.message}`);
      }
    });

    $("btn-pki-issue").addEventListener("click", async () => {
      const dir = ($("pki-dir").value || "./pki").trim();
      const cn = ($("pki-cn").value || "").trim();
      if (!cn) { showToast("warn", "[!] Enter a Common Name (CN) to issue."); return; }
      const sans = ($("pki-san").value || "").split(",").map((s) => s.trim()).filter(Boolean);
      try {
        await apiFetch("/api/pki/issue", {
          method: "POST",
          body: {
            directory: dir,
            commonName: cn,
            dnsSans: sans,
            clientAuth: Boolean($("pki-client-auth") && $("pki-client-auth").checked)
          }
        });
        showToast("ok", `[ok] Issued leaf certificate for CN=${cn}.`);
        await loadPkiLedger();
      } catch (e) {
        showToast("fail", `[x] ${e.message}`);
      }
    });

    $("btn-clear-history").addEventListener("click", async () => {
      const ok = await confirmDestructive(
        "Clear request history",
        "Remove all saved history entries from this workspace? This cannot be undone."
      );
      if (!ok) return;
      try {
        await apiFetch("/api/workspace/history", { method: "DELETE" });
        showToast("warn", "[!] Cleared workspace request history.");
        await loadWorkspace();
      } catch (e) {
        showToast("fail", `[x] ${e.message}`);
      }
    });

    $("btn-copy-resp").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("resp-body").textContent || "");
        showToast("ok", "[ok] Copied response body to clipboard.");
      } catch {
        showToast("warn", "[!] Clipboard write was blocked by the browser.");
      }
    });

    const authed = await bootstrapAuth();
    if (authed) {
      await Promise.all([loadCerts(), loadWorkspace()]);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
