/* CertAPI Studio — External SPA controller (strict CSP, zero inline JS/CSS, zero native browser popups) */
(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const CERT_SELECT_IDS = ["req-cert", "doc-cert", "aud-cert", "bench-cert", "chain-cert", "health-cert", "gql-cert", "diff-cert"];
  const HISTORY_PAGE_SIZE = 20;

  let csrfToken = "";
  let cachedCerts = [];
  let cachedChains = [];
  let historyOffset = 0;
  let historyQuery = "";
  let historyTotal = 0;
  let lastDoctorSeals = null;
  const reportIds = { doctor: null, audit: null, bench: null, chain: null, health: null, diff: null };

  const $ = (id) => document.getElementById(id);

  function parseIntOr(raw, fallback) {
    const n = parseInt(String(raw ?? "").trim(), 10);
    return Number.isNaN(n) ? fallback : n;
  }

  function showToast(kind, text) {
    const region = $("toast-region");
    if (!region) return;
    while (region.children.length >= 1) region.firstElementChild.remove();
    const el = document.createElement("div");
    el.className = `rfs-toast is-${kind}`;
    el.textContent = text;
    el.title = "Click to dismiss";
    el.addEventListener("click", () => el.remove());
    region.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  function makeBadge(tone, token, label) {
    const span = document.createElement("span");
    span.className = `rfs-badge ${tone}`;
    const k = document.createElement("span");
    k.className = "k";
    k.textContent = token;
    span.append(k, document.createTextNode(" " + label));
    return span;
  }

  function encodeSvgDataUri(svgText) {
    const bytes = new TextEncoder().encode(svgText || "");
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return "data:image/svg+xml;base64," + btoa(bin);
  }

  function updateDoctorSealForTheme() {
    if (!lastDoctorSeals) return;
    const img = $("doc-seal-img");
    const wrap = $("doc-seal-wrap");
    if (!img || !wrap) return;
    const isLight = document.documentElement.dataset.theme === "light";
    const svg = isLight ? lastDoctorSeals.light : lastDoctorSeals.dark;
    if (svg) {
      img.src = encodeSvgDataUri(svg);
      wrap.hidden = false;
    }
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

  async function exportHtmlReport(slotKey) {
    const reportId = reportIds[slotKey];
    if (!reportId) {
      showToast("warn", "[!] Run the diagnostic first before exporting an HTML report.");
      return;
    }
    try {
      const res = await apiFetch("/api/report/html", {
        method: "POST",
        body: { reportId }
      });
      const blob = new Blob([res.html || ""], { type: "text/html;charset=utf-8" });
      const href = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = href;
      a.download = res.fileName || "certapi-report.html";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(href), 2000);
      showToast("ok", `[ok] Downloaded ${res.fileName || "certapi-report.html"}.`);
    } catch (err) {
      showToast("fail", `[x] HTML export failed: ${err.message}`);
    }
  }

  function setAuthBadge(kind, text) {
    const el = $("auth-status");
    if (!el) return;
    el.className = `rfs-badge wb-auth-badge ${kind === "[ok]" ? "b-ok" : kind === "[x]" ? "b-fail" : "b-steel"}`;
    el.replaceChildren();
    const k = document.createElement("span");
    k.className = "k";
    k.textContent = kind;
    el.append(k, document.createTextNode(" " + text));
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

    try {
      const session = await apiFetch("/api/auth/session", { method: "GET" });
      if (session && session.csrfToken) {
        csrfToken = session.csrfToken;
        setAuthBadge("[ok]", "session active");
        return true;
      }
    } catch { }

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
    const lbl = $("theme-label");
    if (lbl) lbl.textContent = isLight ? "Dark" : "Light";
    if (btn) {
      btn.title = isLight ? "Use dark theme" : "Use light theme";
      btn.setAttribute("aria-label", btn.title);
    }
    updateDoctorSealForTheme();
    try { localStorage.setItem("certapi-ui-theme", isLight ? "light" : "dark"); } catch { }
  }

  function populateCertSelects(certs) {
    cachedCerts = certs || [];
    for (const id of CERT_SELECT_IDS) {
      const sel = $(id);
      if (!sel) continue;
      const prev = sel.value;
      sel.replaceChildren();
      const none = document.createElement("option");
      none.value = "";
      none.textContent = id === "req-cert"
        ? "No certificate"
        : id === "chain-cert" ? "Use saved per-request cert" : "None";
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

  function populateEnvSelects(envNames) {
    const names = envNames || [];
    for (const [id, emptyLabel] of [
      ["chain-env", "Chain default"],
      ["diff-left-env", "None"],
      ["diff-right-env", "None"]
    ]) {
      const sel = $(id);
      if (!sel) continue;
      const prev = sel.value;
      sel.replaceChildren();
      const def = document.createElement("option");
      def.value = "";
      def.textContent = emptyLabel;
      sel.appendChild(def);
      for (const n of names) {
        const opt = document.createElement("option");
        opt.value = n;
        opt.textContent = n;
        sel.appendChild(opt);
      }
      if (prev) sel.value = prev;
    }
  }

  async function loadCerts(event) {
    try {
      const data = await apiFetch("/api/certs");
      populateCertSelects(data.certificates || []);
      if (event) {
        const count = cachedCerts.length;
        showToast("info", count === 1 ? "[i] 1 client certificate available." : `[i] ${count} client certificates available.`);
      }
    } catch (err) {
      showToast("fail", `[x] Failed to load certificates: ${err.message}`);
    }
  }

  function renderHistoryList(items, total, offset) {
    const list = $("history-list");
    const pager = $("history-pager");
    const pageInfo = $("history-page-info");
    if (!list) return;
    list.replaceChildren();
    historyTotal = total || 0;
    $("btn-clear-history").hidden = !historyTotal && !historyQuery;
    if (!items || items.length === 0) {
      const empty = document.createElement("li");
      empty.className = "wb-mute";
      empty.textContent = historyQuery ? "No matches. Try a different URL or method." : "Recent requests will appear here. Select one to reuse its method and URL.";
      list.appendChild(empty);
      if (pager) pager.hidden = true;
      return;
    }
    for (const item of items) {
      const li = document.createElement("li");
      li.className = "wb-list-item";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "wb-list-btn";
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
      btn.append(top, u);
      btn.addEventListener("click", () => {
        $("req-method").value = item.method || "GET";
        $("req-url").value = item.url || "";
      });
      li.appendChild(btn);
      list.appendChild(li);
    }
    if (pager && pageInfo) {
      const start = offset + 1;
      const end = offset + items.length;
      pageInfo.textContent = `${start}-${end} / ${historyTotal}`;
      $("btn-history-prev").disabled = offset <= 0;
      $("btn-history-next").disabled = end >= historyTotal;
      pager.hidden = historyTotal <= HISTORY_PAGE_SIZE && offset === 0;
    }
  }

  async function searchHistory(resetOffset = false) {
    if (resetOffset) historyOffset = 0;
    historyQuery = ($("history-search") ? $("history-search").value : "").trim();
    try {
      const qs = new URLSearchParams({
        q: historyQuery,
        offset: String(historyOffset),
        limit: String(HISTORY_PAGE_SIZE)
      });
      const res = await apiFetch(`/api/workspace/history?${qs.toString()}`);
      renderHistoryList(res.items || [], res.total || 0, res.offset || 0);
    } catch (err) {
      showToast("fail", `[x] History search failed: ${err.message}`);
    }
  }

  async function loadWorkspace() {
    try {
      const ws = await apiFetch("/api/workspace");
      const meta = $("ws-meta");
      if (meta) {
        const collections = ws.collectionCount || 0;
        const chains = ws.chainCount || 0;
        meta.textContent = `${collections} collection${collections === 1 ? "" : "s"} · ${chains} chain${chains === 1 ? "" : "s"}`;
      }
      const safeBadge = $("safe-mode-badge");
      if (safeBadge) safeBadge.hidden = !ws.safeMode;
      if (ws.safeMode && $("aud-pq")) $("aud-pq").checked = false;
      populateEnvSelects(ws.environmentNames || []);
      await searchHistory(false);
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
    if (!url) { showToast("warn", "[!] Enter a target URL before sending."); return; }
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
      badge.replaceChildren();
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
      await searchHistory(true);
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
      const isLight = document.documentElement.dataset.theme === "light";
      const res = await apiFetch("/api/doctor", {
        method: "POST",
        body: {
          url,
          certThumbprint: $("doc-cert").value || null,
          includeJa4: $("doc-ja4").checked,
          http3: $("doc-http3").checked,
          insecure: $("doc-insecure").checked,
          lightTheme: isLight
        }
      });
      reportIds.doctor = res.reportId || null;
      $("btn-doctor-export").hidden = !reportIds.doctor;

      if (res.sealSvgDark || res.sealSvgLight || res.sealSvg) {
        lastDoctorSeals = {
          dark: res.sealSvgDark || res.sealSvg || "",
          light: res.sealSvgLight || res.sealSvg || ""
        };
        updateDoctorSealForTheme();
      }

      const wrap = $("doc-stages");
      wrap.replaceChildren();
      for (const st of (res.stages || [])) {
        const row = document.createElement("div");
        row.className = "wb-stage-row";
        const head = document.createElement("div");
        head.className = "wb-stage-head";
        const b = makeBadge(st.passed ? "b-ok" : "b-fail", st.passed ? "[ok]" : "[x]", st.name);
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
      reportIds.audit = res.reportId || null;
      $("btn-audit-export").hidden = !reportIds.audit;

      const wrap = $("aud-summary");
      wrap.replaceChildren();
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
        const isHigh = f.severity === "Critical" || f.severity === "High";
        const tone = isHigh ? "b-fail" : f.severity === "Medium" ? "b-warn" : "b-steel";
        const tok = isHigh ? "[x]" : f.severity === "Medium" ? "[!]" : "[i]";
        head.append(makeBadge(tone, tok, `${f.ruleId} · ${f.severity}`));
        const msg = document.createElement("div");
        msg.textContent = `${f.title}: ${f.detail}`;
        row.append(head, msg);
        if (f.recommendation) {
          const rec = document.createElement("div");
          rec.className = "wb-mute";
          rec.textContent = `Recommendation: ${f.recommendation}`;
          row.appendChild(rec);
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

  function renderBenchChart(buckets) {
    const box = $("bench-chart");
    if (!box) return;
    box.replaceChildren();
    if (!buckets || buckets.length === 0) {
      box.hidden = true;
      return;
    }
    const title = document.createElement("div");
    title.className = "wb-chart-title";
    title.textContent = "[hdr] Latency distribution (ms buckets)";
    box.appendChild(title);

    const W = 720;
    const H = 172;
    const padL = 16;
    const padR = 16;
    const padT = 20;
    const padB = 30;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const maxCount = Math.max(1, ...buckets.map((b) => Number(b.count || 0)));
    const slotW = plotW / buckets.length;
    const barW = Math.min(84, Math.max(8, slotW - 8));

    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("class", "wb-chart-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "HDR latency histogram buckets");

    const axis = document.createElementNS(SVG_NS, "line");
    axis.setAttribute("x1", String(padL));
    axis.setAttribute("y1", String(padT + plotH));
    axis.setAttribute("x2", String(W - padR));
    axis.setAttribute("y2", String(padT + plotH));
    axis.setAttribute("class", "wb-chart-axis");
    svg.appendChild(axis);

    buckets.forEach((b, idx) => {
      const count = Number(b.count || 0);
      const barH = count === 0 ? 1 : Math.max(3, Math.round((count / maxCount) * plotH));
      const x = Math.round(padL + idx * slotW + (slotW - barW) / 2);
      const y = padT + plotH - barH;

      const rect = document.createElementNS(SVG_NS, "rect");
      rect.setAttribute("x", String(x));
      rect.setAttribute("y", String(y));
      rect.setAttribute("width", String(Math.round(barW)));
      rect.setAttribute("height", String(barH));
      rect.setAttribute("rx", "2");
      rect.setAttribute("class", buckets.length > 1 && idx >= Math.floor(buckets.length * 0.75) ? "wb-chart-bar-hi" : "wb-chart-bar");
      svg.appendChild(rect);

      if (count > 0) {
        const val = document.createElementNS(SVG_NS, "text");
        val.setAttribute("x", String(Math.round(x + barW / 2)));
        val.setAttribute("y", String(Math.max(12, y - 5)));
        val.setAttribute("text-anchor", "middle");
        val.setAttribute("class", "wb-chart-val");
        val.textContent = String(count);
        svg.appendChild(val);
      }

      const showLabel =
        buckets.length <= 6 ||
        idx === 0 ||
        idx === buckets.length - 1 ||
        (idx % 2 === 0 && idx < buckets.length - 2);
      if (showLabel) {
        const lbl = document.createElementNS(SVG_NS, "text");
        lbl.setAttribute("x", String(Math.round(x + barW / 2)));
        lbl.setAttribute("y", String(H - 8));
        lbl.setAttribute("text-anchor", "middle");
        lbl.setAttribute("class", "wb-chart-label");
        lbl.textContent = buckets.length === 1
          ? `${Number(b.lowerMs || 0).toFixed(1)} ms`
          : `${Number(b.upperMs || 0).toFixed(1)}`;
        svg.appendChild(lbl);
      }
    });

    box.appendChild(svg);
    box.hidden = false;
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
          count: parseIntOr($("bench-count").value, 50),
          concurrency: parseIntOr($("bench-conc").value, 4),
          pipelineDepth: parseIntOr($("bench-pipeline").value, 1),
          streams: parseIntOr($("bench-streams").value, 1),
          rawEngine: $("bench-raw").checked,
          insecure: $("bench-insecure").checked
        }
      });
      reportIds.bench = res.reportId || null;
      $("btn-bench-export").hidden = !reportIds.bench;

      const wrap = $("bench-output");
      wrap.replaceChildren();
      const grid = document.createElement("div");
      grid.className = "wb-metrics-grid";
      const metrics = [
        ["Sent / OK", `${res.sent} / ${res.succeeded}`],
        ["RPS", `${Number(res.requestsPerSecond || 0).toFixed(1)}`],
        ["p50", `${Number(res.p50Ms || 0).toFixed(2)} ms`],
        ["p90", `${Number(res.p90Ms || 0).toFixed(2)} ms`],
        ["p95", `${Number(res.p95Ms || 0).toFixed(2)} ms`],
        ["p99", `${Number(res.p99Ms || 0).toFixed(2)} ms`],
        ["p99.9", `${Number(res.p999Ms || 0).toFixed(2)} ms`],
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
      const statuses = res.statusCounts || [];
      const errors = res.errorCounts || [];
      if (statuses.length > 0 || errors.length > 0) {
        const breakRow = document.createElement("div");
        breakRow.className = "wb-stage-row";
        if (statuses.length > 0) {
          const stLine = document.createElement("div");
          stLine.className = "wb-mono wb-mute";
          stLine.textContent = "Status codes: " + statuses.map((s) => `${s.key} (${s.count})`).join(", ");
          breakRow.appendChild(stLine);
        }
        if (errors.length > 0) {
          const erLine = document.createElement("div");
          erLine.className = "wb-mono";
          erLine.textContent = "[x] Errors: " + errors.map((e) => `${e.key} (${e.count})`).join("; ");
          breakRow.appendChild(erLine);
        }
        wrap.appendChild(breakRow);
      }
      renderBenchChart(res.buckets || []);
      const hasFailures = Number(res.failed || 0) > 0;
      showToast(hasFailures ? "warn" : "ok",
        `${hasFailures ? "[!]" : "[ok]"} Bench completed: ${res.succeeded}/${res.sent} succeeded at ${Number(res.requestsPerSecond || 0).toFixed(1)} req/s.`);
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("bench-loading").hidden = true;
      $("btn-bench").disabled = false;
    }
  }

  function renderSelectedChainDag() {
    const wrap = $("chain-dag");
    const sel = $("chain-select");
    if (!wrap || !sel) return;
    wrap.replaceChildren();
    const chain = cachedChains.find((c) => c.name === sel.value);
    if (!chain) return;
    for (const st of (chain.steps || [])) {
      const row = document.createElement("div");
      row.className = "wb-stage-row";
      const head = document.createElement("div");
      head.className = "wb-stage-head";
      const badge = makeBadge(st.missing ? "b-fail" : "b-steel", `[${st.number}]`, `${st.method || "REQ"} ${st.name}`);
      const flags = document.createElement("span");
      flags.className = "wb-mono wb-mute";
      flags.textContent = st.stopOnFailure ? "stop-on-fail" : "continue-on-fail";
      head.append(badge, flags);
      const url = document.createElement("div");
      url.className = "wb-mono wb-mute";
      url.textContent = st.url || "(no url)";
      row.append(head, url);
      wrap.appendChild(row);
    }
  }

  async function loadChains() {
    try {
      const res = await apiFetch("/api/chains");
      cachedChains = res.chains || [];
      const sel = $("chain-select");
      if (!sel) return;
      sel.replaceChildren();
      if (cachedChains.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No saved chains in workspace";
        sel.appendChild(opt);
      } else {
        for (const c of cachedChains) {
          const opt = document.createElement("option");
          opt.value = c.name;
          opt.textContent = `${c.name} (${(c.steps || []).length} step(s))`;
          sel.appendChild(opt);
        }
      }
      renderSelectedChainDag();
    } catch (err) {
      showToast("fail", `[x] Failed to load chains: ${err.message}`);
    }
  }

  async function runChain() {
    const name = ($("chain-select").value || "").trim();
    if (!name) { showToast("warn", "[!] Select a saved chain first."); return; }
    $("chain-loading").hidden = false;
    $("btn-chain-run").disabled = true;
    try {
      const res = await apiFetch("/api/chains/run", {
        method: "POST",
        body: {
          name,
          environmentName: $("chain-env").value || null,
          certThumbprint: $("chain-cert").value || null,
          insecure: $("chain-insecure").checked
        }
      });
      reportIds.chain = res.reportId || null;
      $("btn-chain-export").hidden = !reportIds.chain;

      const wrap = $("chain-output");
      wrap.replaceChildren();
      const summary = document.createElement("div");
      summary.className = "wb-stage-row";
      summary.append(makeBadge(res.failed === 0 ? "b-ok" : "b-fail", res.failed === 0 ? "[ok]" : "[x]",
        `${res.chainName} · ${res.passed} passed · ${res.failed} failed · ${res.elapsedMs} ms`));
      wrap.appendChild(summary);

      for (const st of (res.steps || [])) {
        const row = document.createElement("div");
        row.className = "wb-stage-row";
        const head = document.createElement("div");
        head.className = "wb-stage-head";
        head.append(makeBadge(st.passed ? "b-ok" : "b-fail", st.passed ? "[ok]" : "[x]", `${st.label} · ${st.method} ${st.statusCode || "ERR"}`));
        const ms = document.createElement("span");
        ms.className = "wb-mono wb-mute";
        ms.textContent = `${st.elapsedMs} ms`;
        head.append(ms);
        const url = document.createElement("div");
        url.className = "wb-mono wb-mute";
        url.textContent = st.url || "";
        row.append(head, url);
        if (st.error) {
          const errDiv = document.createElement("div");
          errDiv.textContent = `[x] ${st.error}`;
          row.appendChild(errDiv);
        }
        if (st.assertions && st.assertions.length) {
          for (const a of st.assertions) {
            const aDiv = document.createElement("div");
            aDiv.append(makeBadge(a.passed ? "b-ok" : "b-fail", a.passed ? "[ok]" : "[x]",
              a.actual ? `${a.description} (${a.actual})` : a.description));
            row.appendChild(aDiv);
          }
        }
        if (st.captures && st.captures.length) {
          const cap = document.createElement("div");
          cap.className = "wb-mono wb-mute";
          cap.textContent = "Captures: " + st.captures.map((c) => `${c.variable} (${c.ok ? "ok" : c.error || "fail"})`).join(", ");
          row.appendChild(cap);
        }
        if (st.bodyPreview) {
          const pre = document.createElement("pre");
          pre.className = "wb-pre";
          pre.textContent = st.bodyPreview;
          row.appendChild(pre);
        }
        wrap.appendChild(row);
      }
      for (const sk of (res.skipped || [])) {
        const row = document.createElement("div");
        row.className = "wb-stage-row";
        row.append(makeBadge("b-warn", "[!]", `Skipped: ${sk}`));
        wrap.appendChild(row);
      }
      showToast(res.failed === 0 ? "ok" : "warn", `${res.failed === 0 ? "[ok]" : "[!]"} Chain finished (${res.passed} passed, ${res.failed} failed).`);
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("chain-loading").hidden = true;
      $("btn-chain-run").disabled = false;
    }
  }

  async function runInspect() {
    const text = ($("inspect-text").value || "").trim();
    if (!text) { showToast("warn", "[!] Paste a token, PEM block, SAML payload, or OIDC JSON to decode."); return; }
    $("btn-inspect").disabled = true;
    try {
      const res = await apiFetch("/api/inspect", {
        method: "POST",
        body: { text, type: $("inspect-type").value }
      });
      const wrap = $("inspect-output");
      wrap.replaceChildren();
      const head = document.createElement("div");
      head.className = "wb-stage-row";
      head.append(makeBadge("b-ok", `[${(res.kind || "ok").toLowerCase()}]`, res.summary || "Decoded offline"));
      wrap.appendChild(head);

      if (res.warnings && res.warnings.length) {
        const warnRow = document.createElement("div");
        warnRow.className = "wb-stage-row";
        for (const w of res.warnings) {
          const d = document.createElement("div");
          d.append(makeBadge("b-warn", "[!]", w));
          warnRow.appendChild(d);
        }
        wrap.appendChild(warnRow);
      }

      if (res.fields && res.fields.length) {
        const tableWrap = document.createElement("div");
        tableWrap.className = "wb-table-wrap";
        const tbl = document.createElement("table");
        tbl.className = "wb-kv-table";
        const thead = document.createElement("thead");
        const htr = document.createElement("tr");
        const th1 = document.createElement("th"); th1.textContent = "Field";
        const th2 = document.createElement("th"); th2.textContent = "Value";
        htr.append(th1, th2);
        thead.appendChild(htr);
        const tbody = document.createElement("tbody");
        for (const f of res.fields) {
          const tr = document.createElement("tr");
          const td1 = document.createElement("td"); td1.className = "wb-mono"; td1.textContent = f.name;
          const td2 = document.createElement("td"); td2.className = "wb-mono"; td2.textContent = f.value;
          tr.append(td1, td2);
          tbody.appendChild(tr);
        }
        tbl.append(thead, tbody);
        tableWrap.appendChild(tbl);
        wrap.appendChild(tableWrap);
      }

      if (res.asn1Tree && res.asn1Tree.length) {
        const pre = document.createElement("pre");
        pre.className = "wb-pre wb-code-card";
        pre.textContent = res.asn1Tree.map((n) => `${"  ".repeat(n.depth)}${n.tag} (${n.length} B)${n.value ? ": " + n.value : ""}`).join("\n");
        wrap.appendChild(pre);
      }
      showToast("ok", `[ok] Decoded ${(res.kind || "").toUpperCase()} offline.`);
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("btn-inspect").disabled = false;
    }
  }

  async function runCertHealth() {
    const urls = ($("health-urls").value || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    $("health-loading").hidden = false;
    $("btn-health-run").disabled = true;
    try {
      const res = await apiFetch("/api/certs/health", {
        method: "POST",
        body: {
          urls,
          includeStore: $("health-store").checked,
          certThumbprint: $("health-cert").value || null,
          checkRevocation: $("health-revocation").checked,
          warnDays: parseIntOr($("health-warn").value, 30),
          failDays: parseIntOr($("health-fail").value, 14),
          insecure: $("health-insecure").checked
        }
      });
      reportIds.health = res.reportId || null;
      $("btn-health-export").hidden = !reportIds.health;

      const wrap = $("health-output");
      wrap.replaceChildren();
      const grid = document.createElement("div");
      grid.className = "wb-metrics-grid";
      for (const [lbl, val] of [
        ["Healthy", String(res.okCount || 0)],
        ["Expiring Soon", String(res.warnCount || 0)],
        ["Critical / Fail", String(res.failCount || 0)],
        ["Total Checked", String((res.items || []).length)]
      ]) {
        const card = document.createElement("div");
        card.className = "wb-metric";
        const l = document.createElement("div"); l.className = "wb-metric-label"; l.textContent = lbl;
        const v = document.createElement("div"); v.className = "wb-metric-val"; v.textContent = val;
        card.append(l, v);
        grid.appendChild(card);
      }
      wrap.appendChild(grid);

      const tableWrap = document.createElement("div");
      tableWrap.className = "wb-table-wrap";
      const tbl = document.createElement("table");
      tbl.className = "wb-kv-table";
      const thead = document.createElement("thead");
      const htr = document.createElement("tr");
      for (const h of ["Status", "Source", "Days", "Target / Subject", "Detail"]) {
        const th = document.createElement("th"); th.textContent = h; htr.appendChild(th);
      }
      thead.appendChild(htr);
      const tbody = document.createElement("tbody");
      for (const item of (res.items || [])) {
        const tr = document.createElement("tr");
        const tdSt = document.createElement("td");
        const tone = item.status === "ok" ? "b-ok" : item.status === "warn" ? "b-warn" : "b-fail";
        const tok = item.status === "ok" ? "[ok]" : item.status === "warn" ? "[!]" : "[x]";
        tdSt.appendChild(makeBadge(tone, tok, item.status));
        const tdSrc = document.createElement("td"); tdSrc.className = "wb-mono"; tdSrc.textContent = item.source;
        const tdDays = document.createElement("td"); tdDays.className = "wb-mono";
        tdDays.textContent = item.daysRemaining !== undefined && item.daysRemaining !== null ? `${item.daysRemaining} d` : "n/a";
        const tdName = document.createElement("td"); tdName.className = "wb-mono"; tdName.textContent = item.name;
        const tdDet = document.createElement("td"); tdDet.textContent = item.detail || "";
        tr.append(tdSt, tdSrc, tdDays, tdName, tdDet);
        tbody.appendChild(tr);
      }
      tbl.append(thead, tbody);
      tableWrap.appendChild(tbl);
      wrap.appendChild(tableWrap);
      showToast(res.allHealthy ? "ok" : "warn", res.allHealthy ? "[ok] Fleet certificate health check passed." : `[!] ${res.failCount} certificate(s) failed health checks.`);
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("health-loading").hidden = true;
      $("btn-health-run").disabled = false;
    }
  }

  async function runGraphQl(mode) {
    const url = ($("gql-url").value || "").trim();
    if (!url) { showToast("warn", "[!] Enter a GraphQL endpoint URL."); return; }
    const query = ($("gql-query").value || "").trim();
    if (mode !== "introspect" && !query) {
      showToast("warn", "[!] Enter a GraphQL query document.");
      return;
    }
    const headers = parseHeaderLines($("gql-headers") ? $("gql-headers").value : "");
    $("gql-loading").hidden = false;
    $("btn-gql-introspect").disabled = true;
    $("btn-gql-run").disabled = true;
    try {
      const wrap = $("gql-output");
      wrap.replaceChildren();
      if (mode === "introspect") {
        const res = await apiFetch("/api/graphql/introspect", {
          method: "POST",
          body: {
            url,
            headers,
            certThumbprint: $("gql-cert").value || null,
            insecure: $("gql-insecure").checked,
            noProxy: $("gql-no-proxy").checked
          }
        });
        const row = document.createElement("div");
        row.className = "wb-stage-row";
        row.append(makeBadge(res.error || res.hasGraphQlErrors ? "b-warn" : "b-ok", res.error ? "[x]" : "[ok]",
          `HTTP ${res.statusCode || "ERR"} · ${res.elapsedMs} ms`));
        if (res.summary) {
          const preSum = document.createElement("pre");
          preSum.className = "wb-pre";
          preSum.textContent = res.summary;
          row.appendChild(preSum);
        }
        if (res.sdl) {
          const card = document.createElement("div");
          card.className = "rfs-code-card wb-code-card";
          const head = document.createElement("div");
          head.className = "rfs-code-head";
          head.textContent = "schema.graphql (SDL)";
          const pre = document.createElement("pre");
          pre.className = "wb-pre";
          pre.textContent = res.sdl;
          card.append(head, pre);
          row.appendChild(card);
        } else if (res.error || res.rawJson) {
          const pre = document.createElement("pre");
          pre.className = "wb-pre";
          pre.textContent = res.error ? `${res.error}\n${res.rawJson || ""}` : res.rawJson;
          row.appendChild(pre);
        }
        wrap.appendChild(row);
        showToast(res.error ? "warn" : "ok", res.error ? `[!] ${res.error}` : "[ok] Introspected GraphQL schema.");
      } else {
        const res = await apiFetch("/api/graphql/query", {
          method: "POST",
          body: {
            url,
            query,
            variablesJson: ($("gql-vars").value || "").trim() || null,
            operationName: ($("gql-op").value || "").trim() || null,
            headers,
            certThumbprint: $("gql-cert").value || null,
            insecure: $("gql-insecure").checked,
            noProxy: $("gql-no-proxy").checked
          }
        });
        const ok = !res.error && !res.hasGraphQlErrors && res.statusCode >= 200 && res.statusCode < 400;
        const row = document.createElement("div");
        row.className = "wb-stage-row";
        row.append(makeBadge(ok ? "b-ok" : "b-warn", ok ? "[ok]" : "[!]",
          `HTTP ${res.statusCode || "ERR"} · ${res.elapsedMs} ms${res.hasGraphQlErrors ? " · GraphQL errors[]" : ""}`));
        let pretty = res.body || res.error || "(empty body)";
        try { pretty = JSON.stringify(JSON.parse(pretty), null, 2); } catch { }
        const pre = document.createElement("pre");
        pre.className = "wb-pre";
        pre.textContent = pretty;
        row.appendChild(pre);
        wrap.appendChild(row);
        showToast(ok ? "ok" : "warn", ok ? "[ok] GraphQL query succeeded." : "[!] GraphQL response reported errors.");
      }
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("gql-loading").hidden = true;
      $("btn-gql-introspect").disabled = false;
      $("btn-gql-run").disabled = false;
    }
  }

  async function runDiffEnv() {
    const leftBaseUrl = ($("diff-left-url").value || "").trim() || null;
    const rightBaseUrl = ($("diff-right-url").value || "").trim() || null;
    const leftEnv = $("diff-left-env").value || null;
    const rightEnv = $("diff-right-env").value || null;
    const paths = ($("diff-paths").value || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (paths.length > 0 && (!leftBaseUrl || !rightBaseUrl)) {
      showToast("warn", "[!] Enter both Left and Right base URLs when comparing explicit paths.");
      return;
    }
    if (paths.length === 0 && ((!leftBaseUrl && !leftEnv) || (!rightBaseUrl && !rightEnv))) {
      showToast("warn", "[!] Select or enter both Left and Right environments before comparing.");
      return;
    }
    $("diff-loading").hidden = false;
    $("btn-diff-run").disabled = true;
    try {
      const res = await apiFetch("/api/diff-env", {
        method: "POST",
        body: {
          leftBaseUrl,
          rightBaseUrl,
          leftEnv,
          rightEnv,
          paths: paths.length > 0 ? paths : null,
          includeMutations: $("diff-mutations").checked,
          samples: parseIntOr($("diff-samples").value, 1),
          certThumbprint: $("diff-cert").value || null,
          insecure: $("diff-insecure").checked
        }
      });
      reportIds.diff = res.reportId || null;
      $("btn-diff-export").hidden = !reportIds.diff;

      const wrap = $("diff-output");
      wrap.replaceChildren();
      const grid = document.createElement("div");
      grid.className = "wb-metrics-grid";
      for (const [lbl, val] of [
        ["Compared", String(res.comparedCount || 0)],
        ["Parity", String(res.parityCount || 0)],
        ["Breaking", String(res.breakingCount || 0)],
        ["Warnings", String(res.warningCount || 0)],
        ["Skipped", String(res.skippedCount || 0)]
      ]) {
        const card = document.createElement("div");
        card.className = "wb-metric";
        const l = document.createElement("div"); l.className = "wb-metric-label"; l.textContent = lbl;
        const v = document.createElement("div"); v.className = "wb-metric-val"; v.textContent = val;
        card.append(l, v);
        grid.appendChild(card);
      }
      wrap.appendChild(grid);

      for (const op of (res.operations || [])) {
        const row = document.createElement("div");
        row.className = "wb-stage-row";
        const head = document.createElement("div");
        head.className = "wb-stage-head";
        const tone = op.skipped ? "b-steel" : op.highestSeverity === "breaking" ? "b-fail" : op.highestSeverity === "warning" ? "b-warn" : "b-ok";
        const tok = op.skipped ? "[i]" : op.highestSeverity === "breaking" ? "[x]" : op.highestSeverity === "warning" ? "[!]" : "[ok]";
        head.append(makeBadge(tone, tok, `${op.name} · ${op.skipped ? "skipped" : op.highestSeverity}`));
        const st = document.createElement("span");
        st.className = "wb-mono wb-mute";
        st.textContent = op.skipped
          ? (op.skipReason || "skipped")
          : `L:${op.leftStatus || "ERR"} (${Math.round(op.leftP50Ms)}ms) vs R:${op.rightStatus || "ERR"} (${Math.round(op.rightP50Ms)}ms)`;
        head.append(st);
        row.appendChild(head);
        for (const f of (op.findings || [])) {
          const fd = document.createElement("div");
          fd.className = "wb-mono wb-mute";
          fd.textContent = `[${f.severity}] ${f.category}${f.path ? " " + f.path : ""}: ${f.message}`;
          row.appendChild(fd);
        }
        wrap.appendChild(row);
      }
      showToast(res.breakingCount === 0 ? "ok" : "warn",
        res.breakingCount === 0 ? "[ok] Environment comparison found zero breaking drift." : `[!] ${res.breakingCount} breaking drift finding(s) detected.`);
    } catch (err) {
      showToast("fail", `[x] ${err.message}`);
    } finally {
      $("diff-loading").hidden = true;
      $("btn-diff-run").disabled = false;
    }
  }

  async function loadPkiLedger() {
    const dir = ($("pki-dir").value || "./pki").trim();
    const wrap = $("pki-list");
    wrap.replaceChildren();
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
        top.append(makeBadge(cert.revoked ? "b-fail" : "b-ok", cert.revoked ? "[x]" : "[ok]", `CN=${cert.commonName} · ${cert.serialHex}`));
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
    const tabs = Array.from(document.querySelectorAll(".wb-tab"));
    const activate = (btn, shouldFocus) => {
      const target = btn.dataset.tab;
      const changed = btn.getAttribute("aria-selected") !== "true";
      tabs.forEach((b) => {
        const active = b.dataset.tab === target;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
        b.setAttribute("tabindex", active ? "0" : "-1");
      });
      document.querySelectorAll(".wb-panel").forEach((p) => {
        p.classList.toggle("is-active", p.id === `panel-${target}`);
      });
      if (changed) $("wb-scroll").scrollTop = 0;
      if (shouldFocus) btn.focus({ preventScroll: true });
      const bounds = btn.getBoundingClientRect();
      const strip = btn.parentElement.getBoundingClientRect();
      if (bounds.left < strip.left || bounds.right > strip.right) {
        const behavior = matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth";
        btn.scrollIntoView({ behavior, block: "nearest", inline: "nearest" });
      }
    };
    tabs.forEach((btn, idx) => {
      btn.addEventListener("click", () => activate(btn, false));
      btn.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowRight") {
          ev.preventDefault();
          activate(tabs[(idx + 1) % tabs.length], true);
        } else if (ev.key === "ArrowLeft") {
          ev.preventDefault();
          activate(tabs[(idx - 1 + tabs.length) % tabs.length], true);
        } else if (ev.key === "Home") {
          ev.preventDefault();
          activate(tabs[0], true);
        } else if (ev.key === "End") {
          ev.preventDefault();
          activate(tabs[tabs.length - 1], true);
        }
      });
    });
  }

  async function init() {
    let savedTheme = "dark";
    try { savedTheme = localStorage.getItem("certapi-ui-theme") || "dark"; } catch { }
    applyTheme(savedTheme);

    let desiredTheme = document.documentElement.dataset.theme;
    $("theme-toggle").addEventListener("click", () => {
      desiredTheme = desiredTheme === "light" ? "dark" : "light";
      const next = desiredTheme;
      if (!document.startViewTransition || matchMedia("(prefers-reduced-motion: reduce)").matches) {
        applyTheme(next);
      } else {
        document.startViewTransition(() => applyTheme(next));
      }
    });

    wireTabs();
    $("btn-refresh-certs").addEventListener("click", loadCerts);
    $("btn-send").addEventListener("click", runSend);
    $("btn-doctor").addEventListener("click", runDoctor);
    $("doc-http3").addEventListener("change", () => {
      if ($("doc-http3").checked && $("doc-ja4")) $("doc-ja4").checked = false;
    });
    $("doc-ja4").addEventListener("change", () => {
      if ($("doc-ja4").checked && $("doc-http3")) $("doc-http3").checked = false;
    });
    $("btn-audit").addEventListener("click", runAudit);
    $("btn-bench").addEventListener("click", runBench);
    $("btn-chains-refresh").addEventListener("click", loadChains);
    $("chain-select").addEventListener("change", renderSelectedChainDag);
    $("btn-chain-run").addEventListener("click", runChain);
    $("btn-inspect").addEventListener("click", runInspect);
    $("btn-health-run").addEventListener("click", runCertHealth);
    $("btn-gql-introspect").addEventListener("click", () => runGraphQl("introspect"));
    $("btn-gql-run").addEventListener("click", () => runGraphQl("query"));
    $("btn-diff-run").addEventListener("click", runDiffEnv);
    $("btn-pki-list").addEventListener("click", loadPkiLedger);

    $("btn-doctor-export").addEventListener("click", () => exportHtmlReport("doctor"));
    $("btn-audit-export").addEventListener("click", () => exportHtmlReport("audit"));
    $("btn-bench-export").addEventListener("click", () => exportHtmlReport("bench"));
    $("btn-chain-export").addEventListener("click", () => exportHtmlReport("chain"));
    $("btn-health-export").addEventListener("click", () => exportHtmlReport("health"));
    $("btn-diff-export").addEventListener("click", () => exportHtmlReport("diff"));

    $("btn-history-search").addEventListener("click", () => searchHistory(true));
    $("history-search").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") searchHistory(true);
    });
    $("btn-history-prev").addEventListener("click", () => {
      historyOffset = Math.max(0, historyOffset - HISTORY_PAGE_SIZE);
      searchHistory(false);
    });
    $("btn-history-next").addEventListener("click", () => {
      if (historyOffset + HISTORY_PAGE_SIZE < historyTotal) {
        historyOffset += HISTORY_PAGE_SIZE;
        searchHistory(false);
      }
    });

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
        await searchHistory(true);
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
      await Promise.all([loadCerts(), loadWorkspace(), loadChains()]);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
