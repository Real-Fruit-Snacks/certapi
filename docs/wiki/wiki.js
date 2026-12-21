// certapi Handbook runtime: Cyclorama Dawn LX 263/512 theme toggle, Ctrl+K / `/` instant
// full-text search, copy buttons with semantic toasts, scrollspy TOC, Interactive CLI Command
// Builder, and Interactive mTLS Failure Triage Tree. Zero innerHTML, zero native popups.
(function () {
  var root = document.documentElement;
  var still = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)');
  var $ = function (id) { return document.getElementById(id); };
  var isSingleFile = document.body && document.body.dataset.singleFile === 'true';

  // ---- Theme (LX 263 Dark default; LX 512 Light opt-in) ----
  function currentTheme() { return root.dataset.theme === 'light' ? 'light' : 'dark'; }
  function applyTheme(next) {
    if (next === 'light') root.dataset.theme = 'light';
    else delete root.dataset.theme;
    var isDark = currentTheme() === 'dark';
    var cs = document.querySelector('meta[name="color-scheme"]');
    if (cs) cs.content = isDark ? 'dark' : 'light';
    var tc = document.querySelector('meta[name="theme-color"]');
    if (tc) tc.content = isDark ? '#050507' : '#F5F7F9';
    var btn = $('theme-toggle');
    if (btn) {
      btn.title = isDark ? 'Use light theme' : 'Use dark theme';
      btn.setAttribute('aria-label', btn.title);
    }
  }
  var themeBtn = $('theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', function (e) {
      var next = currentTheme() === 'dark' ? 'light' : 'dark';
      var flip = function () {
        applyTheme(next);
        try {
          localStorage.setItem('rfs-theme', next);
          localStorage.setItem('color-scheme', next);
        } catch (err) {}
      };
      if (!document.startViewTransition || (still && still.matches)) return flip();
      var br = themeBtn.getBoundingClientRect();
      var x = e.clientX || (br.left + br.width / 2);
      var y = e.clientY || (br.top + br.height / 2);
      var r = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
      var vt = document.startViewTransition(flip);
      var anim = vt.ready.then(function () {
        return root.animate(
          { clipPath: ['circle(0 at ' + x + 'px ' + y + 'px)', 'circle(' + r + 'px at ' + x + 'px ' + y + 'px)'] },
          { duration: 480, easing: 'cubic-bezier(.2,.7,.2,1)', pseudoElement: '::view-transition-new(root)' }
        ).finished;
      });
      Promise.allSettled([anim, vt.updateCallbackDone, vt.finished]);
    });
  }
  window.addEventListener('storage', function (e) {
    if (e.key === 'rfs-theme' || e.key === 'color-scheme') {
      applyTheme(e.newValue === 'light' || e.newValue === 'dayshift' ? 'light' : 'dark');
    }
  });
  try {
    var saved = localStorage.getItem('rfs-theme') || localStorage.getItem('color-scheme');
    if (saved === 'light' || saved === 'dayshift') applyTheme('light');
    else applyTheme('dark');
  } catch (err) {
    applyTheme(currentTheme());
  }

  // ---- Mobile sidebar drawer ----
  var menuBtn = $('wiki-menu-btn');
  var sidebar = $('wiki-sidebar');
  if (menuBtn && sidebar) {
    menuBtn.addEventListener('click', function () {
      var open = sidebar.classList.toggle('is-open');
      menuBtn.setAttribute('aria-expanded', String(open));
      if (open) {
        var scroller = $('wiki-scroll');
        scroller.scrollTo({ top: 0, behavior: 'instant' });
        var current = sidebar.querySelector('[aria-current="page"], .is-active, a, button');
        if (current) current.focus({ preventScroll: true });
      }
    });
    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape' || !sidebar.classList.contains('is-open') || document.querySelector('dialog[open]')) return;
      sidebar.classList.remove('is-open');
      menuBtn.setAttribute('aria-expanded', 'false');
      menuBtn.focus();
    });
  }

  // ---- Semantic toast notifications ----
  var toastRegion = $('toast-region');
  var toastSr = $('toast-sr');
  function showToast(kind, tag, message) {
    if (toastSr) { toastSr.textContent = ''; toastSr.textContent = message; }
    if (!toastRegion) return;
    if (typeof toastRegion.showPopover === 'function') {
      try { if (!toastRegion.matches(':popover-open')) toastRegion.showPopover(); } catch (e) {}
    }
    var item = document.createElement('div');
    item.className = 'rfs-toast is-' + kind;
    var msg = document.createElement('span');
    msg.className = 'rfs-toast-msg';
    var k = document.createElement('span');
    k.className = 'k';
    k.textContent = tag + ' ';
    msg.appendChild(k);
    msg.appendChild(document.createTextNode(message));
    var close = document.createElement('button');
    close.type = 'button';
    close.className = 'rfs-toast-close';
    close.setAttribute('aria-label', 'Dismiss notification');
    close.textContent = 'x';
    item.appendChild(msg);
    item.appendChild(close);
    toastRegion.appendChild(item);
    var remove = function () {
      if (item.parentNode) item.parentNode.removeChild(item);
      if (toastRegion.childElementCount === 0 && typeof toastRegion.hidePopover === 'function') {
        try { toastRegion.hidePopover(); } catch (e) {}
      }
    };
    close.addEventListener('click', remove);
    setTimeout(remove, 2400);
  }

  function copyText(text, btn) {
    var done = function (ok) {
      // Keep the button and its keyboard focus stable. The live toast announces the result.
      var block = btn.closest('.rfs-code-card');
      var code = block && block.querySelector('pre code');
      if (!ok && code && code.textContent === text) {
        var range = document.createRange();
        range.selectNodeContents(code);
        window.getSelection().removeAllRanges();
        window.getSelection().addRange(range);
      }
      showToast(ok ? 'ok' : 'warn', ok ? '[ok]' : '[!]', ok ? 'Copied to clipboard.' : 'Copy manually from the code block.');
    };
    var fallback = function () {
      try {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.className = 'wiki-copy-helper';
        document.body.appendChild(ta);
        ta.select();
        return document.execCommand('copy');
      } catch (e) { return false; }
      finally {
        if (ta) ta.remove();
        btn.focus({ preventScroll: true });
      }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(fallback()); });
    } else {
      done(fallback());
    }
  }

  function appendShellTokens(parent, cmd) {
    var parts = String(cmd || '').split(/("[^"]*"|'[^']*'|\s+)/);
    var seenCmd = false;
    var seenSub = false;
    parts.forEach(function (tok) {
      if (!tok) return;
      if (/^\s+$/.test(tok)) {
        parent.appendChild(document.createTextNode(tok));
        return;
      }
      var cls = '';
      if ((tok.charAt(0) === '"' && tok.charAt(tok.length - 1) === '"') ||
          (tok.charAt(0) === "'" && tok.charAt(tok.length - 1) === "'")) {
        cls = 'rfs-tok-str';
      } else if (!seenCmd && (tok === 'certapi' || tok === 'certapi.exe')) {
        seenCmd = true;
        cls = 'rfs-tok-fn';
      } else if (tok.charAt(0) === '-') {
        cls = 'rfs-tok-kw';
      } else if (/^(https?|wss?|mqtts?):\/\//.test(tok)) {
        cls = 'rfs-tok-str';
      } else if (seenCmd && !seenSub) {
        seenSub = true;
        cls = 'rfs-tok-fn';
      }
      if (cls) {
        var sp = document.createElement('span');
        sp.className = cls;
        sp.textContent = tok;
        parent.appendChild(sp);
      } else {
        parent.appendChild(document.createTextNode(tok));
      }
    });
  }

  document.querySelectorAll('.wiki-copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var codeEl = btn.closest('.rfs-code-card') && btn.closest('.rfs-code-card').querySelector('pre code');
      var text = btn.dataset.copy || (codeEl ? codeEl.textContent : '');
      copyText(text, btn);
    });
  });

  // ---- Single-file navigation switcher ----
  function showSingleFileView(slug, anchor) {
    if (!isSingleFile) return;
    var panels = document.querySelectorAll('.sf-panel');
    var found = false;
    panels.forEach(function (p) {
      var match = p.dataset.slug === slug;
      p.hidden = !match;
      if (match) found = true;
    });
    if (!found && panels.length > 0) panels[0].hidden = false;
    document.querySelectorAll('.sf-nav-btn').forEach(function (b) {
      b.classList.toggle('is-active', b.dataset.slug === slug);
    });
    var scroller = $('wiki-scroll');
    if (anchor) {
      var target = document.getElementById(anchor);
      if (target) target.scrollIntoView({ behavior: 'auto', block: 'start' });
      else if (scroller) scroller.scrollTop = 0;
    } else if (scroller) {
      scroller.scrollTop = 0;
    }
    if (sidebar) sidebar.classList.remove('is-open');
    if (menuBtn) menuBtn.setAttribute('aria-expanded', 'false');
    try { history.replaceState(null, '', '#' + encodeURIComponent(slug) + (anchor ? '/' + encodeURIComponent(anchor) : '')); } catch (e) {}
  }

  if (isSingleFile) {
    document.querySelectorAll('.sf-nav-btn').forEach(function (b) {
      b.addEventListener('click', function () { showSingleFileView(b.dataset.slug, null); });
    });
    document.addEventListener('click', function (e) {
      var a = e.target && e.target.closest ? e.target.closest('a[data-sf-slug]') : null;
      if (!a) return;
      e.preventDefault();
      showSingleFileView(a.dataset.sfSlug, a.dataset.sfAnchor || null);
    });
    var initHash = (window.location.hash || '').replace(/^#/, '');
    if (initHash) {
      var parts = initHash.split('/');
      showSingleFileView(decodeURIComponent(parts[0]), parts[1] ? decodeURIComponent(parts[1]) : null);
    }
  }

  // ---- Scrollspy for right-rail TOC ----
  var tocLinks = Array.prototype.slice.call(document.querySelectorAll('.wiki-toc a[href^="#"]'));
  var scrollEl = $('wiki-scroll');
  if (tocLinks.length > 0 && scrollEl) {
    var headings = tocLinks.map(function (a) {
      return { link: a, el: document.getElementById(a.getAttribute('href').slice(1)) };
    }).filter(function (x) { return !!x.el; });
    var updateSpy = function () {
      var top = scrollEl.getBoundingClientRect().top + 80;
      var active = headings[0];
      for (var i = 0; i < headings.length; i++) {
        if (headings[i].el.getBoundingClientRect().top <= top) active = headings[i];
        else break;
      }
      headings.forEach(function (h) { h.link.classList.toggle('is-active', h === active); });
    };
    scrollEl.addEventListener('scroll', updateSpy, { passive: true });
    updateSpy();
  }

  // ---- Instant Ctrl+K / `/` Full-Text Search ----
  var searchDialog = $('search-dialog');
  var searchInput = $('search-input');
  var searchResults = $('search-results');
  var searchCount = $('search-count');
  var searchOpenBtn = $('search-open-btn');
  var searchCloseBtn = $('search-close-btn');
  var searchIndex = null;
  var selectedIdx = 0;

  function loadSearchIndex() {
    if (searchIndex) return Promise.resolve(searchIndex);
    if (window.__CERTAPI_WIKI_INDEX) {
      searchIndex = window.__CERTAPI_WIKI_INDEX;
      return Promise.resolve(searchIndex);
    }
    var embedded = $('wiki-search-data');
    if (embedded && embedded.textContent) {
      try {
        searchIndex = JSON.parse(embedded.textContent);
        return Promise.resolve(searchIndex);
      } catch (e) {}
    }
    return fetch('./search-index.json').then(function (r) { return r.json(); }).then(function (data) {
      searchIndex = data;
      return data;
    }).catch(function () {
      searchIndex = [];
      return [];
    });
  }

  function scoreEntry(entry, query, terms) {
    var q = query.toLowerCase();
    var title = (entry.title || '').toLowerCase();
    var sec = (entry.section || '').toLowerCase();
    var body = (entry.text || '').toLowerCase();
    var flags = (entry.flags || '').toLowerCase();
    var score = 0;
    if (title.indexOf(q) >= 0) score += 40;
    if (sec.indexOf(q) >= 0) score += 28;
    if (flags.indexOf(q) >= 0) score += 32;
    if (body.indexOf(q) >= 0) score += 14;
    var allHit = true;
    for (var i = 0; i < terms.length; i++) {
      var t = terms[i];
      var hit = false;
      if (title.indexOf(t) >= 0) { score += 12; hit = true; }
      if (sec.indexOf(t) >= 0) { score += 9; hit = true; }
      if (flags.indexOf(t) >= 0) { score += 10; hit = true; }
      if (body.indexOf(t) >= 0) { score += 3; hit = true; }
      if (!hit) allHit = false;
    }
    if (terms.length > 1 && allHit) score += 20;
    return score;
  }

  function makeSnippet(text, query) {
    if (!text) return '';
    if (text.length <= 155) return text;
    var idx = text.toLowerCase().indexOf(query.toLowerCase());
    if (idx < 0) idx = 0;
    var start = Math.max(0, idx - 45);
    var slice = text.slice(start, start + 155).trim();
    return (start > 0 ? '...' : '') + slice + (start + 155 < text.length ? '...' : '');
  }

  function renderSearch(query) {
    if (!searchResults) return;
    while (searchResults.firstChild) searchResults.removeChild(searchResults.firstChild);
    var q = (query || '').trim();
    loadSearchIndex().then(function (entries) {
      var hits;
      if (!q) {
        hits = entries.slice(0, 12);
      } else {
        var terms = q.toLowerCase().split(/\s+/).filter(Boolean);
        hits = [];
        for (var i = 0; i < entries.length; i++) {
          var s = scoreEntry(entries[i], q, terms);
          if (s > 0) hits.push({ entry: entries[i], score: s });
        }
        hits.sort(function (a, b) { return b.score - a.score; });
        hits = hits.slice(0, 24).map(function (h) { return h.entry; });
      }
      selectedIdx = 0;
      if (searchCount) searchCount.textContent = hits.length + (hits.length === 1 ? ' match' : ' matches');
      if (hits.length === 0) {
        var empty = document.createElement('p');
        empty.className = 'hit-snip wiki-search-empty';
        empty.textContent = 'No handbook sections matched "' + q + '". Try a command (doctor, diff-env, mcp) or flag (--html-report, --safe-mode).';
        searchResults.appendChild(empty);
        return;
      }
      hits.forEach(function (item, idx) {
        var el = document.createElement(isSingleFile ? 'button' : 'a');
        el.className = 'wiki-search-hit' + (idx === 0 ? ' is-selected' : '');
        if (isSingleFile) {
          el.type = 'button';
          el.addEventListener('click', function () {
            if (searchDialog) searchDialog.close();
            showSingleFileView(item.slug, item.anchor || null);
          });
        } else {
          el.href = item.href;
          el.addEventListener('click', function () { if (searchDialog) searchDialog.close(); });
        }
        var top = document.createElement('div');
        top.className = 'hit-top';
        var t = document.createElement('span');
        t.className = 'hit-title';
        t.textContent = item.title;
        var sec = document.createElement('span');
        sec.className = 'hit-sec';
        sec.textContent = item.section || item.slug;
        top.appendChild(t);
        top.appendChild(sec);
        var sn = document.createElement('div');
        sn.className = 'hit-snip';
        sn.textContent = makeSnippet(item.text, q);
        el.appendChild(top);
        el.appendChild(sn);
        searchResults.appendChild(el);
      });
    });
  }

  function openSearch() {
    if (!searchDialog) return;
    if (!searchDialog.open) searchDialog.showModal();
    if (searchInput) { searchInput.focus(); searchInput.select(); }
    renderSearch(searchInput ? searchInput.value : '');
  }

  if (searchOpenBtn) searchOpenBtn.addEventListener('click', openSearch);
  if (searchCloseBtn && searchDialog) searchCloseBtn.addEventListener('click', function () { searchDialog.close(); });
  if (searchDialog) {
    searchDialog.addEventListener('click', function (e) {
      if (e.target === searchDialog) searchDialog.close();
    });
  }
  if (searchInput) {
    searchInput.addEventListener('input', function () { renderSearch(searchInput.value); });
    searchInput.addEventListener('keydown', function (e) {
      var items = searchResults ? searchResults.querySelectorAll('.wiki-search-hit') : [];
      if (e.key === 'ArrowDown' && items.length) {
        e.preventDefault();
        selectedIdx = (selectedIdx + 1) % items.length;
      } else if (e.key === 'ArrowUp' && items.length) {
        e.preventDefault();
        selectedIdx = (selectedIdx - 1 + items.length) % items.length;
      } else if (e.key === 'Enter' && items[selectedIdx]) {
        e.preventDefault();
        items[selectedIdx].click();
        return;
      } else {
        return;
      }
      items.forEach(function (el, i) { el.classList.toggle('is-selected', i === selectedIdx); });
      if (items[selectedIdx]) items[selectedIdx].scrollIntoView({ block: 'nearest' });
    });
  }
  document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      openSearch();
      return;
    }
    if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
      var tag = (document.activeElement && document.activeElement.tagName || '').toLowerCase();
      if (tag !== 'input' && tag !== 'textarea' && tag !== 'select') {
        e.preventDefault();
        openSearch();
      }
    }
  });

  // ---- Interactive Visual CLI Command Builder ----
  var builderRoot = $('cli-builder');
  if (builderRoot) {
    var TASKS = [
      { id: 'send', label: 'send', target: 'https://api.corp/v1/orders', chapter: '07-Building-Requests', supportsCert: true, supportsProxy: true, supportsOut: ['default', 'json', 'pretty'], note: 'One-off mTLS HTTP/1.1, HTTP/2, or HTTP/3 request.' },
      { id: 'doctor', label: 'doctor', target: 'https://api.corp/health', chapter: '23-Troubleshooting', supportsCert: true, supportsProxy: true, supportsOut: ['default', 'json', 'html'], note: 'Stage-by-stage URL, proxy, DNS, TCP, TLS, accepted-CA, and HTTP diagnosis.' },
      { id: 'audit', label: 'audit', target: 'https://api.corp/v1/orders', chapter: '30-Security-Audit-and-HTML-Reports', supportsCert: true, supportsProxy: false, supportsOut: ['default', 'json', 'sarif', 'html'], note: 'TLS/mTLS, security header, CORS, and Post-Quantum posture audit.' },
      { id: 'inspect', label: 'inspect', target: '.\\client.pem', chapter: '31-Offline-Auth-Inspector-and-Cert-Health', supportsCert: false, supportsProxy: false, supportsOut: ['default', 'json'], note: '100% offline JWT, SAML 2.0, X.509/CRL/OCSP/ASN.1, SPNEGO/NTLM, and OIDC decoder.' },
      { id: 'certs', label: 'certs --health', target: 'https://api.corp', chapter: '31-Offline-Auth-Inspector-and-Cert-Health', supportsCert: false, supportsProxy: false, supportsOut: ['default', 'json', 'prometheus', 'html'], note: 'Fleet certificate expiry radar across Windows store and remote TLS targets.' },
      { id: 'diff-env', label: 'diff-env', target: 'https://staging.corp', chapter: '33-Contract-Drift-and-GraphQL', supportsCert: true, supportsProxy: true, supportsOut: ['default', 'json', 'junit', 'html'], note: 'Cross-environment contract drift and latency regression radar.' },
      { id: 'graphql', label: 'graphql', target: 'https://api.corp/graphql', chapter: '33-Contract-Drift-and-GraphQL', supportsCert: true, supportsProxy: true, supportsOut: ['default', 'json'], note: 'First-class mTLS GraphQL introspection, query, and WS/SSE subscriptions.' },
      { id: 'mcp', label: 'mcp', target: 'api.corp', chapter: '20-MCP-Server', supportsCert: true, supportsProxy: true, supportsOut: ['default', 'print-claude', 'print-codex'], note: 'DLP-safe MCP server (stdio or loopback Streamable HTTP) for AI agents.' },
      { id: 'batch', label: 'batch', target: 'urls.txt', chapter: '35-High-Throughput-Batch-Bench-and-SDKs', supportsCert: true, supportsProxy: true, supportsOut: ['default', 'ndjson'], note: 'Stream URLs or NDJSON requests through one warm pooled mTLS process.' },
      { id: 'bench', label: 'bench', target: 'https://api.corp/health', chapter: '35-High-Throughput-Batch-Bench-and-SDKs', supportsCert: true, supportsProxy: true, supportsOut: ['default', 'json', 'html'], note: 'Pooled, pipelined, or multiplexed HTTP/2 load testing with HdrHistogram.' },
      { id: 'cassette', label: 'cassette', target: 'smoke.certsnap', chapter: '32-Git-Workspaces-and-Cassettes', supportsCert: true, supportsProxy: true, supportsOut: ['default', 'json'], note: 'Record, inspect, replay, and diff redacted .certsnap time-travel archives.' },
      { id: 'workspace', label: 'workspace', target: '.\\api-workspace', chapter: '32-Git-Workspaces-and-Cassettes', supportsCert: false, supportsProxy: false, supportsOut: ['default', 'json'], note: 'Git-native plain-text .http / .env / gitignored .env.local folder workspaces.' }
    ];

    var state = {
      task: 'doctor',
      target: 'https://api.corp/health',
      certSource: 'store-user',
      certValue: 'CN=My Client',
      proxyMode: 'system',
      proxyUrl: 'http://proxy.corp:8080',
      safeMode: false,
      ja4: false,
      http3: false,
      insecure: false,
      mcpPresetSafe: true,
      mcpDryRun: false,
      mcpHttp: false,
      output: 'default'
    };

    var taskContainer = $('b-tasks');
    var targetInput = $('b-target');
    var certSrcSel = $('b-cert-source');
    var certValInput = $('b-cert-value');
    var proxySel = $('b-proxy-mode');
    var proxyInput = $('b-proxy-url');
    var outSel = $('b-output');
    var safeChk = $('b-safe-mode');
    var ja4Chk = $('b-ja4');
    var http3Chk = $('b-http3');
    var insecureChk = $('b-insecure');
    var mcpSafeChk = $('b-mcp-safe');
    var mcpDryChk = $('b-mcp-dry');
    var mcpHttpChk = $('b-mcp-http');
    var mcpExtras = $('b-mcp-extras');
    var codeEl = $('b-code');
    var copyBtn = $('b-copy');
    var explainEl = $('b-explain');
    var chapterLink = $('b-chapter-link');
    var noteEl = $('b-note');

    function quote(v) {
      if (/[\s&;|`$()<>'"@#{}[\],]/.test(v)) {
        return "'" + v.replace(/'/g, "''") + "'";
      }
      return v;
    }

    function renderBuilder() {
      var t = TASKS.filter(function (x) { return x.id === state.task; })[0] || TASKS[0];
      if (mcpExtras) mcpExtras.hidden = t.id !== 'mcp';
      if (ja4Chk && ja4Chk.parentElement) ja4Chk.parentElement.hidden = !(t.id === 'doctor' || t.id === 'audit');
      if (http3Chk && http3Chk.parentElement) http3Chk.parentElement.hidden = !(t.id === 'send' || t.id === 'doctor');
      if (certSrcSel && certSrcSel.parentElement) certSrcSel.parentElement.hidden = !t.supportsCert;
      if (certValInput && certValInput.parentElement) certValInput.parentElement.hidden = !t.supportsCert || state.certSource === 'none';
      if (proxySel && proxySel.parentElement) proxySel.parentElement.hidden = !t.supportsProxy;
      if (proxyInput && proxyInput.parentElement) proxyInput.parentElement.hidden = !t.supportsProxy || state.proxyMode !== 'explicit';
      if (outSel) {
        if (t.supportsOut.indexOf(state.output) < 0) {
          state.output = 'default';
          outSel.value = 'default';
        }
        Array.prototype.slice.call(outSel.options).forEach(function (opt) {
          var ok = t.supportsOut.indexOf(opt.value) >= 0;
          opt.disabled = !ok;
          opt.hidden = !ok;
        });
      }

      var tokens = [{ cls: 'rfs-tok-fn', text: 'certapi' }];
      var explanations = [];
      function addFlag(flag, val, desc) {
        tokens.push({ cls: 'rfs-tok-kw', text: flag });
        if (val !== null && val !== undefined && val !== '') {
          tokens.push({ cls: 'rfs-tok-str', text: quote(val) });
        }
        explanations.push({ flag: val ? flag + ' ' + quote(val) : flag, desc: desc });
      }

      if (state.safeMode) {
        addFlag('--safe-mode', null, 'Corporate read-only mode: blocks mutations, protocol writes, and active probes (exit 2).');
      }

      var target = (state.target || t.target).trim();
      if (t.id === 'certs') {
        tokens.push({ cls: 'rfs-tok-fn', text: 'certs' });
        addFlag('--health', null, 'Audit local Windows store and remote TLS endpoint expiry windows.');
        if (target) addFlag('--target', target, 'Remote https:// endpoint to probe for expiry and trust.');
      } else if (t.id === 'diff-env') {
        tokens.push({ cls: 'rfs-tok-fn', text: 'diff-env' });
        addFlag('--paths', '/health,/v1/orders', 'Explicit safe read-only paths to compare.');
        addFlag('--left-url', target, 'Left baseline environment URL.');
        addFlag('--right-url', 'https://prod.corp', 'Right candidate environment URL.');
        addFlag('--fail-on', 'breaking', 'Exit 1 when breaking status, schema, CORS, or TLS drift occurs.');
      } else if (t.id === 'graphql') {
        tokens.push({ cls: 'rfs-tok-fn', text: 'graphql' });
        tokens.push({ cls: 'rfs-tok-fn', text: 'query' });
        tokens.push({ cls: 'rfs-tok-str', text: quote(target) });
        tokens.push({ cls: 'rfs-tok-str', text: '"query { me { id name } }"' });
        explanations.push({ flag: 'graphql query', desc: 'Execute a GraphQL query over mutual TLS (read-only allowed in --safe-mode).' });
      } else if (t.id === 'mcp') {
        tokens.push({ cls: 'rfs-tok-fn', text: 'mcp' });
        addFlag('--allow', target.replace(/^https?:\/\//, '').split('/')[0] || 'api.corp', 'Host allowlist boundary enforced on every tool call.');
        if (state.mcpPresetSafe) addFlag('--preset', 'safe', 'Enables --read-only, --redact-pii, --summarize-above 16k, and --max-calls 100.');
        if (state.mcpDryRun) addFlag('--dry-run', null, 'Validates policies and returns redacted request previews without network I/O.');
        if (state.mcpHttp) addFlag('--http', '8833', 'Serve loopback-only Streamable HTTP at http://127.0.0.1:8833/mcp (zero admin rights).');
      } else if (t.id === 'batch') {
        tokens.push({ cls: 'rfs-tok-fn', text: 'batch' });
        tokens.push({ cls: 'rfs-tok-str', text: quote(target) });
        addFlag('-c', '16', 'Run 16 parallel workers over one warm mTLS connection pool.');
        addFlag('--stats', null, 'Print RPS and p50/p90/p99 latency summary to stderr.');
      } else if (t.id === 'bench') {
        tokens.push({ cls: 'rfs-tok-fn', text: 'bench' });
        tokens.push({ cls: 'rfs-tok-str', text: quote(target) });
        addFlag('-n', '1000', 'Total measured requests using fixed-memory HdrHistogram.');
        addFlag('-c', '20', 'Concurrent workers.');
        addFlag('--warmup', '2', 'Discard first 2 seconds so TLS/connection pool is warm.');
      } else if (t.id === 'cassette') {
        tokens.push({ cls: 'rfs-tok-fn', text: 'cassette' });
        tokens.push({ cls: 'rfs-tok-fn', text: 'record' });
        tokens.push({ cls: 'rfs-tok-str', text: quote(target) });
        addFlag('--url', 'https://api.corp/health', 'Target endpoint to capture into a redacted .certsnap archive.');
      } else if (t.id === 'workspace') {
        tokens.push({ cls: 'rfs-tok-fn', text: 'workspace' });
        tokens.push({ cls: 'rfs-tok-fn', text: state.safeMode ? 'status' : 'export-dir' });
        tokens.push({ cls: 'rfs-tok-str', text: quote(target) });
        explanations.push({ flag: state.safeMode ? 'workspace status' : 'workspace export-dir', desc: state.safeMode ? 'Inspect Git folder workspace health and .gitignore safety.' : 'Export workspace into plain-text .http/.env files with gitignored .env.local.' });
      } else {
        tokens.push({ cls: 'rfs-tok-fn', text: t.id });
        tokens.push({ cls: 'rfs-tok-str', text: quote(target) });
        explanations.push({ flag: 'certapi ' + t.id, desc: t.note });
      }

      var warningNote = '';
      if (t.supportsCert && state.certSource !== 'none') {
        var cv = (state.certValue || 'CN=My Client').trim();
        if (state.certSource === 'store-user') {
          addFlag('--cert', cv, 'Pick client certificate from CurrentUser\\My; Windows signs the handshake without exporting the key.');
        } else if (state.certSource === 'store-machine') {
          addFlag('--cert', cv, 'Pick client certificate from LocalMachine\\My.');
          addFlag('--store', 'LocalMachine', 'Search both LocalMachine\\My and CurrentUser\\My stores.');
        } else if (state.certSource === 'pfx') {
          addFlag('--cert-file', cv.indexOf('.') >= 0 ? cv : '.\\client.pfx', 'Load client certificate and private key from a .pfx/.p12 file.');
        } else if (state.certSource === 'pem') {
          var pemFile = cv.indexOf('.') >= 0 ? cv : '.\\client.pem';
          if (t.id === 'audit') {
            addFlag('--cert-file', pemFile, 'Load combined PEM (certificate + private key) for security audit.');
            warningNote = '`certapi audit` takes a combined PEM (cert + key in one file) or `.pfx` via `--cert-file`. Separate `--key-file` is supported by `send`, `doctor`, `diff-env`, `graphql`, `mcp`, `batch`, `bench`, and `cassette`.';
          } else {
            var keyFile = /\.(pem|crt|cer)$/i.test(pemFile) ? pemFile.replace(/\.(pem|crt|cer)$/i, '.key') : '.\\client.key';
            addFlag('--cert-file', pemFile, 'Load PEM leaf/chain certificate.');
            addFlag('--key-file', keyFile, 'Load matching separate PEM private key.');
          }
        } else if (state.certSource === 'pkcs11') {
          warningNote = 'Direct --pkcs11-module signing applies to `certapi token --client-auth private_key_jwt`, `certapi pki`, and `certapi certs --providers`. For Windows SChannel mTLS handshakes, install the smart-card/YubiKey CNG minidriver and select Windows Store (--cert + CERTAPI_CERT_PIN).';
          addFlag('--cert', cv, 'Use Windows CNG smart-card/HSM certificate in CurrentUser\\My (set CERTAPI_CERT_PIN for headless runs).');
        }
      }

      if (t.supportsProxy) {
        if (state.proxyMode === 'explicit') addFlag('--proxy', state.proxyUrl || 'http://proxy.corp:8080', 'Route through this explicit HTTP/SOCKS proxy.');
        else if (state.proxyMode === 'noproxy') addFlag('--no-proxy', null, 'Bypass system/PAC proxy and connect directly.');
      }

      if (state.ja4 && t.id === 'doctor') addFlag('--ja4', null, 'Include JA3/JA4/JA4S TLS fingerprints and Post-Quantum X25519MLKEM768 probe.');
      if (state.ja4 && t.id === 'audit' && !state.safeMode) addFlag('--probe-pq', null, 'Actively probe TLS 1.3 Post-Quantum X25519MLKEM768 support.');
      if (state.http3 && (t.id === 'send' || t.id === 'doctor')) addFlag('--http3', null, 'Connect over QUIC / HTTP/3 (requires msquic.dll beside certapi.exe, direct connections only).');
      if (state.insecure && t.supportsCert) addFlag('--insecure', null, 'Ignore server certificate errors (for internal/untrusted CAs; prefer certapi trust add or --ca-file).');

      if (state.output === 'json' && t.supportsOut.indexOf('json') >= 0) addFlag('--json', null, 'Emit machine-readable JSON to stdout.');
      else if (state.output === 'ndjson' && t.id === 'batch') addFlag('--ndjson', null, 'Emit one NDJSON result object per completed request.');
      else if (state.output === 'pretty' && t.id === 'send') addFlag('--pretty', null, 'Pretty-print JSON/XML response body.');
      else if (state.output === 'html' && t.supportsOut.indexOf('html') >= 0) addFlag('--html-report', t.id + '-report.html', 'Write a self-contained, hash-locked Cyclorama Dawn offline HTML5 report.');
      else if (state.output === 'sarif' && t.id === 'audit') { addFlag('--sarif', 'audit.sarif', 'Write GitHub Code Scanning SARIF 2.1.0 report.'); addFlag('--fail-on', 'high', 'Exit 1 on high or critical findings.'); }
      else if (state.output === 'junit' && t.id === 'diff-env') addFlag('--junit', 'drift.xml', 'Write redacted JUnit XML report for CI test viewers.');
      else if (state.output === 'prometheus' && t.id === 'certs') addFlag('--prometheus', null, 'Emit Prometheus exposition metrics for certificate expiry.');
      else if (state.output === 'print-claude' && t.id === 'mcp') addFlag('--print-config', 'claude', 'Print Claude Desktop / Claude Code JSON config block and exit.');
      else if (state.output === 'print-codex' && t.id === 'mcp') addFlag('--print-config', 'codex', 'Print Codex TOML config block for ~/.codex/config.toml and exit.');

      if (codeEl) {
        while (codeEl.firstChild) codeEl.removeChild(codeEl.firstChild);
        var plainParts = [];
        tokens.forEach(function (tk, i) {
          if (i > 0) codeEl.appendChild(document.createTextNode(' '));
          var sp = document.createElement('span');
          sp.className = tk.cls;
          sp.textContent = tk.text;
          codeEl.appendChild(sp);
          plainParts.push(tk.text);
        });
        if (copyBtn) copyBtn.dataset.copy = plainParts.join(' ');
      }

      if (explainEl) {
        while (explainEl.firstChild) explainEl.removeChild(explainEl.firstChild);
        explanations.forEach(function (item) {
          var row = document.createElement('div');
          row.className = 'builder-explain-row';
          var c = document.createElement('code');
          c.textContent = item.flag;
          var d = document.createElement('span');
          d.textContent = item.desc;
          row.appendChild(c);
          row.appendChild(d);
          explainEl.appendChild(row);
        });
      }

      if (noteEl) {
        while (noteEl.firstChild) noteEl.removeChild(noteEl.firstChild);
        appendBacktickText(noteEl, warningNote || t.note);
        noteEl.hidden = false;
      }

      if (chapterLink) {
        chapterLink.textContent = 'Read chapter';
        chapterLink.setAttribute('aria-label', 'Read chapter ' + t.chapter.replace(/-/g, ' '));
        if (isSingleFile) {
          chapterLink.href = '#' + t.chapter;
          chapterLink.dataset.sfSlug = t.chapter;
        } else {
          chapterLink.href = t.chapter + '.html';
        }
      }
    }

    if (taskContainer) {
      TASKS.forEach(function (t) {
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'builder-task-btn';
        b.textContent = t.label;
        b.setAttribute('aria-pressed', String(t.id === state.task));
        b.addEventListener('click', function () {
          document.querySelectorAll('.builder-grid .builder-panel').forEach(function (panel) {
            panel.scrollTop = 0;
          });
          state.task = t.id;
          state.target = t.target;
          state.output = 'default';
          if (targetInput) targetInput.value = t.target;
          if (outSel) outSel.value = 'default';
          taskContainer.querySelectorAll('.builder-task-btn').forEach(function (o) {
            o.setAttribute('aria-pressed', String(o === b));
          });
          renderBuilder();
        });
        taskContainer.appendChild(b);
      });
    }

    if (targetInput) targetInput.addEventListener('input', function () { state.target = targetInput.value; renderBuilder(); });
    if (certSrcSel) certSrcSel.addEventListener('change', function () { state.certSource = certSrcSel.value; renderBuilder(); });
    if (certValInput) certValInput.addEventListener('input', function () { state.certValue = certValInput.value; renderBuilder(); });
    if (proxySel) proxySel.addEventListener('change', function () { state.proxyMode = proxySel.value; renderBuilder(); });
    if (proxyInput) proxyInput.addEventListener('input', function () { state.proxyUrl = proxyInput.value; renderBuilder(); });
    if (outSel) outSel.addEventListener('change', function () { state.output = outSel.value; renderBuilder(); });
    if (safeChk) safeChk.addEventListener('change', function () { state.safeMode = safeChk.checked; renderBuilder(); });
    if (ja4Chk) ja4Chk.addEventListener('change', function () { state.ja4 = ja4Chk.checked; renderBuilder(); });
    if (http3Chk) http3Chk.addEventListener('change', function () { state.http3 = http3Chk.checked; renderBuilder(); });
    if (insecureChk) insecureChk.addEventListener('change', function () { state.insecure = insecureChk.checked; renderBuilder(); });
    if (mcpSafeChk) mcpSafeChk.addEventListener('change', function () { state.mcpPresetSafe = mcpSafeChk.checked; renderBuilder(); });
    if (mcpDryChk) mcpDryChk.addEventListener('change', function () { state.mcpDryRun = mcpDryChk.checked; renderBuilder(); });
    if (mcpHttpChk) mcpHttpChk.addEventListener('change', function () { state.mcpHttp = mcpHttpChk.checked; renderBuilder(); });

    renderBuilder();
  }

  function appendBacktickText(parent, text) {
    var parts = String(text || '').split('`');
    for (var i = 0; i < parts.length; i++) {
      if (!parts[i]) continue;
      if (i % 2 === 1) {
        var c = document.createElement('code');
        c.textContent = parts[i];
        parent.appendChild(c);
      } else {
        parent.appendChild(document.createTextNode(parts[i]));
      }
    }
  }

  // ---- Interactive mTLS Failure Triage Tree ----
  var triageRoot = $('mtls-triage');
  if (triageRoot) {
    var SYMPTOMS = [
      { id: 'no-cert', tag: '[400]', title: '400 No required SSL certificate was sent', sub: 'TLS connected, but the server says no client certificate arrived.' },
      { id: 'untrusted', tag: '[tls]', title: 'Untrusted root or TLS inspection proxy', sub: 'Server certificate chain fails validation or corporate proxy intercepts TLS.' },
      { id: 'proxy-407', tag: '[407]', title: 'Proxy 407 or works in browser only', sub: 'Browser reaches the API fine, but CLI fails proxy auth or picks a different route.' },
      { id: 'handshake', tag: '[x]', title: 'TLS handshake reset or protocol failure', sub: 'Connection drops during TLS negotiation, SNI mismatch, or smart-card PIN stall.' },
      { id: 'cors', tag: '[cors]', title: 'CORS blocked on mTLS browser request', sub: 'Frontend fetch fails preflight or cannot read headers with credentials.' },
      { id: 'expired', tag: '[!]', title: 'Expired, revoked, or wrong-EKU certificate', sub: 'Certificate exists in Windows store but is skipped, expired, or rejected.' }
    ];

    var NODES = {
      'no-cert': {
        question: 'Run `certapi doctor <url> --cert "CN=..."`. Does the TLS stage say a client certificate was presented?',
        cmd: 'certapi doctor https://api.corp/health --cert "CN=My Client"',
        chapter: '23-Troubleshooting',
        choices: [
          { label: 'No — "NONE of your certificates are issued by any of those authorities"', next: 'no-cert-issuer' },
          { label: 'No — doctor says TLS is being intercepted by a middlebox', next: 'untrusted-mitm' },
          { label: 'Yes — presented, yet server still returns 400/403', next: 'no-cert-eku' }
        ]
      },
      'no-cert-issuer': {
        verdict: 'Issuer mismatch between your store and the server CertificateRequest list',
        detail: 'Windows SChannel only sends a client certificate whose issuing CA appears in the server\'s CertificateRequest authority list. Compare `certapi certs --client-auth-only` against the authorities doctor printed, check `--store LocalMachine`, or request enrollment from the exact CA the server advertised.',
        cmd: 'certapi certs --store LocalMachine --client-auth-only --valid-only',
        chapter: '06-Certificates-and-mTLS'
      },
      'no-cert-eku': {
        verdict: 'Certificate sent, rejected at application / EKU / mapping layer',
        detail: 'Inspect the certificate\'s Extended Key Usage (Client Authentication 1.3.6.1.5.5.7.3.2), Subject/SAN mapping, and revocation status. Some gateways also drop client certs across a non-mTLS proxy hop.',
        cmd: 'certapi certs --inspect "CN=My Client" --check-revocation',
        chapter: '06-Certificates-and-mTLS'
      },
      'untrusted': {
        question: 'Inspect the server chain printed by `certapi doctor --ja4`. Who signed the server certificate?',
        cmd: 'certapi doctor https://api.corp/health --ja4',
        chapter: '23-Troubleshooting',
        choices: [
          { label: 'Corporate TLS inspection proxy (Zscaler / Netskope / BlueCoat)', next: 'untrusted-mitm' },
          { label: 'Internal corporate CA not in Windows Trusted Root store', next: 'untrusted-ca' },
          { label: 'Self-signed lab or appliance certificate', next: 'untrusted-pin' }
        ]
      },
      'untrusted-mitm': {
        verdict: 'TLS interception proxy strips mutual-TLS client certificates',
        detail: 'An SSL-inspecting proxy terminates TLS in the middle, so your Windows client certificate never reaches the origin server. Request a TLS-bypass / direct exception for that internal host, or test bypassing the proxy with `--no-proxy` / `--noproxy`.',
        cmd: 'certapi doctor https://api.corp/health --cert "CN=My Client" --no-proxy',
        chapter: '23-Troubleshooting'
      },
      'untrusted-ca': {
        verdict: 'Supply the private CA bundle with --ca-file (no admin rights needed)',
        detail: 'Pass your organization\'s root/intermediate PEM bundle via `--ca-file` (or set `caFiles` in `certapi.config.json`) instead of disabling verification globally with `--insecure`.',
        cmd: 'certapi send https://api.corp/health --cert "CN=My Client" --ca-file .\\corp-root.pem',
        chapter: '27-Configuration'
      },
      'untrusted-pin': {
        verdict: 'Pin the exact server certificate by thumbprint or public key',
        detail: 'Use `certapi trust add` to pin a single host\'s leaf certificate or public key in your workspace without using `--insecure`.',
        cmd: 'certapi trust add https://api.internal:8443',
        chapter: '06-Certificates-and-mTLS'
      },
      'proxy-407': {
        question: 'Run `certapi proxy <url>`. Do Windows WinHTTP/PAC and .NET agree on the proxy?',
        cmd: 'certapi proxy https://api.corp/health',
        chapter: '23-Troubleshooting',
        choices: [
          { label: 'No — Windows PAC picked a different proxy than .NET', next: 'proxy-pac' },
          { label: 'Yes — proxy answers 407 Proxy Authentication Required', next: 'proxy-auth' }
        ]
      },
      'proxy-pac': {
        verdict: 'Pin the resolved proxy with --proxy (or bypass with --no-proxy) in certapi.config.json',
        detail: 'Run `certapi proxy <url>` to see the exact proxy WinHTTP computed from WPAD/PAC, then pass `--proxy` (or `--no-proxy` for internal hosts) or pin it in a named `certapi.config.json` profile.',
        cmd: 'certapi doctor https://api.corp/health --proxy http://proxy.corp:8080',
        chapter: '27-Configuration'
      },
      'proxy-auth': {
        verdict: 'Check Negotiate/NTLM proxy credentials or explicit --proxy-user',
        detail: 'On domain-joined Windows, `certapi` sends your current Windows credentials automatically for Negotiate/NTLM proxies. For basic/separate proxy credentials, pass `--proxy-user` (or environment config) and inspect proxy challenges with `doctor`.',
        cmd: 'certapi doctor https://api.corp/health --proxy http://proxy.corp:8080',
        chapter: '23-Troubleshooting'
      },
      'handshake': {
        question: 'Where does the TLS handshake fail?',
        cmd: 'certapi tls api.corp:443 --cert "CN=My Client"',
        chapter: '23-Troubleshooting',
        choices: [
          { label: 'Hangs or fails on smart card / YubiKey / HSM signing', next: 'handshake-pin' },
          { label: 'Protocol version, cipher, or SNI mismatch', next: 'handshake-tls' },
          { label: 'Fails in another Windows process on this machine', next: 'handshake-etw' }
        ]
      },
      'handshake-pin': {
        verdict: 'Supply CERTAPI_CERT_PIN ahead of time for headless CNG smart-card keys',
        detail: 'Smart-card/HSM CNG providers pop a modal PIN prompt or fail in non-interactive shells. Set `CERTAPI_CERT_PIN` in the environment (avoiding shell history) and verify the provider with `certapi certs --providers`.',
        cmd: 'certapi certs --providers',
        chapter: '34-Local-PKI-and-Hardware-Keys'
      },
      'handshake-tls': {
        verdict: 'Inspect protocol floor, SNI host, and wire trace',
        detail: 'Check whether the server requires TLS 1.2/1.3 (`--tls-min`), an explicit `--sni` hostname behind a load balancer, or run with `--trace` to capture stack events without admin rights.',
        cmd: 'certapi --trace doctor https://api.corp/health --tls-min 1.2',
        chapter: '23-Troubleshooting'
      },
      'handshake-etw': {
        verdict: 'Trace SChannel / .NET TLS handshakes zero-proxy with certapi trace',
        detail: 'Stream Windows ETW SChannel and CAPI2 events filtered by process or PID without modifying proxy settings or certificates.',
        cmd: 'certapi trace --process dotnet --errors-only --capi2 --duration 20',
        chapter: '34-Local-PKI-and-Hardware-Keys'
      },
      'cors': {
        question: 'Run `certapi cors` with `--credentials --preflight-without-cert`. Which step fails?',
        cmd: 'certapi cors https://api.corp/v1/orders --origin https://app.corp -X POST --credentials --preflight-without-cert --cert "CN=My Client"',
        chapter: '21-CLI-Reference',
        choices: [
          { label: 'OPTIONS preflight fails at TLS / 401 before CORS headers arrive', next: 'cors-preflight' },
          { label: 'Server returns Access-Control-Allow-Origin: * with credentials', next: 'cors-star' }
        ]
      },
      'cors-preflight': {
        verdict: 'Browsers send CORS preflights without credentials (and often without client certs)',
        detail: 'Configure your gateway (IIS, nginx, YARP, APIM) to allow unauthenticated `OPTIONS` preflights or optional client certificates on preflight routes, and generate an exact allowlist config with `--suggest`.',
        cmd: 'certapi cors https://api.corp/v1/orders --origin https://app.corp --credentials --suggest nginx',
        chapter: '21-CLI-Reference'
      },
      'cors-star': {
        verdict: 'Credentialed mTLS requests require an exact reflected Origin + Vary: Origin',
        detail: 'Fetch forbids `Access-Control-Allow-Origin: *` whenever `credentials: "include"` is used (which browsers require to attach client certificates). Echo only allowlisted origins with `Access-Control-Allow-Credentials: true` and `Vary: Origin`.',
        cmd: 'certapi cors https://api.corp/v1/orders --audit --origin https://app.corp --cert "CN=My Client"',
        chapter: '21-CLI-Reference'
      },
      'expired': {
        question: 'Audit local store and endpoint expiry across your fleet.',
        cmd: 'certapi certs --health --target https://api.corp --warn-days 30 --fail-days 14',
        chapter: '31-Offline-Auth-Inspector-and-Cert-Health',
        choices: [
          { label: 'Local client certificate is expired or expiring soon', next: 'expired-local' },
          { label: 'Revocation (CRL/OCSP) check failed on restricted network', next: 'expired-rev' }
        ]
      },
      'expired-local': {
        verdict: 'Inspect renewal details and automate CI expiry alerts',
        detail: 'Run `certapi certs --inspect` to view SANs, thumbprint, and CNG provider, and wire `certapi certs --health --fail-days 14 --html-report cert-health.html` into scheduled checks.',
        cmd: 'certapi certs --health --warn-days 30 --fail-days 14 --html-report cert-health.html',
        chapter: '31-Offline-Auth-Inspector-and-Cert-Health'
      },
      'expired-rev': {
        verdict: 'Air-gapped networks often block external CRL/OCSP AIA URLs',
        detail: 'Decode the CRL or OCSP response offline with `certapi inspect`, or test with `--revocation offline` when external CDP/OCSP endpoints cannot be reached from the workstation.',
        cmd: 'certapi doctor https://api.corp/health --cert "CN=My Client" --revocation offline',
        chapter: '06-Certificates-and-mTLS'
      }
    };

    var symGrid = $('t-symptoms');
    var stageEl = $('t-stage');
    var currentSymptom = 'no-cert';
    var trail = ['no-cert'];

    // A shared grid measures every step at the reader’s text size. Only the
    // current step is exposed to pointer, keyboard and assistive technology.
    var steps = new Map();
    function makeStep(nodeId) {
      var node = NODES[nodeId];
      var card = document.createElement('div');
      card.className = 'triage-card';

      var trailBar = document.createElement('div');
      trailBar.className = 'triage-trail';
      var badge = document.createElement('span');
      badge.className = 'rfs-badge ' + (node.verdict ? 'b-ok' : 'b-beacon');
      var bk = document.createElement('span');
      bk.className = 'k';
      bk.textContent = node.verdict ? '[diagnosis]' : '[step 1]';
      badge.appendChild(bk);
      badge.appendChild(document.createTextNode(node.verdict ? ' Root cause & fix' : ' Narrow the failure'));
      trailBar.appendChild(badge);
      var backBtn = document.createElement('button');
      backBtn.type = 'button';
      backBtn.className = 'rfs-btn rfs-btn-outline rfs-btn-sm';
      backBtn.textContent = 'Back one step';
      backBtn.addEventListener('click', function () { trail.pop(); renderTriage(true); });
      trailBar.appendChild(backBtn);
      card.appendChild(trailBar);

      var heading = document.createElement('h2');
      heading.className = 'triage-heading';
      heading.tabIndex = -1;
      appendBacktickText(heading, node.verdict || node.question);
      card.appendChild(heading);

      if (node.detail) {
        var p = document.createElement('p');
        p.className = 'triage-body';
        appendBacktickText(p, node.detail);
        card.appendChild(p);
      }

      if (node.cmd) {
        var codeCard = document.createElement('div');
        codeCard.className = 'rfs-code-card';
        var head = document.createElement('div');
        head.className = 'rfs-code-head';
        var cb = document.createElement('span');
        cb.className = 'rfs-badge b-steel';
        var ck = document.createElement('span');
        ck.className = 'k';
        ck.textContent = '[powershell]';
        cb.appendChild(ck);
        cb.appendChild(document.createTextNode(' Run this command'));
        var cbtn = document.createElement('button');
        cbtn.type = 'button';
        cbtn.className = 'rfs-btn rfs-btn-outline rfs-btn-sm wiki-copy-btn';
        cbtn.textContent = 'Copy';
        cbtn.addEventListener('click', function () { copyText(node.cmd, cbtn); });
        head.appendChild(cb);
        head.appendChild(cbtn);
        var pre = document.createElement('pre');
        pre.className = 'rfs-code-block';
        var code = document.createElement('code');
        appendShellTokens(code, node.cmd);
        pre.appendChild(code);
        codeCard.appendChild(head);
        codeCard.appendChild(pre);
        card.appendChild(codeCard);
      }

      if (node.choices && node.choices.length) {
        var chWrap = document.createElement('div');
        chWrap.className = 'triage-choices';
        node.choices.forEach(function (ch) {
          var btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'rfs-btn rfs-btn-outline';
          btn.textContent = ch.label;
          btn.addEventListener('click', function () {
            trail.push(ch.next);
            renderTriage(true);
          });
          chWrap.appendChild(btn);
        });
        card.appendChild(chWrap);
      }

      if (node.chapter) {
        var link = document.createElement('a');
        link.className = 'rfs-btn rfs-btn-steel rfs-btn-sm triage-link';
        link.textContent = 'Open handbook chapter';
        link.setAttribute('aria-label', 'Open handbook chapter ' + node.chapter.replace(/-/g, ' '));
        if (isSingleFile) {
          link.href = '#' + node.chapter;
          link.dataset.sfSlug = node.chapter;
        } else {
          link.href = node.chapter + '.html';
        }
        card.appendChild(link);
      }

      card.setAttribute('inert', '');
      stageEl.appendChild(card);
      steps.set(nodeId, { card: card, heading: heading, label: bk, back: backBtn });
    }

    function renderTriage(focusStep) {
      if (!stageEl) return;
      if (!steps.size) Object.keys(NODES).forEach(makeStep);
      var current = trail[trail.length - 1];
      var active = steps.get(current);
      if (!active) return;
      steps.forEach(function (entry, id) {
        entry.card.toggleAttribute('inert', id !== current);
      });
      active.back.disabled = trail.length < 2;
      if (!NODES[current].verdict) active.label.textContent = '[step ' + trail.length + ']';
      if (focusStep) active.heading.focus();
    }

    if (symGrid) {
      SYMPTOMS.forEach(function (sym) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'triage-symptom-btn';
        btn.setAttribute('aria-pressed', String(sym.id === currentSymptom));
        var bdg = document.createElement('span');
        bdg.className = 'rfs-badge b-beacon';
        var k = document.createElement('span');
        k.className = 'k';
        k.textContent = sym.tag;
        bdg.appendChild(k);
        var t = document.createElement('span');
        t.className = 'sym-title';
        t.textContent = sym.title;
        var s = document.createElement('span');
        s.className = 'sym-sub';
        s.textContent = sym.sub;
        btn.appendChild(bdg);
        btn.appendChild(t);
        btn.appendChild(s);
        btn.addEventListener('click', function () {
          currentSymptom = sym.id;
          trail = [sym.id];
          symGrid.querySelectorAll('.triage-symptom-btn').forEach(function (o) {
            o.setAttribute('aria-pressed', String(o === btn));
          });
          renderTriage();
        });
        symGrid.appendChild(btn);
      });
    }
    renderTriage();
  }
})();
