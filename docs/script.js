// certapi project page: theme switch (LX 263 dark default / LX 512 light opt-in), copy buttons, and the seal's two runs.
(function () {
  var root = document.documentElement;
  var still = matchMedia('(prefers-reduced-motion: reduce)');
  var schemeMeta = document.querySelector('meta[name="color-scheme"]');
  var themeColorMeta = document.querySelector('meta[name="theme-color"]');
  var themeBtn = document.getElementById('theme-toggle');

  function syncTheme(mode) {
    var normalized = (mode === 'light' || mode === 'dayshift') ? 'light' : 'dark';
    if (normalized === 'light') {
      root.dataset.theme = 'light';
    } else {
      delete root.dataset.theme;
    }
    if (schemeMeta) schemeMeta.content = normalized;
    if (themeColorMeta) themeColorMeta.content = normalized === 'light' ? '#F5F7F9' : '#050507';
    if (themeBtn) themeBtn.setAttribute('aria-pressed', String(normalized === 'light'));
    return normalized;
  }

  // Initialize from saved preference (dark is explicit default).
  try {
    var saved = localStorage.getItem('rfs-theme');
    if (saved === 'light' || saved === 'dayshift') syncTheme('light');
    else syncTheme('dark');
  } catch (e) { syncTheme('dark'); }

  if (themeBtn) {
    themeBtn.addEventListener('click', function (e) {
      var isLight = root.dataset.theme === 'light' || root.dataset.theme === 'dayshift';
      var next = isLight ? 'dark' : 'light';
      var apply = function () {
        syncTheme(next);
        try { localStorage.setItem('rfs-theme', next); } catch (err) {}
      };
      if (!document.startViewTransition || still.matches) return apply();
      var x = e.clientX || innerWidth - 40, y = e.clientY || 32;
      var r = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
      document.startViewTransition(apply).ready.then(function () {
        root.animate({ clipPath: ['circle(0 at ' + x + 'px ' + y + 'px)', 'circle(' + r + 'px at ' + x + 'px ' + y + 'px)'] },
          { duration: 180, easing: 'cubic-bezier(.2,.7,.2,1)', pseudoElement: '::view-transition-new(root)' });
      });
    });
  }

  // Copy buttons with accessible live-region feedback and failure handling.
  document.querySelectorAll('.copy').forEach(function (b) {
    b.addEventListener('click', function () {
      var status = b.parentElement ? b.parentElement.querySelector('[data-copy-status]') : null;
      if (!navigator.clipboard) {
        if (status) status.textContent = 'Clipboard unavailable; select and copy the command manually.';
        return;
      }
      navigator.clipboard.writeText(b.dataset.copy).then(function () {
        b.textContent = 'Copied';
        if (status) status.textContent = 'Install command copied to clipboard.';
        setTimeout(function () { b.textContent = 'Copy'; }, 1600);
      }).catch(function () {
        if (status) status.textContent = 'Could not copy automatically; copy the command manually.';
      });
    });
  });

  // The seal: replay the run with the certificate, or the same URL without one.
  var seal = document.getElementById('seal');
  var runs = document.getElementById('runs');
  if (!seal || !runs) return;
  runs.hidden = false;
  runs.querySelectorAll('button').forEach(function (b) {
    b.addEventListener('click', function () {
      seal.dataset.run = b.dataset.run;
      runs.querySelectorAll('button').forEach(function (o) { o.setAttribute('aria-pressed', String(o === b)); });
      seal.classList.remove('play');
      void seal.offsetWidth;
      seal.classList.add('play');
    });
  });

  // On a desktop pointer the rings turn a few degrees against each other, like a rose engine.
  var art = seal.querySelector('.seal-art');
  if (!art || still.matches || !matchMedia('(hover: hover) and (pointer: fine)').matches) return;
  var hero = document.querySelector('.hero'), raf = 0, turn = 0;
  hero.addEventListener('pointermove', function (e) {
    var r = art.getBoundingClientRect();
    turn = Math.max(-1, Math.min(1, (e.clientX - (r.left + r.width / 2)) / (r.width))) * 6;
    if (!raf) raf = requestAnimationFrame(function () { art.style.setProperty('--turn', turn.toFixed(2) + 'deg'); raf = 0; });
  });
  hero.addEventListener('pointerleave', function () { art.style.setProperty('--turn', '0deg'); });
})();
