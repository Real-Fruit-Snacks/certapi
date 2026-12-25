(function () {
  var root = document.documentElement;
  var colorMeta = document.querySelector('meta[name="color-scheme"]');
  var themeBtn = document.querySelector('[data-action="toggle-theme"]');
  function updateThemeUi() {
    var isLight = root.getAttribute('data-theme') === 'light';
    if (colorMeta) colorMeta.setAttribute('content', isLight ? 'light' : 'dark');
    if (themeBtn) themeBtn.textContent = isLight ? 'Dark theme' : 'Light theme';
  }
  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      root.setAttribute('data-theme', next);
      updateThemeUi();
    });
    updateThemeUi();
  }
  var printBtn = document.querySelector('[data-action="print"]');
  if (printBtn) {
    printBtn.addEventListener('click', function () { window.print(); });
  }
  var search = document.getElementById('report-filter');
  var filterBtns = Array.prototype.slice.call(document.querySelectorAll('[data-filter-bucket]'));
  var rows = Array.prototype.slice.call(document.querySelectorAll('tbody tr[data-bucket]'));
  var activeBucket = 'all';
  function applyFilters() {
    var q = search ? search.value.trim().toLowerCase() : '';
    rows.forEach(function (tr) {
      var bucket = tr.getAttribute('data-bucket') || '';
      var bucketOk = activeBucket === 'all' || bucket === activeBucket;
      var textOk = q.length === 0 || (tr.textContent || '').toLowerCase().indexOf(q) !== -1;
      if (bucketOk && textOk) tr.classList.remove('is-hidden');
      else tr.classList.add('is-hidden');
    });
  }
  if (search) search.addEventListener('input', applyFilters);
  filterBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      activeBucket = btn.getAttribute('data-filter-bucket') || 'all';
      filterBtns.forEach(function (b) {
        b.classList.toggle('is-active', b === btn);
        b.setAttribute('aria-pressed', String(b === btn));
      });
      applyFilters();
    });
  });
})();
