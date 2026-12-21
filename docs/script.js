(() => {
'use strict';

const $ = selector => document.querySelector(selector);
const root = document.documentElement;
const themeButton = $('#theme');
const reduced = matchMedia('(prefers-reduced-motion: reduce)');

function setTheme(name) {
  root.dataset.theme = name;
  const src = name === 'light' ? 'assets/screenshot-light.png' : 'assets/screenshot.png';
  $('#screenshot').src = src;
  $('.screen').href = src;
  $('#seal-still').href = 'art/seal-still-' + name + '.svg';
  $('#seal-download').href = 'assets/seal-' + name + '.svg';
  $('[name=color-scheme]').content = name;
  $('[name=theme-color]').content = name === 'light' ? '#F5F7F9' : '#050507';
  themeButton.ariaLabel = themeButton.title = name === 'light' ? 'Use dark theme' : 'Use light theme';
}
let desiredTheme = root.dataset.theme;
let changingTheme = false;

async function renderTheme() {
  if (changingTheme) return;
  changingTheme = true;
  try {
    // Keep a single reveal in flight. Rapid input only changes the destination.
    while (desiredTheme !== root.dataset.theme) {
      const next = desiredTheme;
      if (reduced.matches || !document.startViewTransition || document.hidden) {
        setTheme(next);
        break;
      }
      const rect = themeButton.getBoundingClientRect();
      const x = rect.left + rect.width / 2, y = rect.top + rect.height / 2;
      const radius = Math.ceil(Math.hypot(Math.max(x, innerWidth-x), Math.max(y, innerHeight-y)));
      const transition = document.startViewTransition(() => setTheme(next));
      try {
        await transition.ready;
        root.animate({clipPath: [0,radius].map(r => 'circle(' + r + 'px at ' + x + 'px ' + y + 'px)')},
          {duration: 440, easing: 'ease-out', pseudoElement: '::view-transition-new(root)'});
      } catch { /* A hidden page can skip the reveal. */ }
      await transition.finished;
    }
  } catch {
    setTheme(desiredTheme);
  } finally {
    changingTheme = false;
  }
}
themeButton.addEventListener('click', () => {
  desiredTheme = desiredTheme === 'dark' ? 'light' : 'dark';
  try {
    localStorage.setItem('rfs-theme', desiredTheme);
    localStorage.setItem('color-scheme', desiredTheme);
  } catch {}
  renderTheme();
});
window.addEventListener('storage', e => {
  if (['rfs-theme','color-scheme'].includes(e.key) && ['light','dark'].includes(e.newValue)) {
    desiredTheme = e.newValue;
    if (!changingTheme) setTheme(desiredTheme);
  }
});

setTheme(root.dataset.theme);
const diagram = $('#seal');
const runs = $('#runs');
runs.hidden = false;
for (const button of runs.querySelectorAll('button')) {
  button.addEventListener('click', () => {
    diagram.dataset.run = button.dataset.run;
    for (const item of runs.querySelectorAll('button')) {
      item.setAttribute('aria-pressed', String(item === button));
    }
    diagram.classList.remove('play');
    if (!reduced.matches) {
      void diagram.offsetWidth;
      diagram.classList.add('play');
    }
  });
}
const copy = $('.copy'), status = $('#copy-status');
const label = RFS.reserveLabel(copy.querySelector('span'), 'Copied', 'Selected');
let reset, latestCopy = 0;
copy.addEventListener('click', async () => {
  const command = $('.rfs-code-block code');
  clearTimeout(reset);
  const attempt = ++latestCopy;
  try {
    await navigator.clipboard.writeText(command.textContent);
    if (attempt !== latestCopy) return;
    label.textContent = 'Copied';
    status.textContent = 'Copied the Scoop command.';
  } catch {
    if (attempt !== latestCopy) return;
    const range = document.createRange();
    range.selectNodeContents(command);
    getSelection().removeAllRanges();
    getSelection().addRange(range);
    label.textContent = 'Selected';
    status.textContent = 'Clipboard unavailable. The command is selected for manual copying.';
  }
  reset = setTimeout(() => {
    label.textContent = 'Copy';
    status.textContent = '';
  }, 2500);
});

})();
