/* Landing page interactions: quickstart snippet copy and theme switcher */
(function () {
  function initLanding() {
    var snippet = document.getElementById('hl-snippet-compose');
    var copyBtn = document.getElementById('hl-copy-btn');
    var copyLabel = document.getElementById('hl-copy-label');
    var copyDone = document.getElementById('hl-copy-done');
    var copyStatus = document.getElementById('hl-copy-status');
    var resetTimer = null;

    if (copyBtn && copyLabel && copyDone && snippet) {
      copyBtn.addEventListener('click', function () {
        var text = snippet.textContent.trim();
        if (!navigator.clipboard || !navigator.clipboard.writeText || !text) {
          return;
        }
        navigator.clipboard
          .writeText(text)
          .then(function () {
            copyLabel.classList.add('hl-is-hidden');
            copyDone.classList.remove('hl-is-hidden');
            copyBtn.setAttribute('aria-label', 'Copied snippet');
            if (copyStatus) {
              copyStatus.textContent = 'Copied snippet to clipboard.';
            }
            clearTimeout(resetTimer);
            resetTimer = setTimeout(function () {
              copyDone.classList.add('hl-is-hidden');
              copyLabel.classList.remove('hl-is-hidden');
              copyBtn.setAttribute('aria-label', 'Copy snippet');
              if (copyStatus) {
                copyStatus.textContent = '';
              }
            }, 2000);
          })
          .catch(function () {});
      });
    }

    var themeBtn = document.getElementById('hl-theme-btn');
    if (themeBtn) {
      var order = ['light', 'dark', 'system'];
      var labels = { light: 'Theme: Light', dark: 'Theme: Dark', system: 'Theme: System' };
      var icons = {
        light: themeBtn.querySelector('[data-hl-theme-icon="light"]'),
        dark: themeBtn.querySelector('[data-hl-theme-icon="dark"]'),
        system: themeBtn.querySelector('[data-hl-theme-icon="system"]'),
      };

      function getMode() {
        var saved = localStorage.getItem('color-theme');
        return order.indexOf(saved) !== -1 ? saved : 'system';
      }

      function renderMode(mode) {
        order.forEach(function (m) {
          if (!icons[m]) return;
          if (m === mode) {
            icons[m].removeAttribute('hidden');
          } else {
            icons[m].setAttribute('hidden', '');
          }
        });
        themeBtn.setAttribute('title', labels[mode]);
        themeBtn.setAttribute('aria-label', labels[mode]);
      }

      renderMode(getMode());

      themeBtn.addEventListener('click', function () {
        var current = getMode();
        var next = order[(order.indexOf(current) + 1) % order.length];
        localStorage.setItem('color-theme', next);
        if (typeof setTheme === 'function') {
          setTheme(next);
        } else {
          var resolved =
            next === 'system'
              ? window.matchMedia('(prefers-color-scheme: dark)').matches
                ? 'dark'
                : 'light'
              : next;
          document.documentElement.classList.remove('light', 'dark');
          document.documentElement.classList.add(resolved);
          document.documentElement.style.colorScheme = resolved;
        }
        renderMode(next);
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initLanding);
  } else {
    initLanding();
  }
})();
