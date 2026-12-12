/* Docs chrome interactions: mobile sidebar drawer, TOC progress rails, and popover */
(function () {
  function initDocsChrome() {
    var sidebar = document.getElementById('hl-docs-sidebar');
    var toggleBtn = document.querySelector('[data-hl-sidebar-toggle]');
    var backdrop = document.querySelector('[data-hl-sidebar-backdrop]');
    var mobileToc = document.querySelector('[data-hl-mobile-toc]');
    var mqDesktopSidebar = window.matchMedia('(min-width: 768px)');

    function setSidebarOpen(open) {
      if (!sidebar || !toggleBtn) return;
      sidebar.setAttribute('data-open', open ? 'true' : 'false');
      if (backdrop) backdrop.setAttribute('data-open', open ? 'true' : 'false');
      toggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open && mobileToc) mobileToc.removeAttribute('open');
    }

    if (toggleBtn && sidebar) {
      toggleBtn.addEventListener('click', function () {
        var isOpen = sidebar.getAttribute('data-open') === 'true';
        setSidebarOpen(!isOpen);
      });
    }
    if (backdrop) {
      backdrop.addEventListener('click', function () {
        setSidebarOpen(false);
      });
    }
    if (mqDesktopSidebar && mqDesktopSidebar.addEventListener) {
      mqDesktopSidebar.addEventListener('change', function (e) {
        if (e.matches) setSidebarOpen(false);
      });
    }
    document.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      if (sidebar && sidebar.getAttribute('data-open') === 'true') {
        setSidebarOpen(false);
        if (toggleBtn) toggleBtn.focus();
      }
      if (mobileToc && mobileToc.hasAttribute('open')) {
        mobileToc.removeAttribute('open');
      }
    });

    var tracks = Array.from(document.querySelectorAll('[data-hl-toc-track]'))
      .map(function (wrap) {
        var thumb = wrap.querySelector('.hl-toc-thumb');
        var progress = wrap.querySelector('.hl-toc-progress');
        var rail = wrap.querySelector('.hl-toc-rail');
        var scrollBox = wrap.closest('.hl-toc-scroll, .hl-subbar-toc-panel');
        var links = Array.from(wrap.querySelectorAll('a.hl-toc-link[href^="#"]'));
        var entries = links
          .map(function (link) {
            var id = decodeURIComponent(link.getAttribute('href').slice(1));
            return { link: link, target: document.getElementById(id) };
          })
          .filter(function (item) {
            return item.target;
          });
        return {
          wrap: wrap,
          thumb: thumb,
          progress: progress,
          rail: rail,
          scrollBox: scrollBox,
          entries: entries,
        };
      })
      .filter(function (t) {
        return t.entries.length && t.thumb && t.progress && t.rail;
      });

    var rafId = null;

    function updateTrack(track) {
      var wrap = track.wrap;
      if (wrap.offsetParent === null) return;
      var entries = track.entries;

      var navHeight =
        parseFloat(
          getComputedStyle(document.documentElement).getPropertyValue('--hextra-navbar-height')
        ) || 64;
      var subbar = document.querySelector('.hl-subbar');
      var subbarHeight =
        subbar && subbar.offsetParent !== null ? subbar.getBoundingClientRect().height : 0;
      var topBand = navHeight + subbarHeight + 36;
      var bottomBand = window.innerHeight * 0.68;
      var atBottom =
        window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 4;

      var activeIndices = [];
      if (atBottom) {
        activeIndices.push(entries.length - 1);
      } else {
        var currentIdx = 0;
        for (var i = 0; i < entries.length; i++) {
          var rect = entries[i].target.getBoundingClientRect();
          if (rect.top <= topBand) currentIdx = i;
        }
        activeIndices.push(currentIdx);

        for (var j = currentIdx + 1; j < entries.length; j++) {
          var r = entries[j].target.getBoundingClientRect();
          if (r.top >= topBand && r.top <= bottomBand) {
            activeIndices.push(j);
          } else if (r.top > bottomBand) {
            break;
          }
        }
      }

      var activeSet = new Set(activeIndices);
      entries.forEach(function (entry, idx) {
        var isActive = activeSet.has(idx);
        entry.link.classList.toggle('hl-toc-is-active', isActive);
        if (isActive) entry.link.setAttribute('aria-current', 'location');
        else entry.link.removeAttribute('aria-current');
      });

      var firstLink = entries[activeIndices[0]].link;
      var lastLink = entries[activeIndices[activeIndices.length - 1]].link;
      var wrapRect = wrap.getBoundingClientRect();
      var railRect = track.rail.getBoundingClientRect();
      var firstRect = firstLink.getBoundingClientRect();
      var lastRect = lastLink.getBoundingClientRect();

      var thumbTop = firstRect.top - wrapRect.top + 2;
      var thumbBottom = lastRect.bottom - wrapRect.top - 2;
      var thumbHeight = Math.max(16, thumbBottom - thumbTop);

      track.thumb.style.transform = 'translateY(' + thumbTop + 'px)';
      track.thumb.style.height = thumbHeight + 'px';
      track.thumb.style.opacity = '1';

      var railTop = railRect.top - wrapRect.top;
      var railHeight = railRect.height;
      var progressHeight = atBottom
        ? railHeight
        : Math.min(railHeight, Math.max(0, thumbBottom - railTop));
      track.progress.style.height = progressHeight + 'px';

      if (track.scrollBox && track.scrollBox.scrollHeight > track.scrollBox.clientHeight) {
        var boxRect = track.scrollBox.getBoundingClientRect();
        if (firstRect.top < boxRect.top + 24 || lastRect.bottom > boxRect.bottom - 24) {
          firstLink.scrollIntoView({ block: 'nearest' });
        }
      }
    }

    function updateAll() {
      rafId = null;
      tracks.forEach(updateTrack);
    }

    function scheduleUpdate() {
      if (rafId !== null) return;
      rafId = requestAnimationFrame(updateAll);
    }

    if (tracks.length) {
      window.addEventListener('scroll', scheduleUpdate, { passive: true });
      window.addEventListener('resize', scheduleUpdate, { passive: true });
      window.addEventListener('hashchange', function () {
        setTimeout(scheduleUpdate, 60);
      });
      if (typeof ResizeObserver === 'function') {
        var ro = new ResizeObserver(scheduleUpdate);
        tracks.forEach(function (t) {
          ro.observe(t.wrap);
        });
      }
      updateAll();
    }

    if (mobileToc) {
      mobileToc.addEventListener('toggle', function () {
        if (mobileToc.hasAttribute('open')) {
          setSidebarOpen(false);
          scheduleUpdate();
        }
      });
      mobileToc.addEventListener('click', function (e) {
        if (e.target.closest('a')) {
          mobileToc.removeAttribute('open');
        }
      });
      document.addEventListener('click', function (e) {
        if (mobileToc.hasAttribute('open') && !mobileToc.contains(e.target)) {
          mobileToc.removeAttribute('open');
        }
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initDocsChrome);
  } else {
    initDocsChrome();
  }
})();
