/* Interactive storage backend diagram step controller */
(function () {
  if (window.__hlStorageDiagInit) return;
  window.__hlStorageDiagInit = true;

  var reducedMotionQuery =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)');
  function prefersReducedMotion() {
    return !!(reducedMotionQuery && reducedMotionQuery.matches);
  }

  function initDiagram(root) {
    var total = parseInt(root.getAttribute('data-total') || '3', 10);
    var pills = Array.prototype.slice.call(root.querySelectorAll('.hl-sdiag-pill'));
    var captions = Array.prototype.slice.call(root.querySelectorAll('.hl-sdiag-caption-item'));
    var prevBtn = root.querySelector('[data-action="prev"]');
    var nextBtn = root.querySelector('[data-action="next"]');
    var playBtn = root.querySelector('[data-action="play"]');
    var playIcon = playBtn ? playBtn.querySelector('[data-icon="play"]') : null;
    var pauseIcon = playBtn ? playBtn.querySelector('[data-icon="pause"]') : null;
    var playLabel = playBtn ? playBtn.querySelector('[data-play-label]') : null;
    var counter = root.querySelector('.hl-sdiag-counter');

    var step = 1;
    var timer = null;
    var playing = false;

    function syncPlayUI() {
      if (!playBtn) return;
      playBtn.setAttribute('data-playing', playing ? 'true' : 'false');
      playBtn.setAttribute('aria-pressed', playing ? 'true' : 'false');
      playBtn.setAttribute('aria-label', playing ? 'Pause walkthrough' : 'Play walkthrough');
      if (playIcon) playIcon.style.display = playing ? 'none' : '';
      if (pauseIcon) pauseIcon.style.display = playing ? '' : 'none';
      if (playLabel) playLabel.textContent = playing ? 'Pause' : 'Play';
    }

    function setStep(next) {
      if (next < 1) next = total;
      if (next > total) next = 1;
      step = next;
      root.setAttribute('data-step', String(step));
      if (counter) counter.textContent = step + ' / ' + total;
      pills.forEach(function (pill, idx) {
        pill.setAttribute('aria-pressed', idx + 1 === step ? 'true' : 'false');
      });
      captions.forEach(function (cap, idx) {
        cap.setAttribute('data-active', idx + 1 === step ? 'true' : 'false');
      });
    }

    function stopPlay() {
      if (timer) {
        window.clearInterval(timer);
        timer = null;
      }
      playing = false;
      syncPlayUI();
    }

    function startPlay() {
      if (prefersReducedMotion()) {
        stopPlay();
        return;
      }
      if (timer) window.clearInterval(timer);
      playing = true;
      syncPlayUI();
      timer = window.setInterval(function () {
        if (document.hidden || prefersReducedMotion()) {
          stopPlay();
          return;
        }
        setStep(step + 1);
      }, 3800);
    }

    pills.forEach(function (pill, idx) {
      pill.addEventListener('click', function () {
        stopPlay();
        setStep(idx + 1);
      });
    });

    if (prevBtn) {
      prevBtn.addEventListener('click', function () {
        stopPlay();
        setStep(step - 1);
      });
    }

    if (nextBtn) {
      nextBtn.addEventListener('click', function () {
        stopPlay();
        setStep(step + 1);
      });
    }

    if (playBtn) {
      playBtn.addEventListener('click', function () {
        if (playing) {
          stopPlay();
        } else if (prefersReducedMotion()) {
          setStep(step + 1);
        } else {
          setStep(step + 1);
          startPlay();
        }
      });
    }

    root.addEventListener('keydown', function (ev) {
      if (ev.key === 'ArrowLeft') {
        ev.preventDefault();
        stopPlay();
        setStep(step - 1);
      } else if (ev.key === 'ArrowRight') {
        ev.preventDefault();
        stopPlay();
        setStep(step + 1);
      }
    });

    setStep(1);
    syncPlayUI();
  }

  function boot() {
    var nodes = document.querySelectorAll('.hl-sdiag[data-backend]');
    for (var i = 0; i < nodes.length; i++) {
      if (!nodes[i].__hlDiagReady) {
        nodes[i].__hlDiagReady = true;
        initDiagram(nodes[i]);
      }
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
