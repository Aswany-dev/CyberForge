(function () {
  const fill = document.getElementById('progress-fill');
  const statusText = document.getElementById('status-text');
  const errorBox = document.getElementById('error-box');
  const errorDetail = document.getElementById('error-detail');
  const versionPill = document.getElementById('version-pill');
  const btnRetry = document.getElementById('btn-retry');
  const btnQuit = document.getElementById('btn-quit');

  const api = window.cyberforgeDesktop;
  if (!api) return;

  api.getInfo().then(function (info) {
    if (versionPill && info && info.version) {
      versionPill.textContent = 'v' + info.version + ' · ' + (info.mode === 'portable' ? 'Portable' : 'Desktop');
    }
  }).catch(function () {});

  api.onStartupStatus(function (st) {
    if (fill) {
      fill.style.width = Math.max(5, Math.min(100, st.progress)) + '%';
    }
    if (statusText) {
      statusText.textContent = st.message;
    }
    if (st.phase === 'error') {
      if (errorBox) errorBox.classList.add('visible');
      if (errorDetail) errorDetail.textContent = st.detail || st.message;
    } else if (errorBox) {
      errorBox.classList.remove('visible');
    }
  });

  if (btnRetry) {
    btnRetry.addEventListener('click', function () {
      if (errorBox) errorBox.classList.remove('visible');
      if (statusText) statusText.textContent = 'Retrying startup...';
      if (fill) fill.style.width = '18%';
      api.retryStartup().catch(function () {});
    });
  }

  if (btnQuit) {
    btnQuit.addEventListener('click', function () {
      api.quitApp().catch(function () {});
    });
  }
})();
