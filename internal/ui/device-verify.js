(() => {
  'use strict';

  function formatRemaining(ms) {
    const total = Math.max(0, Math.ceil(ms / 1000));
    const minutes = Math.floor(total / 60);
    const seconds = total % 60;
    return `${minutes}:${String(seconds).padStart(2, '0')}`;
  }

  const completePanel = document.getElementById('device-complete-panel');
  if (completePanel) {
    const closeBtn = document.getElementById('device-close-btn');
    const hint = document.getElementById('device-close-hint');
    const blockedMsg = completePanel.dataset.closeBlockedMessage || '';
    const canScriptClose = Boolean(window.opener && !window.opener.closed);
    let timer = null;
    const showBlockedFallback = () => {
      if (closeBtn) {
        closeBtn.hidden = true;
      }
      if (hint && blockedMsg) {
        hint.textContent = blockedMsg;
      }
    };
    const attemptClose = () => {
      if (timer !== null) {
        window.clearInterval(timer);
        timer = null;
      }
      try {
        window.close();
      } catch (_) {
        // Ignore browser restrictions on script-initiated close.
      }
      window.setTimeout(() => {
        if (!window.closed) {
          showBlockedFallback();
        }
      }, 200);
    };
    if (!canScriptClose) {
      showBlockedFallback();
    } else {
      if (closeBtn) {
        closeBtn.addEventListener('click', attemptClose);
      }
      const autoSeconds = Number.parseInt(completePanel.dataset.autoClose || '0', 10);
      if (autoSeconds > 0) {
        let remaining = autoSeconds;
        const countdownTemplate = completePanel.dataset.autoCloseTemplate || '';
        const renderCountdown = () => {
          if (hint && countdownTemplate) {
            hint.textContent = countdownTemplate.replace('{seconds}', String(remaining));
          }
        };
        renderCountdown();
        timer = window.setInterval(() => {
          remaining -= 1;
          if (remaining <= 0) {
            attemptClose();
            return;
          }
          renderCountdown();
        }, 1000);
      }
    }
  }

  const reviewForm = document.getElementById('device-verify-form');
  if (reviewForm && reviewForm.dataset.expiresInMs) {
    const expiresInMs = Number.parseInt(reviewForm.dataset.expiresInMs, 10);
    const expiresAt = Number.isFinite(expiresInMs) ? Date.now() + Math.max(0, expiresInMs) : NaN;
    const countdownEl = document.getElementById('device-expiry-countdown');
    const statusEl = document.getElementById('device-expiry-status');
    const countdownTemplate = reviewForm.dataset.expiryTemplate || '';
    const expiredMessage = reviewForm.dataset.expiredMessage || '';
    let expired = false;

    const markExpired = () => {
      if (expired) return;
      expired = true;
      reviewForm.querySelectorAll('button[type="submit"]').forEach((btn) => {
        btn.disabled = true;
      });
      if (countdownEl) {
        countdownEl.hidden = true;
      }
      if (statusEl && expiredMessage) {
        statusEl.hidden = false;
        statusEl.textContent = expiredMessage;
      }
    };

    reviewForm.addEventListener('submit', (event) => {
      if (expired || (Number.isFinite(expiresAt) && Date.now() >= expiresAt)) {
        event.preventDefault();
        markExpired();
      }
    });

    if (Number.isFinite(expiresAt)) {
      const tick = () => {
        const remaining = expiresAt - Date.now();
        if (remaining <= 0) {
          markExpired();
          return false;
        }
        if (countdownEl && countdownTemplate) {
          countdownEl.textContent = countdownTemplate.replace('{time}', formatRemaining(remaining));
        }
        return true;
      };
      if (tick()) {
        const interval = window.setInterval(() => {
          if (!tick()) {
            window.clearInterval(interval);
          }
        }, 1000);
      }
    }
  }
})();
