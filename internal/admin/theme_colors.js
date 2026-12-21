(() => {
  const statusEl = document.getElementById('theme-autosave-status');
  const frames = () => document.querySelectorAll('.theme-preview-frame');
  const isKo = document.documentElement.lang === 'ko';
  const msg = (en, ko) => isKo ? ko : en;
  const setStatus = (text, tone) => {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.dataset.tone = tone || '';
  };

  const timers = new WeakMap();
  const autosave = form => {
    const prev = timers.get(form);
    if (prev) clearTimeout(prev);
    setStatus(msg('Saving…', '저장 중…'), '');
    timers.set(form, setTimeout(async () => {
      try {
        const formData = new FormData(form);
        const headers = {
          'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
          'X-Requested-With': 'fetch',
        };
        const csrfToken = formData.get('csrf_token');
        if (csrfToken) headers['X-CSRF-Token'] = String(csrfToken);
        const res = await fetch(form.getAttribute('action') || location.href, {
          method: 'POST',
          body: new URLSearchParams(formData),
          headers,
          credentials: 'same-origin',
        });
        if (!res.ok) {
          let errText = msg(`Save failed (${res.status})`, `저장 실패 (${res.status})`);
          try {
            const data = await res.json();
            if (data && data.error) errText = data.error;
          } catch (_) {}
          setStatus(errText, 'error');
          return;
        }
        setStatus(msg('Saved', '저장됨'), 'success');
        const ts = String(Date.now());
        const targetScreen = form.dataset.screen;
        const targets = targetScreen
          ? document.querySelectorAll(`.theme-preview-frame[data-screen="${targetScreen}"]`)
          : frames();
        targets.forEach(frame => {
          const u = new URL(frame.src, location.href);
          u.searchParams.set('t', ts);
          frame.src = u.pathname + u.search;
        });
      } catch (err) {
        setStatus(msg('Save failed', '저장 실패') + (err && err.message ? ': ' + err.message : ''), 'error');
      }
    }, 350));
  };

  document.querySelectorAll('.theme-color-row').forEach(row => {
    const picker = row.querySelector('input[type="color"]');
    const text = row.querySelector('input[type="text"]');
    if (!picker || !text) return;
    const form = row.closest('form');
    picker.addEventListener('input', () => {
      text.value = picker.value;
      if (form) autosave(form);
    });
    text.addEventListener('input', () => {
      const v = text.value.trim();
      if (/^#[0-9a-fA-F]{6}$/.test(v)) picker.value = v.toLowerCase();
    });
  });

  document.querySelectorAll('.theme-editor form, .theme-screen-copy-form').forEach(form => {
    const actionInput = form.querySelector('input[name="action"]');
    if (!actionInput || actionInput.value !== 'save') return;
    form.addEventListener('change', e => {
      if (e.target && e.target.name === 'lang_code') return;
      autosave(form);
    });
    form.addEventListener('input', e => {
      if (e.target && (e.target.type === 'color' || e.target.name === 'lang_code')) return;
      autosave(form);
    });
  });

  const previewLang = document.getElementById('preview-lang-select');
  if (previewLang) {
    previewLang.addEventListener('change', () => {
      const mode = previewLang.dataset.previewMode || 'light';
      const u = new URL(location.href);
      u.searchParams.delete('status');
      u.searchParams.set('mode', mode);
      u.searchParams.set('lang', previewLang.value);
      try { sessionStorage.setItem('goauthy-theme-scroll', String(window.scrollY)); } catch (_) {}
      location.href = u.pathname + u.search;
    });
  }

  const modeToggle = document.querySelector('.theme-mode-icon');
  if (modeToggle) {
    modeToggle.addEventListener('click', e => {
      e.preventDefault();
      const targetURL = new URL(modeToggle.getAttribute('href') || location.href, location.href);
      const nextMode = targetURL.searchParams.get('mode') === 'dark' ? 'dark' : 'light';
      const lang = previewLang ? previewLang.value : (targetURL.searchParams.get('lang') || 'en');
      const flipMode = nextMode === 'dark' ? 'light' : 'dark';
      const nextHref = new URL(location.href);
      nextHref.searchParams.delete('status');
      nextHref.searchParams.set('mode', flipMode);
      nextHref.searchParams.set('lang', lang);
      modeToggle.setAttribute('href', nextHref.pathname + nextHref.search);
      modeToggle.classList.toggle('theme-mode-icon--dark', nextMode === 'dark');
      modeToggle.classList.toggle('theme-mode-icon--light', nextMode !== 'dark');
      const label = nextMode === 'dark'
        ? msg('Switch to light preview', '라이트 미리보기로 전환')
        : msg('Switch to dark preview', '다크 미리보기로 전환');
      modeToggle.setAttribute('aria-label', label);
      modeToggle.setAttribute('title', label);
      if (previewLang) previewLang.dataset.previewMode = nextMode;
      const pageURL = new URL(location.href);
      pageURL.searchParams.delete('status');
      pageURL.searchParams.set('mode', nextMode);
      pageURL.searchParams.set('lang', lang);
      history.replaceState(null, '', pageURL.pathname + pageURL.search);
      const ts = String(Date.now());
      frames().forEach(frame => {
        const u = new URL(frame.src, location.href);
        u.searchParams.set('mode', nextMode);
        u.searchParams.set('t', ts);
        frame.src = u.pathname + u.search;
      });
      document.querySelectorAll('a[href*="type="][href*="mode="]').forEach(link => {
        const u = new URL(link.getAttribute('href'), location.href);
        u.searchParams.set('mode', nextMode);
        link.setAttribute('href', u.pathname + u.search);
      });
    });
  }

  try {
    const savedY = sessionStorage.getItem('goauthy-theme-scroll');
    if (savedY !== null) {
      sessionStorage.removeItem('goauthy-theme-scroll');
      window.scrollTo(0, Number(savedY) || 0);
    }
  } catch (_) {}

  document.querySelectorAll('[data-toggle-copy]').forEach(btn => {
    btn.addEventListener('click', () => {
      const screen = btn.dataset.toggleCopy;
      const split = document.querySelector(`.theme-preview-split[data-split="${screen}"]`);
      const form = document.querySelector(`.theme-screen-copy-form[data-screen="${screen}"]`);
      if (!split || !form) return;
      const opening = form.hidden;
      form.hidden = !opening;
      split.classList.toggle('is-editing', opening);
      btn.setAttribute('aria-expanded', String(opening));
      btn.textContent = opening ? msg('Close', '닫기') : msg('Edit copy', '수정');
    });
  });

  const pageURL = new URL(location.href);
  if (pageURL.searchParams.has('status')) {
    pageURL.searchParams.delete('status');
    history.replaceState(null, '', pageURL.pathname + (pageURL.search || ''));
    const okBanner = document.querySelector('.ui-alert[data-tone="success"]');
    if (okBanner) {
      setTimeout(() => okBanner.remove(), 3000);
    }
  }
})();
