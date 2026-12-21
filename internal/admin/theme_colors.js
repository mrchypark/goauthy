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

  let timer = null;
  const autosave = form => {
    if (timer) clearTimeout(timer);
    setStatus(msg('Saving…', '저장 중…'), '');
    timer = setTimeout(async () => {
      try {
        const res = await fetch(form.getAttribute('action') || location.href, {
          method: 'POST',
          body: new URLSearchParams(new FormData(form)),
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
            'X-Requested-With': 'fetch',
          },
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
    }, 350);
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
      location.href = u.pathname + u.search;
    });
  }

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
