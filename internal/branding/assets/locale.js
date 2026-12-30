(() => {
  'use strict';
  const cookieName = 'goauthy_ui_locale';
  const scriptPath = new URL(document.currentScript.src).pathname;
  const base = scriptPath.slice(0, -'/auth/v1/branding/locale.js'.length);
  let language = document.documentElement.lang === 'ko' ? 'ko' : 'en';
  const messages = {
     'Enter a device code': '기기 코드 입력', 'Language': '언어', 'Change language': '언어 변경', 'Keep editing': '계속 편집',
    'Theme': '테마', 'System': '시스템', 'Light': '라이트', 'Dark': '다크',
    'Sign in': '로그인', 'Username': '이메일 또는 사용자 이름', 'Email or username': '이메일 또는 사용자 이름', 'Password': '비밀번호',
    'Signing in…': '로그인 중…',
    'Verifying your sign-in… Security checks may take a few seconds after failed attempts.': '로그인을 확인하는 중입니다… 이전 실패 이력이 있는 경우 보안 확인을 위해 몇 초 이상 걸릴 수 있습니다.',
    'Repeated failed attempts add a security delay before the next response.': '로그인 실패가 반복되면 보안을 위해 응답이 지연될 수 있습니다.',
    'Login failed': '로그인하지 못했습니다',
    'Too many attempts': '시도 횟수가 많습니다.',
    'Sign-in temporarily unavailable': '로그인 서비스를 일시적으로 사용할 수 없습니다.',
    'Please wait before trying again.': '잠시 후 다시 시도하세요.',
    'Please try again shortly.': '잠시 후 다시 시도하세요.',
    'Your account could not be loaded.': '계정을 불러올 수 없습니다.',
    'Please check this message.': '메시지를 확인해 주세요.',
    'Passkey sign-in failed': '패스키 로그인에 실패했습니다.',
    'Please try your passkey again.': '패스키로 다시 시도하세요.',
    'Check the code and try again.': '인증 코드를 확인하고 다시 시도하세요.',
    'Check your username or password': '이메일/사용자 이름 또는 비밀번호를 확인하세요.',
    'Check your email/username or password': '이메일/사용자 이름 또는 비밀번호를 확인하세요.',
    'Too many attempts. Please wait before trying again.': '시도 횟수가 많습니다. 잠시 후 다시 시도하세요.',
    'Sign-in is temporarily unavailable. Please try again shortly.': '로그인 서비스를 일시적으로 사용할 수 없습니다. 잠시 후 다시 시도하세요.',
    'Password change outcome is unknown. Check the current state before retrying.': '비밀번호 변경 결과를 확인할 수 없습니다. 현재 상태를 확인한 뒤 다시 시도하세요.',
    'Request outcome is unknown. Check the current state before retrying.': '요청 결과를 확인할 수 없습니다. 현재 상태를 확인한 뒤 다시 시도하세요.',
    'Account and management sign-in': '계정·관리용 로그인', 'Service sign-in': '서비스 로그인',
    'Continue to': '연결 서비스:', 'Sign in with a passkey': '패스키로 로그인',
    'Complete the security key verification to continue.': '계속하려면 등록된 보안 키로 본인을 확인하세요.',
    'Continue with security key': '보안 키로 계속', 'or continue with': '또는',
    'Continue with {provider}': '{provider}로 계속하기', 'Demo connections are for preview only. Use your service account to sign in.': '외부 로그인은 화면 확인용 데모입니다. 실제 로그인은 서비스 계정을 이용하세요.', 'Other sign-in options': '다른 계정으로 로그인', 'More sign-in options': '다른 로그인 방법',
    'Forgot password?': '비밀번호를 잊으셨나요?', 'Create an account': '계정 만들기',
    'Sign in to manage your account.': '내 계정을 관리하려면 로그인하세요.',
    'Sign in to review the code from your device. Signing in does not approve it.': '기기에 표시된 코드를 확인하려면 로그인하세요. 로그인만으로 접근이 승인되지는 않습니다.',
    'Sign in to review this connection handoff. Signing in does not approve it.': '연결 요청을 검토하려면 로그인하세요. 접근 권한은 검토 후 직접 승인합니다.',
    'Sign out': '로그아웃',
    'Confirm that you want to sign out.': '로그아웃하시겠습니까?',
    'Cancel and return to my account': '취소하고 내 계정으로',
    'You have unsaved changes. Change language and discard them?': '저장하지 않은 변경사항이 있습니다. 변경사항을 버리고 언어를 바꾸시겠습니까?'
  };
  function t(key, values = {}) {
    const text = language === 'ko' ? (Object.hasOwn(messages, key) ? messages[key] : key) : key;
    return text.replace(/\{(\w+)\}/g, (match, name) => Object.hasOwn(values, name) ? String(values[name]) : match);
  }
  function translate(root = document) {
    root.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = el.getAttribute('data-brand-' + language) || el.getAttribute('data-brand-en') || t(el.getAttribute('data-i18n'), {provider: el.getAttribute('data-i18n-provider') || ''}); });
    root.querySelectorAll('[data-i18n-label]').forEach(el => { el.setAttribute('aria-label', t(el.getAttribute('data-i18n-label'))); });
  }
  let pending = 0;
  function setBusy(busy) {
    pending = Math.max(0, pending + (busy ? 1 : -1));
    document.querySelectorAll('[data-language-select]').forEach(select => { select.disabled = pending > 0; });
  }
  const themeOrder = ['system', 'light', 'dark'];
  const themeLabels = {system: 'System', light: 'Light', dark: 'Dark'};
  function currentThemePref() {
    const pref = globalThis.ElyTheme?.current?.().preference || document.documentElement?.dataset?.themePref || 'system';
    return themeOrder.includes(pref) ? pref : 'system';
  }
  function syncThemeState(event) {
    const mode = document.documentElement?.dataset?.theme;
    if (document.body && (mode === 'light' || mode === 'dark')) {
      document.body.classList.toggle('theme-light', mode === 'light');
      document.body.classList.toggle('theme-dark', mode === 'dark');
    }
    const pref = event?.detail?.preference && themeOrder.includes(event.detail.preference) ? event.detail.preference : currentThemePref();
    if (document.documentElement?.dataset) document.documentElement.dataset.themePref = pref;
    const label = `${t('Theme')}: ${t(themeLabels[pref])}`;
    document.querySelectorAll('[data-theme-cycle]').forEach(btn => {
      btn.setAttribute('aria-label', label);
      btn.setAttribute('title', label);
      btn.dataset.themeMode = pref;
    });
  }
  document.addEventListener('ely:theme-change', syncThemeState);
  document.addEventListener('click', event => {
    const btn = event.target?.closest?.('[data-theme-cycle]');
    if (!btn) return;
    const next = themeOrder[(themeOrder.indexOf(currentThemePref()) + 1) % themeOrder.length];
    globalThis.ElyTheme?.apply?.(null, next);
  });
  globalThis.GoAuthyI18n = {language, messages, t, translate, setBusy};
  document.addEventListener('DOMContentLoaded', () => {
    syncThemeState();
    document.querySelectorAll('[data-theme-select]').forEach(select => { select.setAttribute('aria-label', t('Theme')); });
    translate();
    const loginForm = document.getElementById('login-form');
    if (loginForm) {
      const progress = document.querySelector('[data-login-progress]');
      const submitButton = document.getElementById('login-submit');
      let submitting = false, delayHintTimer = 0;
      const clearDelayHint = () => {
        if (delayHintTimer && typeof globalThis.clearTimeout === 'function') { globalThis.clearTimeout(delayHintTimer); }
        delayHintTimer = 0;
        if (progress) {
          if (typeof progress.setAttribute === 'function') {
            progress.setAttribute('data-i18n', 'Signing in…');
          }
          progress.textContent = t('Signing in…');
        }
      };
      loginForm.addEventListener('submit', event => {
        if (event.defaultPrevented) return;
        if (submitting) {
          event.preventDefault();
          return;
        }
        submitting = true;
        if (submitButton) submitButton.disabled = true;
        if (progress) {
          progress.hidden = false;
          if (typeof globalThis.setTimeout === 'function') {
            delayHintTimer = globalThis.setTimeout(() => {
              if (typeof progress.setAttribute === 'function') {
                progress.setAttribute('data-i18n', 'Verifying your sign-in… Security checks may take a few seconds after failed attempts.');
              }
              progress.textContent = t('Verifying your sign-in… Security checks may take a few seconds after failed attempts.');
            }, 2500);
          }
        }
        loginForm.setAttribute('aria-busy', 'true');
      });
      window.addEventListener('pageshow', () => {
        submitting = false;
        clearDelayHint();
        if (submitButton) submitButton.disabled = false;
        if (progress) progress.hidden = true;
        loginForm.removeAttribute('aria-busy');
      });
    }
    let dirty = false;
    document.addEventListener('input', event => {
      if (event.target.matches('input,textarea,select') && !event.target.matches('[data-language-select]')) dirty = true;
    });
    document.querySelectorAll('[data-language-select]').forEach(select => {
      select.value = language;
      select.setAttribute('aria-label', t('Language'));
      select.addEventListener('change', () => {
        const next = select.value;
        if (pending || !['en', 'ko'].includes(next) || next === language) return;
        const inPlace = document.body.dataset.localeMode === 'in-place';
        if (dirty && !inPlace) {
          const dialog = document.createElement('dialog');
          dialog.className = 'locale-confirm ui-card';
          const message = document.createElement('p');
          message.id = 'locale-confirm-message';
          message.textContent = t('You have unsaved changes. Change language and discard them?');
          dialog.setAttribute('aria-labelledby', message.id);
          const cancel = document.createElement('button');
          cancel.type = 'button'; cancel.dataset.slot = 'button'; cancel.dataset.variant = 'secondary'; cancel.dataset.size = 'sm'; cancel.textContent = t('Keep editing');
          const proceed = document.createElement('button');
          proceed.type = 'button'; proceed.dataset.slot = 'button'; proceed.dataset.variant = 'primary'; proceed.dataset.size = 'sm'; proceed.textContent = t('Change language');
          cancel.addEventListener('click', () => dialog.close());
          proceed.addEventListener('click', () => { dirty = false; dialog.close(); select.value = next; select.dispatchEvent(new Event('change')); });
          dialog.addEventListener('close', () => { select.value = language; dialog.remove(); });
          dialog.append(message, cancel, proceed);
          document.body.append(dialog);
          dialog.showModal();
          cancel.focus();
          return;
        }
        document.cookie = `${cookieName}=${next}; Path=${base}/; Max-Age=31536000; SameSite=Lax${location.protocol === 'https:' ? '; Secure' : ''}`;
        if (inPlace) {
          language = next;
          globalThis.GoAuthyI18n.language = next;
          document.documentElement.lang = next;
          translate();
          select.setAttribute('aria-label', t('Language'));
        } else if (document.body.dataset.localeMode === 'reload') {
          location.reload();
        }
      });
    });
  });
})();
