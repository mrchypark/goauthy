(() => {
  'use strict';
  const t = globalThis.GoAuthyI18n?.t || ((s, values) => String(s).replace(/\{(\w+)\}/g, (_, key) => values?.[key] ?? `{${key}}`));
  const state = { account: null, csrf: '', attributes: [], attributeValues: {}, attributesLoaded: false, passkeys: [], passkeysLoaded: false, passkeyBusy: false, actionBusy: false, selfDeleteAllowed: false, mutationUnknown: false };
  const $ = (selector) => document.querySelector(selector);
  const status = (id, message, error) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.className = `status${error ? ' error' : ''}`;
    el.setAttribute('role', error ? 'alert' : 'status');
    el.setAttribute('aria-live', error ? 'assertive' : 'polite');
    if (!error) { el.textContent = message; return; }
    const title = id === 'profile-status' ? 'Your account could not be loaded.' : 'Please check this message.';
    const icon = document.createElement('span'); icon.className = 'status-icon'; icon.setAttribute('aria-hidden', 'true'); icon.textContent = '⚠';
    const heading = document.createElement('strong'); heading.textContent = t(title);
    const detail = document.createElement('span'); detail.className = 'status-detail'; detail.textContent = message;
    if (message === t('Your session has expired. Sign in again.')) {
      const action = document.createElement('a'); action.dataset.slot = 'button'; action.dataset.variant = 'secondary'; action.href = endpoint('/account/login'); action.textContent = t('Sign in again');
      el.replaceChildren(icon, heading, detail, action);
      return;
    }
    el.replaceChildren(icon, heading, detail);
  };
  const basePath = () => { const path = window.location.pathname; const marker = path.lastIndexOf('/account'); return marker < 0 ? '' : path.slice(0, marker); };
  const endpoint = (path) => `${basePath()}${path}`;
  const nonMutatingPosts = [
    /^\/auth\/v1\/users\/[^/]+\/mfa_token$/,
    /^\/auth\/v1\/users\/[^/]+\/webauthn\/auth\/start$/,
    /^\/auth\/v1\/users\/[^/]+\/webauthn\/auth\/finish$/,
    /^\/auth\/v1\/users\/[^/]+\/webauthn\/register\/start$/,
  ];
  const request = (url, options = {}) => {
    const method = String(options.method || 'GET').toUpperCase();
    const path = String(url).replace(/[?#].*$/, '');
    const mutation = !['GET', 'HEAD', 'OPTIONS'].includes(method) && !(method === 'POST' && nonMutatingPosts.some(pattern => pattern.test(path)));
    const unknownOutcome = () => {
      state.mutationUnknown = true;
      const error = new Error(t('Request outcome is unknown. Check the current state before retrying.'));
      error.code = 'mutation_outcome_unknown';
      error.unknownOutcome = true;
      return error;
    };
    if (mutation && state.mutationUnknown) return Promise.reject(unknownOutcome());
    globalThis.GoAuthyI18n?.setBusy?.(true);
    return fetch(endpoint(url), Object.assign({ credentials: 'same-origin' }, options)).catch((error) => {
      if (mutation) throw unknownOutcome();
      throw error;
    }).then(async (response) => {
      if (!response.ok) {
        let body = null;
        try { body = await response.json?.(); } catch (_) { /* retain the generic status message */ }
        const wrongCurrentPassword = response.status === 401 && body?.error_code === 'invalid_current_password';
        const unknownMutationOutcome = mutation && response.status === 503 && body?.error_code === 'mutation_outcome_unknown';
        const ambiguousMutation = mutation && response.status >= 500;
        if (unknownMutationOutcome || ambiguousMutation) state.mutationUnknown = true;
        const message = wrongCurrentPassword
          ? t('The current password is incorrect. Check it and try again.')
          : unknownMutationOutcome
            ? t('Password change outcome is unknown. Check the current state before retrying.')
            : ambiguousMutation
              ? t('Request outcome is unknown. Check the current state before retrying.')
            : response.status === 401 || response.status === 403
              ? t('Your session has expired. Sign in again.')
              : t('Request failed ({status}).', { status: response.status });
        const error = new Error(message);
        error.status = response.status;
        if (body?.error_code) error.code = body.error_code;
        if (unknownMutationOutcome || ambiguousMutation) error.unknownOutcome = true;
        throw error;
      }
      return response;
    }).finally(() => globalThis.GoAuthyI18n?.setBusy?.(false));
  };
  const jsonRequest = (url, method, body) => request(url, { method, headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrf }, body: JSON.stringify(body) });
  const formBusy = new WeakSet();
  async function withFormBusy(form, action) {
    if (!form || formBusy.has(form)) return;
    const button = form.querySelector?.('button[type="submit"]') || form.querySelector?.('button');
    const wasDisabled = button?.disabled;
    formBusy.add(form);
    if (button) button.disabled = true;
    try { await action(); }
    finally { formBusy.delete(form); if (button) button.disabled = wasDisabled || state.mutationUnknown; }
  }
  const subjectPath = () => `/auth/v1/users/${encodeURIComponent(state.account.subject)}`;
  const webauthnAvailable = (operation) => Boolean(globalThis.navigator && navigator.credentials && navigator.credentials[operation] && globalThis.PublicKeyCredential && typeof globalThis.PublicKeyCredential[`parse${operation === 'create' ? 'Creation' : 'Request'}OptionsFromJSON`] === 'function');
  const syncNavigation = () => document.querySelectorAll?.('.account-nav a').forEach((link) => { const href = link.getAttribute('href'); if (!href || !href.startsWith('#') || href.length < 2) return; const section = document.querySelector(href); link.hidden = !section || section.hidden; });

  function displayProfile(account) {
    const profile = $('#profile-content'); profile.textContent = '';
    const heading = document.createElement('h3'); heading.id = 'profile-name'; heading.textContent = [account.given_name, account.family_name].filter(Boolean).join(' ') || account.email || t('Your profile'); profile.append(heading);
    const email = document.createElement('p'); email.textContent = account.email || ''; profile.append(email);
    if (account.email_verified === false) { const note = document.createElement('p'); note.className = 'hint'; note.textContent = t('Email address is not verified.'); profile.append(note); }
    $('#preferred-username').value = account.preferred_username || '';
    $('#password-section').hidden = Boolean(account.features && account.features.password === false);
    const conversion = $('#passwordless-section'); conversion.hidden = !(account.features && account.features.password && account.features.passkeys && state.passkeys.length); updateConversionControl();
    $('#passwordless-hint').textContent = account.features && account.features.passkey_conversion ? t('This requires an enrolled passkey and will remove password sign-in.') : t('Use a registered passkey to sign in again before converting.');
    const hasLocalPassword = account.features?.password !== false;
    const hasRegisteredPasskey = state.passkeys.length > 0;
    $('#passkey-form').hidden = !hasLocalPassword && !hasRegisteredPasskey;
    $('#password-restore-section').hidden = hasLocalPassword || !hasRegisteredPasskey;
  }

  async function convertPasswordless() { if (state.actionBusy || state.passkeyBusy || !state.passkeysLoaded || !state.account || !state.account.features.passkey_conversion) return; if (!globalThis.confirm || !globalThis.confirm(t('Turn off password sign-in for this account?'))) return; state.actionBusy = true; $('#passwordless-convert').disabled = true; try { await request(`${subjectPath()}/self/convert_passkey`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrf } }); await refreshAccount(); status('passwordless-status', t('Password sign-in disabled.')); } catch (error) { status('passwordless-status', error.message, true); $('#passwordless-convert').disabled = state.mutationUnknown; } finally { state.actionBusy = false; displayProfile(state.account); setPasskeyBusy(false); } }

  async function restorePassword(event) { event.preventDefault(); if (state.actionBusy || state.passkeyBusy || !state.account || state.account.features?.password !== false) return; let next = $('#password-restore-new').value; const confirmNext = $('#password-restore-confirm').value; if (!next || next !== confirmNext) { status('password-restore-status', t('Passwords do not match.'), true); return; } if (!webauthnAvailable('get')) { status('password-restore-status', t('Passkeys are unavailable in this browser.'), true); return; } state.actionBusy = true; $('#password-restore-submit').disabled = true; let proof = ''; try { const start = await jsonRequest(`${subjectPath()}/webauthn/auth/start`, 'POST', { purpose: 'PasswordNew' }).then((r) => r.json()); const assertion = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(start.rcr.publicKey) }); if (!assertion) throw new Error(t('Passkey authorization cancelled.')); if (typeof assertion.toJSON !== 'function') throw new Error(t('This browser cannot serialize passkey credentials.')); const finish = await jsonRequest(`${subjectPath()}/webauthn/auth/finish`, 'POST', { code: start.code, data: assertion.toJSON() }).then((r) => r.json()); proof = finish.code; await jsonRequest(`${subjectPath()}/self`, 'PUT', { mfa_code: proof, password_new: next }); await refreshAccount(); status('password-restore-status', t('Password sign-in restored.')); } catch (error) { status('password-restore-status', error.message, true); } finally { proof = ''; next = ''; $('#password-restore-new').value = ''; $('#password-restore-confirm').value = ''; $('#password-restore-submit').disabled = state.mutationUnknown; state.actionBusy = false; setPasskeyBusy(false); } }

  async function checkSelfDelete() { state.selfDeleteAllowed = false; try { const response = await request(`${subjectPath()}/self/delete`); state.selfDeleteAllowed = response.status === 202; $('#self-delete-section').hidden = !state.selfDeleteAllowed; $('#self-delete-button').disabled = !state.selfDeleteAllowed || !$('#self-delete-confirm').value || $('#self-delete-confirm').value !== state.account.email; } catch (error) { $('#self-delete-section').hidden = error.status === 406; $('#self-delete-button').disabled = true; status('self-delete-status', error.message, true); } }
  async function deleteAccount() { if (state.actionBusy || state.passkeyBusy || !state.selfDeleteAllowed || !state.account || !state.account.email || $('#self-delete-confirm').value !== state.account.email) return; if (!globalThis.confirm || !globalThis.confirm(t('Delete your account permanently?'))) return; state.actionBusy = true; $('#self-delete-button').disabled = true; try { const response = await request(`${subjectPath()}/self/delete`, { method: 'DELETE', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrf }, body: '' }); if (response.status !== 204) throw new Error(t('Account deletion was not completed ({status}).', { status: response.status })); document.querySelector('main').textContent = ''; const done = document.createElement('h1'); done.id = 'account-deleted'; done.textContent = t('Account deleted'); document.querySelector('main').append(done); state.account = null; state.csrf = ''; state.selfDeleteAllowed = false; } catch (error) { status('self-delete-status', error.message, true); $('#self-delete-button').disabled = state.mutationUnknown; state.actionBusy = false; } }

  function renderAttributes(items) {
    state.attributesLoaded = true;
    $('#attributes-form button').disabled = false;
    const section = $('#attributes-section'); const container = $('#attributes'); container.textContent = '';
    if (!Array.isArray(items) || items.length === 0) return; section.hidden = false;
    items.forEach((item) => {
      const label = document.createElement('label'); label.htmlFor = `attribute-${item.name}`; label.textContent = item.desc || item.name;
      const input = document.createElement('input'); input.id = label.htmlFor; input.name = item.name; input.dataset.attribute = item.name; input.type = item.typ === 'email' ? 'email' : 'text';
      if (item.value !== undefined) { const value = item.value; state.attributeValues[item.name] = value; if (typeof value === 'string' || typeof value === 'number') input.value = value; else if (value !== null) input.value = JSON.stringify(value); }
      container.append(label, input);
    });
  }

  function renderPasskeys(items) {
    state.passkeys = Array.isArray(items) ? items : []; const list = $('#passkeys-list'); list.textContent = ''; $('#passkey-current-password').hidden = state.passkeys.length > 0; $('#passkey-current-password-label').hidden = state.passkeys.length > 0; if (state.account) displayProfile(state.account);
    if (!state.passkeys.length) { const empty = document.createElement('p'); empty.className = 'hint'; empty.textContent = t('No passkeys registered.'); list.append(empty); return; }
    state.passkeys.forEach((item) => { const row = document.createElement('div'); row.className = 'passkey-row'; const name = document.createElement('span'); name.textContent = item.name; const remove = document.createElement('button'); remove.type = 'button'; remove.className = 'secondary'; remove.dataset.passkeyDelete = item.name; remove.textContent = t('Remove'); remove.addEventListener('click', () => deletePasskey(item.name, remove)); row.append(name, remove); list.append(row); });
  }

  function setPasskeyBusy(busy) { state.passkeyBusy = busy; updateConversionControl(); const disabled = busy || state.mutationUnknown || !state.passkeysLoaded || state.actionBusy; $('#passkey-add').disabled = disabled; $('#passkey-name').disabled = disabled; $('#passkey-current-password').disabled = disabled; $('#passkeys-list').querySelectorAll('button').forEach((button) => { button.disabled = disabled; }); if (busy) status('passkey-status', t('Waiting for passkey verification…')); }
  function updateConversionControl() { $('#passwordless-convert').disabled = state.mutationUnknown || state.actionBusy || state.passkeyBusy || !state.passkeysLoaded || !state.account?.features?.passkey_conversion || !state.passkeys.length; }
  async function modificationToken() {
    let secret = '';
    try {
      if (!state.passkeysLoaded) throw new Error(t('Passkeys are still loading. Try again.'));
      if (!state.passkeys.length) { secret = $('#passkey-current-password').value; if (!secret) throw new Error(t('Enter your current password.')); return (await jsonRequest(`${subjectPath()}/mfa_token`, 'POST', { password: secret })).json().then((result) => result.id); }
      if (!webauthnAvailable('get')) throw new Error(t('Passkeys are unavailable in this browser.'));
      const start = await jsonRequest(`${subjectPath()}/webauthn/auth/start`, 'POST', { purpose: 'MfaModToken' }).then((r) => r.json());
      const assertion = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(start.rcr.publicKey) });
      if (!assertion) throw new Error(t('Passkey authorization cancelled.'));
      if (typeof assertion.toJSON !== 'function') throw new Error(t('This browser cannot serialize passkey credentials.'));
      const finish = await jsonRequest(`${subjectPath()}/webauthn/auth/finish`, 'POST', { code: start.code, data: assertion.toJSON() }).then((r) => r.json());
      return (await jsonRequest(`${subjectPath()}/mfa_token`, 'POST', { mfa_code: finish.code })).json().then((result) => result.id);
    } finally { secret = ''; }
  }

  async function addPasskey(event) {
    if (state.actionBusy) { event.preventDefault(); return; }
    event.preventDefault(); if (!state.account || state.passkeyBusy) return; if (!webauthnAvailable('create')) { status('passkey-status', t('Passkeys are unavailable in this browser.'), true); return; } const name = $('#passkey-name').value.trim(); if (!name) { status('passkey-status', t('Enter a name for this passkey.'), true); return; }
    setPasskeyBusy(true); let token = ''; let credential = null; try { token = await modificationToken(); const start = await jsonRequest(`${subjectPath()}/webauthn/register/start`, 'POST', { passkey_name: name, mfa_mod_token_id: token }).then((r) => r.json()); credential = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(start.publicKey) }); if (!credential || typeof credential.toJSON !== 'function') throw new Error(t('This browser cannot serialize passkey credentials.')); await jsonRequest(`${subjectPath()}/webauthn/register/finish`, 'POST', { passkey_name: name, data: credential.toJSON() }); await refreshAccount(); await loadPasskeys(); $('#passkey-name').value = ''; $('#passkey-current-password').value = ''; status('passkey-status', t('Passkey added.')); } catch (error) { status('passkey-status', error.message, true); } finally { token = ''; credential = null; $('#passkey-current-password').value = ''; setPasskeyBusy(false); }
  }

  async function deletePasskey(name, button) { if (state.actionBusy || !state.account || state.passkeyBusy || !state.passkeysLoaded) return; if (!globalThis.confirm || !globalThis.confirm(t('Remove passkey “{name}”?', { name }))) return; setPasskeyBusy(true); if (button) button.disabled = true; let token = ''; try { token = await modificationToken(); await jsonRequest(`${subjectPath()}/webauthn/delete/${encodeURIComponent(name)}`, 'DELETE', { mfa_mod_token_id: token }); await loadPasskeys(); status('passkey-status', t('Passkey removed.')); } catch (error) { status('passkey-status', error.message, true); } finally { token = ''; $('#passkey-current-password').value = ''; setPasskeyBusy(false); } }
  async function loadPasskeys() { state.passkeysLoaded = false; setPasskeyBusy(state.passkeyBusy); const items = await request(`${subjectPath()}/webauthn`).then((r) => r.json()); renderPasskeys(items); state.passkeysLoaded = true; displayProfile(state.account); setPasskeyBusy(state.passkeyBusy); }

  async function refreshAccount() {
    const account = await request('/account/data').then((r) => r.json());
    state.account = account; state.csrf = account.csrf_token || ''; displayProfile(account);
    status('profile-status', '');
    return account;
  }

  async function load() {
    state.mutationUnknown = false;
    state.attributesLoaded = false;
    $('#attributes-form button').disabled = true;
    try {
      const account = await refreshAccount(); const passkeySection = $('#passkeys-section'); passkeySection.hidden = !(account.features && account.features.passkeys); if (account.features && account.features.passkeys) { $('#passkeys-unsupported').hidden = webauthnAvailable('create') && webauthnAvailable('get'); try { await loadPasskeys(); } catch (error) { state.passkeysLoaded = false; status('passkey-status', t('Unable to load passkeys.'), true); } }
      if (account.subject) { try { const result = await request(`/auth/v1/users/${encodeURIComponent(account.subject)}/attr/editable`).then((r) => r.json()); state.attributes = result.values || []; renderAttributes(state.attributes); } catch (_) { $('#attributes-section').hidden = false; status('attributes-status', t('Unable to load editable details.'), true); } } await checkSelfDelete();
    } catch (error) {
      state.account = null; state.csrf = ''; state.attributes = []; state.attributeValues = {}; state.attributesLoaded = false; state.passkeys = []; state.passkeysLoaded = false;
      $('#profile-content').textContent = ''; $('#preferred-username').value = ''; $('#attributes').textContent = ''; $('#passkeys-list').textContent = '';
      for (const id of ['password-current', 'password-new', 'password-confirm', 'passkey-current-password', 'password-restore-new', 'password-restore-confirm', 'self-delete-confirm']) $(`#${id}`).value = '';
      for (const id of ['password-section', 'attributes-section', 'passkeys-section', 'passwordless-section', 'password-restore-section', 'self-delete-section']) $(`#${id}`).hidden = true;
      status('profile-status', error.message, true);
    } finally { syncNavigation(); }
  }

  async function submitUsername(event) {
    event.preventDefault(); if (!state.account) return;
    return withFormBusy(event.target, async () => {
      try { await jsonRequest(`/auth/v1/users/${encodeURIComponent(state.account.subject)}/self/preferred_username`, 'PUT', { preferred_username: $('#preferred-username').value || null }); status('username-status', t('Username saved.')); }
      catch (error) { status('username-status', error.message, true); }
    });
  }

  async function submitPassword(event) {
    event.preventDefault(); if (!state.account) return;
    return withFormBusy(event.target, async () => {
      const current = $('#password-current').value; const next = $('#password-new').value;
      if (next !== $('#password-confirm').value) { status('password-status', t('New passwords do not match.'), true); return; }
      try { await jsonRequest(`/auth/v1/users/${encodeURIComponent(state.account.subject)}/self`, 'PUT', { password_current: current, password_new: next }); event.target.reset(); status('password-status', t('Password changed. Use the new password the next time you sign in.')); }
      catch (error) { status('password-status', error.message, true); }
    });
  }

  async function submitAttributes(event) {
    event.preventDefault(); if (!state.account) return;
    return withFormBusy(event.target, async () => {
      if (!state.attributesLoaded) { status('attributes-status', t('Reload the page to load your details before saving.'), true); return; }
      let values;
      try { values = [...event.target.querySelectorAll('[data-attribute]')].map((input) => { if (input.value === '') return { key: input.dataset.attribute, value: null }; const prior = state.attributeValues[input.dataset.attribute]; const value = prior !== null && typeof prior === 'object' ? JSON.parse(input.value) : (typeof prior === 'number' || typeof prior === 'boolean' ? JSON.parse(input.value) : input.value); return { key: input.dataset.attribute, value }; }); }
      catch (_) { status('attributes-status', t('Enter valid JSON for structured details.'), true); return; }
      try { await jsonRequest(`/auth/v1/users/${encodeURIComponent(state.account.subject)}/attr`, 'PUT', { values }); status('attributes-status', t('Details saved.')); }
      catch (error) { status('attributes-status', error.message, true); }
    });
  }

  (() => {
    const root = document.getElementById('account-content');
    const prototypes = document.getElementById('elysdui-prototypes')?.content;
    if (!root || !prototypes || typeof MutationObserver === 'undefined') return;
    const selectors = {
      button: 'button, a[data-slot="button"]',
      input: 'input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not([type=file]):not([type=color]):not([type=range]):not([type=submit]):not([type=button]):not([type=reset])',
      checkbox: 'input[type=checkbox]',
      textarea: 'textarea',
      select: 'select',
      table: 'table',
      row: '.passkey-row, .connection-row, .device-row',
      alert: '.status.error, .hint.error'
    };
    const samples = Object.fromEntries(Object.keys(selectors).map(name => [name, name === 'row' || name === 'alert' ? null : prototypes.querySelector(name === 'checkbox' ? 'input[type=checkbox]' : name)]));
    function apply(node) {
      if (!node || node.nodeType !== 1) return;
      for (const [name, selector] of Object.entries(selectors)) {
        const sample = samples[name];
        if (!sample && name !== 'row' && name !== 'alert') continue;
        const elements = [...(node.matches(selector) ? [node] : []), ...node.querySelectorAll(selector)];
        for (const element of elements) {
          if (name === 'alert') {
            if (!element.classList.contains('ui-alert')) element.classList.add('ui-alert');
            if (element.dataset.tone !== 'error') element.dataset.tone = 'error';
            continue;
          }
          if (element.dataset.elysdui === 'true') continue;
          element.dataset.elysdui = 'true';
          if (name === 'row') {
            element.classList.add('ui-card');
            continue;
          }
          if (name === 'button') {
            const variant = element.dataset.variant || ((element.classList.contains('danger') || element.classList.contains('destructive'))
              ? 'destructive'
              : (element.classList.contains('secondary') ? 'secondary' : 'primary'));
            const variantSample = prototypes.querySelector(`button[data-variant="${variant}"]`) || sample;
            for (const className of variantSample.classList) element.classList.add(className);
            element.dataset.slot = name;
            element.dataset.variant = variant;
            if (!element.dataset.size) element.dataset.size = 'default';
            continue;
          }
          for (const className of sample.classList) element.classList.add(className);
          if (name === 'table') {
            element.classList.add('ui-table');
            if (element.parentElement) {
              element.parentElement.classList.add('ui-table-wrap');
              element.parentElement.tabIndex = 0;
            }
            continue;
          }
          element.dataset.slot = name;
        }
      }
    }
    apply(root);
    new MutationObserver(records => {
      for (const record of records) {
        if (record.type === 'attributes') {
          const el = record.target;
          if (el.nodeType === 1 && !el.matches('.status.error, .hint.error') && el.classList.contains('ui-alert')) {
            el.classList.remove('ui-alert');
            delete el.dataset.tone;
          }
          apply(el);
          continue;
        }
        for (const node of record.addedNodes) apply(node);
      }
    }).observe(root, {childList: true, subtree: true, attributes: true, attributeFilter: ['class']});
  })();
  $('#username-form').addEventListener('submit', submitUsername); $('#password-form').addEventListener('submit', submitPassword); $('#attributes-form').addEventListener('submit', submitAttributes); $('#passkey-form').addEventListener('submit', addPasskey); $('#passwordless-convert').addEventListener('click', convertPasswordless); $('#password-restore-form').addEventListener('submit', restorePassword); $('#self-delete-button').addEventListener('click', deleteAccount); $('#self-delete-confirm').addEventListener('input', () => { $('#self-delete-button').disabled = state.mutationUnknown || !state.selfDeleteAllowed || state.actionBusy || !state.account || $('#self-delete-confirm').value !== state.account.email; });
  globalThis.accountDashboard = { displayProfile, renderAttributes, renderPasskeys, submitUsername, submitPassword, submitAttributes, addPasskey, deletePasskey, loadPasskeys, convertPasswordless, restorePassword, checkSelfDelete, deleteAccount, load, syncNavigation, state, connectionDeps: { request, jsonRequest, endpoint, status } };
  globalThis.accountDashboard.ready = load();
})();
