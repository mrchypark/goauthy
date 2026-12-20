// User table definitions. admin.js supplies api, shell, and esc.
const loginCollectionsEndpoint = '/auth/v1/user-tables';
let loginCollectionFieldToken = 0;

async function userTablesPanel() {
	const t = globalThis.GoAuthyI18n?.t || ((key, values = {}) => String(key).replace(/\{(\w+)\}/g, (_, name) => Object.hasOwn(values, name) ? String(values[name]) : `{${name}}`));
	const h = (key, values) => esc(t(key, values));
  const usersTable = document.getElementById('table');
  const identityHeading = document.getElementById('identity-accounts-heading');
  if (identityHeading?.previousElementSibling?.classList?.contains('toolbar')) {
    identityHeading.parentNode.insertBefore(identityHeading.previousElementSibling, identityHeading.nextSibling);
  }
  const anchor = identityHeading || usersTable;
  if (!anchor || !anchor.parentNode) return;
  const panel = document.createElement('section');
  panel.id = 'user-tables-panel';
  panel.innerHTML = `<div class="toolbar"><h2>${h('User tables')}</h2><a id="user-table-new-link" data-slot="button" data-variant="primary" href="/auth/v1/admin/user-tables/new">${h('New user table')}</a></div><div id="user-tables" aria-live="polite"></div><div class="user-table-account-controls"><label for="user-table-account-select">${h('View accounts')}<select id="user-table-account-select" data-slot="select" disabled><option>${h('Loading…')}</option></select></label><button type="button" data-slot="button" data-variant="secondary" id="user-table-account-add" disabled>${h('Add account')}</button><span class="hint" id="user-table-account-status" role="status"></span></div><div id="user-table-account-editor" aria-live="polite"></div><div id="user-table-accounts" aria-live="polite"></div><div id="user-table-access" aria-live="polite"></div>`;
  anchor.parentNode.insertBefore(panel, anchor);
  let isGlobalAdmin = true;
  if (typeof api === 'function') {
    try {
      const roles = await api('/auth/v1/roles');
      if (Array.isArray(roles)) {
        isGlobalAdmin = roles.some(r => r && r.name === 'goauthy_admin');
      }
    } catch {
      isGlobalAdmin = false;
    }
    if (!isGlobalAdmin) {
      const newLink = document.getElementById('user-table-new-link');
      if (newLink) newLink.hidden = true;
    }
  }
  const select = document.getElementById('user-table-account-select');
  const addAccount = document.getElementById('user-table-account-add');
  const accountStatus = document.getElementById('user-table-account-status');
  const editor = document.getElementById('user-table-account-editor');
  const accounts = document.getElementById('user-table-accounts');
  const access = document.getElementById('user-table-access');
  const collectionURL = id => loginCollectionsEndpoint + '/' + encodeURIComponent(id);
  const usersURL = id => collectionURL(id) + '/users';
  const userURL = (collectionID, userID) => usersURL(collectionID) + '/' + encodeURIComponent(userID);
  const userMFAURL = (collectionID, userID) => userURL(collectionID, userID) + '/mfa';
  const accessURL = (collectionID, kind, id = '') => collectionURL(collectionID) + '/' + kind + (id ? '/' + encodeURIComponent(id) : '');
  let tableAccess = {roles: [], groups: []};
  let accessEdit = null;
  let accessError = null;
  let accessPending = false;
  let accountsLoadToken = 0;
  let accessLoadToken = 0;
  const accessList = kind => tableAccess[kind] || [];
  const membershipFields = user => ['roles', 'groups'].map(kind => {
    const selected = new Set(user?.[kind] || []);
    const label = kind === 'roles' ? 'Roles' : 'Groups';
    const choices = accessList(kind);
    return `<fieldset><legend>${h(label)}</legend>${choices.length ? `<div class="checks">${choices.map(item => `<label><input type="checkbox" data-user-account-membership="${kind}" value="${esc(item.name)}"${selected.has(item.name) ? ' checked' : ''}> ${esc(item.name)}</label>`).join('')}</div>` : `<p class="hint">${h(kind === 'roles' ? 'No roles in this user table.' : 'No groups in this user table.')}</p>`}</fieldset>`;
  }).join('');
  const renderAccess = collectionID => {
    if (!access) return;
    const section = (kind, label) => {
      const singular = kind.slice(0, -1);
      const editing = accessEdit?.kind === kind;
      const value = editing ? accessEdit.item.name : '';
      const error = accessError?.collectionID === collectionID && accessError.kind === kind ? `<span class="error" data-user-table-access-result="${kind}" role="status">${esc(accessError.message)}</span>` : `<span data-user-table-access-result="${kind}" role="status"></span>`;
      return `<section><div class="toolbar"><h3>${h(label)}</h3></div><form data-user-table-access-form="${kind}"><label>${h('Name')}<input data-user-table-access-name="${kind}" required maxlength="128" value="${esc(value)}"${accessPending ? ' disabled' : ''}></label><div class="actions"><button${accessPending ? ' disabled' : ''}>${h(editing ? 'Save changes' : `Create ${singular}`)}</button>${editing ? `<button type="button" data-slot="button" data-variant="secondary" data-user-table-access-cancel${accessPending ? ' disabled' : ''}>${h('Cancel')}</button>` : ''}${error}</div></form>${accessList(kind).length ? `<table><thead><tr><th>${h('Name')}</th><th>${h('Actions')}</th></tr></thead><tbody>${accessList(kind).map(item => `<tr><td>${esc(item.name)}</td><td><button type="button" data-slot="button" data-variant="secondary" data-user-table-access-edit="${kind}" data-user-table-access-id="${esc(item.id)}"${accessPending ? ' disabled' : ''}>${h('Edit')}</button><button type="button" data-slot="button" data-variant="secondary" data-user-table-access-delete="${kind}" data-user-table-access-id="${esc(item.id)}" data-user-table-access-name="${esc(item.name)}"${accessPending ? ' disabled' : ''}>${h('Delete')}</button></td></tr>`).join('')}</tbody></table>` : `<p class="state">${h(kind === 'roles' ? 'No roles in this user table.' : 'No groups in this user table.')}</p>`}</section>`;
    };
    access.innerHTML = `<div class="panel"><div class="toolbar"><h2>${h('Roles and groups')}</h2></div>${section('roles', 'Roles')}${section('groups', 'Groups')}</div>`;
    access.querySelectorAll?.('[data-user-table-access-form]').forEach(form => {
      form.onsubmit = async event => {
        event.preventDefault();
        if (accessPending) return;
        const kind = form.dataset.userTableAccessForm;
        const name = access.querySelector(`[data-user-table-access-name="${kind}"]`).value.trim();
        if (!name) return;
        accessError = null;
        accessPending = true;
        renderAccess(collectionID);
        try {
          const current = accessEdit?.kind === kind ? accessEdit.item : null;
          const opts = {method: current ? 'PUT' : 'POST', body: JSON.stringify({[kind.slice(0, -1)]: name})};
          if (current) opts.headers = {'If-Match': `"${current.revision}"`};
          await api(accessURL(collectionID, kind, current?.id), opts);
          accessEdit = null;
          if (select?.value === collectionID) await loadAccess(collectionID);
        } catch (error) {
          accessError = {collectionID, kind, message: error.message};
        } finally {
          accessPending = false;
          renderAccess(collectionID);
        }
      };
    });
    access.onclick = async event => {
      const button = event.target.closest('[data-user-table-access-edit], [data-user-table-access-delete], [data-user-table-access-cancel]');
      if (!button) return;
      if (accessPending) return;
      if (button.hasAttribute('data-user-table-access-cancel')) {
        accessEdit = null;
        renderAccess(collectionID);
        return;
      }
      const kind = button.dataset.userTableAccessEdit || button.dataset.userTableAccessDelete;
      const item = accessList(kind).find(candidate => candidate.id === button.dataset.userTableAccessId);
      if (!item) return;
      if (button.dataset.userTableAccessEdit) {
        accessEdit = {kind, item};
        renderAccess(collectionID);
        return;
      }
      if (!confirm(t('Delete {kind} {name}?', {kind: kind.slice(0, -1), name: item.name}))) return;
      accessError = null;
      accessPending = true;
      renderAccess(collectionID);
      try {
        await api(accessURL(collectionID, kind, item.id), {method: 'DELETE', headers: {'If-Match': `"${item.revision}"`}});
        if (select?.value === collectionID) await loadAccess(collectionID);
      } catch (error) {
        accessError = {collectionID, kind, message: error.message};
      } finally {
        accessPending = false;
        if (select?.value === collectionID) renderAccess(collectionID);
      }
    };
  };
  const loadAccess = async id => {
    if (!id || !access || select?.value !== id) return;
    const token = ++accessLoadToken;
    access.innerHTML = `<p class="state">${h('Loading…')}</p>`;
    try {
      const [roles, groups] = await Promise.all([api(accessURL(id, 'roles')), api(accessURL(id, 'groups'))]);
      if (token !== accessLoadToken || select?.value !== id) return;
      tableAccess = {roles: Array.isArray(roles) ? roles : [], groups: Array.isArray(groups) ? groups : []};
      accessEdit = null;
      accessError = null;
      renderAccess(id);
    } catch (error) {
      if (token !== accessLoadToken || select?.value !== id) return;
      access.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>`;
    }
  };
  const accountField = (field, user = {}) => {
    const value = user.fields?.[field.name];
    const label = esc(field.label || field.name);
    const name = esc(field.name);
    const required = field.required ? 'true' : 'false';
    if (field.type === 'boolean') return `<label class="checks"><input type="checkbox" data-user-account-field="${name}" data-user-account-type="boolean" data-user-account-required="${required}"${value ? ' checked' : ''}> ${label}</label>`;
    if (field.type === 'select') return `<label>${label}<select data-user-account-field="${name}" data-user-account-type="select" data-user-account-required="${required}">${(field.options || []).map(option => `<option value="${esc(option)}"${String(value) === String(option) ? ' selected' : ''}>${esc(option)}</option>`).join('')}</select></label>`;
    const type = ['email', 'url', 'number', 'date'].includes(field.type) ? field.type : 'text';
    return `<label>${label}<input type="${type}" data-user-account-field="${name}" data-user-account-type="${esc(field.type || 'string')}" data-user-account-required="${required}" value="${esc(value)}"></label>`;
  };
  const accountFields = () => {
    const values = {};
    editor.querySelectorAll('[data-user-account-field]').forEach(input => {
      const name = input.dataset.userAccountField;
      const type = input.dataset.userAccountType;
      if (type === 'boolean') values[name] = input.checked;
      else if (type === 'number') {
        if (input.value !== '') values[name] = Number(input.value);
        else if (input.dataset.userAccountRequired === 'true') values[name] = input.value;
      } else if (input.value !== '' || input.dataset.userAccountRequired === 'true') values[name] = input.value;
    });
    return values;
  };
  const closeEditor = () => { editor.innerHTML = ''; editor.onclick = null; };
  const showAccountForm = (collection, user = null) => {
    editor.onclick = null;
    const editing = !!user;
    const fields = (collection.fields || []).map(field => accountField(field, user || {})).join('');
    const identifierType = collection.identifier === 'email' ? 'email' : 'text';
    editor.innerHTML = `<div class="panel"><form id="user-table-account-form"><label for="user-account-identifier">${h('Identifier')}<input id="user-account-identifier" type="${identifierType}" required value="${esc(user?.identifier)}"></label>${editing ? '' : `<label for="user-account-password">${h('Password')} <span class="hint">${h('Optional')}</span><input id="user-account-password" type="password" autocomplete="new-password"></label>`}<div class="checks"><label><input id="user-account-disabled" type="checkbox"${user?.disabled ? ' checked' : ''}> ${h('Disabled')}</label><label><input id="user-account-verified" type="checkbox"${user?.email_verified ? ' checked' : ''}> ${h('Email verified')}</label></div>${fields}${editing ? membershipFields(user) : ''}<div class="actions"><button id="user-account-save">${h(editing ? 'Save changes' : 'Create account')}</button><button type="button" data-slot="button" data-variant="secondary" id="user-account-cancel">${h('Cancel')}</button><span id="user-account-result" role="status"></span></div></form></div>`;
    const form = document.getElementById('user-table-account-form');
    const result = document.getElementById('user-account-result');
    let pending = false;
    const setBusy = state => form.querySelectorAll?.('input,select,button').forEach(control => { control.disabled = state; });
    document.getElementById('user-account-cancel').onclick = closeEditor;
    form.onsubmit = async event => {
      event.preventDefault();
      if (pending) return;
      const body = {identifier: document.getElementById('user-account-identifier').value, fields: accountFields(), disabled: document.getElementById('user-account-disabled').checked, email_verified: document.getElementById('user-account-verified').checked};
      const password = document.getElementById('user-account-password')?.value;
      if (!editing && password) body.password = password;
      result.className = '';
      result.textContent = t('Saving…');
      pending = true;
      setBusy(true);
      try {
        await api(editing ? userURL(collection.id, user.id) : usersURL(collection.id), {method: editing ? 'PUT' : 'POST', body: JSON.stringify(body)});
        if (editing) {
          const memberships = ['roles', 'groups'].reduce((value, kind) => {
            value[kind] = [...editor.querySelectorAll(`[data-user-account-membership="${kind}"]:checked`)].map(input => input.value);
            return value;
          }, {});
          await api(userURL(collection.id, user.id) + '/memberships', {method: 'PATCH', body: JSON.stringify(memberships)});
        }
        closeEditor();
        await loadAccounts(collection.id);
      } catch (error) {
        result.className = 'error';
        result.textContent = error.message;
      } finally {
        pending = false;
        setBusy(false);
      }
    };
  };
  const showPasswordForm = (collectionID, userID) => {
    editor.onclick = null;
    editor.innerHTML = `<div class="panel"><form id="user-table-account-password-form"><label>${h('New password')}<input id="user-account-password-new" type="password" required autocomplete="new-password"></label><label>${h('Confirm password')}<input id="user-account-password-confirmation" type="password" required autocomplete="new-password"></label><div class="actions"><button>${h('Reset password')}</button><button type="button" data-slot="button" data-variant="secondary" id="user-account-cancel">${h('Cancel')}</button><span id="user-account-result" role="status"></span></div></form></div>`;
    const form = document.getElementById('user-table-account-password-form');
    const result = document.getElementById('user-account-result');
    document.getElementById('user-account-cancel').onclick = closeEditor;
    form.onsubmit = async event => {
      event.preventDefault();
      result.className = '';
      result.textContent = t('Saving…');
      try {
        await api(userURL(collectionID, userID) + '/password', {method: 'POST', body: JSON.stringify({password: document.getElementById('user-account-password-new').value, password_confirmation: document.getElementById('user-account-password-confirmation').value})});
        result.textContent = t('Password reset.');
      } catch (error) {
        result.className = 'error';
        result.textContent = error.message;
      }
    };
  };
  const showSessions = async (collectionID, userID) => {
    editor.innerHTML = `<p class="state">${h('Loading…')}</p>`;
    try {
      const sessions = await api(userURL(collectionID, userID) + '/sessions');
      const list = Array.isArray(sessions) ? sessions : [];
      editor.innerHTML = `<div class="panel"><div class="toolbar"><h2>${h('Sessions')}</h2><button type="button" data-slot="button" data-variant="secondary" data-user-account-revoke-all>${h('Sign out all')}</button><button type="button" data-slot="button" data-variant="secondary" id="user-account-cancel">${h('Cancel')}</button></div>${list.length ? `<table><thead><tr><th>${h('Method')}</th><th>${h('Created')}</th><th>${h('Expires')}</th><th>${h('Actions')}</th></tr></thead><tbody>${list.map(session => `<tr><td>${esc(session.method)}${session.current ? ` ${h('This device')}` : ''}</td><td>${esc(session.created_at ? new Date(session.created_at).toLocaleString() : '')}</td><td>${esc(session.expires_at ? new Date(session.expires_at).toLocaleString() : '')}</td><td><button type="button" data-slot="button" data-variant="secondary" data-user-account-revoke-session="${esc(session.id)}">${h('Sign out')}</button></td></tr>`).join('')}</tbody></table>` : `<p class="state">${h('No active sessions.')}</p>`}</div>`;
      document.getElementById('user-account-cancel').onclick = closeEditor;
      editor.onclick = async event => {
        const button = event.target.closest('[data-user-account-revoke-session], [data-user-account-revoke-all]');
        if (!button) return;
        const sessionID = button.dataset.userAccountRevokeSession;
        try {
          await api(userURL(collectionID, userID) + '/sessions' + (sessionID ? '/' + encodeURIComponent(sessionID) : ''), {method: 'DELETE'});
          await showSessions(collectionID, userID);
        } catch (error) {
          editor.innerHTML = '<p class="error" role="alert">' + esc(error.message) + '</p>';
        }
      };
    } catch (error) {
      editor.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>`;
    }
  };
  const showMFA = async (collectionID, userID, identifier) => {
    editor.innerHTML = `<p class="state">${h('Loading…')}</p>`;
    const render = status => {
      const factors = Array.isArray(status.factors) ? status.factors : [];
      const recoveryDate = status.recovery_until ? new Date(status.recovery_until) : null;
      const recoveryUntil = recoveryDate && Number.isFinite(recoveryDate.getTime()) && recoveryDate.getTime() > Date.now() ? recoveryDate.toLocaleString() : '';
      editor.innerHTML = `<div class="panel"><div class="toolbar"><h2>${h('MFA factors')}</h2><button type="button" data-slot="button" data-variant="secondary" data-user-account-reset-mfa>${h('Reset local MFA')}</button><button type="button" data-slot="button" data-variant="secondary" id="user-account-cancel">${h('Cancel')}</button><span id="user-account-result" role="status"></span></div>${factors.length ? `<table><thead><tr><th>${h('Name')}</th><th>${h('Registered')}</th><th>${h('Last used')}</th><th>${h('User verified')}</th></tr></thead><tbody>${factors.map(factor => `<tr><td>${esc(factor.name)}</td><td>${esc(factor.registered_at ? new Date(factor.registered_at).toLocaleString() : '')}</td><td>${esc(factor.last_used_at ? new Date(factor.last_used_at).toLocaleString() : '')}</td><td>${h(factor.user_verified ? 'Yes' : 'No')}</td></tr>`).join('')}</tbody></table>` : `<p class="state">${h('No MFA factors enrolled.')}</p>`}${recoveryUntil ? `<p class="hint">${h('One-use reenrollment is available until {time}.', {time: recoveryUntil})}</p>` : ''}</div>`;
      document.getElementById('user-account-cancel').onclick = closeEditor;
      editor.onclick = async event => {
        const button = event.target.closest('[data-user-account-reset-mfa]');
        if (!button || !confirm(t('Reset local MFA for {identifier}? This removes local passkeys and signs out all sessions. A one-use reenrollment window is available for 15 minutes after primary sign-in.', {identifier}))) return;
        button.disabled = true;
        try {
          render(await api(userMFAURL(collectionID, userID) + '/reset', {method: 'POST'}));
        } catch (error) {
          button.disabled = false;
          const result = document.getElementById('user-account-result');
          if (result) {
            result.className = 'error';
            result.textContent = error.message;
          }
        }
      };
    };
    try {
      render(await api(userMFAURL(collectionID, userID)));
    } catch (error) {
      editor.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>`;
    }
  };
  const loadAccounts = async id => {
    if (!id || !accounts) return;
    const token = ++accountsLoadToken;
    accounts.innerHTML = `<p class="state">${h('Loading…')}</p>`;
    accountStatus.textContent = '';
    try {
      const users = await api(loginCollectionsEndpoint + '/' + encodeURIComponent(id) + '/users');
      if (token !== accountsLoadToken || select?.value !== id) return;
      const list = Array.isArray(users) ? users : [];
      accountStatus.textContent = t('{count} accounts', {count: list.length});
      accounts.innerHTML = list.length ? `<table><thead><tr><th>${h('Identifier')}</th><th>${h('Fields')}</th><th>${h('Status')}</th><th>${h('Created')}</th><th>${h('Actions')}</th></tr></thead><tbody>${list.map(user => `<tr><td>${esc(user.identifier)}</td><td>${esc(Object.entries(user.fields || {}).map(([key, value]) => `${key}: ${value}`).join(', '))}</td><td>${h(user.disabled ? 'Disabled' : 'Enabled')}</td><td>${esc(user.created_at ? new Date(user.created_at).toLocaleString() : '')}</td><td><button type="button" data-slot="button" data-variant="secondary" data-user-account-action="edit" data-user-account-id="${esc(user.id)}">${h('Edit')}</button><button type="button" data-slot="button" data-variant="secondary" data-user-account-action="password" data-user-account-id="${esc(user.id)}">${h('Reset password')}</button><button type="button" data-slot="button" data-variant="secondary" data-user-account-action="mfa" data-user-account-id="${esc(user.id)}" data-user-account-identifier="${esc(user.identifier)}">${h('MFA')}</button><button type="button" data-slot="button" data-variant="secondary" data-user-account-action="sessions" data-user-account-id="${esc(user.id)}">${h('Sessions')}</button><button type="button" data-slot="button" data-variant="secondary" data-user-account-action="delete" data-user-account-id="${esc(user.id)}" data-user-account-identifier="${esc(user.identifier)}">${h('Delete')}</button></td></tr>`).join('')}</tbody></table>` : `<p class="state">${h('No accounts in this user table.')}</p>`;
    } catch (error) {
      if (token !== accountsLoadToken || select?.value !== id) return;
      accounts.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>`;
    }
  };
  if (select) select.onchange = () => Promise.all([loadAccounts(select.value), loadAccess(select.value)]);
  if (addAccount) addAccount.onclick = async () => {
    if (!select.value) return;
    try {
      showAccountForm(await api(collectionURL(select.value)));
    } catch (error) {
      editor.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>`;
    }
  };
  if (accounts) accounts.onclick = async event => {
    const button = event.target.closest('[data-user-account-action]');
    if (!button || !select.value) return;
    const collectionID = select.value;
    const userID = button.dataset.userAccountId;
    try {
      if (button.dataset.userAccountAction === 'edit') {
        const [collection, user, memberships] = await Promise.all([api(collectionURL(collectionID)), api(userURL(collectionID, userID)), api(userURL(collectionID, userID) + '/memberships')]);
        showAccountForm(collection, {...user, roles: memberships.roles || [], groups: memberships.groups || []});
      } else if (button.dataset.userAccountAction === 'password') {
        showPasswordForm(collectionID, userID);
      } else if (button.dataset.userAccountAction === 'mfa') {
        await showMFA(collectionID, userID, button.dataset.userAccountIdentifier);
      } else if (button.dataset.userAccountAction === 'sessions') {
        await showSessions(collectionID, userID);
      } else if (button.dataset.userAccountAction === 'delete' && confirm(t('Delete account {identifier}?', {identifier: button.dataset.userAccountIdentifier}))) {
        await api(userURL(collectionID, userID), {method: 'DELETE'});
        closeEditor();
        await loadAccounts(collectionID);
      }
    } catch (error) {
      editor.innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>`;
    }
  };
  try {
    const rows = await api(loginCollectionsEndpoint);
    const list = Array.isArray(rows) ? rows : [];
    const target = document.getElementById('user-tables');
    if (!target) return;
    target.innerHTML = list.length ? `<table><thead><tr><th>${h('Name')}</th><th>${h('Identifier')}</th><th>${h('Methods')}</th><th>${h('Fields')}</th></tr></thead><tbody>${list.map(item => `<tr><td>${item.id==='_admin'?esc(item.name):`<a href="/auth/v1/admin/user-tables/${encodeURIComponent(item.id)}/edit">${esc(item.name)}</a>`}</td><td>${h(item.identifier)}</td><td>${esc((item.auth_methods || []).join(', '))}</td><td>${esc((item.fields || []).length)}</td></tr>`).join('')}</tbody></table>` : `<p class="state">${h('No user tables yet.')}</p>`;
    if (select) {
      const serviceTables = list.filter(item => item.id !== '_admin');
      select.innerHTML = serviceTables.length ? serviceTables.map(item => `<option value="${esc(item.id)}">${esc(item.name)} (${esc(item.id)})</option>`).join('') : `<option>${h('No user tables yet.')}</option>`;
      select.disabled = serviceTables.length === 0;
      if (addAccount) addAccount.disabled = serviceTables.length === 0;
      if (serviceTables.length) {
        select.value = serviceTables[0].id;
        await Promise.all([loadAccounts(serviceTables[0].id), loadAccess(serviceTables[0].id)]);
      } else if (accounts) {
        accounts.innerHTML = `<p class="state">${h('Select a user table to view its accounts.')}</p>`;
      }
    }
  } catch (error) {
    const target = document.getElementById('user-tables');
    if (target) target.innerHTML = `<p class="error">${esc(error.message)}</p>`;
  }
}

function loginCollections(id, mode) {
  const t = globalThis.GoAuthyI18n?.t || ((key, values = {}) => String(key).replace(/\{(\w+)\}/g, (_, name) => Object.hasOwn(values, name) ? String(values[name]) : `{${name}}`));
  const h = (key, values) => esc(t(key, values));
  if (mode === 'new' || (id === 'new' && mode !== 'edit')) return loginCollectionForm(null, t);
  if (id !== undefined) {
    return api(loginCollectionsEndpoint + '/' + encodeURIComponent(id))
      .then(item => item.id === '_admin' ? administratorTable(t) : loginCollectionForm(item, t))
      .catch(error => {
        shell(t('User table unavailable'), t('The requested user table could not be loaded.'), `<p class="error" role="alert">${esc(error.message)}</p><p><a data-slot="button" data-variant="secondary" href="/auth/v1/admin/user-tables">${h('Back to user tables')}</a></p>`);
      });
  }
  shell(t('User tables'), t('Configure the account identifier, registration policy, and profile fields independently for each user table.'), `<div class="toolbar"><span class="hint" id="login-collection-status">${h('Loading…')}</span><a data-slot="button" data-variant="primary" href="/auth/v1/admin/user-tables/new">${h('New user table')}</a></div><div id="login-collection-list" aria-live="polite"></div>`);
  return api(loginCollectionsEndpoint).then(rows => {
    const list = Array.isArray(rows) ? rows : [];
    document.getElementById('login-collection-status').textContent = t('{count} user tables', {count: list.length});
    document.getElementById('login-collection-list').innerHTML = list.length ? `<table><thead><tr><th>${h('Name')}</th><th>${h('ID')}</th><th>${h('Identifier')}</th><th>${h('Methods')}</th><th>${h('Registration')}</th><th>${h('Fields')}</th></tr></thead><tbody>${list.map(item => `<tr><td>${item.id==='_admin'?esc(item.name):`<a href="/auth/v1/admin/user-tables/${encodeURIComponent(item.id)}/edit">${esc(item.name)}</a>`}</td><td>${esc(item.id)}</td><td>${h(item.identifier)}</td><td>${esc((item.auth_methods || []).join(', '))}</td><td>${h(item.registration_enabled ? 'Enabled' : 'Disabled')}</td><td>${esc((item.fields || []).length)}</td></tr>`).join('')}</tbody></table>` : `<p class="state">${h('No user tables yet.')}</p>`;
  }).catch(error => {
    document.getElementById('login-collection-list').innerHTML = `<p class="error" role="alert">${esc(error.message)}</p>`;
  });
}

function administratorTable(t = key => key) {
  const h = (key, values) => esc(t(key, values));
  shell(t('Admin'), t('Administrator accounts are managed in Operators.'), `<p><a data-slot="button" data-variant="primary" href="/auth/v1/admin/operators">${h('Open Operators')}</a></p><p><a data-slot="button" data-variant="secondary" href="/auth/v1/admin/user-tables">${h('Back to user tables')}</a></p>`);
}

function loginCollectionFieldRows(fields, t = key => key, autoKey = false) {
  return (fields || []).map((field, index) => loginCollectionFieldRow(field, index, t, autoKey)).join('');
}

function loginCollectionFieldRow(field = {}, index = 0, t = key => key, autoKey = false) {
  const h = key => esc(t(key));
  const type = field.type || 'string';
  const name = field.name || `field_${index + 1}`;
  const label = field.label || t('Field {number}', {number: index + 1});
  const maxLength = field.max_length ?? loginCollectionDefaultMaxLength(type);
  const options = (field.options || []).join(', ');
  const supportsMax = ['string', 'email', 'url'].includes(type);
  const maxHidden = supportsMax ? '' : ' hidden';
  const optionsHidden = type === 'select' ? '' : ' hidden';
  const token = ++loginCollectionFieldToken;
  return `<section class="collection-field" data-login-field="${index}" data-login-field-token="${token}" data-login-field-key-auto="${autoKey}" aria-labelledby="login-field-title-${token}"><div class="collection-field__header"><h3 id="login-field-title-${token}" data-login-field-title>${esc(t('Field {number}', {number: index + 1}))}</h3><button type="button" class="collection-field__remove" data-login-remove-field>${h('Remove field')}</button></div><div class="collection-field__body"><div class="collection-field__primary"><label>${h('Display name')}<input data-login-field-label maxlength="64" value="${esc(label)}"></label><label class="collection-field__type">${h('Type')}<select data-login-field-type><option value="string"${type === 'string' ? ' selected' : ''}>string</option><option value="email"${type === 'email' ? ' selected' : ''}>email</option><option value="url"${type === 'url' ? ' selected' : ''}>url</option><option value="number"${type === 'number' ? ' selected' : ''}>number</option><option value="boolean"${type === 'boolean' ? ' selected' : ''}>boolean</option><option value="date"${type === 'date' ? ' selected' : ''}>date</option><option value="select"${type === 'select' ? ' selected' : ''}>select</option></select></label></div><div class="collection-field__secondary"><label class="collection-field__id">${h('ID')} <span class="hint">${h('Auto from display name')}</span><input data-login-field-name required pattern="[a-z][a-z0-9_]{1,31}" value="${esc(name)}"></label><label data-login-field-max-row${maxHidden}>${h('Max length')}<input data-login-field-max type="number" min="1" max="1024" value="${esc(maxLength)}"${supportsMax ? '' : ' disabled'}></label><label class="collection-field__required checks"><input data-login-field-required type="checkbox"${field.required ? ' checked' : ''}> ${h('Required')}</label></div><label class="collection-field__options" data-login-field-options-row${optionsHidden}>${h('Options')} <span class="hint">${h('Comma-separated values for select fields.')}</span><input data-login-field-options value="${esc(options)}"${type === 'select' ? '' : ' disabled'}></label></div></section>`;
}

function loginCollectionDefaultFields() {
  return [{name: 'display_name', label: 'Display name', type: 'string', required: false, max_length: 80}];
}

function loginCollectionDefaultMaxLength(type) {
  return type === 'email' ? 254 : type === 'url' ? 2048 : 255;
}

function loginCollectionFieldKeyFromDisplayName(value, fallback) {
  const slug = String(value ?? '').trim().normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
    .replace(/[^a-z0-9]+/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '').slice(0, 32).replace(/_+$/g, '');
  return /^[a-z]/.test(slug) && slug.length >= 2 ? slug : fallback;
}

function loginCollectionUniqueFieldKey(candidate, used, fallback) {
  const base = candidate || fallback;
  if (!used.has(base)) return base;
  for (let suffix = 2; ; suffix += 1) {
    const tail = '_' + suffix;
    const key = base.slice(0, 32 - tail.length) + tail;
    if (!used.has(key)) return key;
  }
}

async function loginCollectionForm(current, t = key => key) {
  const h = (key, values) => esc(t(key, values));
  const edit = !!current;
  const id = current?.id || '';
	let providers = [];
	let providerError = '';
	try {
		const response = await api('/auth/v1/user-table-providers');
		providers = Array.isArray(response) ? response : [];
	} catch (error) {
		providerError = error.message;
	}
	const selectedProviders = new Set(current?.provider_ids || []);
	const providerChoices = providerError ? `<p class="error" role="alert">${esc(providerError)}</p>` : providers.length ? `<div class="checks">${providers.map(provider => `<label><input data-login-provider type="checkbox" value="${esc(provider.id)}"${selectedProviders.has(provider.id) ? ' checked' : ''}> ${esc(provider.name)} <span class="hint">${esc(provider.id)}</span></label>`).join('')}</div>` : `<p class="hint">${h('No enabled login providers are available.')}</p>`;
	const trustedMFAProviders = new Set(current?.trusted_mfa_provider_ids || []);
	const trustedMFAProviderChoices = providerError ? `<p class="error" role="alert">${esc(providerError)}</p>` : providers.length ? `<div class="checks">${providers.map(provider => `<label><input data-login-provider-mfa-trust type="checkbox" value="${esc(provider.id)}"${trustedMFAProviders.has(provider.id) ? ' checked' : ''}${selectedProviders.has(provider.id) ? '' : ' disabled'}> ${esc(provider.name)} <span class="hint">${esc(provider.id)}</span></label>`).join('')}</div>` : `<p class="hint">${h('No enabled login providers are available.')}</p>`;
	const authMethods = current?.auth_methods || (edit ? [] : ['password']);
	const emailIdentifier = current?.identifier !== 'username';
		shell(edit ? t('Edit user table') : t('New user table'), edit ? t('Change user table {name}. Field and identifier changes are rejected after users exist.', {name: esc(current.name)}) : t('Create a user table with its own fields, sign-in methods, and login screen.'), `<div class="panel"><form id="login-collection-form"><label for="login-collection-name">${h('Name')}<input id="login-collection-name" required maxlength="128" value="${esc(current?.name)}"></label><label for="login-collection-id">${h('ID')} <span class="hint">${h('Generated from the name. Edit if needed.')}</span><input id="login-collection-id" required pattern="[a-z][a-z0-9_-]{1,63}" value="${esc(id)}"${edit ? ' readonly' : ''}></label><label for="login-collection-identifier">${h('Identifier')}<select id="login-collection-identifier"><option value="email"${emailIdentifier ? ' selected' : ''}>${h('Email')}</option><option value="username"${!emailIdentifier ? ' selected' : ''}>${h('Username')}</option></select></label><div class="checks"><strong>${h('Authentication methods')}</strong><label><input id="login-collection-method-password" type="checkbox"${authMethods.includes('password') ? ' checked' : ''}> ${h('Password')}</label><label><input id="login-collection-method-api-key" type="checkbox"${authMethods.includes('api_key') ? ' checked' : ''}> ${h('API key')}</label><label><input id="login-collection-method-passkey" type="checkbox"${authMethods.includes('passkey') ? ' checked' : ''}> ${h('Passkey')}</label><label><input id="login-collection-method-totp" type="checkbox"${authMethods.includes('totp') ? ' checked' : ''}> ${h('Authenticator app (TOTP)')}</label><label><input id="login-collection-method-email-otp" type="checkbox"${authMethods.includes('email_otp') ? ' checked' : ''}${emailIdentifier ? '' : ' disabled'}> ${h('Email OTP')}</label></div><div><div class="toolbar"><h2>${h('Identity providers')}</h2></div>${providerChoices}</div><div><div class="toolbar"><h2>${h('Trusted MFA providers')}</h2></div><p class="hint">${h('Trust MFA claims from these providers.')}</p>${trustedMFAProviderChoices}</div><div class="checks"><label><input id="login-collection-registration" type="checkbox"${!edit || current.registration_enabled ? ' checked' : ''}> ${h('Allow account creation')}</label><label><input id="login-collection-oidc-enabled" type="checkbox"${current?.oidc_enabled ? ' checked' : ''}> ${h('Enable OIDC sign-in')}</label><label><input id="login-collection-force-mfa" type="checkbox"${current?.force_mfa ? ' checked' : ''}> ${h('Force MFA')}</label></div><div><div class="toolbar"><h2>${h('Profile fields')}</h2><button type="button" data-slot="button" data-variant="secondary" id="add-login-field">${h('Add field')}</button></div><div id="login-collection-fields">${loginCollectionFieldRows(edit ? current?.fields : loginCollectionDefaultFields(), t, !edit)}</div></div><div class="actions"><button id="login-collection-save">${h(edit ? 'Save changes' : 'Create user table')}</button><a data-slot="button" data-variant="secondary" href="/auth/v1/admin/user-tables">${h('Cancel')}</a>${edit ? `<button type="button" data-slot="button" data-variant="secondary" id="login-collection-delete">${h('Delete user table')}</button><a data-slot="button" data-variant="secondary" href="/auth/user-tables/${encodeURIComponent(id)}/login">${h('Open login page')}</a>${current.registration_enabled ? `<a data-slot="button" data-variant="secondary" href="/auth/user-tables/${encodeURIComponent(id)}/signup">${h('Open signup page')}</a>` : ''}` : ''}<span id="login-collection-result" role="status"></span></div></form></div>`);
  const form = document.getElementById('login-collection-form');
  const fields = document.getElementById('login-collection-fields');
  const result = document.getElementById('login-collection-result');
  const identifier = document.getElementById('login-collection-identifier');
  const emailOTP = document.getElementById('login-collection-method-email-otp');
  const syncEmailOTP = () => {
    const enabled = identifier.value === 'email';
    emailOTP.disabled = !enabled;
    if (!enabled) emailOTP.checked = false;
  };
  identifier.onchange = syncEmailOTP;
  syncEmailOTP();
  const syncTrustedMFAProviders = () => {
    const enabled = new Set([...document.querySelectorAll('#login-collection-form input[data-login-provider]:checked')].map(box => box.value));
    document.querySelectorAll('#login-collection-form input[data-login-provider-mfa-trust]').forEach(box => {
      box.disabled = !enabled.has(box.value);
      if (box.disabled) box.checked = false;
    });
  };
  document.querySelectorAll('#login-collection-form input[data-login-provider]').forEach(box => { box.onchange = syncTrustedMFAProviders; });
  syncTrustedMFAProviders();
  let pending = false;
  if (!edit) {
    const nameInput = document.getElementById('login-collection-name');
    const idInput = document.getElementById('login-collection-id');
    let idEdited = false;
    nameInput.oninput = () => {
      if (idEdited) return;
      idInput.value = nameInput.value.trim() ? loginCollectionIDFromName(nameInput.value) : '';
    };
    idInput.oninput = () => { idEdited = idInput.value.trim().length > 0; };
  }
  const renumber = () => fields.querySelectorAll('.collection-field').forEach((row, index) => {
    const title = row.querySelector('[data-login-field-title]');
    if (title) title.textContent = t('Field {number}', {number: index + 1});
  });
  const syncField = row => {
    const type = row.querySelector('[data-login-field-type]')?.value;
    const max = row.querySelector('[data-login-field-max]');
    const maxRow = row.querySelector('[data-login-field-max-row]');
    const options = row.querySelector('[data-login-field-options]');
    const optionsRow = row.querySelector('[data-login-field-options-row]');
    const supportsMax = ['string', 'email', 'url'].includes(type);
    if (max) {
      max.disabled = !supportsMax;
      if (supportsMax && !max.value) max.value = loginCollectionDefaultMaxLength(type);
    }
    if (maxRow) maxRow.hidden = !supportsMax;
    if (options) options.disabled = type !== 'select';
    if (optionsRow) optionsRow.hidden = type !== 'select';
  };
  const syncFields = () => fields.querySelectorAll('.collection-field').forEach(syncField);
  const fieldNames = () => [...fields.querySelectorAll('[data-login-field-name]')].map(input => input.value.trim()).filter(Boolean);
  document.getElementById('add-login-field').onclick = () => {
    if (fields.querySelectorAll('.collection-field').length >= 32) return;
    const count = fields.querySelectorAll('.collection-field').length;
    const fallback = loginCollectionUniqueFieldKey(`field_${count + 1}`, new Set(fieldNames()), `field_${count + 1}`);
    fields.insertAdjacentHTML('beforeend', loginCollectionFieldRow({name: fallback}, count, t, true));
    renumber();
    syncFields();
  };
  fields.onclick = event => {
    if (event.target.matches('[data-login-remove-field]')) {
      event.target.closest('.collection-field')?.remove();
      renumber();
    }
  };
  fields.onchange = event => {
    if (event.target.matches('[data-login-field-type]')) syncField(event.target.closest('.collection-field'));
  };
  fields.oninput = event => {
    const row = event.target.closest('.collection-field');
    if (!row) return;
    if (event.target.matches('[data-login-field-name]')) {
      row.dataset.loginFieldKeyEdited = event.target.value.trim() ? 'true' : 'false';
      return;
    }
    if (!event.target.matches('[data-login-field-label]') || row.dataset.loginFieldKeyAuto !== 'true' || row.dataset.loginFieldKeyEdited === 'true') return;
    const rows = [...fields.querySelectorAll('.collection-field')];
    const name = row.querySelector('[data-login-field-name]');
    if (name) {
      const fallback = `field_${rows.indexOf(row) + 1}`;
      const used = new Set([...fields.querySelectorAll('[data-login-field-name]')].filter(input => input !== name).map(input => input.value.trim()).filter(Boolean));
      name.value = loginCollectionUniqueFieldKey(loginCollectionFieldKeyFromDisplayName(event.target.value, fallback), used, fallback);
    }
  };
  renumber();
  syncFields();
  const busy = state => {
    form.querySelectorAll('input,select,textarea,button,a').forEach(control => { control.disabled = state || (edit && control.id === 'login-collection-id'); });
    if (!state) {
      syncFields();
      syncEmailOTP();
      syncTrustedMFAProviders();
    }
  };
  form.onsubmit = async event => {
    event.preventDefault();
    if (pending) return;
    pending = true;
    busy(true);
    result.className = '';
    result.textContent = t('Saving…');
    try {
      const methods = [...document.querySelectorAll('#login-collection-form input[id^=login-collection-method-]:checked')].map(box => box.id.slice('login-collection-method-'.length).replaceAll('-', '_'));
	  const providerIDs = [...document.querySelectorAll('#login-collection-form input[data-login-provider]:checked')].map(box => box.value);
	  const trustedMFAProviderIDs = [...document.querySelectorAll('#login-collection-form input[data-login-provider-mfa-trust]:checked')].map(box => box.value).filter(providerID => providerIDs.includes(providerID));
	  if (methods.length === 0 && providerIDs.length === 0) throw Error(t('Select at least one authentication method or provider.'));
      const fieldsValue = [...fields.querySelectorAll('.collection-field')].map(row => {
        const type = row.querySelector('[data-login-field-type]').value;
        const field = {name: row.querySelector('[data-login-field-name]').value.trim(), label: row.querySelector('[data-login-field-label]').value.trim(), type, required: row.querySelector('[data-login-field-required]').checked};
        const max = row.querySelector('[data-login-field-max]').value;
        if (['string', 'email', 'url'].includes(type) && max) field.max_length = Number(max);
        if (type === 'select') field.options = row.querySelector('[data-login-field-options]').value.split(',').map(value => value.trim()).filter(Boolean);
        return field;
      });
      const fieldIDs = new Set();
      for (const field of fieldsValue) {
        if (fieldIDs.has(field.name)) throw Error(t('Field IDs must be unique.'));
        fieldIDs.add(field.name);
      }
      const nameValue = document.getElementById('login-collection-name').value.trim();
      const idInput = document.getElementById('login-collection-id');
      if (!edit && !idInput.value.trim() && nameValue) idInput.value = loginCollectionIDFromName(nameValue);
      const body = {id: idInput.value.trim(), name: nameValue, identifier: document.getElementById('login-collection-identifier').value, registration_enabled: document.getElementById('login-collection-registration').checked, oidc_enabled: document.getElementById('login-collection-oidc-enabled').checked, force_mfa: document.getElementById('login-collection-force-mfa').checked, auth_methods: methods, provider_ids: providerIDs, trusted_mfa_provider_ids: trustedMFAProviderIDs, fields: fieldsValue};
      const request = {method: edit ? 'PUT' : 'POST', body: JSON.stringify(edit ? (({id: _, ...rest}) => rest)(body) : body)};
      if (edit) request.headers = {'If-Match': `"${current.revision}"`};
      await api(edit ? loginCollectionsEndpoint + '/' + encodeURIComponent(id) : loginCollectionsEndpoint, request);
      location.href = '/auth/v1/admin/user-tables';
    } catch (error) {
      result.className = 'error';
      result.textContent = error.message;
    } finally {
      pending = false;
      busy(false);
    }
  };
  if (edit) document.getElementById('login-collection-delete').onclick = async () => {
    if (pending || !confirm(t('Delete user table {name}?', {name: current.name}))) return;
    pending = true;
    busy(true);
    result.textContent = t('Deleting…');
    try {
      await api(loginCollectionsEndpoint + '/' + encodeURIComponent(id), {method: 'DELETE', headers: {'If-Match': `"${current.revision}"`}});
      location.href = '/auth/v1/admin/user-tables';
    } catch (error) {
      result.className = 'error';
      result.textContent = error.message;
      pending = false;
      busy(false);
    }
  };
}

function loginCollectionIDFromName(value) {
  const source = String(value ?? '').trim();
  const slug = source.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-').replace(/_+/g, '-').replace(/-+/g, '-')
    .replace(/^[-]+|[-]+$/g, '');
  if (slug) {
    let id = /^[a-z]/.test(slug) ? slug : 'table-' + slug;
    if (id.length < 2) id = 'table-' + id;
    return id.slice(0, 64).replace(/[-_]+$/g, '') || 'user-table';
  }
  let hash = 2166136261;
  for (const character of source) {
    hash ^= character.codePointAt(0);
    hash = Math.imul(hash, 16777619);
  }
  return 'user-table-' + (hash >>> 0).toString(36);
}

