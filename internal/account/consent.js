(() => {
  'use strict';
  const t = globalThis.GoAuthyI18n?.t || ((s, values) => String(s).replace(/\{(\w+)\}/g, (_, key) => values?.[key] ?? `{${key}}`));
  const dashboard = globalThis.accountDashboard;
  if (!dashboard || !dashboard.connectionDeps) return;
  const { request, status } = dashboard.connectionDeps;
  const section = document.querySelector('#consent-section');
  if (!section) return;
  const list = document.querySelector('#consent-list');
  const refresh = document.querySelector('#consent-refresh');
  const state = { grants: [], busy: false, generation: 0 };
  const text = (value) => value === undefined || value === null ? '' : String(value);
  const timestamp = (value) => {
    if (value === undefined || value === null || value === '') return '';
    const date = new Date(Number(value));
    return Number.isFinite(date.getTime()) ? date.toISOString() : text(value);
  };
  function setBusy(busy) {
    state.busy = busy;
    refresh.disabled = busy;
    list.querySelectorAll('button').forEach((button) => { button.disabled = busy; });
  }
  function render() {
    list.textContent = '';
    if (!state.grants.length) {
      const empty = document.createElement('p');
      empty.className = 'hint';
      empty.textContent = t('No authorized apps.');
      list.append(empty);
      return;
    }
    state.grants.forEach((grant) => {
      const row = document.createElement('article');
      row.className = 'device-row';
      const heading = document.createElement('h3');
      heading.textContent = text(grant.client_id);
      const details = document.createElement('p');
      details.textContent = t('Scopes: {scopes} · Updated: {updated}', {
        scopes: Array.isArray(grant.scopes) ? grant.scopes.join(', ') : text(grant.scopes),
        updated: timestamp(grant.updated_at_unix_ms),
      });
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'secondary';
      button.dataset.consentDelete = text(grant.client_id);
      button.textContent = t('Revoke access');
      button.addEventListener('click', () => revokeGrant(grant, button));
      row.append(heading, details, button);
      list.append(row);
    });
  }
  async function loadGrants() {
    const generation = ++state.generation;
    setBusy(true);
    try {
      const result = await request('/auth/v1/account/consent').then((response) => response.json());
      if (generation !== state.generation) return false;
      state.grants = Array.isArray(result) ? result : [];
      section.hidden = false;
      render();
      dashboard.syncNavigation?.();
      return true;
    } catch (error) {
      if (generation === state.generation) {
        section.hidden = false;
        status('consent-status', error.message, true);
        dashboard.syncNavigation?.();
      }
      return false;
    } finally {
      if (generation === state.generation) setBusy(false);
    }
  }
  async function revokeGrant(grant, button) {
    if (state.busy || !grant) return;
    const clientID = text(grant.client_id);
    if (!globalThis.confirm || !globalThis.confirm(t('Revoke access for {client}? Future token refreshes will fail.', { client: clientID }))) return;
    state.busy = true;
    button.disabled = true;
    refresh.disabled = true;
    try {
      const response = await request(`/auth/v1/account/consent/${encodeURIComponent(clientID)}`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': dashboard.state.csrf },
        body: '',
      });
      if (response.status !== 204) throw new Error(t('Request failed ({status}).', { status: response.status }));
      if (await loadGrants()) status('consent-status', t('Access revoked.'));
    } catch (error) {
      status('consent-status', error.message, true);
      button.disabled = false;
      state.busy = false;
      refresh.disabled = false;
    }
  }
  refresh.addEventListener('click', () => { loadGrants(); });
  loadGrants();
})();
