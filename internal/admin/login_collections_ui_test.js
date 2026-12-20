const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync(__dirname + '/login_collections.js', 'utf8');
const calls = [];
const elements = new Map();
const root = {innerHTML: ''};
let createdPanel = null;
let sessionActive = true;
let rejectRoleCreate = false;
let delaySalesResponses = false;
let confirmMessage = '';
const salesResponseResolvers = [];
const accessRoleForm = {dataset: {userTableAccessForm: 'roles'}};
const accessGroupForm = {dataset: {userTableAccessForm: 'groups'}};
const accessRoleName = {value: ''};
const accessGroupName = {value: ''};
function element(id) {
  if (!elements.has(id)) elements.set(id, {id, innerHTML: '', textContent: '', className: '', value: '', checked: false, disabled: false, querySelectorAll: () => [], querySelector: () => null});
  return elements.get(id);
}
const ctx = {
  console,
  location: {href: ''},
  GoAuthyI18n: {t: (key, values = {}) => key.replace(/\{(\w+)\}/g, (_, name) => Object.hasOwn(values, name) ? String(values[name]) : `{${name}}`)},
  document: {getElementById: element, createElement: () => (createdPanel = {id: '', innerHTML: ''}), querySelectorAll: selector => {
    if (selector.includes('login-collection-method')) return ['password', 'api-key', 'passkey', 'email-otp', 'totp'].map(name => element('login-collection-method-' + name)).filter(box => box.checked && !box.disabled);
    if (selector.includes('data-login-provider-mfa-trust')) {
      const box = element('login-provider-mfa-trust-google');
      return selector.includes(':checked') ? (box.checked && !box.disabled ? [box] : []) : [box];
    }
    if (selector.includes('data-login-provider')) {
      const box = element('login-provider-google');
      return selector.includes(':checked') ? (box.checked && !box.disabled ? [box] : []) : [box];
    }
    return [];
  }},
  root,
  esc: value => String(value ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c])),
  shell: (_title, _sub, body) => {
    root.innerHTML = body;
    for (const match of body.matchAll(/(?:id|data-[a-z-]+)="([^"]+)"/g)) element(match[1]);
  },
  api: async (url, options = {}) => {
    calls.push({url, options});
    if (rejectRoleCreate && options.method === 'POST' && url.endsWith('/members/roles')) throw Error('Role save failed');
    if (!options.method) {
      if (delaySalesResponses && (url.endsWith('/sales/users') || url.endsWith('/sales/roles') || url.endsWith('/sales/groups'))) {
        return new Promise(resolve => salesResponseResolvers.push(() => resolve(url.endsWith('/users') ? [{id: 'sales-user', identifier: 'sales@example.test'}] : [{id: 'sales-role', name: 'sales'}])));
      }
      if (url === '/auth/v1/user-table-providers') return [{id: 'google', name: 'Google', logo_url: '/google.svg'}, {id: 'github', name: 'GitHub', logo_url: '/github.svg'}];
      if (url.endsWith('/members/roles')) return [{id: 'role-1', name: 'viewer'}];
      if (url.endsWith('/members/groups')) return [{id: 'group-1', name: 'team/a'}];
      if (url.endsWith('/members/users/user-1/memberships')) return {id: 'user-1', roles: ['viewer'], groups: ['team/a']};
      if (url.endsWith('/members/users/user-1/mfa')) return {factors: [{name: 'MacBook passkey', registered_at: '2026-12-10T00:00:00Z', last_used_at: '2026-12-11T00:00:00Z', user_verified: true}], ever_enrolled: true, recovery_until: '0001-01-01T00:00:00Z'};
      if (url.endsWith('/members/users/user-1/sessions')) return sessionActive ? [{id: 'session-1', method: 'password', created_at: '2026-12-10T00:00:00Z', expires_at: '2026-12-20T00:00:00Z', current: true}] : [];
      if (url.endsWith('/members/users/user-1')) return {id: 'user-1', collection_id: 'members', identifier: 'member@example.test', fields: {display_name: 'Member'}, disabled: false, email_verified: true, created_at: '2026-12-10T00:00:00Z'};
      if (url.endsWith('/members/users')) return [{id: 'user-1', collection_id: 'members', identifier: 'member@example.test', fields: {display_name: 'Member'}, disabled: false, created_at: '2026-12-10T00:00:00Z'}];
      if (url.endsWith('/_admin')) return {id: '_admin', name: 'Admin', identifier: 'email', registration_enabled: false, auth_methods: ['password'], provider_ids: [], revision: 1, fields: []};
      if (url.endsWith('/members')) return {id: 'members', name: 'Members', identifier: 'email', registration_enabled: true, oidc_enabled: true, auth_methods: ['password'], provider_ids: ['google'], trusted_mfa_provider_ids: ['google'], revision: 4, fields: [{name: 'display_name', label: 'Display name', type: 'string', required: true, max_length: 64}, {name: 'required_note', label: 'Required note', type: 'string', required: true, max_length: 64}, {name: 'contact_email', label: 'Contact email', type: 'email', required: false, max_length: 254}, {name: 'website', label: 'Website', type: 'url', required: false, max_length: 2048}, {name: 'birthday', label: 'Birthday', type: 'date', required: false}, {name: 'age', label: 'Age', type: 'number', required: false}, {name: 'marketing_opt_in', label: 'Marketing opt-in', required: false}]};
      return [{id: '_admin', name: 'Admin', identifier: 'email', registration_enabled: false, oidc_enabled: true, auth_methods: ['password'], provider_ids: [], revision: 1, fields: []}, {id: 'members', name: 'Members', identifier: 'email', registration_enabled: true, oidc_enabled: true, auth_methods: ['password', 'api_key'], provider_ids: ['google'], revision: 4, fields: []}];
    }
    if (options.method === 'DELETE' && url.includes('/sessions')) sessionActive = false;
    if (options.method === 'POST' && url.endsWith('/members/users/user-1/mfa/reset')) return {factors: [], ever_enrolled: true, recovery_until: '2099-12-12T00:15:00Z'};
    return {};
  },
  confirm: message => {
    confirmMessage = message;
    return true;
  },
};
vm.createContext(ctx);
vm.runInContext(source, ctx, {filename: 'login_collections.js'});

(async () => {
  const access = element('user-table-access');
  access.querySelectorAll = selector => selector === '[data-user-table-access-form]' ? [accessRoleForm, accessGroupForm] : [];
  access.querySelector = selector => ({
    '[data-user-table-access-name="roles"]': accessRoleName,
    '[data-user-table-access-name="groups"]': accessGroupName,
    '[data-user-table-access-result="roles"]': element('access-role-result'),
    '[data-user-table-access-result="groups"]': element('access-group-result'),
  }[selector] || null);
  const identityHeading = element('identity-accounts-heading');
  identityHeading.parentNode = {insertBefore(node, before) {
    calls.push({inserted: node.id, before: before.id});
  }};
  await ctx.userTablesPanel();
  assert.equal(createdPanel.id, 'user-tables-panel');
  assert.match(createdPanel.innerHTML, /New user table/);
  assert.equal(calls[0].inserted, 'user-tables-panel');
  assert.equal(calls[0].before, 'identity-accounts-heading');
  assert.match(element('user-tables').innerHTML, /members/);
  assert.match(element('user-table-accounts').innerHTML, /member@example.test/);
  assert.equal(element('user-table-account-status').textContent, '1 accounts');
  assert.match(element('user-table-accounts').innerHTML, /Actions/);
  assert.match(createdPanel.innerHTML, /user-table-account-editor/);
  assert.match(element('user-table-access').innerHTML, /Roles and groups/);
  assert.equal(calls.filter(call => call.url === '/auth/v1/user-tables/members/roles').length, 1);
  assert.equal(calls.filter(call => call.url === '/auth/v1/user-tables/members/groups').length, 1);

  delaySalesResponses = true;
  element('user-table-account-select').value = 'sales';
  const staleSelection = element('user-table-account-select').onchange();
  await Promise.resolve();
  delaySalesResponses = false;
  element('user-table-account-select').value = 'members';
  await element('user-table-account-select').onchange();
  while (salesResponseResolvers.length) salesResponseResolvers.shift()();
  await staleSelection;
  assert.match(element('user-table-accounts').innerHTML, /member@example\.test/);
  assert.doesNotMatch(element('user-table-accounts').innerHTML, /sales@example\.test/);
  assert.match(element('user-table-access').innerHTML, /viewer/);
  assert.doesNotMatch(element('user-table-access').innerHTML, />sales</);

  accessRoleName.value = 'editor';
  await accessRoleForm.onsubmit({preventDefault() {}});
  const createdRole = calls.filter(call => call.options?.method === 'POST' && call.url.endsWith('/members/roles')).at(-1);
  assert.deepEqual(JSON.parse(createdRole.options.body), {role: 'editor'});
  rejectRoleCreate = true;
  accessRoleName.value = 'blocked';
  await accessRoleForm.onsubmit({preventDefault() {}});
  rejectRoleCreate = false;
  assert.match(element('user-table-access').innerHTML, /Role save failed/);

  await element('user-table-account-add').onclick();
  assert.match(element('user-table-account-editor').innerHTML, /user-account-identifier/);
  assert.match(element('user-table-account-editor').innerHTML, /user-account-password/);
  element('user-account-identifier').value = 'new@example.test';
  element('user-account-password').value = 'new-password';
  element('user-account-disabled').checked = false;
  element('user-account-verified').checked = true;
  element('user-table-account-editor').querySelectorAll = selector => selector.includes('data-user-account-membership') ? [] : [
    {dataset: {userAccountField: 'display_name', userAccountType: 'string', userAccountRequired: 'true'}, value: 'New member'},
    {dataset: {userAccountField: 'required_note', userAccountType: 'string', userAccountRequired: 'true'}, value: ''},
    {dataset: {userAccountField: 'contact_email', userAccountType: 'email', userAccountRequired: 'false'}, value: ''},
    {dataset: {userAccountField: 'website', userAccountType: 'url', userAccountRequired: 'false'}, value: ''},
    {dataset: {userAccountField: 'birthday', userAccountType: 'date', userAccountRequired: 'false'}, value: ''},
    {dataset: {userAccountField: 'age', userAccountType: 'number', userAccountRequired: 'false'}, value: '0'},
    {dataset: {userAccountField: 'marketing_opt_in', userAccountType: 'boolean', userAccountRequired: 'false'}, checked: false},
  ];
  await element('user-table-account-form').onsubmit({preventDefault() {}});
  const created = calls.filter(call => call.options?.method === 'POST' && call.url.endsWith('/members/users')).at(-1);
  assert.equal(created.url, '/auth/v1/user-tables/members/users');
  assert.deepEqual(JSON.parse(created.options.body), {identifier: 'new@example.test', password: 'new-password', fields: {display_name: 'New member', required_note: '', age: 0, marketing_opt_in: false}, disabled: false, email_verified: true});

  const accountAction = (action, extra = {}) => element('user-table-accounts').onclick({target: {closest: () => ({dataset: {userAccountAction: action, userAccountId: 'user-1', userAccountIdentifier: 'member@example.test', ...extra}})}});
  await accountAction('edit');
  assert.match(element('user-table-account-editor').innerHTML, /user-account-save/);
  assert.match(element('user-table-account-editor').innerHTML, /data-user-account-field="contact_email"[^>]*data-user-account-required="false"/);
  assert.equal(calls.filter(call => call.url === '/auth/v1/user-tables/members/users/user-1/memberships').length, 1);
  element('user-account-identifier').value = 'changed@example.test';
  element('user-account-disabled').checked = true;
  element('user-account-verified').checked = false;
  element('user-table-account-editor').querySelectorAll = selector => selector === '[data-user-account-membership="roles"]:checked' ? [{value: 'viewer'}] : selector === '[data-user-account-membership="groups"]:checked' ? [{value: 'team/a'}] : [
    {dataset: {userAccountField: 'display_name', userAccountType: 'string', userAccountRequired: 'true'}, value: 'Changed member'},
    {dataset: {userAccountField: 'required_note', userAccountType: 'string', userAccountRequired: 'true'}, value: ''},
    {dataset: {userAccountField: 'contact_email', userAccountType: 'email', userAccountRequired: 'false'}, value: 'contact@example.test'},
    {dataset: {userAccountField: 'website', userAccountType: 'url', userAccountRequired: 'false'}, value: ''},
    {dataset: {userAccountField: 'birthday', userAccountType: 'date', userAccountRequired: 'false'}, value: ''},
    {dataset: {userAccountField: 'age', userAccountType: 'number', userAccountRequired: 'false'}, value: '0'},
    {dataset: {userAccountField: 'marketing_opt_in', userAccountType: 'boolean', userAccountRequired: 'false'}, checked: false},
  ];
  await element('user-table-account-form').onsubmit({preventDefault() {}});
  const accountUpdated = calls.filter(call => call.options?.method === 'PUT' && call.url.endsWith('/members/users/user-1')).at(-1);
  assert.deepEqual(JSON.parse(accountUpdated.options.body), {identifier: 'changed@example.test', fields: {display_name: 'Changed member', required_note: '', contact_email: 'contact@example.test', age: 0, marketing_opt_in: false}, disabled: true, email_verified: false});
  const membershipUpdated = calls.filter(call => call.options?.method === 'PATCH' && call.url.endsWith('/members/users/user-1/memberships')).at(-1);
  assert.deepEqual(JSON.parse(membershipUpdated.options.body), {roles: ['viewer'], groups: ['team/a']});

  await accountAction('password');
  element('user-account-password-new').value = 'reset-password';
  element('user-account-password-confirmation').value = 'reset-password';
  await element('user-table-account-password-form').onsubmit({preventDefault() {}});
  const passwordReset = calls.filter(call => call.options?.method === 'POST' && call.url.endsWith('/password')).at(-1);
  assert.deepEqual(JSON.parse(passwordReset.options.body), {password: 'reset-password', password_confirmation: 'reset-password'});
  assert.equal(element('user-account-result').textContent, 'Password reset.');

  await accountAction('mfa');
  assert.match(element('user-table-account-editor').innerHTML, /MFA factors/);
  assert.match(element('user-table-account-editor').innerHTML, /MacBook passkey/);
  assert.match(element('user-table-account-editor').innerHTML, /Reset local MFA/);
  assert.doesNotMatch(element('user-table-account-editor').innerHTML, /One-use reenrollment is available until/);
  assert.equal(calls.filter(call => call.url?.endsWith('/members/users/user-1/mfa')).length, 1);
  await element('user-table-account-editor').onclick({target: {closest: () => ({dataset: {userAccountResetMfa: ''}, disabled: false})}});
  const mfaReset = calls.filter(call => call.options?.method === 'POST' && call.url.endsWith('/members/users/user-1/mfa/reset')).at(-1);
  assert.equal(mfaReset.options.body, undefined);
  assert.match(confirmMessage, /removes local passkeys and signs out all sessions/);
  assert.match(confirmMessage, /one-use reenrollment window is available for 15 minutes/);
  assert.match(element('user-table-account-editor').innerHTML, /No MFA factors enrolled\./);
  assert.match(element('user-table-account-editor').innerHTML, /One-use reenrollment is available until/);

  await accountAction('sessions');
  assert.match(element('user-table-account-editor').innerHTML, /This device/);
  await element('user-table-account-editor').onclick({target: {closest: () => ({dataset: {userAccountRevokeSession: 'session-1'}})}});
  assert.equal(calls.filter(call => call.options?.method === 'DELETE' && call.url.endsWith('/sessions/session-1')).length, 1);
  assert.match(element('user-table-account-editor').innerHTML, /No active sessions\./);
  await accountAction('sessions');
  await element('user-table-account-editor').onclick({target: {closest: () => ({dataset: {}})}});
  assert.equal(calls.filter(call => call.options?.method === 'DELETE' && call.url.endsWith('/sessions')).length, 1);

  await accountAction('delete');
  assert.equal(calls.filter(call => call.options?.method === 'DELETE' && call.url.endsWith('/members/users/user-1')).length, 1);
  await ctx.loginCollections();
  assert.match(element('login-collection-list').innerHTML, /Members/);
  assert.doesNotMatch(element('login-collection-list').innerHTML, /user-tables\/_admin\/edit/);
  assert.doesNotMatch(element('login-collection-list').innerHTML, /<th>Status<\/th>/);
  assert.equal(element('login-collection-status').textContent, '2 user tables');

  await ctx.loginCollections('new', 'new');
  assert.ok(root.innerHTML.indexOf('login-collection-name') < root.innerHTML.indexOf('login-collection-id'));
  assert.match(root.innerHTML, /Generated from the name/);
  assert.match(root.innerHTML, /display_name/);
  assert.match(root.innerHTML, /Display name/);
  assert.match(root.innerHTML, /value="80"/);
  assert.match(root.innerHTML, /collection-field__body/);
  assert.match(root.innerHTML, /login-collection-method-passkey/);
  assert.match(root.innerHTML, /login-collection-method-email-otp/);
  assert.match(root.innerHTML, /login-collection-force-mfa/);
  assert.match(root.innerHTML, /login-collection-method-password" type="checkbox" checked/);
  assert.doesNotMatch(root.innerHTML, /login-collection-method-email-otp" type="checkbox"[^>]* checked/);
  const addedField = ctx.loginCollectionFieldRow({}, 1, key => key);
  assert.ok(addedField.indexOf('data-login-field-label') < addedField.indexOf('data-login-field-name'));
  assert.match(addedField, /Auto from display name/);
  assert.match(addedField, /value="field_2"/);
  assert.match(addedField, /value="255"/);
  assert.match(addedField, /data-login-field-options-row hidden/);
  assert.doesNotMatch(addedField, /data-login-field-max-row hidden/);
  const autoKeyField = ctx.loginCollectionFieldRow({}, 1, key => key, true);
  assert.match(autoKeyField, /data-login-field-key-auto="true"/);
  const secondRow = ctx.loginCollectionFieldRow({}, 2, key => key, true);
  assert.notEqual(/data-login-field-token="([^"]+)"/.exec(autoKeyField)?.[1], /data-login-field-token="([^"]+)"/.exec(secondRow)?.[1]);
  assert.equal(ctx.loginCollectionFieldKeyFromDisplayName('Company Name', 'field_2'), 'company_name');
  assert.equal(ctx.loginCollectionFieldKeyFromDisplayName('회사명', 'field_2'), 'field_2');
  assert.equal(ctx.loginCollectionUniqueFieldKey('company_name', new Set(['company_name']), 'field_2'), 'company_name_2');
  const selectField = ctx.loginCollectionFieldRow({name: 'status', label: 'Status', type: 'select', options: ['active', 'paused']}, 0, key => key);
  assert.match(selectField, /data-login-field-max-row hidden/);
  assert.doesNotMatch(selectField, /data-login-field-options-row hidden/);
  assert.match(selectField, /value="active, paused"/);
  element('login-collection-name').value = 'Customer Accounts';
  element('login-collection-name').oninput();
  assert.equal(element('login-collection-id').value, 'customer-accounts');
  element('login-collection-id').value = 'custom-accounts';
  element('login-collection-id').oninput();
  element('login-collection-name').value = 'Changed Name';
  element('login-collection-name').oninput();
  assert.equal(element('login-collection-id').value, 'custom-accounts');

  await ctx.loginCollectionForm({id: 'handles', name: 'Handles', identifier: 'username', auth_methods: ['passkey'], provider_ids: [], registration_enabled: false, revision: 1, fields: []});
  assert.match(root.innerHTML, /login-collection-method-email-otp" type="checkbox" disabled/);
  assert.equal(element('login-collection-method-email-otp').disabled, true);

  await ctx.loginCollections('members', 'edit');
  assert.match(root.innerHTML, /login-collection-form/);
  assert.doesNotMatch(root.innerHTML, /login-collection-enabled/);
  assert.match(root.innerHTML, /display_name/);
  assert.match(root.innerHTML, /data-login-provider/);
  assert.match(root.innerHTML, /Trusted MFA providers/);
  assert.match(root.innerHTML, /data-login-provider-mfa-trust type="checkbox" value="google" checked/);
  assert.match(root.innerHTML, /Google/);
  assert.match(root.innerHTML, /Passkey/);
  assert.match(root.innerHTML, /Email OTP/);
  assert.match(root.innerHTML, /login-collection-oidc-enabled" type="checkbox" checked/);
  element('login-collection-id').value = 'members';
  element('login-collection-name').value = 'Members';
  element('login-collection-identifier').value = 'email';
  element('login-collection-identifier').onchange();
  element('login-collection-registration').checked = true;
  element('login-collection-oidc-enabled').checked = true;
  element('login-collection-force-mfa').checked = true;
  element('login-collection-method-password').checked = true;
  element('login-collection-method-api-key').checked = true;
  element('login-collection-method-passkey').checked = true;
  element('login-collection-method-email-otp').checked = true;
  element('login-provider-google').value = 'google';
  element('login-provider-mfa-trust-google').value = 'google';
  element('login-provider-google').checked = true;
  element('login-provider-google').onchange();
  element('login-provider-mfa-trust-google').checked = true;
  assert.equal(element('login-provider-mfa-trust-google').disabled, false);
  const fields = element('login-collection-fields');
  fields.querySelectorAll = selector => selector === '.collection-field' ? [{
    querySelector: query => ({
      '[data-login-field-name]': {value: 'display_name'},
      '[data-login-field-label]': {value: 'Display name'},
      '[data-login-field-type]': {value: 'string'},
      '[data-login-field-required]': {checked: true},
      '[data-login-field-max]': {value: '64'},
      '[data-login-field-options]': {value: ''},
    }[query]),
  }] : [];
  await element('login-collection-form').onsubmit({preventDefault() {}});
  const updated = calls.filter(call => call.options?.method === 'PUT').at(-1);
  assert.equal(updated.url, '/auth/v1/user-tables/members');
  assert.equal(updated.options.headers['If-Match'], '"4"');
  const body = JSON.parse(updated.options.body);
  assert.equal(body.id, undefined);
  assert.equal(body.identifier, 'email');
  assert.deepEqual(body.auth_methods, ['password', 'api_key', 'passkey', 'email_otp']);
  assert.deepEqual(body.provider_ids, ['google']);
  assert.deepEqual(body.trusted_mfa_provider_ids, ['google']);
  assert.equal(body.enabled, undefined);
  assert.equal(body.oidc_enabled, true);
  assert.equal(body.force_mfa, true);
  assert.equal(body.fields[0].max_length, 64);
  assert.equal(ctx.location.href, '/auth/v1/admin/user-tables');

  element('login-provider-google').checked = false;
  element('login-provider-google').onchange();
  assert.equal(element('login-provider-mfa-trust-google').disabled, true);
  assert.equal(element('login-provider-mfa-trust-google').checked, false);
  await element('login-collection-form').onsubmit({preventDefault() {}});
  const trustRemoved = JSON.parse(calls.filter(call => call.options?.method === 'PUT').at(-1).options.body);
  assert.deepEqual(trustRemoved.provider_ids, []);
  assert.deepEqual(trustRemoved.trusted_mfa_provider_ids, []);

  element('login-collection-method-email-otp').checked = true;
  element('login-collection-identifier').value = 'username';
  element('login-collection-identifier').onchange();
  assert.equal(element('login-collection-method-email-otp').disabled, true);
  assert.equal(element('login-collection-method-email-otp').checked, false);
  await ctx.loginCollections('_admin', 'edit');
  assert.doesNotMatch(root.innerHTML, /login-collection-form/);
  assert.match(root.innerHTML, /auth\/v1\/admin\/operators/);
})();
