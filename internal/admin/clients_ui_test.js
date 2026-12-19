const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const device = 'urn:ietf:params:oauth:grant-type:device_code';
const elements = new Map(), calls = [];
const decode = s => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const get = id => elements.get(id) || null;
const nodeList = items => ({length: items.length, item: i => items[i] || null, forEach: callback => items.forEach(callback), *[Symbol.iterator]() { yield* items; }});
const buttons = () => [...elements.values()].filter(e => e.tagName === 'BUTTON');
const controls = () => [...elements.values()].filter(e => ['BUTTON', 'INPUT', 'TEXTAREA', 'SELECT'].includes(e.tagName));
let current, handler, rendered = '';
const ctx = {
  console, location: {href: ''}, encodeURIComponent,
  esc: s => String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])),
  confirm: s => { assert.equal(s, 'Delete client c1 permanently?'); return true; },
  document: {getElementById: get, querySelectorAll(selector) {
    if (selector === '#client-form button') return nodeList(buttons());
    if (selector === '#client-form input, #client-form select, #client-form textarea, #client-form button') return nodeList(controls());
    if (selector === '[data-client-flow]') return nodeList([...elements.values()].filter(e => e.dataset.clientFlow));
    if (selector === '[data-client-flow]:checked') return nodeList([...elements.values()].filter(e => e.dataset.clientFlow && e.checked));
    throw Error('Unexpected selector: ' + selector);
  }},
  // Bounded form fixture, not a browser substitute: missing IDs return null,
  // rerender discards removed controls, and native input defaults survive.
  shell(_title, _hint, html) {
    rendered = html;
    elements.clear();
    for (const m of html.matchAll(/<(\w+)\b([^>]*\bid="([^"]+)"[^>]*)>/g)) {
      const attrs = m[2], tag = m[1].toUpperCase();
      const value = /\bvalue="([^"]*)"/.exec(attrs)?.[1] || '';
      const text = tag === 'TEXTAREA' ? html.slice(m.index + m[0].length).split('</textarea>')[0] : '';
      elements.set(m[3], {tagName: tag, value: decode(text || value), checked: /\schecked(?:\s|$)/.test(attrs), disabled: false,
        innerHTML: '', textContent: '', className: '', dataset: {clientFlow: /data-client-flow="([^"]+)"/.exec(attrs)?.[1]}});
    }
  },
  api: async (url, opts = {}) => { calls.push({url, opts}); return handler(url, opts); },
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(__dirname + '/clients.js', 'utf8'), ctx);
const submit = () => get('client-form').onsubmit({preventDefault() {}});
const fixture = confidential => ({id: 'c1', name: 'One', confidential, enabled: true, revision: 7, user_table_id: '_admin',
  backchannel_logout_uri: 'https://app.example/logout', restrict_group_prefix: 'team/',
  redirect_uris: ['https://app.example/cb?a=one,two'], scopes: ['goauthy.read', 'offline_access'],
  audience: ['https://resource.example/api/one,two'], default_scopes: ['goauthy.read'], enabled_flows: ['authorization_code', 'refresh_token', device, 'urn:ietf:params:oauth:grant-type:token-exchange']});
function normalAPI(url, opts) {
  if (url === '/auth/v1/user-tables') return [{id: '_admin', name: 'Admin', oidc_enabled: true}, {id: 'members', name: 'Members', oidc_enabled: true}, {id: 'disabled', name: 'Disabled', oidc_enabled: false}];
  if (!opts.method) return {...current};
  if (opts.method === 'PUT') { current = {...current, ...JSON.parse(opts.body), revision: 11}; return {...current}; }
  return {revision: 1};
}
(async () => {
  current = fixture(false); handler = normalAPI;
  await ctx.clients('c1', 'edit');
  assert.equal(get('client-secret-hide'), null);
  const originalFlows = [...current.enabled_flows];
  get('client-name').value = 'Renamed without changing grants';
  await submit();
  const update = calls.find(c => c.opts.method === 'PUT');
  assert.equal(update.opts.headers['If-Match'], '"7"');
  assert.equal(JSON.parse(update.opts.body).name, 'Renamed without changing grants');
  assert.deepEqual(JSON.parse(update.opts.body).enabled_flows, originalFlows);
  assert.deepEqual(JSON.parse(update.opts.body).redirect_uris, ['https://app.example/cb?a=one,two']);
  assert.deepEqual(JSON.parse(update.opts.body).audience, ['https://resource.example/api/one,two']);
  assert.equal(JSON.parse(update.opts.body).user_table_id, '_admin');
  assert.equal(JSON.parse(update.opts.body).backchannel_logout_uri, current.backchannel_logout_uri);
  assert.equal(JSON.parse(update.opts.body).restrict_group_prefix, current.restrict_group_prefix);
  await submit();
  assert.equal(calls.filter(c => c.opts.method === 'PUT').at(-1).opts.headers['If-Match'], '"11"');
  await ctx.clients('new', 'new');
  get('client-device').onclick();
  assert.equal(get('client-confidential').checked, false);
  assert.equal(get('client-redirects').value, '');
  assert.deepEqual([...ctx.document.querySelectorAll('[data-client-flow]:checked')].map(e => e.dataset.clientFlow), ['refresh_token', device]);
  get('client-audience').value = 'https://resource.example/api/one,two';
  get('client-device').onclick();
  assert.equal(get('client-audience').value, 'https://resource.example/api/one,two');
  get('client-web').onclick();
  assert.deepEqual([...ctx.document.querySelectorAll('[data-client-flow]:checked')].map(e => e.dataset.clientFlow), ['authorization_code', 'refresh_token']);
  assert.match(get('client-scopes').value, /offline_access/);
  assert.equal(get('client-audience').value, 'https://resource.example/api/one,two');
  assert.match(rendered, /<option value="_admin" selected>Admin<\/option>/);
  assert.match(rendered, /Members \(members\)/);
  assert.doesNotMatch(rendered, /Disabled \(disabled\)/);
  get('client-user-table').value = 'members';
  get('client-id').value = 'new-client'; get('client-name').value = 'New client'; get('client-redirects').value = 'https://app.example/cb';
  await submit();
  assert.deepEqual(JSON.parse(calls.filter(c => c.opts.method === 'POST').at(-1).opts.body).audience, ['https://resource.example/api/one,two']);
  assert.equal(JSON.parse(calls.filter(c => c.opts.method === 'POST').at(-1).opts.body).user_table_id, 'members');
  for (const flow of [device, 'password', 'urn:ietf:params:oauth:grant-type:token-exchange']) {
    for (const input of ctx.document.querySelectorAll('[data-client-flow]')) input.checked = input.dataset.clientFlow === flow;
    get('client-confidential').checked = true;
    get('client-user-table').value = 'members';
    get('client-flow-' + flow.replace(/[^A-Za-z0-9_-]/g, '-')).onchange();
    assert.equal(get('client-user-table-row').hidden, false);
    await submit();
    const body = JSON.parse(calls.filter(c => c.opts.method === 'POST').at(-1).opts.body);
    assert.equal(body.user_table_id, 'members');
    assert.deepEqual(body.enabled_flows, [flow]);
  }
  for (const input of ctx.document.querySelectorAll('[data-client-flow]')) input.checked = false;
  get('client-flow-authorization_code').checked = false;
  get('client-flow-refresh_token').checked = false;
  get('client-flow-client_credentials').checked = true;
  get('client-confidential').checked = true;
  await submit();
  assert.equal(Object.hasOwn(JSON.parse(calls.filter(c => c.opts.method === 'POST').at(-1).opts.body), 'user_table_id'), false);
  get('client-service-account').checked = true;
  get('client-service-account').onchange();
  assert.equal(get('client-group-prefix').disabled,true);
  assert.equal(get('client-confidential').checked, true);
  assert.equal(get('client-redirects').value, '');
  assert.equal(get('client-redirects-row').hidden, true);
  assert.equal(get('client-user-table-row').hidden, true);
  assert.equal(get('client-force-mfa').checked, false);
  assert.deepEqual([...ctx.document.querySelectorAll('[data-client-flow]:checked')].map(e => e.dataset.clientFlow), ['client_credentials']);
  get('client-audience').value = 'https://service.example/api';
  await submit();
  const serviceAccountCreate = JSON.parse(calls.filter(c => c.opts.method === 'POST').at(-1).opts.body);
  assert.equal(serviceAccountCreate.service_account, true);
  assert.deepEqual(serviceAccountCreate.enabled_flows, ['client_credentials']);
  assert.deepEqual(serviceAccountCreate.redirect_uris, []);
  assert.deepEqual(serviceAccountCreate.audience, ['https://service.example/api']);
  assert.deepEqual(serviceAccountCreate.default_aud, ['https://service.example/api']);
  assert.equal(serviceAccountCreate.force_mfa, false);
  assert.equal(Object.hasOwn(serviceAccountCreate, 'user_table_id'), false);
  get('client-audience').value = 'https://service.example/api\nhttps://other.example/api';
  const multipleAudienceCalls = calls.length;
  await submit();
  assert.equal(calls.length, multipleAudienceCalls);
  assert.match(get('client-result').textContent, /Dedicated service accounts require one HTTPS audience/);
  get('client-audience').value = '';
  const createCalls = calls.length;
  await submit();
  assert.equal(calls.length, createCalls);
  assert.match(get('client-result').textContent, /Dedicated service accounts require one HTTPS audience/);
  current = {...fixture(true), service_account: true, enabled_flows: ['client_credentials'], redirect_uris: [], force_mfa: false, user_table_id: '', audience: ['https://service.example/api'], default_aud: ['https://service.example/api']}; handler = normalAPI;
  await ctx.clients('c1', 'edit');
  assert.match(rendered, /Dedicated service account/);
  assert.equal(get('client-redirects-row').hidden, true);
  assert.equal(get('client-user-table-row').hidden, true);
  get('client-name').value = 'Renamed service account';
  await submit();
  const serviceAccountUpdate = JSON.parse(calls.filter(c => c.opts.method === 'PUT').at(-1).opts.body);
  assert.equal(Object.hasOwn(serviceAccountUpdate, 'service_account'), false);
  assert.equal(Object.hasOwn(serviceAccountUpdate, 'user_table_id'), false);
  assert.deepEqual(serviceAccountUpdate.audience, ['https://service.example/api']);
  assert.deepEqual(serviceAccountUpdate.default_aud, ['https://service.example/api']);
  current = {...fixture(true)}; handler = normalAPI;
  await ctx.clients('c1', 'edit');
  await submit();
  assert.deepEqual(JSON.parse(calls.filter(c => c.opts.method === 'PUT').at(-1).opts.body).audience, ['https://resource.example/api/one,two']);
  get('client-audience').value = '';
  await submit();
  assert.deepEqual(JSON.parse(calls.filter(c => c.opts.method === 'PUT').at(-1).opts.body).audience, []);
  current = {...fixture(true)}; delete current.audience; handler = normalAPI;
  await ctx.clients('c1', 'edit');
  await submit();
  assert.deepEqual(JSON.parse(calls.filter(c => c.opts.method === 'PUT').at(-1).opts.body).audience, []);
  current = fixture(true); handler = normalAPI;
  await ctx.clients('c1', 'edit');
  handler = async (_url, opts) => opts.method === 'POST' ? {secret: 'first'} : {secret: 'second', _headers: {get: () => '"29"'}};
  await get('client-secret-read').onclick();
  assert.equal(get('client-secret').textContent, 'first');
  await get('client-secret-rotate').onclick();
  assert.equal(get('client-secret').textContent, 'second');
  let release;
  handler = async () => new Promise(resolve => { release = resolve; });
  const count = calls.length, pending = submit();
  assert.equal(get('client-secret').textContent, 'Secret is hidden.');
  assert.ok(buttons().every(b => b.disabled));
  assert.ok(controls().every(control => control.disabled));
  await submit();
  assert.equal(calls.length, count + 1);
  assert.equal(calls.at(-1).opts.headers['If-Match'], '"29"');
  handler = normalAPI; release({...current}); await pending;
  assert.ok(buttons().every(b => !b.disabled));
  assert.ok(controls().every(control => !control.disabled));
  handler = async () => { throw Error('409 conflict'); };
  get('client-name').value = 'Keep my input';
  await submit();
  assert.equal(get('client-name').value, 'Keep my input');
  assert.match(get('client-result').textContent, /Conflict/);
  handler = async () => ({secret: 'unversioned'});
  await get('client-secret-rotate').onclick();
  assert.match(get('client-result').textContent, /[Rr]eload/);
  assert.equal(get('client-secret').textContent, 'Secret is hidden.');
  console.log('clients UI form, policy, revision and pending regressions passed');
})().catch(err => { console.error(err); process.exitCode = 1; });
