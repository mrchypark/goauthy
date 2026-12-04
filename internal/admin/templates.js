async function mountEmailTemplates(container, options = {}) {
  const t = globalThis.GoAuthyI18n?.t || ((key, values = {}) => String(key).replace(/\{(\w+)\}/g, (match, name) => Object.hasOwn(values, name) ? String(values[name]) : match));
  if (container && options.embedded) {
    let activeLanguage = options.language || (document.documentElement?.lang === 'ko' ? 'ko' : 'en');
    let activeMode = options.mode || 'light';
    let loadedData = null;
    container.innerHTML = `<h2>${esc(t('Email templates'))}</h2>` +
      `<div id="template-status" class="theme-status" role="status"></div>` +
      `<div id="template-preview-list" class="template-preview-list"></div>`;
    const list = document.getElementById('template-preview-list');
    const renderAll = () => {
      if (!loadedData || !list) return;
      list.innerHTML = loadedData.types.map(typ => {
        const langs = loadedData.languages[typ] || [];
        const lang = langs.includes(activeLanguage) ? activeLanguage : (langs.includes('en') ? 'en' : (langs[0] || ''));
        if (!lang) return '';
        const modeParam = (activeMode === 'light' || activeMode === 'dark') ? `&mode=${encodeURIComponent(activeMode)}` : '';
        return `<article class="template-preview-item"><h3>${esc(t(typ))}</h3><iframe sandbox="" src="/auth/v1/admin/email-templates/preview?type=${encodeURIComponent(typ)}&lang=${encodeURIComponent(lang)}${modeParam}" title="${esc(t(typ))}"></iframe></article>`;
      }).join('');
    };
    try {
      loadedData = await api('/auth/v1/admin/email-templates');
      renderAll();
    } catch (error) { document.getElementById('template-status').innerHTML = '<p class="error">' + esc(error.message) + '</p>'; }
    return {
      setLanguage(lang) { activeLanguage = lang || 'en'; renderAll(); },
      setMode(mode) { activeMode = mode || 'light'; renderAll(); },
    };
  }
  const controls = `<div class="template-controls"><label>${esc(t('Type'))}<select id="template-type"><option value="">${esc(t('Select type'))}</option></select></label><label>${esc(t('Language'))}<select id="template-lang"><option value="">${esc(t('Select language'))}</option></select></label></div><div id="template-preview"></div>`;
  if (container) {
    container.innerHTML = `<div class="toolbar"><span class="hint" id="template-status">${esc(t('Loading…'))}</span></div>${controls}`;
  } else {
    shell(t('Email templates'), t('Preview rendered email templates for all supported types and languages.'), `<div class="toolbar"><span class="hint" id="template-status">${t('Loading…')}</span></div><div class="panel">${controls}</div>`);
  }
  try {
    const data = await api('/auth/v1/admin/email-templates'), typeSelect = document.getElementById('template-type'), langSelect = document.getElementById('template-lang');
    for (const value of data.types) { const option = document.createElement('option'); option.value = value; option.textContent = value; typeSelect.appendChild(option); }
    document.getElementById('template-status').textContent = t('{count} types, all languages available', {count: data.types.length});
    typeSelect.onchange = () => {
      const type = typeSelect.value; langSelect.innerHTML = `<option value="">${t('Select language')}</option>`; document.getElementById('template-preview').innerHTML = '';
      if (!type || !data.languages[type]) return;
      for (const value of data.languages[type]) { const option = document.createElement('option'); option.value = value; option.textContent = value; langSelect.appendChild(option); }
    };
    langSelect.onchange = () => {
      const type = typeSelect.value, language = langSelect.value;
      if (!type || !language) { document.getElementById('template-preview').innerHTML = ''; return; }
      document.getElementById('template-preview').innerHTML = '<iframe sandbox="" src="/auth/v1/admin/email-templates/preview?type=' + encodeURIComponent(type) + '&lang=' + encodeURIComponent(language) + '" title="' + esc(t('Email template preview')) + '"></iframe>';
    };
    if (data.types.length) {
      const firstType = data.types[0], langs = data.languages[firstType] || [];
      typeSelect.value = firstType;
      typeSelect.onchange();
      const uiLang = document.documentElement?.lang === 'ko' ? 'ko' : 'en';
      const initialLang = langs.includes(uiLang) ? uiLang : (langs.includes('en') ? 'en' : (langs[0] || ''));
      if (initialLang) {
        langSelect.value = initialLang;
        langSelect.onchange();
      }
    }
  } catch (error) { document.getElementById('template-status').innerHTML = '<p class="error">' + esc(error.message) + '</p>'; }
}
async function templates() { return mountEmailTemplates(null); }
