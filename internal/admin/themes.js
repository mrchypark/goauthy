const GLOBAL_BRAND_ID = 'goauthy';
async function clientTheme(id, common = false) {
  const t = globalThis.GoAuthyI18n?.t || ((key, values = {}) => String(key).replace(/\{(\w+)\}/g, (match, name) => Object.hasOwn(values, name) ? String(values[name]) : match));
  const h = (key, values) => esc(t(key, values));
  const clientID = String(id ?? ''), endpoint = common ? '/auth/v1/branding/theme' : '/auth/v1/theme/' + encodeURIComponent(clientID);
  const logoEndpoint = common ? '/auth/v1/branding/logo' : `/auth/v1/clients/${encodeURIComponent(clientID)}/logo`;
  const logoSlot = (variant, prefix, title, hint, alt, uploadLabel, removeLabel, confirmText) =>
    `<div class="theme-logo-slot" data-slot="card" data-logo-variant="${variant}"><h4>${h(title)}</h4>${hint ? `<p class="hint">${h(hint)}</p>` : ''}<img id="${prefix}-image" class="theme-logo-preview--${variant}" alt="${h(alt)}" hidden><label>${h(uploadLabel)}<input id="${prefix}-upload" data-slot="input" type="file" accept="image/png,image/jpeg,image/svg+xml"></label><button id="${prefix}-delete" type="button" data-slot="button" data-variant="secondary">${h(removeLabel)}</button><div id="${prefix}-remove-review" hidden><p class="warning">${h(confirmText)}</p><div class="actions"><button id="${prefix}-remove-confirm" data-slot="button" type="button">${h('Confirm removal')}</button><button id="${prefix}-remove-cancel" type="button" data-slot="button" data-variant="secondary">${h('Cancel')}</button></div></div><div id="${prefix}-status" class="theme-status" role="status"></div></div>`;
  const colorFields = ['text', 'text_high', 'bg', 'bg_high', 'action', 'error'];
  const optionalColorFields = ['approved', 'warning'];
  const optionalColorDefaults = {
    light: {approved: [153, 45, 28], warning: [34, 80, 34]},
    dark: {approved: [153, 40, 62], warning: [38, 85, 66]},
  };
  const colorLabels = {text: 'Body text', text_high: 'Strong text', bg: 'Background', bg_high: 'Raised background', action: 'Action', error: 'Error', approved: 'Approved', warning: 'Warning'};
  const fontStacks = {default: '', system: 'system-ui, -apple-system, sans-serif', geist: 'Geist, system-ui, sans-serif', pretendard: 'Pretendard, system-ui, sans-serif', inter: 'Inter, system-ui, sans-serif', mono: "'Geist Mono', 'JetBrains Mono', ui-monospace, monospace"};
  const invalidPreviewMessage = t('The preview omits invalid CSS values; your input is kept for server validation.');
  let theme = null, mode = 'light', inherited = false, pending = false, commonName = 'GoAuthy', createOnly = false, commonEtag = '', clientEtag = '', savedColors = '', previewStatus = false;
  const colorsOf = theme => JSON.stringify([theme.light, theme.dark]);

  shell(t(common ? 'Brand' : 'Client login theme'), t(common ? 'Brand the central account and administration pages. Apps inherit these settings unless they have an override.' : 'Customize the sign-in logo, text, layout, and appearance for this OAuth client.'),
    `${common ? '' : `<p><a data-slot="button" data-variant="secondary" href="/auth/v1/admin/clients">${h('Back to clients')}</a></p>`}<div class="theme-workspace"><section class="panel theme-editor"><p id="theme-notice" class="hint theme-notice" role="status"></p><div id="theme-status" class="theme-status" role="status"></div><div class="theme-editor-controls"><button id="theme-mode-toggle" type="button" data-slot="button" data-variant="outline" data-size="icon" class="theme-toggle-btn theme-preview-toggle" data-preview-mode="light" aria-label="${h('Preview mode')}"></button><select id="theme-copy-language" data-slot="select" class="language-select" data-theme-copy-language aria-label="${h('Copy language')}"><option value="en">English</option><option value="ko">한국어</option></select></div><section class="theme-logo"><h3>${h(common ? 'Logo' : 'Client logo')}</h3><p class="hint">${h('Logo changes save immediately and are separate from theme settings.')}</p>${logoSlot('light', 'theme-logo', 'Light mode logo', '', common ? 'Current logo' : 'Current client logo', 'Upload logo (PNG, JPEG, or SVG; up to 10 MiB)', 'Remove client logo', common ? 'Remove this logo?' : 'Remove this client logo?')}${logoSlot('dark', 'theme-dark-logo', 'Dark mode logo (optional)', 'Shown in dark mode. Falls back to the light mode logo when not set.', common ? 'Current dark mode logo' : 'Current client dark mode logo', 'Upload dark mode logo (PNG, JPEG, or SVG; up to 10 MiB)', common ? 'Remove dark mode logo' : 'Remove client dark mode logo', common ? 'Remove this dark mode logo?' : 'Remove this client dark mode logo?')}</section><div id="theme-fields"></div><div class="theme-actions actions"><button id="theme-save" type="button">${h('Save theme')}</button><button id="theme-reload" data-slot="button" data-variant="secondary" type="button">${h('Reload saved')}</button><button id="theme-reset" data-slot="button" data-variant="secondary" type="button">${h('Reset to inherited theme')}</button></div><div id="theme-reset-review" hidden><p class="warning">${h('Remove this client theme and inherit the global theme?')}</p><div class="actions"><button id="theme-reset-confirm" type="button">${h('Confirm reset')}</button><button id="theme-reset-cancel" type="button" data-slot="button" data-variant="secondary">${h('Cancel')}</button></div></div></section><section class="theme-preview" aria-label="${h('Sign-in preview sample')}"><h2>${h('Preview')}</h2><p class="hint">${h('Sample only. It does not submit credentials or represent the full sign-in flow.')}</p><iframe id="theme-preview-frame" class="theme-preview-frame" title="${h('Client theme preview')}" sandbox="allow-same-origin"></iframe>${common ? '<section id="theme-email-templates" class="theme-email-templates"></section>' : ''}</section></div>`);

  const by = key => document.getElementById(key), status = by('theme-status'), fields = by('theme-fields'), frame = by('theme-preview-frame');
  if (common) {
    by('theme-reset').textContent = t('Reset theme to defaults');
    const review = by('theme-reset-review').querySelector('p');
    if (review) review.textContent = t('Reset the brand name, colors, and login text to defaults? The logo is managed separately.');
    by('theme-logo-delete').textContent = t('Remove logo');
  }
  let copyLanguage = 'en', logoVersion = Date.now(), darkLogoVersion = Date.now(), emailTemplatesCtrl = null;
  const previewText = (key, values = {}) => {
    const messages = globalThis.GoAuthyI18n?.messages || {};
    const text = copyLanguage === 'ko' && Object.hasOwn(messages, key) ? messages[key] : key;
    return String(text).replace(/\{(\w+)\}/g, (match, name) => Object.hasOwn(values, name) ? String(values[name]) : match);
  };
  const previewHTML = (key, values) => esc(previewText(key, values));
  const logoURL = () => `${logoEndpoint}?v=${logoVersion}`;
  const darkLogoURL = () => `${logoEndpoint}?variant=dark&v=${darkLogoVersion}`;
  const syncPreviewLogo = () => {
    const lightImage = by('theme-logo-image'), darkImage = by('theme-dark-logo-image');
    const previewImage = frame.contentDocument?.getElementById('theme-logo-image');
    const lightLoaded = !!(lightImage && lightImage.complete && lightImage.naturalWidth > 0);
    const darkLoaded = !!(darkImage && darkImage.complete && darkImage.naturalWidth > 0);
    if (lightImage) lightImage.hidden = !lightLoaded;
    if (darkImage) darkImage.hidden = !darkLoaded;
    if (!previewImage) return;
    const active = mode === 'dark' && darkLoaded ? darkImage : (lightLoaded ? lightImage : (darkLoaded ? darkImage : null));
    const loaded = !!active;
    previewImage.hidden = !loaded;
    frame.contentDocument.getElementById('theme-default-brand').hidden = loaded;
    if (loaded && previewImage.src !== active.src) previewImage.src = active.src;
  };
  const refreshLogo = () => {
    const image = by('theme-logo-image');
    if (!image) return;
    image.hidden = true;
    image.onload = syncPreviewLogo;
    image.onerror = syncPreviewLogo;
    const previewImage = frame.contentDocument?.getElementById('theme-logo-image');
    if (previewImage) {
      previewImage.hidden = true;
      frame.contentDocument.getElementById('theme-default-brand').hidden = false;
    }
    image.src = logoURL();
  };
  const refreshDarkLogo = () => {
    const image = by('theme-dark-logo-image');
    if (!image) return;
    image.hidden = true;
    image.onload = syncPreviewLogo;
    image.onerror = syncPreviewLogo;
    image.src = darkLogoURL();
  };
  const requestTheme = async global => {
    const result = await api(global ? '/auth/v1/branding/theme' : endpoint, {method: 'POST'});
    if (global) commonEtag = result?._headers?.get?.('ETag')?.trim() || '';
    else clientEtag = result?._headers?.get?.('ETag')?.trim() || '';
    return result;
  };
  const loadTheme = async () => {
    const legacy = !common && clientID === GLOBAL_BRAND_ID ? await api('/auth/v1/branding/legacy') : null;
    if (legacy && !legacy.resolved && (legacy.legacy_theme || legacy.legacy_logo)) throw Error(t('Resolve legacy branding before editing this client.'));
    createOnly = !!legacy && !legacy.legacy_theme;
    const requested = createOnly ? null : await requestTheme(common);
    const usesGlobal = createOnly || requested?.client_id !== clientID;
    const globalTheme = common ? requested : await requestTheme(true);
    const loaded = usesGlobal ? globalTheme : requested;
    if (!loaded?.light || !loaded?.dark) throw Error(t('Theme data is incomplete.'));
    commonName = globalTheme?.brand_name || 'GoAuthy';
    theme = loaded;
    savedColors = usesGlobal && !common ? '' : colorsOf(theme);
    theme.login ||= {};
    theme.login.copy ||= {};
    for (const lang of ['en', 'ko']) theme.login.copy[lang] ||= {};
    theme.login.logo_alignment ??= '';
    theme.login.card_width ??= 0;
    inherited = usesGlobal;
    renderFields();
    updateNotice();
    status.textContent = '';
    previewStatus = false;
    updatePreview();
  };
  const updateNotice = () => {
    by('theme-notice').textContent = inherited
      ? t('This client inherits the global theme. Saving creates a client-specific override.')
      : t(common ? 'These settings apply to the central ID and apps without a theme override.' : 'This client has a saved theme override.');
  };
  const hslText = value => (Array.isArray(value) ? value : []).join(' ');
  const hslRGB = value => {
    if (!Array.isArray(value) || value.length !== 3) return [0, 0, 0];
    const [rawHue, rawSat, rawLight] = value.map(Number), hue = ((rawHue % 360) + 360) % 360 / 60, saturation = Math.max(0, Math.min(100, rawSat)) / 100, lightness = Math.max(0, Math.min(100, rawLight)) / 100;
    const chroma = (1 - Math.abs(2 * lightness - 1)) * saturation, x = chroma * (1 - Math.abs(hue % 2 - 1)), minimum = lightness - chroma / 2;
    const rgb = hue < 1 ? [chroma, x, 0] : hue < 2 ? [x, chroma, 0] : hue < 3 ? [0, chroma, x] : hue < 4 ? [0, x, chroma] : hue < 5 ? [x, 0, chroma] : [chroma, 0, x];
    return rgb.map(component => component + minimum);
  };
  const contrast = (first, second) => {
    const luminance = value => value.map(component => component <= .04045 ? component / 12.92 : ((component + .055) / 1.055) ** 2.4).reduce((sum, component, index) => sum + component * [.2126, .7152, .0722][index], 0);
    const [high, low] = [luminance(first), luminance(second)].sort((a, b) => b - a);
    return (high + .05) / (low + .05);
  };
  const readableHSL = (foreground, background, minimum) => contrast(hslRGB(foreground), hslRGB(background)) >= minimum ? foreground : contrast([0, 0, 0], hslRGB(background)) >= contrast([1, 1, 1], hslRGB(background)) ? [0, 0, 0] : [0, 0, 100];
  const cssRGB = (value, selected) => {
    const text = String(value || '').trim().toLowerCase();
    if (text === 'black') return [0, 0, 0];
    if (text === 'white') return [1, 1, 1];
    if (text === 'hsl(var(--bg))') return hslRGB(selected.bg);
    if (text === 'hsl(var(--text))') return hslRGB(selected.text);
    if (text === 'hsl(var(--text-high))') return hslRGB(selected.text_high);
    const rgbMatch = text.match(/^rgb\(\s*([^,]+),\s*([^,]+),\s*([^,]+)\s*\)$/) || text.match(/^rgb\(\s*(\S+)\s+(\S+)\s+(\S+)\s*\)$/);
    if (rgbMatch) {
      const commaSyntax = text.includes(',');
      const firstPercent = rgbMatch[1].trim().endsWith('%');
      const channels = rgbMatch.slice(1).map(component => {
        const part = component.trim(), percent = part.endsWith('%'), numeric = percent ? part.slice(0, -1) : part;
        if ((commaSyntax && percent !== firstPercent) || !/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/.test(numeric)) return NaN;
        const number = Number(numeric);
        if (!Number.isFinite(number)) return NaN;
        return Math.max(0, Math.min(percent ? 100 : 255, number)) / (percent ? 100 : 255);
      });
      if (channels.every(Number.isFinite)) return channels;
    }
    const hex = text.match(/^#([0-9a-f]{3}|[0-9a-f]{6})$/);
    if (!hex) return null;
    const valueHex = hex[1].length === 3 ? hex[1].split('').map(component => component + component).join('') : hex[1];
    return [0, 2, 4].map(offset => parseInt(valueHex.slice(offset, offset + 2), 16) / 255);
  };
  const readableButtonText = (value, selected) => {
    const foreground = cssRGB(value, selected);
    if (!foreground || contrast(foreground, hslRGB(selected.action)) >= 4.5) return value;
    return contrast([0, 0, 0], hslRGB(selected.action)) >= contrast([1, 1, 1], hslRGB(selected.action)) ? '#000' : '#fff';
  };
  const contrastIssue = selected => {
    if (contrast(hslRGB(selected.text), hslRGB(selected.bg)) < 4.5 || contrast(hslRGB(selected.text_high), hslRGB(selected.bg)) < 4.5) return t('Text and strong text need at least 4.5:1 contrast with the background.');
    if (contrast(hslRGB(selected.error), hslRGB(selected.bg)) < 4.5 || contrast(hslRGB(selected.error), hslRGB(selected.bg_high)) < 4.5) return t('Error text needs at least 4.5:1 contrast with the backgrounds.');
    if (contrast(hslRGB(selected.action), hslRGB(selected.bg)) < 3) return t('Action color needs at least 3:1 contrast with the background.');
    if (contrast(hslRGB(selected.text), hslRGB(selected.bg_high)) < 4.5 || contrast(hslRGB(selected.text_high), hslRGB(selected.bg_high)) < 4.5 || contrast(hslRGB(selected.action), hslRGB(selected.bg_high)) < 3) return t('Text and action colors need sufficient contrast with the raised background.');
    const buttonText = cssRGB(selected.btn_text, selected);
    if (buttonText && contrast(buttonText, hslRGB(selected.action)) < 4.5) return t('Button text needs at least 4.5:1 contrast with the action color.');
    return '';
  };
  const hslToHex = value => {
    if (!Array.isArray(value) || value.length !== 3) return '#000000';
    const [rawHue, rawSat, rawLight] = value.map(Number);
    const hue = ((rawHue % 360) + 360) % 360, sat = Math.max(0, Math.min(100, rawSat)), light = Math.max(0, Math.min(100, rawLight));
    const s = sat / 100, l = light / 100, chroma = (1 - Math.abs(2 * l - 1)) * s;
    const x = chroma * (1 - Math.abs((hue / 60) % 2 - 1)), m = l - chroma / 2;
    const rgb = hue < 60 ? [chroma, x, 0] : hue < 120 ? [x, chroma, 0] : hue < 180 ? [0, chroma, x] : hue < 240 ? [0, x, chroma] : hue < 300 ? [x, 0, chroma] : [chroma, 0, x];
    return '#' + rgb.map(component => Math.round((component + m) * 255).toString(16).padStart(2, '0')).join('');
  };
  const hexToHSL = hex => {
    const rgb = [1, 3, 5].map(offset => parseInt(hex.slice(offset, offset + 2), 16) / 255);
    const max = Math.max(...rgb), min = Math.min(...rgb), delta = max - min;
    let hue = 0;
    if (delta) {
      if (max === rgb[0]) hue = 60 * (((rgb[1] - rgb[2]) / delta) % 6);
      else if (max === rgb[1]) hue = 60 * ((rgb[2] - rgb[0]) / delta + 2);
      else hue = 60 * ((rgb[0] - rgb[1]) / delta + 4);
    }
    const light = (max + min) / 2, saturation = delta ? delta / (1 - Math.abs(2 * light - 1)) : 0;
    return [(Math.round(hue) + 360) % 360, Math.round(saturation * 100), Math.round(light * 100)];
  };
  const renderFields = () => {
    const selected = theme[mode];
    const login = theme.login, copy = login.copy[copyLanguage];
    fields.innerHTML = `<section class="theme-login"><h3>${h('Login text')}</h3><label>${h('Title')}<input maxlength="120" data-theme-copy="title" value="${esc(copy.title || '')}" placeholder="${previewHTML(common ? 'Sign in' : 'Sign in to {client}', {client: clientID})}"></label><label>${h('Description')}<textarea maxlength="500" data-theme-copy="description" placeholder="${previewHTML('Enter your account details to continue.')}">${esc(copy.description || '')}</textarea></label><label>${h('Button text')}<input maxlength="60" data-theme-copy="button" value="${esc(copy.button || '')}" placeholder="${previewHTML('Continue')}"></label><h3>${h('Login layout')}</h3><label>${h('Logo alignment')}<select data-theme-layout="logo_alignment"><option value=""${login.logo_alignment === '' ? ' selected' : ''}>${h('Default')}</option><option value="start"${login.logo_alignment === 'start' ? ' selected' : ''}>${h('Start')}</option><option value="center"${login.logo_alignment === 'center' ? ' selected' : ''}>${h('Center')}</option></select></label><label>${h('Card width (0 for default)')}<input type="number" min="0" max="640" data-theme-layout="card_width" value="${Number(login.card_width) || 0}"></label></section><section class="theme-appearance"><h3>${h('Colors and appearance')}</h3><label for="theme-font-family">${h('Font family')}<select id="theme-font-family" data-theme-font><option value=""${!theme.font_family ? ' selected' : ''}>${h('Default')}</option><option value="system"${theme.font_family === 'system' ? ' selected' : ''}>System UI</option><option value="geist"${theme.font_family === 'geist' ? ' selected' : ''}>Geist</option><option value="pretendard"${theme.font_family === 'pretendard' ? ' selected' : ''}>Pretendard</option><option value="inter"${theme.font_family === 'inter' ? ' selected' : ''}>Inter</option><option value="mono"${theme.font_family === 'mono' ? ' selected' : ''}>Monospace</option></select></label><div class="theme-colors">${[...colorFields, ...optionalColorFields].map(field => {
      const defaultHex = hslToHex(optionalColorDefaults[mode]?.[field] || selected.action);
      const hex = Array.isArray(selected[field]) && selected[field].length === 3 ? hslToHex(selected[field]) : '';
      return `<div class="theme-color"><div class="theme-color-head"><label for="theme-color-hex-${field}">${h(colorLabels[field])}</label><input type="color" data-theme-color="${field}" value="${hex || defaultHex}" aria-label="${h(colorLabels[field] + ' color')}"></div><input id="theme-color-hex-${field}" type="text" data-theme-hex="${field}" value="${esc(hex)}" placeholder="${esc(defaultHex)}" spellcheck="false"></div>`;
    }).join('')}<div class="theme-color"><div class="theme-color-head"><label for="theme-btn-text">${h('Button text CSS value')}</label><input id="theme-btn-text-picker" type="color" value="${/^#[0-9a-fA-F]{6}$/.test(selected.btn_text || '') ? esc(selected.btn_text) : (mode === 'dark' ? '#10231b' : '#faf9f5')}" aria-label="${h('Button text CSS value')}"></div><input id="theme-btn-text" data-theme-css="btn_text" value="${esc(selected.btn_text)}" placeholder="${mode === 'dark' ? '#10231b' : '#faf9f5'}" spellcheck="false"></div></div><label for="theme-border-radius">${h('Border radius CSS value')}<input id="theme-border-radius" data-theme-css="border_radius" value="${esc(theme.border_radius)}"></label></section>`;
    if (common) {
      fields.insertAdjacentHTML('afterbegin', `<label>${h('Brand name')}<input id="theme-brand-name" maxlength="120" value="${esc(theme.brand_name || '')}" placeholder="GoAuthy"></label>`);
      by('theme-brand-name').disabled = pending;
      by('theme-brand-name').oninput = () => { if (!pending) { theme.brand_name = by('theme-brand-name').value; updatePreview(); } };
    }
    const langSelect = by('theme-copy-language');
    if (langSelect) { langSelect.value = copyLanguage; langSelect.disabled = pending; }
    fields.querySelectorAll('[data-theme-copy]').forEach(input => { input.disabled = pending; input.oninput = () => { if (!pending) { copy[input.dataset.themeCopy] = input.value; updatePreview(); } }; });
    fields.querySelectorAll('[data-theme-font]').forEach(input => { input.disabled = pending; input.onchange = () => { if (!pending) { theme.font_family = input.value; updatePreview(); } }; });
    fields.querySelectorAll('[data-theme-layout]').forEach(input => { input.disabled = pending; input.oninput = () => { if (!pending) { login[input.dataset.themeLayout] = input.dataset.themeLayout === 'card_width' ? Number(input.value) || 0 : input.value; updatePreview(); } }; });
    fields.querySelectorAll('[data-theme-color]').forEach(input => { input.disabled = pending; input.oninput = () => {
      if (pending) return;
      const field = input.dataset.themeColor;
      selected[field] = hexToHSL(input.value);
      const hexInput = fields.querySelector(`[data-theme-hex="${field}"]`);
      if (hexInput) hexInput.value = hslToHex(selected[field]);
      updatePreview();
    }; });
    const openPicker = picker => {
      if (!picker || pending) return;
      if (typeof picker.showPicker === 'function') { try { picker.showPicker(); return; } catch {} }
      picker.click?.();
    };
    fields.querySelectorAll('[data-theme-hex]').forEach(input => {
      input.disabled = pending;
      input.onclick = () => openPicker(fields.querySelector(`[data-theme-color="${input.dataset.themeHex}"]`));
      input.oninput = () => {
        if (pending) return;
        const field = input.dataset.themeHex, raw = input.value.trim();
        if (/^#[0-9a-fA-F]{6}$/.test(raw)) {
          selected[field] = hexToHSL(raw);
          const picker = fields.querySelector(`[data-theme-color="${field}"]`);
          if (picker) picker.value = raw.toLowerCase();
          updatePreview();
        } else if (raw === '' && optionalColorFields.includes(field)) {
          delete selected[field];
          const picker = fields.querySelector(`[data-theme-color="${field}"]`);
          if (picker) picker.value = hslToHex(optionalColorDefaults[mode]?.[field] || selected.action);
          updatePreview();
        }
      };
    });
    const btnPicker = by('theme-btn-text-picker');
    if (btnPicker) {
      btnPicker.disabled = pending;
      btnPicker.oninput = () => {
        if (pending) return;
        selected.btn_text = btnPicker.value;
        const btnInput = by('theme-btn-text');
        if (btnInput) btnInput.value = btnPicker.value;
        updatePreview();
      };
    }
    fields.querySelectorAll('[data-theme-css]').forEach(input => {
      input.disabled = pending;
      if (input.dataset.themeCss === 'btn_text' && btnPicker) input.onclick = () => openPicker(btnPicker);
      input.oninput = () => {
        if (pending) return;
        if (input.dataset.themeCss === 'border_radius') theme.border_radius = input.value;
        else {
          selected.btn_text = input.value;
          if (btnPicker && /^#[0-9a-fA-F]{6}$/.test(input.value.trim())) btnPicker.value = input.value.trim().toLowerCase();
        }
        updatePreview();
      };
    });
  };
  const sampleDocument = () => `<!doctype html><html lang="${copyLanguage}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/auth/v1/ui/app.css"><link rel="stylesheet" href="/auth/v1/ui/ely-controls.css"><link rel="stylesheet" href="/auth/v1/ui/ely-patterns.css"><link rel="stylesheet" href="/auth/v1/ui/brand.css"><link rel="stylesheet" href="/auth/v1/theme/global.css"></head><body class="auth-page"><header class="auth-topbar"><a class="auth-brand"><img id="theme-logo-image" class="client-login-logo" alt="${previewHTML(common ? 'Sign-in preview sample' : clientID)}" hidden><span id="theme-default-brand" class="auth-brand"><span class="brand-symbol" aria-hidden="true"></span><span id="theme-brand-label">GoAuthy</span></span></a></header><main class="auth-panel"><p class="auth-eyebrow" data-i18n="PREVIEW">${previewHTML('PREVIEW')}</p><h1 id="theme-sample-title">${previewHTML(common ? 'Sign in' : 'Sign in to {client}', {client: clientID})}</h1><p id="theme-sample-description" class="auth-intro">${previewHTML('Enter your account details to continue.')}</p><div id="theme-sample-fields" inert><label><span data-i18n="Email">${previewHTML('Email')}</span><input data-slot="input" type="email" value="alex@example.test"></label><label><span data-i18n="Password">${previewHTML('Password')}</span><input data-slot="input" type="password" value="sample-password"></label><button id="theme-sample-button" data-slot="button" data-variant="primary" data-size="default" type="button">${previewHTML('Continue')}</button></div><p class="auth-error" role="alert"><span class="auth-error-icon" aria-hidden="true">!</span><span class="auth-error-title" data-i18n="Example error message">${previewHTML('Example error message')}</span></p><p class="auth-sample-status auth-sample-approved"><span class="auth-sample-icon" aria-hidden="true">✓</span><span data-i18n="Example approved message">${previewHTML('Example approved message')}</span></p><p class="auth-sample-status auth-sample-warning"><span class="auth-sample-icon" aria-hidden="true">!</span><span data-i18n="Example warning message">${previewHTML('Example warning message')}</span></p></main></body></html>`;
  const updatePreview = () => {
    if (!theme) return;
    const unverified = [theme.light, theme.dark].some(variant => !cssRGB(variant.btn_text, variant))
      ? t('Button text contrast cannot be verified for this CSS color. Check it in the preview.') : '';
    if (!frame.contentDocument?.body) {
      const issue = contrastIssue(theme.light) || contrastIssue(theme.dark);
      if (issue || unverified) { status.className = 'theme-status warning'; status.textContent = [issue, unverified].filter(Boolean).join(' '); previewStatus = true; }
      return;
    }
    frame.contentDocument.documentElement.lang = copyLanguage;
    frame.contentDocument.querySelectorAll('[data-i18n]').forEach(label => { label.textContent = previewText(label.getAttribute('data-i18n')); });
    const logo = frame.contentDocument.getElementById('theme-logo-image');
    if (logo) logo.alt = previewText(common ? 'Sign-in preview sample' : clientID);
    const body = frame.contentDocument.body;
    body.className = mode === 'dark' ? 'auth-page theme-dark' : 'auth-page theme-light';
    const selected = theme[mode];
    const issue = contrastIssue(theme.light) || contrastIssue(theme.dark);
    let invalidCSS = false;
    const setCSS = (name, value) => {
      const text = String(value ?? '').trim();
      if (!text) { body.style.removeProperty(name); return; }
      if (/^[a-zA-Z0-9-,.#()%/\s]+$/.test(text)) body.style.setProperty(name, text);
      else { body.style.removeProperty(name); invalidCSS = true; }
    };
    const preview = {...selected, text: readableHSL(selected.text, selected.bg, 4.5), text_high: readableHSL(selected.text_high, selected.bg, 4.5), action: readableHSL(selected.action, selected.bg, 3), error: readableHSL(selected.error, selected.bg, 4.5)};
    if (contrast(hslRGB(preview.text), hslRGB(preview.bg_high)) < 4.5 || contrast(hslRGB(preview.text_high), hslRGB(preview.bg_high)) < 4.5 || contrast(hslRGB(preview.error), hslRGB(preview.bg_high)) < 4.5 || contrast(hslRGB(preview.action), hslRGB(preview.bg_high)) < 3) preview.bg_high = preview.bg;
    for (const field of colorFields) setCSS('--' + field.replace('_', '-'), (preview[field] || []).join(' '));
    for (const field of optionalColorFields) {
      if (Array.isArray(selected[field]) && selected[field].length === 3) {
        const hsl = `${selected[field][0]} ${selected[field][1]}% ${selected[field][2]}%`;
        body.style.setProperty('--' + field, `hsl(${hsl})`);
        body.style.setProperty('--' + field + '-tint', `hsl(${hsl} / .12)`);
      } else {
        body.style.removeProperty('--' + field);
        body.style.removeProperty('--' + field + '-tint');
      }
    }
    const stack = fontStacks[theme.font_family || 'default'] || '';
    if (stack) body.style.setProperty('--brand-font', stack);
    else body.style.removeProperty('--brand-font');
    if (selected.btn_text && !/^[a-zA-Z0-9-,.#()%/\s]+$/.test(selected.btn_text)) setCSS('--btn-text', selected.btn_text);
    else setCSS('--btn-text', readableButtonText(selected.btn_text, preview));
    setCSS('--border-radius', theme.border_radius);
    setCSS('--theme-sun', selected.theme_sun);
    setCSS('--theme-moon', selected.theme_moon);
    syncPreviewLogo();
    const brandLabel = frame.contentDocument.getElementById('theme-brand-label');
    if (brandLabel) brandLabel.textContent = (common ? theme.brand_name : commonName) || 'GoAuthy';
    const copy = theme.login.copy[copyLanguage], fallback = theme.login.copy.en;
    const title = frame.contentDocument.getElementById('theme-sample-title'), description = frame.contentDocument.getElementById('theme-sample-description'), button = frame.contentDocument.getElementById('theme-sample-button');
    const sampleFields = frame.contentDocument.getElementById('theme-sample-fields');
    if (!title || !description || !button || !sampleFields) return;
    title.dataset.brandEn = theme.login.copy.en.title || ''; title.dataset.brandKo = theme.login.copy.ko.title || '';
    description.dataset.brandEn = theme.login.copy.en.description || ''; description.dataset.brandKo = theme.login.copy.ko.description || '';
    button.dataset.brandEn = theme.login.copy.en.button || ''; button.dataset.brandKo = theme.login.copy.ko.button || '';
    title.textContent = copy.title || fallback.title || previewText(common ? 'Sign in' : 'Sign in to {client}', {client: clientID});
    description.textContent = copy.description || fallback.description || previewText('Enter your account details to continue.');
    button.textContent = copy.button || fallback.button || previewText('Continue');
    frame.contentDocument.querySelector('.auth-panel').style.setProperty('width', `min(100%, ${theme.login.card_width || 420}px)`);
    frame.contentDocument.querySelector('.auth-panel').style.setProperty('max-width', theme.login.card_width ? `${theme.login.card_width}px` : '');
    const brand = frame.contentDocument.querySelector('.auth-topbar .auth-brand');
    brand.style.setProperty('margin-inline', theme.login.logo_alignment === 'center' ? 'auto' : '');
    sampleFields.style.setProperty('display', 'grid');
    sampleFields.style.setProperty('gap', '14px');
    if (issue || invalidCSS || unverified) { status.className = 'theme-status warning'; status.textContent = [issue, invalidCSS ? invalidPreviewMessage : '', unverified].filter(Boolean).join(' '); previewStatus = true; }
    else if (previewStatus) { status.className = 'theme-status'; status.textContent = ''; previewStatus = false; }
  };
  frame.onload = updatePreview;
  frame.srcdoc = sampleDocument();
  refreshLogo();
  const busy = value => {
    pending = value;
    by('theme-save').disabled = value || !theme;
    by('theme-reload').disabled = value;
    by('theme-reset').disabled = value || !theme;
    by('theme-reset-confirm').disabled = value;
    by('theme-reset-cancel').disabled = value;
    by('theme-fields').querySelectorAll('input, select, textarea').forEach(input => { input.disabled = value; });
    if (by('theme-mode-toggle')) by('theme-mode-toggle').disabled = value;
    if (by('theme-copy-language')) by('theme-copy-language').disabled = value;
  };
  const modeToggle = by('theme-mode-toggle');
  if (modeToggle) modeToggle.onclick = () => {
    if (pending || !theme) return;
    mode = mode === 'light' ? 'dark' : 'light';
    modeToggle.dataset.previewMode = mode;
    modeToggle.setAttribute('aria-label', t('Preview mode') + ': ' + t(mode === 'dark' ? 'Dark' : 'Light'));
    renderFields();
    updatePreview();
    emailTemplatesCtrl?.setMode(mode);
  };
  const copyLangSelect = by('theme-copy-language');
  if (copyLangSelect) copyLangSelect.onchange = () => {
    copyLanguage = copyLangSelect.value;
    renderFields();
    updatePreview();
    emailTemplatesCtrl?.setLanguage(copyLanguage);
  };
  by('theme-save').onclick = async () => {
    if (pending || !theme) return;
    const issue = contrastIssue(theme.light) || contrastIssue(theme.dark);
    if (issue && colorsOf(theme) !== savedColors) { status.className = 'theme-status error'; status.textContent = issue; previewStatus = true; return; }
    busy(true);
    status.className = 'theme-status';
    status.textContent = t('Saving…');
    try {
      const payload = {...theme}; if (!Object.keys(payload.login.copy.en).length && !Object.keys(payload.login.copy.ko).length && !payload.login.logo_alignment && !payload.login.card_width) delete payload.login;
      const headers = createOnly || !common && inherited ? {'If-None-Match': '*'} : common ? {'If-Match': commonEtag} : clientEtag ? {'If-Match': clientEtag} : {};
      if (common && !commonEtag) throw new Error(t('Reload the theme before saving.'));
      await api(endpoint, {method: 'PUT', responseType: 'empty', headers, body: JSON.stringify({...payload, client_id: clientID})});
      await loadTheme();
      savedColors = colorsOf(theme);
      updateNotice();
      if (!previewStatus) { status.className = 'theme-status success'; status.textContent = t('Theme saved.'); }
    } catch (error) {
      status.className = 'theme-status error';
      status.textContent = error.message;
    } finally { busy(false); }
  };
  by('theme-reload').onclick = async () => {
    if (pending) return;
    busy(true);
    status.className = 'theme-status';
    status.textContent = t('Loading saved theme…');
    try { await loadTheme(); if (!previewStatus) status.textContent = t('Saved theme reloaded.'); }
    catch (error) { status.className = 'theme-status error'; status.textContent = error.message; }
    finally { busy(false); }
  };
  by('theme-reset').onclick = () => { if (!pending && theme) by('theme-reset-review').hidden = false; };
  by('theme-reset-cancel').onclick = () => { if (!pending) by('theme-reset-review').hidden = true; };
  by('theme-reset-confirm').onclick = async () => {
    if (pending || !theme) return;
    busy(true);
    status.className = 'theme-status';
    status.textContent = t('Resetting theme…');
    try {
      if (common && !commonEtag) throw new Error(t('Reload the theme before resetting.'));
      await api(endpoint, {method: 'DELETE', ...(common ? {headers: {'If-Match': commonEtag}} : {})});
      await loadTheme();
      by('theme-reset-review').hidden = true;
      if (!previewStatus) { status.className = 'theme-status success'; status.textContent = t(common ? 'Common theme reset to defaults.' : 'Client theme removed. The preview shows the current global theme; saving creates a client override.'); }
    } catch (error) {
      status.className = 'theme-status error';
      status.textContent = error.message;
    } finally { busy(false); }
  };
  const bindLogoSlot = (prefix, endpoint, reload) => {
    let slotPending = false;
    const upload = by(`${prefix}-upload`), del = by(`${prefix}-delete`), review = by(`${prefix}-remove-review`), statusEl = by(`${prefix}-status`);
    upload.onchange = async event => {
      if (slotPending) return;
      const file = event.target.files?.[0]; if (!file) return;
      if (file.size > 10 * 1024 * 1024 - 64 * 1024) { statusEl.className = 'theme-status error'; statusEl.textContent = t('Logo file must be 10 MiB or smaller.'); event.target.value = ''; return; }
      const body = new FormData(); body.append('file', file);
      slotPending = true; upload.disabled = true; del.disabled = true; statusEl.className = 'theme-status'; statusEl.textContent = t('Saving logo…');
      try { await api(endpoint, {method: 'PUT', body, responseType: 'empty'}); reload(); statusEl.className = 'theme-status success'; statusEl.textContent = t('Logo saved.'); }
      catch (error) { statusEl.className = 'theme-status error'; statusEl.textContent = error.message; }
      finally { slotPending = false; upload.disabled = false; del.disabled = false; event.target.value = ''; }
    };
    del.onclick = () => { if (!pending && !slotPending) review.hidden = false; };
    by(`${prefix}-remove-cancel`).onclick = () => { if (!slotPending) review.hidden = true; };
    by(`${prefix}-remove-confirm`).onclick = async () => {
      if (pending || slotPending) return;
      slotPending = true; del.disabled = true; upload.disabled = true; statusEl.className = 'theme-status'; statusEl.textContent = t('Removing logo…');
      try { await api(endpoint, {method: 'DELETE', responseType: 'empty'}); reload(); review.hidden = true; statusEl.className = 'theme-status success'; statusEl.textContent = t('Logo removed.'); }
      catch (error) { statusEl.className = 'theme-status error'; statusEl.textContent = error.message; }
      finally { slotPending = false; del.disabled = false; upload.disabled = false; }
    };
  };
  bindLogoSlot('theme-logo', logoEndpoint, () => { logoVersion++; refreshLogo(); });
  bindLogoSlot('theme-dark-logo', `${logoEndpoint}?variant=dark`, () => { darkLogoVersion++; refreshDarkLogo(); });
  refreshDarkLogo();
  busy(true);
  try { await loadTheme(); }
  catch (error) { status.className = 'theme-status error'; status.textContent = error.message; }
  finally { busy(false); }
  if (common && typeof mountEmailTemplates === 'function') {
    emailTemplatesCtrl = await mountEmailTemplates(by('theme-email-templates'), {embedded: true, language: copyLanguage, mode});
  }
}
