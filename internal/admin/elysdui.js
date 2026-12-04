// Apply the library-rendered native component contract without replacing live controls.
(() => {
  const root = document.getElementById('app');
  const prototypes = document.getElementById('elysdui-prototypes')?.content;
  if (!root || !prototypes || typeof MutationObserver === 'undefined') return;
  const selectors = {
    button: 'button, a[data-slot="button"]',
    input: 'input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not([type=file]):not([type=color]):not([type=range]):not([type=submit]):not([type=button]):not([type=reset])',
    checkbox: 'input[type=checkbox]',
    textarea: 'textarea',
    select: 'select',
    table: 'table',
    panel: '.panel',
    alert: '.error, .warning, .success'
  };
  const samples = Object.fromEntries(Object.keys(selectors).map(name => [name, name === 'panel' || name === 'alert' ? null : prototypes.querySelector(name === 'checkbox' ? 'input[type=checkbox]' : name)]));
  function apply(node) {
    if (node.nodeType !== 1) return;
    for (const [name, selector] of Object.entries(selectors)) {
      const sample = samples[name];
      if (!sample && name !== 'panel' && name !== 'alert') continue;
      const elements = [...(node.matches(selector) ? [node] : []), ...node.querySelectorAll(selector)];
      for (const element of elements) {
        if (name === 'button' && element.closest('.theme-mode')) continue;
        if (name === 'alert') {
          const tone = element.classList.contains('error') ? 'error' : (element.classList.contains('warning') ? 'warning' : 'success');
          if (!element.classList.contains('ui-alert')) element.classList.add('ui-alert');
          if (element.dataset.tone !== tone) element.dataset.tone = tone;
          continue;
        }
        if (element.dataset.elysdui === 'true') continue;
        element.dataset.elysdui = 'true';
        if (name === 'panel') {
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
        if (el.nodeType === 1 && !el.matches('.error, .warning, .success') && el.classList.contains('ui-alert')) {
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
