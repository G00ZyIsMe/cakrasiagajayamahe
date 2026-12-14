/* CAKRA-56 (M8): loaded without `defer` in <head> of every page.
 *
 * 1. Theme before first paint (was an inline <script> on every page).
 * 2. Event delegation that replaces inline on*= handlers, so the CSP can say
 *    script-src 'self' without 'unsafe-inline':
 *
 *      <button data-on-click="saveRule">               -> saveRule()
 *      <button data-on-click="decide" data-args="[7,true]">  -> decide(7, true)
 *      <select data-on-change="assign" data-args='[3,"$el"]'> -> assign(3, <select>)
 *      <form data-on-submit="load" data-prevent>        -> preventDefault, load()
 *
 *    "$el" in data-args is the element carrying the attribute, "$ev" the event.
 *    Only names a page registered with CakraAct.allow(...) (or the built-ins
 *    below) can be called; they are looked up on window when the event fires.
 *    In JS-built HTML use data-args="${CakraAct.args(a, b)}" (HTML-escaped JSON).
 */
(() => {
  try {
    const saved = localStorage.getItem('cakra-theme');
    const preferred = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    document.documentElement.dataset.theme = saved || preferred;
  } catch (_) { /* storage blocked: keep the CSS default */ }

  const allowed = new Set();
  const builtins = {
    'cakra:hide': (sel) => { const el = document.querySelector(sel); if (el) el.classList.add('hidden'); },
    'cakra:print': () => window.print(),
  };
  const escAttr = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function resolve(name) {
    if (Object.prototype.hasOwnProperty.call(builtins, name)) return builtins[name];
    if (!allowed.has(name)) return null;
    const fn = window[name];
    return typeof fn === 'function' ? fn : null;
  }

  // Like inline handlers: innermost element first, then its ancestors, until
  // one of them calls event.stopPropagation().
  function run(type, ev) {
    const attr = 'data-on-' + type;
    const start = ev.target instanceof Element ? ev.target : ev.target && ev.target.parentElement;
    let el = start && start.closest('[' + attr + ']');
    while (el) {
      call(attr, el, ev);
      if (ev.cancelBubble) return;
      el = el.parentElement && el.parentElement.closest('[' + attr + ']');
    }
  }

  function call(attr, el, ev) {
    const name = el.getAttribute(attr);
    const fn = resolve(name);
    if (!fn) { console.error('CakraAct: no handler "' + name + '"'); return; }
    let args = [];
    const raw = el.getAttribute('data-args');
    if (raw) {
      try { args = JSON.parse(raw); } catch (_) { console.error('CakraAct: bad data-args on', el); return; }
      if (!Array.isArray(args)) args = [args];
    }
    args = args.map((a) => (a === '$el' ? el : a === '$ev' ? ev : a));
    if (el.hasAttribute('data-prevent')) ev.preventDefault();
    return fn.apply(el, args);
  }

  ['click', 'change', 'input', 'submit'].forEach((type) => {
    document.addEventListener(type, (ev) => run(type, ev));
  });

  window.CakraAct = {
    allow(...names) { names.forEach((n) => allowed.add(n)); },
    args(...values) { return escAttr(JSON.stringify(values)); },
    has(name) { return !!resolve(name); },
  };

  // Catch typos early: every registered name must exist once the page has loaded.
  window.addEventListener('load', () => {
    allowed.forEach((n) => { if (typeof window[n] !== 'function') console.error('CakraAct: "' + n + '" is not a global function'); });
  });
})();
