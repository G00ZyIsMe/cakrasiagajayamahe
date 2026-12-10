/* Browser session (CAKRA-13). Loaded first on every page.
 * The tokens live in HttpOnly cookies set by the server; this file only sees
 * the marker cookie that holds the expiry time of the access token. */
window.CakraAuth = (() => {
  'use strict';
  const REFRESH_EARLY = 120000;
  const nativeFetch = window.fetch.bind(window);
  const read = name => (document.cookie.match('(?:^|; )' + name + '=([^;]*)') || [])[1] || '';
  // value changes on every login and refresh, also when another tab did it
  const marker = () => read('__Secure-garuda_exp') || read('garuda_exp');
  const exp = () => +marker() * 1000;
  let deadMarker = null; // session the server refused; null = none
  const stored = () => localStorage.getItem('garuda_token'); // see adoptStored
  const active = () => !!stored() || (!!marker() && marker() !== deadMarker);
  // A refused session is worth asking about again only after the marker changed.
  const dead = () => deadMarker !== null && marker() === deadMarker;

  function post(path, body, headers) {
    return nativeFetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Cakra-CSRF': '1', ...(headers || {}) },
      body: JSON.stringify(body || {})
    });
  }

  /* ── one-time move of a session stored by pages before CAKRA-13 ── */
  function forgetStored() {
    ['garuda_token', 'garuda_refresh', 'garuda_token_exp'].forEach(k => localStorage.removeItem(k));
    document.cookie = 'garuda_token=; Max-Age=0; path=/'; // no effect on the HttpOnly one
  }
  async function adoptStored() {
    const token = stored();
    if (!token) return;
    const refresh = localStorage.getItem('garuda_refresh') || '';
    try {
      let r = await post('/auth/session', { refresh_token: refresh }, { Authorization: 'Bearer ' + token });
      if (r.status === 401 && refresh) r = await post('/auth/refresh', { refresh_token: refresh });
      // keep it only when the server could not answer; the next page load retries
      if (r.ok || (r.status >= 400 && r.status < 500)) forgetStored();
    } catch (e) {}
  }
  const ready = adoptStored();

  /* ── requests ── */
  window.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input, location.href);
    if (url.origin !== location.origin) return nativeFetch(input, init);
    await ready;
    const send = () => {
      const headers = new Headers((init && init.headers) || (input instanceof Request ? input.headers : undefined));
      headers.set('X-Cakra-CSRF', '1');
      return nativeFetch(input, { ...init, headers });
    };
    let before = marker();
    let r = await send();
    // another tab replaced the session while this request was on its way
    if (r.status === 401 && marker() && marker() !== before) { before = marker(); r = await send(); }
    if (r.status === 401 && url.pathname !== '/api/login') deadMarker = before;
    return r;
  };

  /* ── refresh ── */
  let refreshing = null, refreshDead = null, netFail = 0, lastTry = 0, timer = null, auto = false;
  const canRefresh = () => !!marker() && refreshDead !== marker();
  function refresh() { // single flight; true when a new access token is in place
    if (refreshing) return refreshing;
    refreshing = (async () => {
      await ready;
      if (!canRefresh()) return false;
      lastTry = Date.now();
      const before = marker();
      const renewed = () => marker() !== before && exp() > Date.now();
      const run = async () => {
        if (renewed()) return true; // another tab was first
        try {
          const r = await post('/auth/refresh');
          if (r.ok) { netFail = 0; return true; }
          if (renewed()) return true;
          if (r.status === 401 || r.status === 403) refreshDead = before; else netFail++;
        } catch (e) { netFail++; }
        return renewed();
      };
      // Web Locks need HTTPS; on plain HTTP the server's grace window covers tabs that race
      return navigator.locks ? navigator.locks.request('cakra-refresh', run) : run();
    })().finally(() => { refreshing = null; schedule(); });
    return refreshing;
  }
  function schedule() {
    clearTimeout(timer);
    if (!auto || !canRefresh()) return;
    let delay = exp() - Date.now() - REFRESH_EARLY;
    delay = Math.max(delay, lastTry + 20000 - Date.now()); // PAM_ACCESS_TTL may be as low as 60 s
    if (netFail) delay = Math.max(delay, Math.min(60000, 5000 * netFail));
    timer = setTimeout(() => {
      if (exp() - Date.now() > REFRESH_EARLY + 5000) schedule(); // another tab did it
      else refresh();
    }, Math.max(0, Math.min(delay, 2147483000)));
  }
  function autoRefresh() { // T21: only Remote Assist keeps its session alive
    if (auto) return;
    auto = true;
    ready.then(schedule);
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible' && exp() - Date.now() < REFRESH_EARLY) refresh();
    });
  }

  /* ── login / logout ── */
  async function login(username, password, code) {
    await ready;
    const r = await post('/api/login', { username, password, mfa_code: code || '' });
    const j = await r.json().catch(() => ({}));
    j.mfa = r.headers.has('X-Cakra-MFA');
    if (r.ok && j.ok) { forgetStored(); deadMarker = refreshDead = null; schedule(); }
    return j;
  }
  /* Login form of every page: #u, #pw, #pwGo. The code field appears when the
     server asks for it. */
  async function submitLogin() {
    const el = id => document.getElementById(id);
    let code = el('mfaCode');
    const r = await login(el('u').value.trim() || 'admin', el('pw').value, code && code.value);
    if (r.ok) { if (code) code.remove(); el('mfaSecret')?.remove(); return r; }
    if (r.mfa_secret && !el('mfaSecret')) { // first login of a role that must use MFA
      const box = document.createElement('div');
      box.id = 'mfaSecret';
      box.className = 'small mono';
      box.style.cssText = 'margin-bottom:10px;word-break:break-all;user-select:all;color:#e5edf5';
      box.textContent = r.mfa_secret;
      el('pw').after(box);
    }
    if (r.mfa && !code) {
      code = el('pw').cloneNode();
      Object.assign(code, { id: 'mfaCode', type: 'text', placeholder: 'Kode MFA 6 digit',
        inputMode: 'numeric', autocomplete: 'one-time-code', maxLength: 7 });
      code.addEventListener('keydown', e => { if (e.key === 'Enter') el('pwGo').click(); });
      (el('mfaSecret') || el('pw')).after(code);
    }
    if (code) { code.value = ''; code.focus(); }
    return r;
  }
  async function logout() {
    await ready;
    try { await post('/auth/logout'); } catch (e) {}
    forgetStored();
  }
  /* ?next= from the page guard; '' unless it is another page of this site */
  function nextPage() {
    const next = new URLSearchParams(location.search).get('next');
    if (!next) return '';
    const url = new URL(next, location.href);
    if (url.origin !== location.origin || ['/', '/dashboard', '/index.html'].includes(url.pathname)) return '';
    return url.pathname + url.search;
  }
  return { ready, active, dead, canRefresh, refresh, autoRefresh, login, submitLogin, logout, nextPage };
})();
