/* CakraSiaga static demo — intercepts all /api/* calls with sanitized fixtures. */
(() => {
  'use strict';

  const F = window.__CAKRA_FIXTURES__ || {};
  const DEMO_TOKEN = 'demo-token';
  try {
    if (!localStorage.getItem('garuda_token')) {
      localStorage.setItem('garuda_token', DEMO_TOKEN);
    }
  } catch (_) {}

  const json = (data, status = 200) =>
    new Response(JSON.stringify(data), {
      status,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
  const text = (s, status = 200) =>
    new Response(s, {
      status,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });

  const origFetch = window.fetch.bind(window);

  const login = {
    ok: true,
    token: DEMO_TOKEN,
    username: 'admin',
    role: 'superadmin',
    full_name: 'Super Administrator',
  };
  const me = {
    id: 1,
    username: 'admin',
    role: 'superadmin',
    full_name: 'Super Administrator',
    email: 'admin@example.com',
  };
  const health = {
    status: 'ok',
    service: 'cakra-siaga',
    mode: 'demo',
    auth_enabled: true,
    ts: Date.now() / 1000,
  };

  window.fetch = async function demoFetch(input, init = {}) {
    let rawUrl;
    let method = 'GET';
    if (input instanceof Request) {
      rawUrl = input.url;
      method = (input.method || 'GET').toUpperCase();
    } else {
      rawUrl = String(input);
      method = (init.method || 'GET').toUpperCase();
    }

    let u;
    try {
      u = new URL(rawUrl, location.href);
    } catch (_) {
      return origFetch(input, init);
    }
    const p = u.pathname;
    if (!p.startsWith('/api/') && !p.startsWith('/report/')) {
      return origFetch(input, init);
    }

    if (p === '/api/login') return json(login);
    if (p === '/api/me') return json(me);
    if (p === '/api/health') return json(health);
    if (p === '/api/report' || p === '/report/generate') {
      return text(
        'CAKRA SIAGA — LAPORAN DEMO\n' +
        '==========================\n' +
        'Critical: 3\nHigh: 8\nMedium: 14\nLow/Info: 27\n\n' +
        'Dokumen ini dihasilkan oleh mock API statis. Tidak ada data nyata.\n'
      );
    }

    if (Object.prototype.hasOwnProperty.call(F, p)) {
      return json(F[p]);
    }

    // POST/PATCH/DELETE fallbacks for interactive demo controls.
    if (p === '/api/hunting/search') return json({ ok: true, results: [], count: 0 });
    if (p === '/api/siem/search') return json({ ok: true, events: [], count: 0 });
    if (p.startsWith('/api/soar/indexer')) return json({ ok: true, result: { events: [], count: 0 } });
    if (p.startsWith('/api/soar/generate')) return json({ ok: true, playbook: { name: 'Demo Playbook', steps: [] } });
    if (p.startsWith('/api/soar/hubs')) return json({ ok: true, id: 1, detail: 'demo hub' });
    if (p.startsWith('/api/soar/playbooks')) return json({ ok: true, id: 1 });
    if (p.startsWith('/api/soar/triggers')) return json({ ok: true, id: 1 });
    if (p.startsWith('/api/edr/agents/') && p.endsWith('/download')) return text('demo agent artifact');
    if (p.startsWith('/api/edr/agents')) return json({ ok: true, id: 1, name: 'demo-agent', file: 'demo-agent.py', size: 12097, download: '#' });
    if (p.startsWith('/api/edr/actions')) return json({ ok: true, id: 1, status: 'pending' });
    if (p.startsWith('/api/edr/endpoints')) return json({ ok: true });
    if (p.startsWith('/api/sandbox/submit')) return json({ ok: true, job_id: 'demo-job' });
    if (p.startsWith('/api/sandbox/analyze/')) return json({ ok: true });
    if (p.startsWith('/api/sandbox/result/')) return json({ ok: false, error: 'Demo: hasil sandbox tidak tersedia.' });
    if (p.startsWith('/api/sandbox/verify/')) return json({ ok: true, stored: 'demo', recomputed: 'demo', custody_match: true });
    if (p.startsWith('/api/radar/v2/feed')) return json({ ok: true, results: [], categories: [], vendors: [], count: 0, kev_total: 0 });
    if (p.startsWith('/api/radar/v2/vendors')) return json({ ok: true, vendors: [] });
    if (p.startsWith('/api/radar/v2/vendor-cves')) return json({ ok: true, results: [] });
    if (p.startsWith('/api/radar/v2/poc-fresh')) return json({ ok: true, results: [] });
    if (p.startsWith('/api/radar/v2/cve')) return json({ ok: false, error: 'Demo: detail CVE tidak tersedia.' });
    if (p.startsWith('/api/radar/v2/agent/models')) return json({ ok: true, models: [] });
    if (p.startsWith('/api/radar/leaks')) return json({ ok: true, results: [] });
    if (p.startsWith('/api/radar/threat-ip')) return json({ ok: true, results: [] });
    if (p.startsWith('/api/radar/chat/sessions')) return json({ ok: true, sessions: [] });
    if (p.startsWith('/api/radar/chat/')) return json({ ok: true, messages: [], session_id: 'demo' });
    if (p.startsWith('/api/radar/chat')) return json({ ok: true, reply: 'Demo mode: analis radar tidak aktif.', session_id: 'demo' });
    if (p.startsWith('/api/identity/lookup')) return json({ ok: true, user: null });
    if (p.startsWith('/api/vuln/sync')) return json({ ok: true, kev: 0 });
    if (p.startsWith('/api/vuln/scan')) return json({ ok: true, findings: 0, hosts: 0 });
    if (p.startsWith('/api/sigma/reload')) return json({ ok: true, count: 0 });
    if (p.startsWith('/api/sigma/toggle')) return json({ ok: true });
    if (p.startsWith('/api/misp/push')) return json({ ok: true, mode: 'demo' });
    if (p.startsWith('/api/misp/pull')) return json({ ok: true, pulled: 0 });
    if (p.startsWith('/api/siem/ingest')) return json({ ok: true, accepted: 0, detections: [], skipped: 0 });
    if (p.startsWith('/api/siem/allow')) return json({ ok: true });
    if (p.startsWith('/api/siem/incidents')) return json({ ok: true });
    if (p.startsWith('/api/fleet/')) return json({ ok: true });
    if (p.startsWith('/api/c2/')) return json({ ok: true });
    if (p.startsWith('/api/users')) return json({ ok: true });
    if (p.startsWith('/api/tenants')) return json({ ok: true });
    if (p.startsWith('/api/agents')) return json({ ok: true });

    return json({ ok: true, demo: true });
  };

  // Minimal fake WebSocket for the SSH terminal demo page.
  class DemoWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.binaryType = 'arraybuffer';
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      this._listeners = { open: [], message: [], close: [], error: [] };
      setTimeout(() => {
        this.readyState = 1;
        this._emit('open', {});
        this._message('\r\n\x1b[32m[garuda] demo shell terhubung\x1b[0m\r\n$ ');
      }, 120);
    }
    addEventListener(type, fn) {
      (this._listeners[type] || (this._listeners[type] = [])).push(fn);
    }
    removeEventListener(type, fn) {
      const arr = this._listeners[type] || [];
      this._listeners[type] = arr.filter((x) => x !== fn);
    }
    _emit(type, ev) {
      const fn = this['on' + type];
      if (typeof fn === 'function') fn.call(this, ev);
      (this._listeners[type] || []).forEach((f) => f.call(this, ev));
    }
    _message(s) {
      const buf = new TextEncoder().encode(s).buffer;
      this._emit('message', { data: buf });
    }
    send(data) {
      let cmd = '';
      if (data instanceof ArrayBuffer) cmd = new TextDecoder().decode(new Uint8Array(data));
      else if (ArrayBuffer.isView(data)) cmd = new TextDecoder().decode(data);
      else cmd = String(data);
      if (cmd === '\r') this._message('\r\n$ ');
      else if (cmd === '\u007f') this._message('\b \b');
      else this._message(cmd);
    }
    close() {
      this.readyState = 3;
      this._emit('close', { code: 1000, reason: 'demo' });
    }
  }
  window.WebSocket = DemoWebSocket;
})();
