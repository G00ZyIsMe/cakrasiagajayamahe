/* my.html page script (moved out of the template for the CSP, CAKRA-56). */
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const fmt = (ts) => ts ? new Date(Number(ts) * 1000).toLocaleString('id-ID') : '—';
  // words for server codes: one dictionary in garuda.js (CAKRA-41 U9)
  const L = (kind, v) => window.Cakra ? Cakra.label(kind, v) : (v ?? '—');
  const sev = (v) => `<span class="tag ${String(v).toLowerCase() === 'critical' ? 'bad' : String(v).toLowerCase() === 'high' ? 'warn' : 'info'}">${esc(L('severity', String(v || '').toLowerCase()))}</span>`;

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      ...opts,
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) }
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
    return data;
  }

  function fail(err) {
    $('global-err').style.display = 'block';
    $('global-err-text').textContent = 'Gagal memuat data: ' + (err.message || err);
  }

  async function loadMe() {
    const d = await api('/auth/me');
    const u = d.user || {};
    $('me-role').textContent = L('role', u.role || 'user');
  }

  async function loadStatus() {
    const d = await api('/my/status');
    const online = !!d.agent_online;
    $('status-box').innerHTML = `
      <div class="hint">Agen: <b>${esc(d.agent_name || '—')}</b></div>
      <div style="margin-top:8px"><span class="tag ${online ? 'ok' : 'bad'}">${online ? 'terhubung' : 'tidak terhubung'}</span></div>
      <div class="hint" style="margin-top:8px">PC: ${esc(d.host || '—')}</div>
      <div class="hint">Terakhir terlihat: ${fmt(d.last_seen)}</div>
      <div class="hint">Versi playbook: ${esc(d.playbook_version ?? 0)}</div>`;
    $('status-note').textContent = d.mock ? (d.note || 'Status masih mock karena heartbeat belum tersedia.') : '';
  }

  async function loadAlerts() {
    const d = await api('/my/alerts');
    const rows = d.alerts || [];
    $('alert-count').textContent = rows.length;
    $('alert-rows').innerHTML = rows.map(a => `<tr>
      <td class="mono">${fmt(a.ts)}</td>
      <td>${sev(a.severity)}</td>
      <td><b>${esc(a.rule_id)}</b><div class="hint">${esc(a.title)}</div></td>
      <td class="mono">${esc(a.entity || '—')}</td>
      <td><span class="tag ${a.status === 'open' ? 'bad' : a.status === 'ack' ? 'warn' : 'ok'}">${esc(L('status', a.status) || a.status_label)}</span></td>
      <td>${esc(a.description || '—')}</td>
    </tr>`).join('');
    if (!rows.length) CakraState('#alert-rows', 'empty', { text: 'Belum ada alert yang melibatkan akun ini' });
  }

  async function loadNotifications() {
    const d = await api('/my/notifications');
    const rows = d.notifications || [];
    $('notification-box').innerHTML = rows.map(n => `
      <div style="padding:9px 0;border-bottom:1px solid var(--g-border)">
        <div><span class="tag info">${esc(n.kind)}</span> ${esc(n.message)}</div>
        <div class="hint">${fmt(n.ts)} · host ${esc(n.host || '—')} · status ${esc(L('status', n.status))}</div>
      </div>`).join('') || '<div class="hint">Tidak ada notifikasi.</div>';
  }

  // CAKRA-41 (U18): the text follows the remote mode that really applies, and a
  // given consent shows as done instead of an active button.
  const roleList = (rs) => rs.join(', ');
  function showAck(ts) {
    $('btn-consent').disabled = true;
    $('btn-consent').textContent = 'Sudah disetujui';
    $('consent-msg').textContent = 'Sudah Anda setujui pada ' + fmt(ts) + '.';
  }
  async function loadPrivacy() {
    const d = await api('/my/privacy');
    const direct = d.direct_roles || [], ask = d.ask_roles || [];
    let txt;
    if (!d.remote_enabled) txt = 'Remote Assist tidak aktif di organisasi ini. Bila nanti diaktifkan, aturan di bawah berlaku.';
    else if (!direct.length) txt = 'Cakra Siaga dapat meminta sesi Remote Assist ke PC Anda untuk investigasi. Sesi hanya jalan bila Anda setuju di dialog yang muncul.';
    else {
      txt = `Petugas dengan peran ${roleList(direct)} dapat membuka sesi Remote Assist ke PC Anda tanpa bertanya dulu. Saat sesi berjalan, bar merah dengan nama petugas dan tombol Akhiri sesi tampil di layar Anda, dan Anda bisa mengakhirinya kapan saja.`;
      if (ask.length) txt += ` Peran lain (${roleList(ask)}) tetap harus menunggu Anda setuju.`;
    }
    $('privacy-remote').textContent = txt;
    $('privacy-deny').textContent = direct.length && d.remote_enabled
      ? 'Anda dapat menolak permintaan yang bertanya dulu, dan mengakhiri sesi Langsung dengan tombol di bar merah.'
      : 'Anda dapat menolak permintaan remote assist.';
    if (d.acked_at) showAck(d.acked_at);
  }
  async function consent() {
    $('btn-consent').disabled = true;
    try {
      const d = await api('/my/privacy-ack', { method: 'POST' });
      showAck(d.ts);
    } catch (e) { $('btn-consent').disabled = false; fail(e); }
  }

  async function loadAll() {
    $('global-err').style.display = 'none';
    try {
      await Promise.all([loadMe(), loadStatus(), loadAlerts(), loadNotifications(), loadPrivacy()]);
    } catch (e) { fail(e); }
  }

  $('btn-refresh').addEventListener('click', loadAll);
  $('btn-consent').addEventListener('click', consent);
  loadAll();
  setInterval(() => { loadStatus().catch(fail); loadAlerts().catch(fail); loadNotifications().catch(fail); }, 15000);
})();
