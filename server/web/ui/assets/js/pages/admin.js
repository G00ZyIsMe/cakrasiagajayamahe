/* admin.html page script (moved out of the template for the CSP, CAKRA-56). */
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const fmt = (ts) => ts ? new Date(Number(ts) * 1000).toLocaleString('id-ID') : '—';
  // words for server codes: one dictionary in garuda.js (CAKRA-41 U9)
  const L = (kind, v) => window.Cakra ? Cakra.label(kind, v) : (v ?? '—');
  const sev = (v) => `<span class="tag ${String(v).toLowerCase() === 'critical' ? 'bad' : String(v).toLowerCase() === 'high' ? 'warn' : 'info'}">${esc(L('severity', String(v || '').toLowerCase()))}</span>`;
  const statusTag = (v) => `<span class="tag ${(v || 'open') === 'open' ? 'bad' : v === 'ack' ? 'warn' : 'ok'}">${esc(L('status', v || 'open'))}</span>`;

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

  async function loadOverview() {
    const d = await api('/admin/overview');
    const num = (n) => Number(n || 0).toLocaleString('id-ID');
    // CAKRA-41 (U2): alert and PC numbers come from the shared summary (same as Dashboard, DLP, Remote)
    $('s-users').textContent = d.users_active + ' / ' + d.users_total;
    $('s-alerts24').textContent = num(d.alerts_24h);
    $('s-quarantine').textContent = num(d.quarantined);
    $('s-agents').textContent = num(d.pcs_online);
    $('s-agents-sub').textContent = 'dari ' + num(d.pcs_total) + ' PC · terlihat 24 jam terakhir';
    $('s-open').textContent = num(d.alerts_open);
    $('s-playbooks').textContent = d.playbooks_active;
    $('mode-badge').textContent = d.policy_mode;
    $('policy-mode').textContent = L('mode', d.policy_mode);
    $('policy-summary').textContent = `Mode DLP: ${L('mode', d.policy_mode)}. Playbook aktif: ${d.playbooks_active}.`;
    const list = (d.playbook_versions || []).map(p =>
      `<div class="hint mono">#${esc(p.id)} ${esc(p.name)} · v${esc(p.version)} · ${esc(L('mode', p.mode))} · ${esc(p.rules)} aturan</div>`).join('');
    $('policy-list').innerHTML = list || '<div class="hint">Belum ada playbook aktif.</div>';
  }

  async function loadAlerts() {
    const params = new URLSearchParams({
      limit: '200', severity: $('f-severity').value, status: $('f-status').value,
      channel: $('f-channel').value, q: $('f-q').value
    });
    const d = await api('/admin/alerts?' + params.toString());
    const rows = d.alerts || [];
    $('alert-rows').innerHTML = rows.map(a => `<tr>
      <td class="mono">${fmt(a.ts)}</td>
      <td>${sev(a.severity)}</td>
      <td><b>${esc(a.rule_id)}</b><div class="hint">${esc(a.title)}</div></td>
      <td class="mono">${esc(a.entity || '—')}<div class="hint">${esc(a.source || '')}</div></td>
      <td>${esc(a.channel || '—')}</td>
      <td>${statusTag(a.status)}</td>
      <td class="actions-cell">
        <button class="btn small" type="button" data-on-click="ackAlert" data-args="${CakraAct.args(Number(a.id))}" ${a.status === 'open' ? '' : 'disabled'}>Tandai dicek</button>
        ${a.incident_id ? `<a class="btn small" href="dlp.html#insiden-${Number(a.incident_id)}">Lihat insiden #${Number(a.incident_id)}</a>`
          : `<button class="btn small danger" type="button" data-on-click="escalateAlert" data-args="${CakraAct.args(Number(a.id))}">Jadikan insiden</button>`}
      </td>
    </tr>`).join('');
    if (!rows.length) CakraState('#alert-rows', 'empty', { text: 'Belum ada alert untuk filter ini', retry: loadAlerts });
  }

  async function loadAudit() {
    const params = new URLSearchParams({ limit: '200', actor: $('a-actor').value, action: $('a-action').value });
    const d = await api('/admin/audit?' + params.toString());
    const rows = d.audit || [];
    $('audit-count').textContent = rows.length;
    $('audit-rows').innerHTML = rows.map(a => `<tr>
      <td class="mono">${fmt(a.ts)}</td><td>${esc(a.actor)}</td>
      <td><b>${esc(L('audit', a.action))}</b></td><td>${esc(a.target)}</td>
      <td class="mono">${esc(a.ip || '—')}</td>
      <td class="small" style="max-width:420px">${window.Cakra ? Cakra.detailCell(a.detail) : esc(JSON.stringify(a.detail))}</td>
    </tr>`).join('');
    if (!rows.length) CakraState('#audit-rows', 'empty', { text: 'Belum ada catatan audit' });
  }

  // CAKRA-50 (M1): approver changes, flagged when they look like self-approval
  async function loadApprovers() {
    const d = await api('/api/iam/approver-changes?days=30');
    const rows = d.changes || [];
    const flagged = rows.filter(c => c.self_change || c.new_account).length;
    $('approver-count').textContent = rows.length;
    $('approver-flagged').textContent = flagged + ' perlu dicek';
    $('approver-flagged').classList.toggle('hidden', !flagged);
    $('approver-rows').innerHTML = Cakra.approverChangeRows(rows);
  }

  window.ackAlert = async (id) => {
    try { await api(`/admin/alerts/${id}/ack`, { method: 'POST' }); await loadAlerts(); }
    catch (e) { fail(e); }
  };
  window.escalateAlert = async (id) => {
    try { const d = await api(`/admin/alerts/${id}/escalate`, { method: 'POST' }); Cakra.toast(`Insiden dibuat: #${d.incident.id}`); await loadAlerts(); }
    catch (e) { fail(e); }
  };

  async function loadAll() {
    $('global-err').style.display = 'none';
    try {
      await Promise.all([loadOverview(), loadAlerts(), loadApprovers(), loadAudit()]);
    } catch (e) { fail(e); }
  }

  $('btn-refresh').addEventListener('click', loadAll);
  $('btn-filter-alerts').addEventListener('click', () => loadAlerts().catch(fail));
  $('btn-filter-audit').addEventListener('click', () => loadAudit().catch(fail));
  $('btn-retry').addEventListener('click', loadAll);
  loadAll();
  setInterval(() => { loadOverview().catch(fail); loadAlerts().catch(fail); loadApprovers().catch(fail); }, 15000);
})();

CakraAct.allow("ackAlert", "escalateAlert");
