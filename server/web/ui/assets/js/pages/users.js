/* users.html page script (moved out of the template for the CSP, CAKRA-56). */
async function api(path, opts = {}) {
  opts.headers = Object.assign({
    'Content-Type': 'application/json'
  }, opts.headers || {});
  const r = await fetch(path, opts);
  if (r.status === 401) {
    location.href='index.html?login=1';
    throw new Error('Sesi kedaluwarsa');
  }
  return r;
}
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

const themeToggle = document.getElementById('themeToggle');
function syncThemeControl() {
  const isLight = document.documentElement.dataset.theme === 'light';
  themeToggle.setAttribute('aria-pressed', String(isLight));
  themeToggle.setAttribute('aria-label', isLight ? 'Aktifkan mode gelap' : 'Aktifkan mode terang');
  themeToggle.title = isLight ? 'Aktifkan mode gelap' : 'Aktifkan mode terang';
}
themeToggle.addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  document.documentElement.dataset.theme = next;
  localStorage.setItem('cakra-theme', next);
  syncThemeControl();
});
syncThemeControl();

let allUsers = [];

// one toast style for all pages, at most two at once (garuda.js, CAKRA-41 U22)
function showToast(msg, isSuccess = true) { window.Cakra?.toast(msg, isSuccess); }

// focus inside the dialog, Esc and the way back to the opener: garuda.js (CAKRA-41 U15)
function openModal(id) { document.getElementById(id).classList.remove('hidden'); }
function closeModal(id) { document.getElementById(id).classList.add('hidden'); }

// ── field errors under the field (CAKRA-41 U11); a candidate for garuda.js ──
function fieldErr(el, msg) {
  if (!el) return;
  const box = el.closest('.form-group') || el.parentNode;
  let m = box.querySelector(':scope > .field-err');
  if (!msg) {
    if (m) m.remove();
    el.removeAttribute('aria-invalid');
    if (el.dataset.desc !== undefined) { el.dataset.desc ? el.setAttribute('aria-describedby', el.dataset.desc) : el.removeAttribute('aria-describedby'); delete el.dataset.desc; }
    return;
  }
  if (!m) { m = document.createElement('div'); m.className = 'field-err'; m.id = (el.id || 'f') + '-err'; box.appendChild(m); }
  m.textContent = msg;
  el.setAttribute('aria-invalid', 'true');
  if (el.dataset.desc === undefined) el.dataset.desc = el.getAttribute('aria-describedby') || '';
  el.setAttribute('aria-describedby', (el.dataset.desc + ' ' + m.id).trim());
}
function formErr(form, msg) {
  const box = form.querySelector('.form-err');
  box.textContent = msg || '';
  box.classList.toggle('hidden', !msg);
}
function clearErrs(form) {
  form.querySelectorAll('[aria-invalid="true"]').forEach(el => fieldErr(el, ''));
  formErr(form, '');
}
function focusFirstErr(form) {
  const el = form.querySelector('[aria-invalid="true"]');
  if (el) { el.scrollIntoView({ block: 'center', behavior: 'smooth' }); el.focus({ preventScroll: true }); }
  return !!el;
}
document.addEventListener('input', e => { if (e.target.matches?.('[aria-invalid="true"]')) fieldErr(e.target, ''); });
const PW_MIN = role => role === 'user' ? 8 : 12;
// check in the browser first, so the message sits under the wrong field
function checkUserForm(form, p) {
  clearErrs(form);
  const f = id => form.querySelector('#' + p + '-' + id);
  const role = f('role').value;
  if (p === 'c') {
    const u = f('username').value.trim();
    if (!u) fieldErr(f('username'), 'Isi username.');
    else if (!/^[a-zA-Z0-9_.\-]{3,32}$/.test(u)) fieldErr(f('username'), '3-32 huruf, angka, titik, _ atau -. Tanpa spasi.');
  }
  const pw = f('password').value;
  if (p === 'c' && !pw) fieldErr(f('password'), 'Isi password.');
  else if (pw && pw.length < PW_MIN(role)) fieldErr(f('password'), `Password minimal ${PW_MIN(role)} karakter untuk peran ini.`);
  const em = f('email');
  if (em.value.trim() && !em.checkValidity()) fieldErr(em, 'Format email belum benar, contoh: budi@kantor.go.id');
  return !focusFirstErr(form);
}
// a server error goes under the field it is about, else on top of the form
function serverErr(form, p, msg) {
  const f = id => form.querySelector('#' + p + '-' + id);
  const el = /password/i.test(msg) ? f('password') : /username/i.test(msg) ? f('username')
    : /email/i.test(msg) ? f('email') : /role|peran|super admin/i.test(msg) ? f('role') : null;
  if (el && !el.disabled) { fieldErr(el, msg); focusFirstErr(form); } else formErr(form, msg);
}

// ── in-page dialog instead of confirm/prompt/alert: shared Cakra.ask in garuda.js (CAKRA-41 U10, CAKRA-45) ──
const ask = o => Cakra.ask(o);
function showSecret(username, secret, otpauth) {
  return ask({ title: 'Secret MFA ' + username, cancel: false, ok: 'Sudah disalin',
    text: 'Salin sekarang dan berikan lewat jalur aman. Secret ini tidak ditampilkan lagi.',
    html: `<div class="form-label">Secret</div><div class="secret-box">${esc(secret)}</div>` +
      (otpauth ? `<div class="form-label" style="margin-top:10px">Tautan aplikasi authenticator</div><div class="secret-box">${esc(otpauth)}</div>` : '') });
}

document.getElementById('btn-open-create').onclick = () => {
  document.getElementById('form-create').reset();
  clearErrs(document.getElementById('form-create'));
  document.getElementById('c-active').checked = true;
  openModal('modal-create');
  setTimeout(() => document.getElementById('c-username').focus(), 80);
};

document.getElementById('btn-refresh').onclick = () => { loadUsers(); loadTenants(); };
document.getElementById('search-input').oninput = renderTable;
let roleFilter = '';
const ROLE_LABEL = [['superadmin', 'Super Admin'], ['admin', 'Admin'], ['operator', 'Operator'], ['supervisor', 'Supervisor'],
  ['investigator', 'Investigator'], ['auditor', 'Auditor'], ['user', 'User']];
document.getElementById('role-chips').addEventListener('click', e => {
  const b = e.target.closest('.role-chip');
  if (!b) return;
  roleFilter = b.dataset.role === roleFilter ? '' : b.dataset.role;
  renderKPI();
  renderTable();
});

let allTenants = [];
async function loadTenants() {
  try {
    const res = await api('/api/tenants');
    if (!res.ok) throw new Error('Gagal memuat tenant');
    const data = await res.json();
    allTenants = data.items || [];
    renderTenants();
  } catch (e) {
    document.getElementById('tenant-rows').innerHTML = `<tr><td colspan="6" class="empty error-text">${esc(e.message)}</td></tr>`;
  }
}
function renderTenants() {
  const pill = document.getElementById('total-tenants-pill');
  if (pill) pill.textContent = `(${allTenants.length} total)`;
  const body = document.getElementById('tenant-rows');
  if (!allTenants.length) { body.innerHTML = '<tr><td colspan="6" class="empty">Belum ada tenant.</td></tr>'; return; }
  body.innerHTML = allTenants.map(t => `
    <tr>
      <td><code>${esc(t.name)}</code></td>
      <td>${esc(t.display_name || t.name)}</td>
      <td><span class="tag ${t.status === 'active' ? 'success' : 'warn'}">${esc(t.status)}</span></td>
      <td>${Number(t.records || 0).toLocaleString('id-ID')}</td>
      <td>${esc(t.note || '—')}</td>
      <td class="row-actions">
        <button class="btn small" data-on-click="editTenant" data-args="${CakraAct.args(t.name)}">Edit</button>
        ${t.name === 'default' ? '' : `<button class="btn small" data-on-click="toggleTenant" data-args="${CakraAct.args(t.name,t.status === 'active' ? 'disabled' : 'active')}">${t.status === 'active' ? 'Nonaktifkan' : 'Aktifkan'}</button>
        <button class="btn small danger" data-on-click="deleteTenant" data-args="${CakraAct.args(t.name,Number(t.records || 0))}">Hapus</button>`}
      </td>
    </tr>`).join('');
}
document.getElementById('btn-tenant-create').onclick = async () => {
  const v = await ask({ title: 'Tambah tenant', ok: 'Simpan tenant', fields: [
    { id: 'name', label: 'Nama tenant', required: true, placeholder: 'unit-a', maxlength: 64,
      check: x => /^[A-Za-z0-9._-]+$/.test(x) ? '' : 'Hanya huruf, angka, titik, _ atau -.' },
    { id: 'display', label: 'Nama tampilan', placeholder: 'Unit A' },
    { id: 'note', label: 'Catatan (boleh kosong)', maxlength: 500 }] });
  if (!v) return;
  const name = v.name, display = v.display || name, note = v.note;
  const res = await api('/api/tenants', {method:'POST', body: JSON.stringify({name, display_name: display, note})});
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(data.detail || 'Gagal membuat tenant', false);
  showToast('Tenant dibuat'); loadTenants();
};
async function editTenant(name) {
  const t = allTenants.find(x => x.name === name); if (!t) return;
  const v = await ask({ title: 'Ubah tenant ' + name, ok: 'Simpan', fields: [
    { id: 'display', label: 'Nama tampilan', value: t.display_name || name, required: true },
    { id: 'note', label: 'Catatan (boleh kosong)', value: t.note || '', maxlength: 500 }] });
  if (!v) return;
  const display = v.display, note = v.note;
  const res = await api('/api/tenants/' + encodeURIComponent(name), {method:'PUT', body: JSON.stringify({display_name: display, note})});
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(data.detail || 'Gagal mengubah tenant', false);
  showToast('Tenant diperbarui'); loadTenants();
}
async function toggleTenant(name, status) {
  const res = await api('/api/tenants/' + encodeURIComponent(name), {method:'PUT', body: JSON.stringify({status})});
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(data.detail || 'Gagal mengubah status', false);
  showToast('Status tenant: ' + (window.Cakra?.label('status', status) || status)); loadTenants();
}
async function deleteTenant(name, records) {
  if (!await ask({ title: `Hapus tenant ${name}?`, danger: true, ok: records > 0 ? 'Hapus tenant dan datanya' : 'Hapus tenant',
    text: records > 0 ? `Tenant ini punya ${Number(records).toLocaleString('id-ID')} baris data. Datanya ikut dihapus dan tidak bisa dikembalikan.` : 'Tenant kosong ini dihapus.' })) return;
  let url = '/api/tenants/' + encodeURIComponent(name);
  if (records > 0) url += '?force=true';
  const res = await api(url, {method:'DELETE'});
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(data.detail || 'Gagal menghapus tenant', false);
  showToast('Tenant dihapus'); loadTenants();
}

async function resetMfa(id) {
  const u = allUsers.find(x => x.id === id);
  if (!await ask({ title: 'Reset MFA @' + (u?.username || id) + '?', text: 'Pengguna harus mendaftarkan ulang aplikasi authenticator.', ok: 'Reset MFA', danger: true })) return;
  const res = await api('/api/users/' + id + '/mfa-reset', { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(data.detail || 'Gagal mereset MFA', false);
  loadUsers();
  await showSecret(data.username, data.secret, data.otpauth);
}

// moved from the admin page (CAKRA-27): one place for user management.
// /pam/revoke-all is for the superadmin only, so the button is too.
let MY_ROLE = '';
fetch('/api/me').then(r => r.ok ? r.json() : null).then(me => { MY_ROLE = me?.role || ''; if (allUsers.length) renderTable(); });
async function revokeSessions(id) {
  const u = allUsers.find(x => x.id === id);
  if (!await ask({ title: 'Cabut semua sesi @' + (u?.username || id) + '?', text: 'Pengguna keluar dari semua perangkat dan harus login lagi.', ok: 'Cabut sesi', danger: true })) return;
  const res = await api('/pam/revoke-all/' + id, { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return showToast(data.detail || 'Gagal mencabut sesi', false);
  showToast('Sesi dicabut: ' + (data.revoked ?? 0));
}

let memberById = {};
async function loadUsers() {
  try {
    const res = await api('/api/users');
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Gagal memuat pengguna');
    }
    const data = await res.json();
    allUsers = data.users || [];
    // CAKRA-28: unit and position come from the IAM members API; users without access to it just see a dash.
    memberById = {};
    try {
      const mr = await api('/api/iam/members');
      if (mr.ok) ((await mr.json()).members || []).forEach(m => { memberById[m.id] = m; });
    } catch (e) { /* keep the user list usable without the IAM columns */ }
    renderKPI();
    renderTable();
  } catch (e) {
    document.getElementById('user-rows').innerHTML = `<tr><td colspan="10" class="empty error-text">${esc(e.message)}</td></tr>`;
  }
}

function renderKPI() {
  const n = r => allUsers.filter(u => u.role === r).length;
  const chip = (role, label, count) => `<button type="button" class="role-chip" data-role="${role}" aria-pressed="${roleFilter === role}">${esc(label)} <b>${count}</b></button>`;
  document.getElementById('role-chips').innerHTML = chip('', 'Semua', allUsers.length) +
    ROLE_LABEL.map(([r, l]) => chip(r, l, n(r))).join('');
  document.getElementById('total-users-pill').textContent = `(${allUsers.length} total)`;
}

function renderTable() {
  const query = (document.getElementById('search-input').value || '').trim().toLowerCase();

  const filtered = allUsers.filter(u => {
    const matchQuery = !query ||
      u.username.toLowerCase().includes(query) ||
      (u.full_name || '').toLowerCase().includes(query) ||
      (u.email || '').toLowerCase().includes(query);
    const matchRole = !roleFilter || u.role.toLowerCase() === roleFilter;
    return matchQuery && matchRole;
  });

  if (!filtered.length) {
    document.getElementById('user-rows').innerHTML = `<tr><td colspan="10" class="empty">Tidak ada pengguna yang cocok. Ubah kata cari atau pilih peran lain.</td></tr>`;
    return;
  }

  document.getElementById('user-rows').innerHTML = filtered.map(u => {
    const initials = (u.full_name || u.username).slice(0, 2).toUpperCase();
    const lastLogin = u.last_login ? new Date(u.last_login * 1000).toLocaleString('id-ID') : '<span class="dim">Belum login</span>';
    const activeBadge = u.is_active ? '<span class="tag ok">Aktif</span>' : '<span class="tag bad">Nonaktif</span>';
    const mfaBadge = u.mfa_enabled ? '<span class="tag ok">MFA</span>' : '<span class="tag warn">belum</span>';
    const mfaReset = u.mfa_enabled || u.mfa_required ? `<button class="btn small" data-on-click="resetMfa" data-args="${CakraAct.args(u.id)}">Reset MFA</button>` : '';

    return `
      <tr>
        <td class="mono dim">#${u.id}</td>
        <td>
          <div class="user-cell">
            <div class="user-avatar role-${esc(u.role)}">${esc(initials)}</div>
            <div class="user-names">
              <span class="user-fullname">${esc(u.full_name || u.username)}</span>
              <span class="user-uname">@${esc(u.username)}</span>
            </div>
          </div>
        </td>
        <td><span class="role-pill role-${esc(u.role)}">${esc(window.Cakra ? Cakra.label('role', u.role) : u.role)}</span></td>
        <td class="dim">${esc(u.email || '—')}</td>
        <td>${esc((memberById[u.id] || {}).unit_name || '—')}</td>
        <td>${esc((memberById[u.id] || {}).position_name || '—')}</td>
        <td>${activeBadge}</td>
        <td>${mfaBadge} ${mfaReset}</td>
        <td class="small dim mono">${lastLogin}</td>
        <td class="actions-cell">
          <div class="user-actions">
            <button class="btn small" type="button" data-on-click="openEditUser" data-args="${CakraAct.args(u.id)}">Ubah</button>
            ${MY_ROLE === 'superadmin' ? `<button class="btn small" type="button" data-on-click="revokeSessions" data-args="${CakraAct.args(u.id)}" title="Keluarkan pengguna ini dari semua perangkat">Cabut sesi</button>` : ''}
            <button class="btn small danger" type="button" data-on-click="confirmDeleteUser" data-args="${CakraAct.args(u.id)}">Hapus</button>
          </div>
        </td>
      </tr>
    `;
  }).join('');
}

async function handleCreateUser(e) {
  e.preventDefault();
  const form = document.getElementById('form-create');
  if (!checkUserForm(form, 'c')) return;
  const btn = document.getElementById('btn-save-create');
  btn.disabled = true;
  btn.textContent = 'Menyimpan…';

  const payload = {
    username: document.getElementById('c-username').value.trim(),
    password: document.getElementById('c-password').value,
    role: document.getElementById('c-role').value,
    full_name: document.getElementById('c-fullname').value.trim(),
    email: document.getElementById('c-email').value.trim(),
    is_active: document.getElementById('c-active').checked
  };

  try {
    const res = await api('/api/users', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Gagal membuat pengguna');

    showToast(`Pengguna @${payload.username} berhasil dibuat!`);
    closeModal('modal-create');
    const made = data.user || data;
    await loadUsers();
    if (made.mfa_secret) await showSecret(made.username, made.mfa_secret, made.mfa_otpauth);
  } catch (err) {
    serverErr(form, 'c', err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Simpan Pengguna';
  }
}

function openEditUser(id) {
  const u = allUsers.find(x => x.id === id);
  if (!u) return;

  document.getElementById('e-id').value = u.id;
  document.getElementById('e-username').value = u.username;
  document.getElementById('e-fullname').value = u.full_name || '';
  document.getElementById('e-email').value = u.email || '';
  document.getElementById('e-role').value = u.role;
  document.getElementById('e-password').value = '';
  document.getElementById('e-active').checked = Boolean(u.is_active);
  clearErrs(document.getElementById('form-edit'));

  openModal('modal-edit');
  setTimeout(() => document.getElementById('e-role').focus(), 80);
}

async function handleUpdateUser(e) {
  e.preventDefault();
  const id = document.getElementById('e-id').value;
  const form = document.getElementById('form-edit');
  if (!checkUserForm(form, 'e')) return;
  const btn = document.getElementById('btn-save-edit');
  btn.disabled = true;
  btn.textContent = 'Memperbarui…';

  const payload = {
    full_name: document.getElementById('e-fullname').value.trim(),
    email: document.getElementById('e-email').value.trim(),
    role: document.getElementById('e-role').value,
    is_active: document.getElementById('e-active').checked
  };
  const pw = document.getElementById('e-password').value;
  if (pw) payload.password = pw;

  try {
    const res = await api('/api/users/' + id, {
      method: 'PUT',
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Gagal memperbarui pengguna');

    showToast(`Data pengguna berhasil diperbarui!`);
    closeModal('modal-edit');
    await loadUsers();
  } catch (err) {
    serverErr(form, 'e', err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Simpan Perubahan';
  }
}

async function confirmDeleteUser(id) {
  const user = allUsers.find(item => item.id === id);
  const username = user ? user.username : String(id);
  if (!await ask({ title: `Hapus akun @${username}?`, text: 'Akun dihapus dan tidak bisa dikembalikan. Untuk menghentikan sementara, pakai Ubah lalu matikan Status Akun Aktif.', ok: 'Hapus akun', danger: true })) return;

  try {
    const res = await api('/api/users/' + id, { method: 'DELETE' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Gagal menghapus pengguna');

    showToast(`Pengguna @${username} berhasil dihapus.`);
    await loadUsers();
  } catch (err) {
    showToast(err.message, false);
  }
}

loadUsers();
loadTenants();

CakraAct.allow("closeModal", "confirmDeleteUser", "deleteTenant", "editTenant", "handleCreateUser", "handleUpdateUser", "openEditUser", "resetMfa", "revokeSessions", "toggleTenant");
