/**
 * CAKRA SIAGA — Sistem Navigasi & Tampilan Konsol
 * Mengatur struktur navigasi bertingkat, status operasional, dan sesi pengguna.
 */
(() => {
  'use strict';

  // Merek di satu tempat (CAKRA-47). Logo baru: ganti file gambarnya (atau ubah path ini).
  // logo = tanda "CS" lebar untuk menu atas, logoFull = logo lengkap di layar masuk,
  // logoPrint = "CS" + tulisan CAKRA SIAGA untuk kepala cetakan. *Webp = versi ringan.
  const A = '/static/ui/assets/';
  const BRAND = {
    name: 'CAKRA', nameBold: ' SIAGA', tagline: 'Perlindungan Data',
    logo: A + 'logo-mark.png', logoWebp: A + 'logo-mark.webp',
    logoFull: A + 'logo-full.jpg', logoFullWebp: A + 'logo-full.webp',
    logoPrint: A + 'logo-name.jpg'
  };
  // Isi <picture> (source webp + img) dari BRAND: CAKRA_BRAND.fill(picture, 'logoFull').
  BRAND.fill = (pic, kind) => {
    if (!pic) return;
    const src = pic.querySelector('source'), img = pic.querySelector('img') || pic;
    if (src && BRAND[kind + 'Webp']) src.srcset = BRAND[kind + 'Webp'];
    if (BRAND[kind]) img.src = BRAND[kind];
  };
  window.CAKRA_BRAND = BRAND;

  // ── Kamus label (CAKRA-41 U9) ─────────────────────────────────────────────
  // Satu tempat untuk kata yang tampil dari kode server. Halaman memakai
  // Cakra.label(jenis, kode); kode yang tidak dikenal tampil apa adanya.
  const LABELS = {
    severity: { critical: 'kritis', high: 'tinggi', medium: 'sedang', low: 'rendah', info: 'info' },
    status: {
      // insiden dan alert
      open: 'terbuka', new: 'terbuka', ack: 'dicek', acknowledged: 'dicek',
      investigating: 'diselidiki', contained: 'ditangani', resolved: 'selesai', closed: 'ditutup',
      false_positive: 'salah deteksi', suppressed: 'dikecualikan', escalated: 'jadi insiden',
      // remote dan akses server
      active: 'aktif', pending_consent: 'menunggu izin', denied: 'ditolak', terminated: 'diakhiri',
      expired: 'kedaluwarsa', pending: 'menunggu', pending_second: 'menunggu lapis 2',
      approved: 'disetujui', rejected: 'ditolak', cancelled: 'dibatalkan', revoked: 'dicabut',
      ended: 'selesai', killed: 'dihentikan',
      // proses
      queued: 'antre', running: 'berjalan', done: 'selesai', ok: 'berhasil', partial: 'sebagian',
      error: 'gagal', failed: 'gagal', skipped: 'dilewati', interrupted: 'terputus',
      dropped: 'tidak dijalankan', enabled: 'aktif', disabled: 'nonaktif', draft: 'draf',
      archived: 'diarsipkan'
    },
    action: {
      report: 'dilaporkan', reported: 'dilaporkan', alert: 'dilaporkan', detect: 'dilaporkan',
      block: 'diblokir', blocked: 'diblokir', prevent: 'diblokir', warn: 'diperingatkan',
      allow: 'diizinkan', allowed: 'diizinkan', quarantine: 'dikarantina', fileinfo: 'dicatat',
      encrypt: 'dienkripsi', encrypted: 'dienkripsi',
      monitor: 'dipantau', audit: 'hanya dilaporkan'
    },
    mode: { monitor: 'pantau', detect: 'pantau', prevent: 'blokir', block: 'blokir', warn: 'peringatkan',
            ask: 'tanya dulu', direct: 'langsung' },
    role: { superadmin: 'Super Admin', admin: 'Admin', supervisor: 'Supervisor', operator: 'Operator',
            auditor: 'Auditor', investigator: 'Investigator', user: 'User' },
    audit: {
      sensitive_access: 'buka data sensitif', login: 'masuk', logout: 'keluar',
      login_success: 'masuk', login_fail: 'gagal masuk', login_denied: 'masuk ditolak', login_locked: 'akun terkunci',
      session_refresh: 'sesi diperpanjang', refresh_reuse: 'token lama dipakai lagi', revoke_all: 'semua sesi diakhiri',
      break_glass: 'akses darurat', privacy_ack: 'setuju privasi',
      user_created: 'pengguna dibuat', user_updated: 'pengguna diubah', user_deleted: 'pengguna dihapus',
      mfa_enrolled: 'MFA dipasang', mfa_reset: 'MFA direset', mfa_enabled: 'MFA aktif', mfa_disabled: 'MFA mati',
      alert_ack: 'alert dicek', alert_escalated: 'alert jadi insiden',
      tenant_created: 'tenant dibuat', tenant_updated: 'tenant diubah', tenant_deleted: 'tenant dihapus',
      remote_session_requested: 'remote diminta', remote_session_consented: 'remote diizinkan',
      remote_session_direct_started: 'remote langsung dimulai', remote_session_extended: 'remote diperpanjang',
      remote_command: 'perintah remote', remote_result: 'hasil remote',
      remote_recording_started: 'rekaman mulai', remote_recording_stopped: 'rekaman berhenti',
      remote_recording_ready: 'rekaman siap', remote_recording_viewed: 'rekaman dilihat',
      remote_recording_downloaded: 'rekaman diunduh', remote_artifact_viewed: 'berkas remote dilihat',
      remote_artifact_downloaded: 'berkas remote diunduh', remote_artifacts_purged: 'berkas remote lama dihapus',
      remote_consent_mode_changed: 'mode izin remote diubah', remote_old_agent_refused: 'agen lama ditolak',
      remote_agent_provisioned: 'agen remote didaftarkan', remote_agent_revoked: 'agen remote dicabut',
      remote_agent_replaced: 'agen remote diganti', remote_agent_host_changed: 'nama PC agen berubah',
      remote_agent_duplicate_rejected: 'agen ganda ditolak',
      dlp_agent_policy_changed: 'kebijakan agen diubah',
      // akses server (PAM) dan organisasi (IAM)
      pam_target_os_detect: 'deteksi OS', // CAKRA-61
      pam_password_rotate: 'rotasi password', pam_rotate_schedule: 'jadwal rotasi diubah', // CAKRA-62
      pam_request: 'mengajukan', pam_approve: 'menyetujui', pam_reject: 'menolak', pam_approve_denied: 'persetujuan ditolak sistem', pam_expire: 'kedaluwarsa', pam_cancel: 'membatalkan', pam_revoke: 'mencabut', pam_login_denied: 'login ditolak', pam_login_failed: 'login ke server gagal', pam_session_start: 'sesi mulai', pam_session_end: 'sesi selesai', pam_session_kill: 'sesi dihentikan', pam_direct_open: 'terminal dibuka langsung', pam_direct_denied: 'terminal langsung ditolak', pam_recording_view: 'melihat rekaman', pam_recording_full: 'rekaman penuh, sesi ditutup', pam_credential_cleared: 'kredensial dihapus (server berubah)', pam_target_create: 'server didaftarkan', pam_target_update: 'server diubah', pam_target_delete: 'server dihapus', pam_target_test: 'uji koneksi', pam_credential_set: 'kredensial diganti', pam_settings: 'pengaturan diubah', iam_assign: 'unit/jabatan diatur', iam_unit_create: 'unit dibuat', iam_unit_update: 'unit diubah', iam_unit_delete: 'unit dihapus', iam_position_create: 'jabatan dibuat', iam_position_update: 'jabatan diubah', iam_position_delete: 'jabatan dihapus'
    },
    event: { created: 'sesi dibuat', consent_requested: 'izin diminta', consent_accepted: 'izin diberikan',
             consent_denied: 'izin ditolak', direct: 'mulai langsung', indicator_confirmed: 'bar merah tampil',
             command_sent: 'perintah dikirim', command_error: 'perintah gagal', result: 'hasil', snapshot: 'tangkapan layar',
             artifact: 'berkas', chat: 'pesan', chat_delivered: 'pesan terkirim', extended: 'waktu ditambah',
             access_denied: 'akses ditolak', terminated: 'sesi diakhiri', expired: 'sesi habis waktu', note: 'catatan' },
    rule: { keyword: 'kata kunci', regex: 'regex', fingerprint: 'sidik jari file', folder_scope: 'folder',
            classification: 'klasifikasi', custom: 'detektor khusus' },
    suppress: { user: 'orang', sender_domain: 'domain pengirim', recipient_domain: 'domain penerima',
                url_domain: 'domain URL', policy: 'aturan', pattern: 'pola' },
    channel: { email: 'email', web: 'web', endpoint: 'PC', clipboard: 'clipboard', removable: 'USB / media lepas',
               print: 'printer', cloud: 'sinkron cloud', network: 'folder jaringan', local: 'folder di PC' }
  };
  const label = (kind, code) => {
    if (code === null || code === undefined || code === '') return '—';
    const key = String(code);
    const dict = LABELS[kind] || {};
    return dict[key] ?? dict[key.toLowerCase()] ?? key;
  };
  // Detail audit sebagai kalimat pendek "kunci: nilai"; JSON hanya lewat tombol Detail.
  const DETAIL_KEYS = { method: 'metode', status: 'kode', query: 'query', repeat: 'berulang',
    first_ts: 'pertama', last_ts: 'terakhir', session_id: 'sesi', agent_id: 'agen', host: 'PC',
    role: 'peran', mode: 'mode', new: 'baru', old: 'lama', reason: 'alasan', purpose: 'tujuan',
    cmd: 'perintah', username: 'pengguna', changed: 'diubah', version: 'versi', indicator: 'bar merah',
    target: 'target', ip: 'IP', count: 'jumlah', unit: 'unit', position: 'jabatan',
    old_unit: 'unit lama', old_position: 'jabatan lama' };
  const escHtml = (window.Cakra && window.Cakra.esc) || ((v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
  function detailText(detail) {
    let d = detail;
    if (typeof d === 'string') { try { d = JSON.parse(d); } catch { return d; } }
    if (!d || typeof d !== 'object') return d == null ? '' : String(d);
    return Object.entries(d).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && !v.length)).map(([k, v]) => {
      let val = v;
      if (/(_ts|_at|^ts)$/.test(k) && typeof v === 'number') val = new Date(v * 1000).toLocaleString('id-ID');
      else if (typeof v === 'boolean') val = v ? 'ya' : 'tidak';
      else if (Array.isArray(v)) val = v.join(', ');
      else if (typeof v === 'object') val = Object.keys(v).join(', ');
      return `${DETAIL_KEYS[k] || k.replace(/_/g, ' ')}: ${val}`;
    }).join(' · ');
  }
  // HTML untuk sel tabel: teks ringkas + <details> berisi JSON asli.
  function detailCell(detail) {
    let d = detail;
    if (typeof d === 'string') { try { d = JSON.parse(d); } catch { return escHtml(d); } }
    if (!d || typeof d !== 'object' || !Object.keys(d).length) return escHtml(detailText(d)) || '—';
    return `<span class="detail-text">${escHtml(detailText(d))}</span>` +
      `<details class="detail-json"><summary>Detail</summary><pre>${escHtml(JSON.stringify(d, null, 2))}</pre></details>`;
  }

  // ── Toast (U22): satu gaya, paling banyak 2; yang lama tergeser ───────────
  const TOAST_MAX = 2;
  function trimToasts(box) {
    const items = [...box.children].filter((el) => el.classList.contains('toast'));
    items.slice(0, Math.max(0, items.length - TOAST_MAX)).forEach((el) => el.remove());
  }
  function watchToasts(box) {
    if (!box || box.dataset.watched) return;
    box.dataset.watched = '1';
    box.setAttribute('role', 'status');
    box.setAttribute('aria-live', 'polite');
    new MutationObserver(() => trimToasts(box)).observe(box, { childList: true });
    trimToasts(box);
  }
  function toast(msg, ok = true) {
    let box = document.getElementById('toasts');
    if (!box) { box = document.createElement('div'); box.id = 'toasts'; document.body.append(box); }
    watchToasts(box);
    const d = document.createElement('div');
    d.className = 'toast ' + (ok ? 'ok' : 'err');
    d.textContent = msg;
    box.append(d);
    setTimeout(() => d.remove(), 4200);
  }

  // ── Modal (U15): fokus berputar di dalam, Esc menutup, fokus kembali ─────
  // Berlaku untuk setiap .modal-back / [role=dialog][aria-modal=true] yang
  // dibuka halaman (kelas hidden dilepas). Esc menekan tombol tutup modal itu
  // ([data-close], [data-ask=cancel], .modal-close) supaya logika halaman ikut
  // jalan. data-modal-keys="own": modal mengurus tombolnya sendiri (terminal).
  const MODAL_SEL = '.modal-back, .login-back, [role="dialog"][aria-modal="true"]';
  const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"]), summary';
  const modalStack = [];
  const shown = (el) => !el.classList.contains('hidden') && !el.hidden && getComputedStyle(el).display !== 'none';
  const focusables = (el) => [...el.querySelectorAll(FOCUSABLE)].filter((x) => x.offsetParent !== null || x === document.activeElement);
  function modalOpened(el) {
    if (modalStack.some((m) => m.el === el)) return;
    if (!el.getAttribute('role')) el.setAttribute('role', 'dialog');
    el.setAttribute('aria-modal', 'true');
    if (!el.hasAttribute('aria-labelledby') && !el.hasAttribute('aria-label')) {
      const h = el.querySelector('h2, h3, .modal-h .grow, .modal-h, .modal-head');
      if (h) { if (!h.id) h.id = 'modal-title-' + Math.random().toString(36).slice(2, 8); el.setAttribute('aria-labelledby', h.id); }
    }
    const opener = document.activeElement && document.activeElement !== document.body ? document.activeElement : null;
    modalStack.push({ el, opener });
    requestAnimationFrame(() => {
      if (el.contains(document.activeElement)) return;
      const first = el.querySelector('[autofocus]') ||
        focusables(el).find((x) => x.matches('input, select, textarea')) || focusables(el)[0];
      (first || el).focus?.();
    });
  }
  function modalClosed(el) {
    const i = modalStack.findIndex((m) => m.el === el);
    if (i < 0) return;
    const [{ opener }] = modalStack.splice(i, 1);
    if (opener && document.contains(opener) && (el.contains(document.activeElement) || document.activeElement === document.body)) {
      opener.focus?.();
    }
  }
  function scanModal(el) {
    if (shown(el)) modalOpened(el); else modalClosed(el);
  }
  function closeModal(el) {
    const btn = el.querySelector('[data-close], [data-ask="cancel"], .modal-close, .modal-h .x');
    if (btn) btn.click();
    else el.classList.add('hidden');
  }
  document.addEventListener('keydown', (e) => {
    const top = modalStack[modalStack.length - 1];
    if (!top || !shown(top.el)) return;
    if (top.el.dataset.modalKeys === 'own') return;
    if (e.key === 'Escape') {
      if (top.el.dataset.modalEsc === 'off') return;
      e.preventDefault();
      e.stopImmediatePropagation();
      closeModal(top.el);
      return;
    }
    if (e.key !== 'Tab') return;
    const list = focusables(top.el);
    if (!list.length) { e.preventDefault(); return; }
    const first = list[0];
    const last = list[list.length - 1];
    if (!top.el.contains(document.activeElement)) { e.preventDefault(); first.focus(); }
    else if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }, true);
  function watchModals() {
    document.querySelectorAll(MODAL_SEL).forEach(scanModal);
    new MutationObserver((records) => {
      const seen = new Set();
      for (const r of records) {
        const t = r.target;
        if (t.nodeType === 1 && t.matches(MODAL_SEL)) seen.add(t);
        if (r.type === 'childList') r.addedNodes.forEach((n) => { if (n.nodeType === 1 && n.matches(MODAL_SEL)) seen.add(n); });
      }
      seen.forEach(scanModal);
      modalStack.slice().forEach((m) => { if (!document.contains(m.el)) modalClosed(m.el); });
    }).observe(document.body, { attributes: true, attributeFilter: ['class', 'hidden', 'style'], subtree: true, childList: true });
  }


  // ── Konfirmasi di halaman (CAKRA-45; pola CAKRA-41 U10) ───────────────────
  // Pengganti confirm()/prompt()/alert() bawaan browser. Satu dialog bersama,
  // dibuat saat pertama dipakai, ikut aturan modal di atas (fokus berputar,
  // Esc = batal, fokus kembali ke pembuka).
  //   Cakra.confirm({title, text, rows, ok, danger}) → Promise<boolean>
  //     fokus awal di Batal (tombol aman).
  //   Cakra.ask({title, text, html, rows:[[label,nilai]], ok, danger, cancel:false,
  //     fields:[{id, label, type:'text'|'select'|'textarea'|'password', value, options:[[v,t]],
  //             required, missing, check(v)→pesan, placeholder, maxlength}]})
  //     → Promise<{id: nilai} | null>; fokus awal di isian pertama.
  let askBox = null;
  let askCur = null;
  function askEl() {
    if (askBox) return askBox;
    askBox = document.createElement('div');
    askBox.className = 'modal-back hidden cakra-ask';
    askBox.id = 'cakra-ask';
    askBox.setAttribute('role', 'dialog');
    askBox.setAttribute('aria-modal', 'true');
    askBox.setAttribute('aria-labelledby', 'cakra-ask-title');
    askBox.innerHTML =
      '<form class="modal" novalidate>' +
      '<div class="modal-h"><span class="grow" id="cakra-ask-title"></span>' +
      '<button class="modal-close" type="button" data-ask="cancel" aria-label="Tutup">&times;</button></div>' +
      '<div class="cakra-ask-b" id="cakra-ask-body"></div>' +
      '<div class="cakra-ask-f"><button class="btn" type="button" data-ask="cancel" id="cakra-ask-cancel">Batal</button>' +
      '<button class="btn primary" type="submit" id="cakra-ask-ok">OK</button></div></form>';
    document.body.append(askBox);
    const form = askBox.querySelector('form');
    askBox.addEventListener('click', (e) => {
      if (e.target === askBox || e.target.closest('[data-ask="cancel"]')) askDone(null);
    });
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      if (!askCur) return;
      const out = {};
      let bad = null;
      for (const f of askCur.o.fields || []) {
        const el = askBox.querySelector('#cakra-ask-f-' + f.id);
        const v = f.type === 'password' ? el.value : el.value.trim();
        out[f.id] = v;
        const msg = f.required && !v ? (f.missing || 'Wajib diisi.') : (f.check ? f.check(v) || '' : '');
        askFieldErr(el, msg);
        if (msg && !bad) bad = el;
      }
      if (bad) { bad.focus(); return; }
      askDone(out);
    });
    form.addEventListener('input', (e) => askFieldErr(e.target, ''));
    return askBox;
  }
  function askFieldErr(el, msg) {
    if (!el || !el.id) return;
    const box = el.closest('.field') || el.parentNode;
    let m = box.querySelector(':scope > .field-err');
    if (!msg) { if (m) m.remove(); el.removeAttribute('aria-invalid'); el.removeAttribute('aria-describedby'); return; }
    if (!m) { m = document.createElement('div'); m.className = 'field-err'; m.id = el.id + '-err'; box.append(m); }
    m.textContent = msg;
    el.setAttribute('aria-invalid', 'true');
    el.setAttribute('aria-describedby', m.id);
  }
  function askDone(v) {
    if (!askCur) return;
    const cur = askCur;
    askCur = null;
    askBox.classList.add('hidden');
    askBox.querySelectorAll('input[type="password"]').forEach((i) => { i.value = ''; }); // CAKRA-31
    modalClosed(askBox);
    cur.res(v);
  }
  function ask(o) {
    o = o || {};
    if (askCur) askDone(null);
    const box = askEl();
    box.querySelector('#cakra-ask-title').textContent = o.title || 'Lanjutkan?';
    const rows = o.rows && o.rows.length
      ? '<dl class="cakra-ask-kv">' + o.rows.map(([k, v]) => `<dt>${escHtml(k)}</dt><dd>${escHtml(v)}</dd>`).join('') + '</dl>' : '';
    const fields = (o.fields || []).map((f) => {
      const id = 'cakra-ask-f-' + f.id;
      const req = f.required ? ' required' : '';
      const ctl = f.type === 'select'
        ? `<select class="input" id="${id}"${req}>${(f.options || []).map(([v, t]) => `<option value="${escHtml(v)}"${String(v) === String(f.value ?? '') ? ' selected' : ''}>${escHtml(t)}</option>`).join('')}</select>`
        : f.type === 'textarea'
          ? `<textarea class="input" id="${id}" rows="3"${req} maxlength="${f.maxlength || 500}" placeholder="${escHtml(f.placeholder || '')}">${escHtml(f.value || '')}</textarea>`
          : f.type === 'password'
            ? `<input class="input" type="password" id="${id}"${req} maxlength="${f.maxlength || 200}" autocomplete="new-password" spellcheck="false">`
            : `<input class="input" id="${id}"${req} maxlength="${f.maxlength || 200}" placeholder="${escHtml(f.placeholder || '')}" value="${escHtml(f.value || '')}" autocomplete="off">`;
      return `<div class="field"><label for="${id}">${escHtml(f.label)}${f.required ? ' *' : ''}</label>${ctl}</div>`;
    }).join('');
    const text = o.text ? String(o.text).split(/\n{2,}/).map((p) => `<p class="cakra-ask-text">${escHtml(p)}</p>`).join('') : '';
    box.querySelector('#cakra-ask-body').innerHTML = text + rows + (o.html || '') + fields;
    const ok = box.querySelector('#cakra-ask-ok');
    ok.textContent = o.ok || 'Lanjutkan';
    ok.className = 'btn ' + (o.danger ? 'danger' : 'primary');
    const cancel = box.querySelector('#cakra-ask-cancel');
    cancel.classList.toggle('hidden', o.cancel === false);
    box.querySelector('.modal-close').classList.toggle('hidden', o.cancel === false);
    box.dataset.modalEsc = o.cancel === false ? 'off' : '';
    if (o.text || rows) box.setAttribute('aria-describedby', 'cakra-ask-body'); else box.removeAttribute('aria-describedby');
    box.classList.remove('hidden');
    modalOpened(box); // records the opener before focus moves inside
    const first = box.querySelector('#cakra-ask-body .input');
    (first || (o.cancel === false ? ok : cancel)).focus();
    return new Promise((res) => { askCur = { o, res }; });
  }
  const confirmAsk = (o) => ask(Object.assign({}, o, { fields: [], cancel: true })).then((v) => v !== null);

  // ── Perubahan penyetuju (CAKRA-50, temuan M1) ─────────────────────────────
  // Baris tabel untuk /api/iam/approver-changes; dipakai Admin dan Akses Server.
  const APPROVER_COLS = 5;
  function approverSide(pos, unit, layer) {
    const who = [pos || 'tanpa jabatan', unit || 'tanpa unit'].map(escHtml).join(' · ');
    return `${who} <span class="dim">(${layer ? 'penyetuju lapis ' + Number(layer) : 'bukan penyetuju'})</span>`;
  }
  function approverWhat(c) {
    if (!c.old_layer) return 'jadi penyetuju';
    if (!c.new_layer) return 'tidak lagi penyetuju';
    if (c.old_layer !== c.new_layer) return 'lapis penyetuju berubah';
    return 'penyetuju pindah unit';
  }
  function approverChangeRows(rows) {
    if (!rows || !rows.length) return `<tr><td colspan="${APPROVER_COLS}" class="empty">Tidak ada perubahan penyetuju dalam 30 hari terakhir.</td></tr>`;
    return rows.map((c) => {
      const flags = [];
      if (c.self_change) flags.push('<span class="tag bad">mengubah diri sendiri</span>');
      if (c.new_account) flags.push('<span class="tag bad">akun baru buatan pelaku</span>');
      if (c.cause === 'position') flags.push('<span class="tag info">lewat ubah jabatan</span>');
      return `<tr>
        <td class="mono tiny">${escHtml(new Date(Number(c.ts) * 1000).toLocaleString('id-ID'))}</td>
        <td>${escHtml(c.actor || '—')}</td><td><b>${escHtml(c.username)}</b></td>
        <td><b>${approverWhat(c)}</b><div class="small">${approverSide(c.old_position, c.old_unit, c.old_layer)} → ${approverSide(c.new_position, c.new_unit, c.new_layer)}</div></td>
        <td>${flags.join(' ') || '—'}</td></tr>`;
    }).join('');
  }

  // Status memuat / kosong / gagal (CAKRA-80): renderer in cakra-boot.js (loaded
  // first, so page scripts can call it before this file ran); Cakra.state is the same.
  const state = window.CakraState || (() => {});
  document.querySelectorAll('[data-state-init]').forEach((el) => {
    if (!el.children.length && !el.textContent.trim()) state(el, el.dataset.stateInit, { compact: !!el.closest('.card-b, .bar-list') || el.tagName === 'TBODY' });
  });

  // ── Tabel padat (CAKRA-80): kolom utama selalu tampil, sisanya lewat "Detail" ──
  // <table class="cols-priority sticky-first"> dengan <th class="col-more"> untuk kolom
  // sekunder; sel di baris ikut disembunyikan lewat nomor kolom. Tombol Detail
  // ditaruh di kepala kartu tabel (atau di depan tabel).
  function denseTable(table) {
    if (typeof table === 'string') table = document.querySelector(table);
    if (!table || table.dataset.dense === '1') return;
    table.dataset.dense = '1';
    const heads = [...(table.tHead?.rows[0]?.cells || [])];
    const more = heads.map((th, i) => (th.classList.contains('col-more') ? i : -1)).filter((i) => i >= 0);
    if (!more.length) return;
    const mark = () => [...(table.tBodies[0]?.rows || [])].forEach((r) => {
      if (r.cells.length !== heads.length) return;
      more.forEach((i) => r.cells[i]?.classList.add('col-more'));
    });
    mark();
    if (table.tBodies[0]) new MutationObserver(mark).observe(table.tBodies[0], { childList: true });
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn small detail-toggle';
    btn.setAttribute('aria-pressed', 'false');
    const names = more.map((i) => heads[i].textContent.trim()).filter(Boolean);
    btn.title = 'Tampilkan kolom: ' + names.join(', ');
    btn.textContent = 'Detail';
    btn.addEventListener('click', () => {
      const on = table.classList.toggle('show-detail');
      btn.setAttribute('aria-pressed', String(on));
    });
    const head = table.closest('.card')?.querySelector('.card-h');
    if (head) { btn.classList.add('push-right'); head.append(btn); } else table.before(btn);
  }

  window.Cakra = Object.assign(window.Cakra || {}, {
    LABELS, label, detailText, detailCell, toast, approverChangeRows, esc: escHtml,
    modal: { close: closeModal },
    ask, confirm: confirmAsk, state, denseTable
  });

  // Struktur navigasi terorganisir tanpa elemen dekoratif berlebih
  const menuGroups = [
    {
      id: 'dlp',
      label: 'DLP',
      items: [
        { href: 'dlp.html', label: 'DLP',
          desc: 'Kebocoran data lewat email, web, dan PC, insiden, dan karantina' },
        { href: 'remote.html', label: 'Remote Assist',
          desc: 'Bantuan jarak jauh ke PC dengan izin pengguna' }
      ]
    },
    {
      id: 'akses',
      label: 'Akses',
      items: [
        { href: 'akses.html', label: 'Akses Server',
          desc: 'Ajukan dan setujui akses ke server, terminal yang direkam' }
      ]
    },
    {
      id: 'monitor',
      label: 'Pemantauan',
      items: [
        { href: 'index.html', label: 'Dashboard',
          desc: 'Angka DLP hari ini dan alert terbaru' },
        { href: 'report.html', label: 'Laporan',
          desc: 'Laporan DLP per periode, siap cetak' },
        { href: 'aktivitas.html', label: 'Aktivitas Endpoint',
          desc: 'Proses, file, clipboard, dan USB per PC dari agent' }
      ]
    },
    {
      // CAKRA-52: admin pages have their own group; hideForbidden() hides it for
      // every role that may open none of them (only superadmin and admin may)
      id: 'admin',
      label: 'Admin',
      items: [
        { href: 'admin.html', label: 'Admin',
          desc: 'Ringkasan admin, alert, dan catatan audit' },
        { href: 'users.html', label: 'Pengguna',
          desc: 'Akun, kata sandi, peran, dan tenant' },
        { href: 'pengaturan.html', label: 'Pengaturan',
          desc: 'Koneksi, kebijakan agent PC, dan peran' }
      ]
    },
    {
      id: 'account',
      label: 'Akun',
      items: [
        { href: 'my.html', label: 'Portal Saya',
          desc: 'Alert pribadi, status agen, dan persetujuan privasi' }
      ]
    },
    {
      id: 'panduan',
      label: 'Panduan',
      items: [
        { href: 'panduan.html', label: 'Panduan',
          desc: 'Cara memakai Cakra Siaga untuk peran Anda, siap cetak' }
      ]
    }
  ];

  // '/dlp', '/dlp.html' and 'dlp.html' are the same page; '/' and '/dashboard' are index
  const pageName = (path) => {
    const name = path.split('#')[0].split('/').pop().replace(/\.html$/, '');
    return !name || name === 'dashboard' ? 'index' : name;
  };
  const currentPage = pageName(window.location.pathname);
  const isCurrent = (item) => pageName(item.href) === currentPage;
  let activeCategory = 'CAKRA SIAGA';
  let activePageName = document.title.split('—').pop().trim();

  for (const group of menuGroups) {
    const item = group.items.find(isCurrent);
    if (item) {
      activeCategory = group.label;
      activePageName = item.label;
    }
  }

  // Bangun shell navigasi utama
  const shell = document.createElement('header');
  shell.className = 'garuda-shell';

  const leftWrap = document.createElement('div');
  leftWrap.className = 'garuda-shell-left';

  const burger = document.createElement('button');
  burger.type = 'button';
  burger.className = 'garuda-burger';
  burger.setAttribute('aria-label', 'Menu Navigasi');
  burger.setAttribute('aria-expanded', 'false');
  burger.innerHTML = `<span></span><span></span><span></span>`;

  const brand = document.createElement('a');
  brand.className = 'garuda-brand';
  brand.href = 'index.html';
  brand.title = BRAND.name + BRAND.nameBold + ' — Dashboard';
  brand.innerHTML = `
    <picture class="garuda-mark"><source type="image/webp" srcset="${BRAND.logoWebp}"><img class="garuda-logo" src="${BRAND.logo}" alt="Logo Cakra Siaga" width="62" height="22"></picture>
    <div class="garuda-brand-text">
      <span class="garuda-title">${BRAND.name}<strong>${BRAND.nameBold}</strong></span>
      <span class="garuda-subtitle">${BRAND.tagline}</span>
    </div>
  `;

  const breadcrumb = document.createElement('div');
  breadcrumb.className = 'garuda-breadcrumb';
  breadcrumb.innerHTML = `
    <span class="garuda-crumb-cat">${activeCategory}</span>
    <span class="garuda-crumb-sep">/</span>
    <span class="garuda-crumb-page">${activePageName}</span>
  `;

  leftWrap.append(burger, brand, breadcrumb);

  // Bagian Menu Dropdown
  const nav = document.createElement('nav');
  nav.className = 'garuda-nav';
  nav.setAttribute('aria-label', 'Navigasi utama');

  function closeMenus(except) {
    document.querySelectorAll('.garuda-nav-item.is-open').forEach((el) => {
      if (el === except) return;
      el.classList.remove('is-open');
      el.querySelector('.garuda-nav-trigger')?.setAttribute('aria-expanded', 'false');
    });
  }

  menuGroups.forEach((group) => {
    const isGroupActive = group.items.some(isCurrent);

    const itemWrapper = document.createElement('div');
    itemWrapper.className = `garuda-nav-item ${isGroupActive ? 'is-active-group' : ''}`;

    const triggerBtn = document.createElement('button');
    triggerBtn.type = 'button';
    triggerBtn.className = `garuda-nav-trigger ${isGroupActive ? 'active' : ''}`;
    triggerBtn.setAttribute('aria-haspopup', 'true');
    triggerBtn.setAttribute('aria-expanded', 'false');
    triggerBtn.innerHTML = `
      <span class="garuda-nav-text">${group.label}</span>
      <svg class="garuda-chevron" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="6 9 12 15 18 9"></polyline>
      </svg>
    `;

    const dropdown = document.createElement('div');
    dropdown.className = 'garuda-dropdown';
    dropdown.setAttribute('role', 'menu');

    const dropdownHeader = document.createElement('div');
    dropdownHeader.className = 'garuda-dropdown-header';
    dropdownHeader.textContent = group.label.toUpperCase();
    dropdown.appendChild(dropdownHeader);

    group.items.forEach((sub) => {
      const isSubActive = isCurrent(sub);

      const subLink = document.createElement('a');
      subLink.className = `garuda-sublink ${isSubActive ? 'is-active' : ''}`;
      subLink.href = sub.href;
      subLink.setAttribute('role', 'menuitem');
      if (isSubActive) subLink.setAttribute('aria-current', 'page');

      subLink.innerHTML = `
        <div class="garuda-sublink-content">
          <div class="garuda-sublink-title">${sub.label}</div>
          <div class="garuda-sublink-desc">${sub.desc}</div>
        </div>
      `;

      dropdown.appendChild(subLink);
    });

    triggerBtn.title = `Buka ${group.label}`;
    // U21: Enter, Space and ArrowDown open the list and focus its first item;
    // ArrowUp/ArrowDown/Home/End move between items; Esc closes (handler below).
    const items = () => [...dropdown.querySelectorAll('.garuda-sublink')].filter((a) => a.style.display !== 'none');
    const openGroup = () => {
      closeMenus(itemWrapper);
      itemWrapper.classList.add('is-open');
      triggerBtn.setAttribute('aria-expanded', 'true');
    };
    triggerBtn.addEventListener('keydown', (e) => {
      if (!['Enter', ' ', 'ArrowDown', 'ArrowUp'].includes(e.key)) return;
      e.preventDefault();
      openGroup();
      const list = items();
      (e.key === 'ArrowUp' ? list[list.length - 1] : list[0])?.focus();
    });
    dropdown.addEventListener('keydown', (e) => {
      const list = items();
      const at = list.indexOf(document.activeElement);
      let next = null;
      if (e.key === 'ArrowDown') next = list[(at + 1) % list.length];
      else if (e.key === 'ArrowUp') next = list[(at - 1 + list.length) % list.length];
      else if (e.key === 'Home') next = list[0];
      else if (e.key === 'End') next = list[list.length - 1];
      else if (e.key === ' ' && at >= 0) { e.preventDefault(); list[at].click(); return; }
      if (next) { e.preventDefault(); next.focus(); }
    });
    itemWrapper.addEventListener('focusout', (e) => {
      if (!itemWrapper.contains(e.relatedTarget)) {
        itemWrapper.classList.remove('is-open');
        triggerBtn.setAttribute('aria-expanded', 'false');
      }
    });
    triggerBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const mobile = window.matchMedia('(max-width: 1100px)').matches;
      const isOpen = itemWrapper.classList.contains('is-open');
      if (mobile && !isOpen) {
        document.querySelectorAll('.garuda-nav-item.is-open').forEach((el) => {
          if (el !== itemWrapper) {
            el.classList.remove('is-open');
            el.querySelector('.garuda-nav-trigger')?.setAttribute('aria-expanded', 'false');
          }
        });
        itemWrapper.classList.add('is-open');
        triggerBtn.setAttribute('aria-expanded', 'true');
        return;
      }
      // Desktop: hover already membuka daftar; klik label langsung menuju halaman utama grup.
      const first = [...dropdown.querySelectorAll('.garuda-sublink')].find((a) => a.style.display !== 'none');
      if (first) window.location.href = first.getAttribute('href');
    });

    itemWrapper.append(triggerBtn, dropdown);
    nav.appendChild(itemWrapper);
  });


  document.addEventListener('click', (e) => {
    if (!shell.contains(e.target)) {
      closeMenus();
      shell.classList.remove('is-mobile-open');
      burger.setAttribute('aria-expanded', 'false');
    }
  });

  // Esc menutup menu yang terbuka dan mengembalikan fokus ke pemicunya
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || modalStack.length) return;
    const open = document.querySelector('.garuda-nav-item.is-open, .garuda-nav-item:focus-within');
    closeMenus();
    if (open) open.querySelector('.garuda-nav-trigger')?.focus();
  });

  burger.addEventListener('click', (e) => {
    e.stopPropagation();
    const open = shell.classList.toggle('is-mobile-open');
    burger.setAttribute('aria-expanded', String(open));
  });

  // Sisi kanan: Status Layanan dan Profil Pengguna
  const rightWrap = document.createElement('div');
  rightWrap.className = 'garuda-shell-right';

  const status = document.createElement('div');
  status.className = 'garuda-status';
  status.setAttribute('role', 'status');
  status.innerHTML = `
    <span class="garuda-status-pulse"></span>
    <span class="garuda-status-text">Memeriksa Layanan</span>
  `;

  // Profil Akun Aktif
  const userProfile = document.createElement('div');
  userProfile.className = 'garuda-user-menu';
  userProfile.innerHTML = `
    <a href="my.html" class="garuda-user-pill" title="Portal Saya">
      <span class="garuda-user-label" id="current-user-name">…</span>
      <span class="garuda-user-role-badge" id="current-user-role"></span>
    </a>
    <button type="button" class="garuda-logout-btn" id="garuda-logout">Keluar</button>
  `;

  rightWrap.append(status, userProfile);

  shell.append(leftWrap, nav, rightWrap);
  document.body.prepend(shell);
  document.body.classList.add('garuda-ready');

  // Footer tipis (CAKRA-80): versi build dan tautan Panduan
  const footer = document.createElement('footer');
  footer.className = 'garuda-footer';
  footer.innerHTML = `<span>${BRAND.name}${BRAND.nameBold}<span id="garuda-build"></span></span>` +
    '<a href="panduan.html">Panduan</a>';
  const appEl = document.querySelector('.app');
  if (appEl) appEl.after(footer); else document.body.append(footer);

  // Event handler Logout
  document.getElementById('garuda-logout')?.addEventListener('click', async () => {
    await CakraAuth.logout();
    window.location.href = 'index.html';
  });

  // Sembunyikan menu yang ditolak server untuk role ini (lihat core/access.py)
  function hideForbidden(role) {
    const admin = ['superadmin', 'admin'].includes(role);
    const allowed = (href) => {
      if (role === 'user') return href === 'my.html' || href === 'akses.html' || href === 'panduan.html';
      if (href === 'admin.html' || href === 'users.html' || href === 'pengaturan.html') return admin;
      return true;
    };
    document.querySelectorAll('.garuda-nav-item').forEach((group) => {
      const links = [...group.querySelectorAll('.garuda-sublink')];
      links.forEach((a) => { a.style.display = allowed(a.getAttribute('href')) ? '' : 'none'; });
      group.style.display = links.some((a) => a.style.display !== 'none') ? '' : 'none';
    });
  }

  // Ambil profil user saat ini
  async function fetchCurrentUser() {
    if (!CakraAuth.active()) {
      // no stored session marker: the footer still wants the version (a cookie session may answer)
      fetch('/api/me').then((r) => (r.ok ? r.json() : null)).then((u) => {
        const ver = document.getElementById('garuda-build');
        if (ver && u && u.build) ver.textContent = ' · ' + u.build;
      }).catch(() => {});
      return;
    }
    try {
      const res = await fetch('/api/me');
      if (res.ok) {
        const u = await res.json();
        hideForbidden(u.role);
        const nameEl = document.getElementById('current-user-name');
        const roleEl = document.getElementById('current-user-role');
        if (nameEl) nameEl.textContent = u.username || 'admin';
        const pill = document.querySelector('.garuda-user-pill');
        if (pill) {
          pill.href = (u.role === 'admin' || u.role === 'superadmin') ? 'admin.html' : 'my.html';
          pill.title = pill.href === 'admin.html' ? 'Admin' : 'Portal Saya';
        }
        if (roleEl) {
          roleEl.textContent = label('role', u.role);
        }
        const ver = document.getElementById('garuda-build');
        if (ver && u.build) ver.textContent = ' · ' + u.build;
      }
    } catch {}
  }
  fetchCurrentUser();
  window.refreshCurrentUser = fetchCurrentUser;  // the login form stays on the same page

  // Nonaktifkan navigasi lama
  document.querySelectorAll('.topbar > a[href], .navlinks, .garuda-legacy-nav').forEach((el) => {
    el.classList.add('garuda-legacy-nav');
  });

  // Tabel: bungkus scroll + pencarian + paginasi klien (aman untuk tabel dinamis).
  const TABLE_PAGE_SIZES = [10, 25, 50, 100];

  function enhanceTable(table) {
    if (table.dataset.enhanced === '1') return;
    const tbody = table.tBodies && table.tBodies[0];
    if (!tbody || !table.tHead || !table.tHead.rows.length) return;
    table.dataset.enhanced = '1';

    let wrap = table.closest('.garuda-table-scroll');
    if (!wrap) {
      wrap = document.createElement('div');
      wrap.className = 'garuda-table-scroll';
      table.before(wrap);
      wrap.append(table);
    }
    // U20: a scrolling table can be reached and read with the keyboard
    const name = tableName(table);
    wrap.tabIndex = 0;
    wrap.setAttribute('role', 'region');
    wrap.setAttribute('aria-label', name ? 'Tabel ' + name : 'Tabel');
    const heads = [...table.tHead.rows[0].cells];
    heads.forEach((th) => {
      if (!th.textContent.trim() && !th.querySelector('.sr-only')) {
        th.insertAdjacentHTML('beforeend', '<span class="sr-only">Aksi</span>');
      }
    });

    const bar = document.createElement('div');
    bar.className = 'table-tools';
    const search = document.createElement('input');
    search.type = 'search';
    search.className = 'table-search';
    search.placeholder = 'Cari di tabel…';
    search.setAttribute('aria-label', 'Cari di tabel');
    const count = document.createElement('span');
    count.className = 'table-count';
    const size = document.createElement('select');
    size.className = 'table-size';
    size.setAttribute('aria-label', 'Baris per halaman');
    TABLE_PAGE_SIZES.forEach((n) => {
      const opt = document.createElement('option');
      opt.value = String(n);
      opt.textContent = n + '/hal';
      if (n === 25) opt.selected = true;
      size.append(opt);
    });
    const prev = document.createElement('button');
    prev.type = 'button'; prev.className = 'table-page'; prev.textContent = '‹';
    prev.setAttribute('aria-label', 'Halaman sebelumnya');
    const next = document.createElement('button');
    next.type = 'button'; next.className = 'table-page'; next.textContent = '›';
    next.setAttribute('aria-label', 'Halaman berikutnya');
    const pager = document.createElement('span');
    pager.className = 'table-pager';
    pager.append(prev, next);
    bar.append(search, count, size, pager);
    wrap.before(bar);

    const state = { q: '', page: 1, size: 25 };
    // CAKRA-64: data-paged="server": the page pages itself, no client pager on top
    const serverPaged = table.dataset.paged === 'server';
    if (serverPaged) state.size = 1e9;
    let rows = [];

    // U7: under 600px a row becomes a card; each cell carries its column name
    function labelCells() {
      const names = heads.map((th) => th.textContent.trim());
      Array.from(tbody.rows).forEach((r) => {
        if (r.dataset.labelled === '1' || r.cells.length < 2) return;
        r.dataset.labelled = '1';
        Array.from(r.cells).forEach((td, i) => {
          const n = names[i];
          if (n && n !== 'Aksi' && !td.hasAttribute('data-label')) td.setAttribute('data-label', n);
          if (/^(tingkat|status)$/i.test(n || '')) td.classList.add('card-first');
          if (!n || n === 'Aksi') td.classList.add('card-actions');
        });
      });
    }

    function apply() {
      labelCells();
      rowMenus(table, wrap);
      rows = Array.from(tbody.rows).filter((r) => !r.classList.contains('table-empty') && !r.classList.contains('state-row'));
      const q = state.q.trim().toLowerCase();
      const filtered = q
        ? rows.filter((r) => (r.textContent || '').toLowerCase().includes(q))
        : rows;
      const pages = Math.max(1, Math.ceil(filtered.length / state.size));
      if (state.page > pages) state.page = pages;
      const start = (state.page - 1) * state.size;
      rows.forEach((r) => { r.hidden = true; });
      filtered.slice(start, start + state.size).forEach((r) => { r.hidden = false; });
      count.textContent = filtered.length + '/' + rows.length + ' baris';
      bar.hidden = serverPaged || rows.length <= 8;
      prev.disabled = state.page <= 1;
      next.disabled = state.page >= pages;
      pager.hidden = pages <= 1;
      size.hidden = rows.length <= TABLE_PAGE_SIZES[0];

      let empty = tbody.querySelector('tr.table-empty');
      if (!filtered.length && rows.length) {
        if (!empty) {
          empty = document.createElement('tr');
          empty.className = 'table-empty';
          const td = document.createElement('td');
          td.colSpan = Math.max(1, table.tHead.rows[0].cells.length);
          td.textContent = 'Tidak ada baris yang cocok.';
          empty.append(td);
          tbody.append(empty);
        }
        empty.hidden = false;
      } else if (empty) {
        empty.hidden = true;
      }
    }

    let debounce;
    search.addEventListener('input', () => {
      clearTimeout(debounce);
      debounce = setTimeout(() => {
        state.q = search.value;
        state.page = 1;
        apply();
      }, 120);
    });
    size.addEventListener('change', () => {
      state.size = Number(size.value) || 25;
      state.page = 1;
      apply();
    });
    prev.addEventListener('click', () => { state.page -= 1; apply(); });
    next.addEventListener('click', () => { state.page += 1; apply(); });

    new MutationObserver(() => apply()).observe(tbody, { childList: true });
    apply();
  }

  // CAKRA-80: row actions that do not fit become one "⋯" menu (details/summary).
  // A table whose scroll box overflows gets the menu for every row with 2+ actions.
  function rowMenus(table, wrap) {
    if (table.dataset.rowmenu !== '1') {
      if (wrap.scrollWidth <= wrap.clientWidth + 1 || !table.tBodies[0]?.querySelector('td.actions-cell .btn')) return;
      table.dataset.rowmenu = '1';
    }
    table.querySelectorAll('tbody td.actions-cell:not([data-menu])').forEach((td) => {
      td.dataset.menu = '1';
      const acts = [...td.querySelectorAll(':scope > .btn, :scope > a.btn')];
      if (acts.length < 2) return;
      const d = document.createElement('details');
      d.className = 'row-menu';
      const sum = document.createElement('summary');
      sum.className = 'btn small';
      sum.textContent = '⋯';
      sum.title = 'Aksi untuk baris ini';
      sum.setAttribute('aria-label', 'Aksi untuk baris ini');
      const list = document.createElement('div');
      list.className = 'row-menu-list';
      acts.forEach((a) => list.append(a));
      td.querySelectorAll(':scope > .tag').forEach((t) => td.append(t));
      d.append(sum, list);
      td.append(d);
    });
  }
  document.addEventListener('toggle', (e) => {
    const d = e.target;
    if (!(d instanceof HTMLDetailsElement) || !d.classList.contains('row-menu') || !d.open) return;
    document.querySelectorAll('details.row-menu[open]').forEach((o) => { if (o !== d) o.open = false; });
    const r = d.querySelector('summary').getBoundingClientRect(), list = d.querySelector('.row-menu-list');
    list.style.top = Math.min(r.bottom + 4, window.innerHeight - list.offsetHeight - 8) + 'px';
    list.style.left = Math.max(8, Math.min(r.right - list.offsetWidth, window.innerWidth - list.offsetWidth - 8)) + 'px';
  }, true);
  document.addEventListener('click', (e) => {
    document.querySelectorAll('details.row-menu[open]').forEach((d) => { if (!d.contains(e.target) || e.target.closest('.row-menu-list .btn')) d.open = false; });
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    document.querySelectorAll('details.row-menu[open]').forEach((d) => { d.open = false; d.querySelector('summary').focus(); });
  });
  window.addEventListener('scroll', () => document.querySelectorAll('details.row-menu[open]').forEach((d) => { d.open = false; }), true);

  function tableName(table) {
    if (table.caption) return table.caption.textContent.trim();
    if (table.getAttribute('aria-label')) return table.getAttribute('aria-label');
    const card = table.closest('.card, .modal, section');
    const h = card && card.querySelector('.card-h, h2, h3, .modal-h');
    if (!h) return '';
    const own = [...h.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join(' ').trim();
    return (own || h.textContent).replace(/\s+/g, ' ').trim().slice(0, 60);
  }

  // U20: a form control without a name gets one from its label, placeholder or
  // its table column ("Mode untuk peran Operator").
  function nameControl(el) {
    if (el.type === 'hidden' || el.labels?.length || el.hasAttribute('aria-label') || el.hasAttribute('aria-labelledby')) return;
    let name = el.placeholder || el.title || '';
    const cell = el.closest('td');
    if (!name && cell) {
      const row = cell.parentElement;
      const table = cell.closest('table');
      const col = table?.tHead?.rows[0]?.cells[cell.cellIndex]?.textContent.trim();
      const first = row.cells[0] && row.cells[0] !== cell ? row.cells[0].textContent.trim() : '';
      name = [col, first && 'untuk ' + first].filter(Boolean).join(' ');
    }
    el.setAttribute('aria-label', name || el.name || el.id || 'Isian');
  }

  function enhanceAllTables() {
    document.querySelectorAll('table').forEach(enhanceTable);
    document.querySelectorAll('input, select, textarea').forEach(nameControl);
    document.querySelectorAll('#toasts').forEach(watchToasts);
  }

  enhanceAllTables();
  let tableScanQueued = false;
  new MutationObserver(() => {
    if (tableScanQueued) return;
    tableScanQueued = true;
    requestAnimationFrame(() => {
      tableScanQueued = false;
      enhanceAllTables();
    });
  }).observe(document.body, { childList: true, subtree: true });

  // Navigasi tab via keyboard
  document.querySelectorAll('.tab:not(button), .stab:not(button)').forEach((tab) => {
    tab.setAttribute('role', 'button');
    tab.tabIndex = 0;
    tab.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        tab.click();
      }
    });
  });

  document.querySelectorAll('#hint, #msg, #status, #st, #test-status').forEach((el) => {
    el.setAttribute('aria-live', 'polite');
  });

  // U20: one main landmark; the shell is the banner, the page is the main part
  if (!document.querySelector('main, [role="main"]')) {
    const content = document.querySelector('.app > .content') || document.querySelector('.content, .main');
    if (content) { content.setAttribute('role', 'main'); if (!content.id) content.id = 'main'; }
  }
  const mainEl = document.querySelector('main, [role="main"]');
  if (mainEl) {
    if (!mainEl.id) mainEl.id = 'main';
    const skip = document.createElement('a');
    skip.className = 'skip-link';
    skip.href = '#' + mainEl.id;
    skip.textContent = 'Lompat ke isi halaman';
    skip.addEventListener('click', (e) => { e.preventDefault(); mainEl.tabIndex = -1; mainEl.focus(); });
    document.body.prepend(skip);
  }
  // toasts and dialogs live outside main: give them their own landmark
  document.querySelectorAll('#toasts').forEach(watchToasts);
  watchModals();

  // Healthcheck polling
  async function checkHealth() {
    const textEl = status.querySelector('.garuda-status-text');
    try {
      const response = await fetch('/api/health', { signal: AbortSignal.timeout(8000) });
      if (!response.ok) throw new Error('Health check error');
      const health = await response.json();
      if (health.status !== 'ok' && health.ok !== true) throw new Error('Health degraded');

      status.dataset.state = 'ok';
      if (textEl) textEl.textContent = 'Layanan Aktif';
      status.title = 'Server menjawab normal';
    } catch {
      status.dataset.state = 'error';
      if (textEl) textEl.textContent = 'Layanan Terputus';
      status.title = 'Server tidak menjawab. Data di layar bisa sudah lama.';
    }
  }

  checkHealth();
  setInterval(checkHealth, 30000);
})();
