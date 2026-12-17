/* panduan.html page script (moved out of the template for the CSP, CAKRA-56). */
// print card logo from the one BRAND in garuda.js (deferred, so wait for it)
document.addEventListener('DOMContentLoaded', () => { const i = document.getElementById('karLogo'); if (i && window.CAKRA_BRAND) i.src = CAKRA_BRAND.logoPrint; });
(() => {
  'use strict';
  // Role groups, the same as server/core/access.py (READ, CASE, FLOW, OPS, ADMIN)
  // plus Remote Assist (REMOTE_CONTROL_ROLES) and recordings (default roles).
  const ROLES = ['superadmin', 'admin', 'operator', 'supervisor', 'investigator', 'auditor', 'user'];
  const ADMIN = ['superadmin', 'admin'];
  const OPS = [...ADMIN, 'operator'];
  const FLOW = [...OPS, 'supervisor'];
  const CASE = [...FLOW, 'investigator'];
  const READ = [...CASE, 'auditor'];
  const GROUPS = { ALL: ROLES, READ, CASE, FLOW, OPS, ADMIN,
                   CONTROL: ['superadmin', 'admin', 'supervisor', 'investigator'],
                   REC: ['superadmin', 'investigator'] };
  const rolesOf = (spec) => [...new Set(String(spec || 'ALL').split(/\s+/).filter(Boolean)
    .flatMap((t) => GROUPS[t] || [t]))];
  const label = (r) => (window.Cakra && Cakra.label) ? Cakra.label('role', r) : r;

  const toc = document.getElementById('toc');
  const chapters = [...document.querySelectorAll('.guide-body > .chapter')];
  chapters.forEach((ch) => {
    const li = document.createElement('li');
    const a = document.createElement('a');
    a.href = '#' + ch.id;
    a.textContent = ch.querySelector('h2').textContent;
    li.append(a);
    toc.append(li);
  });
  document.querySelectorAll('[data-who]').forEach((el) => {
    const roles = rolesOf(el.dataset.who);
    el.textContent = roles.length === ROLES.length ? 'Untuk semua peran'
      : 'Untuk: ' + roles.map(label).join(', ');
  });
  // Show only what the chosen role can do; "all" shows everything.
  // In the full guide a step for some roles only says for whom it is.
  const TAGGED = 'p, li, div, ul, ol, h3, details';
  function roleTags(on) {
    document.querySelectorAll('.guide-body .role-tag').forEach((t) => t.remove());
    if (!on) return;
    document.querySelectorAll('.guide-body .chapter [data-roles]').forEach((el) => {
      if (!el.matches(TAGGED) || el.closest('.start')) return;
      const roles = rolesOf(el.dataset.roles);
      if (roles.length === ROLES.length) return;
      // One tag per group: skip when the block above (same run of siblings) or the
      // block around it already says it for the same roles.
      const key = (e) => rolesOf(e.dataset.roles).slice().sort().join();
      const same = (e) => e && e.dataset.roles && key(e) === key(el);
      const up = el.parentElement && el.parentElement.closest('[data-roles]');
      if (same(up) && up.matches(TAGGED)) return;
      for (let sib = el.previousElementSibling; same(sib); sib = sib.previousElementSibling) {
        if (sib.matches(TAGGED)) return;
      }
      const tag = document.createElement('span');
      tag.className = 'role-tag';
      tag.textContent = 'Untuk ' + roles.map(label).join(', ');
      if (el.matches('ul, ol')) el.before(tag);
      else if (el.matches('details')) el.querySelector('summary').append(tag);
      else if (el.matches('div')) el.prepend(tag);
      else el.prepend(tag);
    });
  }
  function apply(role) {
    document.querySelectorAll('.guide-body [data-roles]').forEach((el) => {
      el.hidden = role !== 'all' && !rolesOf(el.dataset.roles).includes(role);
    });
    roleTags(role === 'all');
    document.querySelectorAll('.start[data-start]').forEach((el) => {
      el.hidden = role !== 'all' && el.dataset.start !== role;
    });
    [...toc.children].forEach((li, i) => { li.hidden = chapters[i].hidden; });
    document.body.dataset.guideRole = role;
  }
  // Exact words from the shared label dictionary (Cakra.label).
  function fillLabels() {
    if (!window.Cakra || !Cakra.label) return;
    document.querySelectorAll('dt[data-term]').forEach((el) => {
      const [kind, code] = el.dataset.term.split(':');
      el.textContent = Cakra.label(kind, code);
    });
    document.querySelectorAll('[data-who]').forEach((el) => {
      const roles = rolesOf(el.dataset.who);
      if (roles.length !== ROLES.length) el.textContent = 'Untuk: ' + roles.map(label).join(', ');
    });
  }
  document.querySelectorAll('.panel-url').forEach((el) => {
    // CAKRA-75: the agent needs https; an http address here was copied into the installer
    if (location.protocol === 'https:') el.textContent = location.origin;
  });

  const pick = document.getElementById('role-pick');
  const note = document.getElementById('role-note');
  let mine = 'all';
  async function boot() {
    fillLabels();
    try {
      const res = await fetch('/api/me', { credentials: 'same-origin' });
      if (res.ok) mine = (await res.json()).role || 'all';
    } catch { /* offline: show everything */ }
    if (ADMIN.includes(mine)) {
      document.getElementById('role-pick-wrap').hidden = false;
      const saved = sessionStorage.getItem('cakra-guide-role');
      pick.value = saved && [...pick.options].some((o) => o.value === saved) ? saved : (mine === 'superadmin' ? 'all' : mine);
      note.textContent = 'Anda masuk sebagai ' + label(mine) + '. Pilih peran untuk melihat atau mencetak panduannya.';
    } else if (ROLES.includes(mine)) {
      note.textContent = 'Anda masuk sebagai ' + label(mine) + '. Panduan ini hanya menampilkan yang bisa Anda lakukan.';
    }
    apply(ADMIN.includes(mine) ? pick.value : mine);
    if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
  }
  pick.addEventListener('change', () => { sessionStorage.setItem('cakra-guide-role', pick.value); apply(pick.value); });
  if (document.readyState === 'complete') boot(); else window.addEventListener('load', boot);

  // Highlight the chapter in view.
  const links = () => [...toc.querySelectorAll('a')];
  if ('IntersectionObserver' in window) {
    const io = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (!e.isIntersecting) return;
        links().forEach((a) => {
          const on = a.getAttribute('href') === '#' + e.target.id;
          a.classList.toggle('on', on);
          if (on) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
        });
      });
    }, { rootMargin: '-20% 0px -70% 0px' });
    chapters.forEach((c) => io.observe(c));
  }

  // Print: lazy images must be loaded first, or the PDF has empty boxes.
  // Print shows every answer of "Kalau ada masalah"; the screen keeps them folded.
  let opened = [];
  function openDetails() {
    opened = [...document.querySelectorAll('.guide-body details:not([open])')];
    opened.forEach((d) => { d.open = true; });
  }
  function closeDetails() { opened.forEach((d) => { d.open = false; }); opened = []; }
  async function loadAll() {
    const imgs = [...document.querySelectorAll('.guide-body img')].filter((i) => !i.closest('[hidden]'));
    imgs.forEach((i) => { i.loading = 'eager'; });
    await Promise.all(imgs.map((i) => (i.complete ? null : new Promise((ok) => {
      i.addEventListener('load', ok, { once: true });
      i.addEventListener('error', ok, { once: true });
    }))));
  }
  async function printGuide(karyawan) {
    document.body.classList.toggle('print-karyawan', !!karyawan);
    if (!karyawan) await loadAll();
    window.print();
  }
  window.addEventListener('beforeprint', () => {
    document.querySelectorAll('.guide-body img').forEach((i) => { i.loading = 'eager'; });
    openDetails();
  });
  window.addEventListener('afterprint', () => { document.body.classList.remove('print-karyawan'); closeDetails(); });
  document.getElementById('btn-print').addEventListener('click', () => printGuide(false));
  document.getElementById('btn-print-kar').addEventListener('click', () => printGuide(true));
  window.CakraGuide = { apply, loadAll, openDetails };
})();
