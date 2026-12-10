/**
 * CAKRA SIAGA — Sistem Navigasi & Tampilan Konsol
 * Mengatur struktur navigasi bertingkat, status operasional, dan sesi pengguna.
 */
(() => {
  'use strict';

  // Struktur navigasi terorganisir tanpa elemen dekoratif berlebih
  const menuGroups = [
    {
      id: 'ops',
      label: 'Operasi & Insiden',
      items: [
        { href: 'index.html', aliases: ['/dashboard'], label: 'Dashboard Utama',
          desc: 'Monitoring insiden, temuan aktif, dan umpan log' },
        { href: 'ops.html', label: 'SOC Ops',
          desc: 'Cockpit harian: hunt, kesehatan feed, UEBA, deception, OT, dan case' },
        { href: 'index.html#actions', label: 'Persetujuan Tindakan (HITL)',
          desc: 'Antrean verifikasi operator untuk mitigasi dan pemblokiran' },
        { href: 'report.html', aliases: ['/laporan'], label: 'Laporan Keamanan',
          desc: 'Dokumen eksekutif hasil audit dan analisis insiden', external: true },
        { href: 'agents.html', label: 'Pipeline Agen',
          desc: 'Status dan siklus kerja modul Scout, Analyst, SOC, dan Infra' }
      ]
    },
    {
      id: 'intel',
      label: 'Intelijen & Analisis',
      items: [
        { href: 'radar.html', label: '0-Day Radar',
          desc: 'Pemantauan kerentanan baru, CVE, dan feed eksploitasi' },
        { href: 'hunting.html', label: 'Threat Hunting',
          desc: 'Investigasi indikator ancaman, reputasi IP, dan IOC' },
        { href: 'sandbox.html', label: 'Malware Sandbox',
          desc: 'Uji berkas terisolasi dan analisis perilaku dinamis' }
      ]
    },
    {
      id: 'infra',
      label: 'Infrastruktur',
      items: [
        { href: 'edr.html', label: 'EDR Console',
          desc: 'Endpoint, FIM, inventori, kerentanan, dan respons aktif HITL' },
        { href: 'siem.html', label: 'SIEM / Log',
          desc: 'Sumber data, index event, deteksi, dan manajemen insiden' },
        { href: 'soar.html', label: 'SOAR Playbook',
          desc: 'Playbook, trigger, hub konektor, dan orkestrasi respons' },
        { href: 'dlp.html', label: 'DLP & Data',
          desc: 'Kebocoran email/web, karantina, label klasifikasi, dan DSPM' },
        { href: 'unified.html', label: 'Unified SOC',
          desc: 'Korelasi XDR, metrik respons, multi-tenant, dan playbook builder' },
        { href: 'fleet.html', label: 'Manajemen Fleet',
          desc: 'Inventori server, verifikasi host SSH, dan manajemen patch' },
        { href: 'terminal.html', label: 'SSH Web Terminal',
          desc: 'Akses shell langsung ke server target dalam lingkup' }
      ]
    },
    {
      id: 'lab',
      label: 'Akses & Lab',
      items: [
        { href: 'admin.html', aliases: ['/admin'], label: 'Admin Dashboard',
          desc: 'Ringkasan operasi, manajemen user, alert board, audit, dan policy' },
        { href: 'my.html', aliases: ['/my'], label: 'Portal Saya',
          desc: 'Alert pribadi, status agent, notifikasi, dan consent privasi' },
        { href: 'users.html', label: 'Manajemen User',
          desc: 'Pengaturan akun pengguna, kata sandi, dan hak akses RBAC' },
        { href: 'c2.html', label: 'C2 Lab',
          desc: 'Lab validasi deteksi (listener, implant, sesi). Jangan diekspos publik' }
      ]
    }
  ];

  const currentPath = (window.location.pathname.split('/').pop() || 'index.html');
  let activeCategory = 'Operasi';
  let activePageName = 'Dashboard';

  for (const group of menuGroups) {
    for (const item of group.items) {
      const match = (item.href === currentPath) ||
                    (item.aliases && item.aliases.includes(currentPath)) ||
                    (item.href !== '/' && currentPath.startsWith(item.href));
      if (match) {
        activeCategory = group.label;
        activePageName = item.label;
        break;
      }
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
  brand.title = 'CAKRA SIAGA';
  brand.innerHTML = `
    <div class="garuda-mark" aria-hidden="true">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
    </div>
    <div class="garuda-brand-text">
      <span class="garuda-title">CAKRA<strong> SIAGA</strong></span>
      <span class="garuda-subtitle">Defensive Operations Console</span>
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

  menuGroups.forEach((group) => {
    const isGroupActive = group.items.some((it) => {
      return (it.href === currentPath) ||
             (it.aliases && it.aliases.includes(currentPath)) ||
             (it.href !== '/' && currentPath.startsWith(it.href));
    });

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
      const isSubActive = (sub.href === currentPath) ||
                          (sub.aliases && sub.aliases.includes(currentPath));

      const subLink = document.createElement('a');
      subLink.className = `garuda-sublink ${isSubActive ? 'is-active' : ''}`;
      subLink.href = sub.href;
      if (sub.external) {
        subLink.target = '_blank';
        subLink.rel = 'noopener noreferrer';
      }

      subLink.innerHTML = `
        <div class="garuda-sublink-content">
          <div class="garuda-sublink-title">
            ${sub.label}
            ${sub.external ? '<span class="garuda-ext-arrow">↗</span>' : ''}
          </div>
          <div class="garuda-sublink-desc">${sub.desc}</div>
        </div>
      `;

      dropdown.appendChild(subLink);
    });

    triggerBtn.title = `Buka ${group.label}`;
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
      document.querySelectorAll('.garuda-nav-item.is-open').forEach((el) => {
        el.classList.remove('is-open');
        el.querySelector('.garuda-nav-trigger')?.setAttribute('aria-expanded', 'false');
      });
      shell.classList.remove('is-mobile-open');
      burger.setAttribute('aria-expanded', 'false');
    }
  });

  burger.addEventListener('click', (e) => {
    e.stopPropagation();
    const open = shell.classList.toggle('is-mobile-open');
    burger.setAttribute('aria-expanded', String(open));
  });

  // Sisi kanan: Lingkup, Status Layanan, dan Profil Pengguna
  const rightWrap = document.createElement('div');
  rightWrap.className = 'garuda-shell-right';

  const scopeBadge = document.createElement('div');
  scopeBadge.className = 'garuda-scope-badge';
  scopeBadge.title = 'Rules of Engagement aktif: target dibatasi ke Lab Merah';
  scopeBadge.innerHTML = `
    <span class="garuda-scope-text">Lingkup: <strong>Lab Merah</strong></span>
  `;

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
    <a href="users.html" class="garuda-user-pill" title="Manajemen Pengguna">
      <span class="garuda-user-label" id="current-user-name">admin</span>
      <span class="garuda-user-role-badge" id="current-user-role">Super Admin</span>
    </a>
    <button type="button" class="garuda-logout-btn" id="garuda-logout" title="Keluar sesi">Keluar</button>
  `;

  rightWrap.append(scopeBadge, status, userProfile);

  shell.append(leftWrap, nav, rightWrap);
  document.body.prepend(shell);
  document.body.classList.add('garuda-ready');

  // Event handler Logout
  document.getElementById('garuda-logout')?.addEventListener('click', async () => {
    await CakraAuth.logout();
    window.location.href = 'index.html';
  });

  // Sembunyikan menu yang ditolak server untuk role ini (lihat core/access.py)
  function hideForbidden(role) {
    const admin = ['superadmin', 'admin'].includes(role);
    const operator = admin || role === 'operator';
    const allowed = (href) => {
      if (role === 'user') return href === 'my.html';
      if (href === 'admin.html' || href === 'users.html') return admin;
      if (href === 'terminal.html' || href === 'c2.html') return operator;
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
    if (!CakraAuth.active()) return;
    try {
      const res = await fetch('/api/me');
      if (res.ok) {
        const u = await res.json();
        hideForbidden(u.role);
        const nameEl = document.getElementById('current-user-name');
        const roleEl = document.getElementById('current-user-role');
        if (nameEl) nameEl.textContent = u.username || 'admin';
        const pill = document.querySelector('.garuda-user-pill');
        if (pill) pill.href = (u.role === 'admin' || u.role === 'superadmin') ? 'admin.html' : 'my.html';
        if (roleEl) {
          const roleMap = {
            superadmin: 'Super Admin',
            admin: 'Admin',
            supervisor: 'Supervisor',
            operator: 'Operator',
            auditor: 'Auditor',
            investigator: 'Investigator',
            user: 'User'
          };
          roleEl.textContent = roleMap[u.role] || u.role;
        }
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
    let rows = [];

    function apply() {
      rows = Array.from(tbody.rows).filter((r) => !r.classList.contains('table-empty'));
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
      bar.hidden = rows.length <= 8;
      prev.disabled = state.page <= 1;
      next.disabled = state.page >= pages;
      pager.hidden = pages <= 1;
      size.hidden = rows.length <= TABLE_PAGE_SIZES[0];

      let empty = tbody.querySelector('tr.table-empty');
      if (!filtered.length) {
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

  function enhanceAllTables() {
    document.querySelectorAll('table').forEach(enhanceTable);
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

  document.querySelectorAll('input, select, textarea').forEach((el) => {
    if (!el.labels?.length && !el.hasAttribute('aria-label')) {
      el.setAttribute('aria-label', el.placeholder || el.name || el.id || 'Parameter');
    }
  });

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
      status.title = `Sistem berjalan normal (${health.mode || 'playback'})`;
    } catch {
      status.dataset.state = 'error';
      if (textEl) textEl.textContent = 'Layanan Terputus';
      status.title = 'Koneksi ke backend terputus';
    }
  }

  checkHealth();
  setInterval(checkHealth, 30000);
})();
