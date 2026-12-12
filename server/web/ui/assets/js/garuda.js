/**
 * CAKRA SIAGA — Sistem Navigasi & Tampilan Konsol
 * Mengatur struktur navigasi bertingkat, status operasional, dan sesi pengguna.
 */
(() => {
  'use strict';

  // Merek di satu tempat. Logo baru: ganti file logo.svg (atau ubah path ini).
  const BRAND = {
    name: 'CAKRA', nameBold: ' SIAGA', tagline: 'Perlindungan Data',
    logo: '/static/ui/assets/logo.svg'
  };
  window.CAKRA_BRAND = BRAND;

  // Struktur navigasi terorganisir tanpa elemen dekoratif berlebih
  const menuGroups = [
    {
      id: 'dlp',
      label: 'DLP',
      items: [
        { href: 'dlp.html', label: 'DLP',
          desc: 'Kebocoran data lewat email, web, dan PC, insiden, dan karantina' },
        { href: 'playbooks.html', label: 'Playbook Builder',
          desc: 'Buat dan terbitkan aturan DLP' },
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
          desc: 'Laporan DLP per periode, siap cetak' }
      ]
    },
    {
      id: 'account',
      label: 'Akun',
      items: [
        { href: 'my.html', label: 'Portal Saya',
          desc: 'Alert pribadi, status agen, dan persetujuan privasi' },
        { href: 'admin.html', label: 'Admin',
          desc: 'Ringkasan admin, alert, dan catatan audit' },
        { href: 'users.html', label: 'Pengguna',
          desc: 'Akun, kata sandi, peran, dan tenant' },
        { href: 'pengaturan.html', label: 'Pengaturan',
          desc: 'Koneksi, kebijakan agent PC, dan peran' }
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
    <div class="garuda-mark" aria-hidden="true"><img class="garuda-logo" src="${BRAND.logo}" alt="" width="20" height="20"></div>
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

  // Esc menutup menu yang terbuka dan mengembalikan fokus ke pemicunya
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    const open = document.querySelector('.garuda-nav-item.is-open, .garuda-nav-item:focus-within');
    document.querySelectorAll('.garuda-nav-item.is-open').forEach((el) => {
      el.classList.remove('is-open');
      el.querySelector('.garuda-nav-trigger')?.setAttribute('aria-expanded', 'false');
    });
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
    <button type="button" class="garuda-logout-btn" id="garuda-logout" title="Keluar sesi">Keluar</button>
  `;

  rightWrap.append(status, userProfile);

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
    const allowed = (href) => {
      if (role === 'user') return href === 'my.html' || href === 'akses.html';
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
        if (pill) {
          pill.href = (u.role === 'admin' || u.role === 'superadmin') ? 'admin.html' : 'my.html';
          pill.title = pill.href === 'admin.html' ? 'Admin' : 'Portal Saya';
        }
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
