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
        {
          href: '/',
          aliases: ['/dashboard'],
          label: 'Dashboard Utama',
          desc: 'Monitoring insiden, temuan aktif, dan umpan log'
        },
        {
          href: '/ops',
          label: 'SOC Ops',
          desc: 'Hunt, kesehatan feed, UEBA, deception, OT/ICS, dan case management'
        },
        {
          href: '/#actions',
          label: 'Persetujuan Tindakan (HITL)',
          desc: 'Antrean verifikasi operator untuk mitigasi dan pemblokiran'
        },
        {
          href: '/api/report',
          aliases: ['/laporan'],
          label: 'Laporan Keamanan',
          desc: 'Dokumen eksekutif hasil audit dan analisis insiden',
          external: true
        }
      ]
    },
    {
      id: 'intel',
      label: 'Intelijen & Analisis',
      items: [
        {
          href: '/radar',
          label: '0-Day Radar',
          desc: 'Pemantauan kerentanan baru, CVE, dan feed eksploitasi'
        },
        {
          href: '/hunting',
          label: 'Threat Hunting',
          desc: 'Investigasi indikator ancaman, reputasi IP, dan IOC'
        },
        {
          href: '/sandbox',
          label: 'Malware Sandbox',
          desc: 'Uji berkas terisolasi dan analisis perilaku dinamis'
        },
        {
          href: '/agents',
          label: 'Pipeline Agen',
          desc: 'Status dan siklus kerja modul Scout, Analyst, SOC, dan Infra'
        }
      ]
    },
    {
      id: 'fleet',
      label: 'Armada & Akses',
      items: [
        {
          href: '/fleet',
          label: 'Manajemen Fleet',
          desc: 'Inventori server, verifikasi host SSH, dan manajemen patch'
        },
        {
          href: '/terminal',
          label: 'SSH Web Terminal',
          desc: 'Akses shell langsung ke server target dalam lingkup'
        },
        {
          href: '/users',
          label: 'Manajemen User',
          desc: 'Pengaturan akun pengguna, kata sandi, dan hak akses RBAC'
        }
      ]
    },
    {
      id: 'edr',
      label: 'EDR & SIEM',
      items: [
        {
          href: '/edr',
          label: 'EDR Console',
          desc: 'Endpoint, FIM, inventori, kerentanan, dan respons aktif HITL'
        },
        {
          href: '/siem',
          label: 'SIEM / Log',
          desc: 'Sumber data, index event, deteksi, dan manajemen insiden'
        },
        {
          href: '/soar',
          label: 'SOAR Playbook',
          desc: 'Playbook, trigger, hub konektor, dan orkestrasi respons'
        }
      ]
    },
    {
      id: 'c2',
      label: 'C2 Operations',
      items: [
        {
          href: '/c2',
          label: 'C2 Console',
          desc: 'Konsol C2 ala Sliver: listener, implant, sesi/beacon, dan tasking'
        },
        {
          href: '/c2#implants',
          label: 'Implant Builder',
          desc: 'Bangun agent per-OS/arch dengan plant key unik'
        },
        {
          href: '/c2#sessions',
          label: 'Live Sessions',
          desc: 'Callback aktif dan konsol tasking interaktif'
        },
        {
          href: '/c2#loot',
          label: 'Loot',
          desc: 'Artefak hasil tasking: file unduhan dan output'
        }
      ]
    }
  ];

  const currentPath = window.location.pathname;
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
  brand.href = '/';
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

    triggerBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const isOpen = itemWrapper.classList.contains('is-open');
      document.querySelectorAll('.garuda-nav-item.is-open').forEach((el) => {
        if (el !== itemWrapper) {
          el.classList.remove('is-open');
          el.querySelector('.garuda-nav-trigger')?.setAttribute('aria-expanded', 'false');
        }
      });
      itemWrapper.classList.toggle('is-open', !isOpen);
      triggerBtn.setAttribute('aria-expanded', String(!isOpen));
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
    <a href="/users" class="garuda-user-pill" title="Manajemen Pengguna">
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
  document.getElementById('garuda-logout')?.addEventListener('click', () => {
    localStorage.removeItem('garuda_token');
    document.cookie = 'garuda_token=; Max-Age=0; path=/;';
    window.location.href = '/';
  });

  // Ambil profil user saat ini
  async function fetchCurrentUser() {
    const tok = localStorage.getItem('garuda_token');
    if (!tok) return;
    try {
      const res = await fetch('/api/me', {
        headers: { 'Authorization': 'Bearer ' + tok }
      });
      if (res.ok) {
        const u = await res.json();
        const nameEl = document.getElementById('current-user-name');
        const roleEl = document.getElementById('current-user-role');
        if (nameEl) nameEl.textContent = u.username || 'admin';
        if (roleEl) {
          const roleMap = {
            superadmin: 'Super Admin',
            admin: 'Admin',
            operator: 'Operator',
            auditor: 'Auditor'
          };
          roleEl.textContent = roleMap[u.role] || u.role;
        }
      }
    } catch {}
  }
  fetchCurrentUser();

  // Nonaktifkan navigasi lama
  document.querySelectorAll('.topbar > a[href], .navlinks, .garuda-legacy-nav').forEach((el) => {
    el.classList.add('garuda-legacy-nav');
  });

  // Pembungkus scroll tabel
  document.querySelectorAll('table').forEach((table) => {
    if (!table.parentElement.classList.contains('garuda-table-scroll')) {
      const wrapper = document.createElement('div');
      wrapper.className = 'garuda-table-scroll';
      table.before(wrapper);
      wrapper.append(table);
    }
  });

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
