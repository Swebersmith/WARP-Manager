(function () {
  'use strict';

  const state = {
    page: 'overview',
    user: '',
    version: '0.1.0',
    theme: localStorage.getItem('wm_theme') || 'light',
    monitorTimer: null,
    rulesCache: [],
    presetsCache: [],
    conflictsCache: [],
    ruleSearch: '',
    editingRuleId: null,
    logSource: '',
    logLevel: '',
    logSearch: ''
  };

  function esc(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg, kind) {
    const c = document.getElementById('toast-container');
    const el = document.createElement('div');
    el.className = 'toast ' + (kind || '');
    el.textContent = msg;
    c.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function formatBytes(b) {
    if (!b || b <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    let v = b;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return v.toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
  }

  function formatUptime(sec) {
    if (!sec) return '--';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    return (d > 0 ? d + 'd ' : '') + h + 'h ' + m + 'm';
  }

  function applyTheme(theme) {
    state.theme = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', state.theme);
    localStorage.setItem('wm_theme', state.theme);
    const btn = document.getElementById('theme-toggle');
    if (btn) btn.textContent = state.theme === 'dark' ? t('common.themeLight') : t('common.themeDark');
  }

  function applyLanguage(lang) {
    window.currentLang = lang === 'en' ? 'en' : 'zh';
    localStorage.setItem('wm_lang', window.currentLang);
    document.documentElement.lang = window.currentLang;
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      el.textContent = t(el.getAttribute('data-i18n'));
    });
    const langBtn = document.getElementById('lang-toggle');
    if (langBtn) langBtn.textContent = window.currentLang === 'zh' ? 'EN' : '中文';
    applyTheme(state.theme);
    const titleEl = document.getElementById('page-title');
    if (titleEl) titleEl.textContent = t('nav.' + state.page);
  }

  function clearMonitorTimer() {
    if (state.monitorTimer) {
      clearInterval(state.monitorTimer);
      state.monitorTimer = null;
    }
  }

  function showLogin() {
    clearMonitorTimer();
    document.getElementById('app-shell').classList.add('hidden');
    document.getElementById('login-view').classList.remove('hidden');
  }

  function showApp() {
    document.getElementById('login-view').classList.add('hidden');
    document.getElementById('app-shell').classList.remove('hidden');
    document.getElementById('sidebar-user').textContent = state.user;
    document.getElementById('app-version').textContent = String(state.version || '').replace(/^v/, '');
    navigate(state.page);
  }

  function closeSidebar() {
    document.getElementById('sidebar').classList.remove('open');
    document.getElementById('sidebar-backdrop').classList.add('hidden');
  }

  function setTopbarModeBadge(mode) {
    const el = document.getElementById('topbar-mode-badge');
    if (!el) return;
    if (mode === 'smart') {
      el.className = 'badge badge-accent';
      el.textContent = t('mode.smart');
    } else if (mode === 'global') {
      el.className = 'badge badge-warn';
      el.textContent = t('mode.global');
    } else {
      el.className = 'badge badge-neutral';
      el.textContent = t('mode.direct');
    }
  }

  function navigate(page) {
    clearMonitorTimer();
    state.page = page;
    closeSidebar();
    document.querySelectorAll('.nav-item').forEach((b) => {
      b.classList.toggle('active', b.getAttribute('data-page') === page);
    });
    document.getElementById('page-title').textContent = t('nav.' + page);
    renderCurrentPage();
  }

  async function renderCurrentPage() {
    const root = document.getElementById('page-content');
    root.innerHTML = `<div class="panel"><span class="muted">${esc(t('common.loading'))}</span></div>`;
    try {
      switch (state.page) {
        case 'overview': await renderOverview(root); break;
        case 'warp': await renderWARP(root); break;
        case 'rules': await renderRules(root); break;
        case 'network': await renderNetwork(root); break;
        case 'monitor': await renderMonitor(root); break;
        case 'logs': await renderLogs(root); break;
        case 'settings': await renderSettings(root); break;
      }
    } catch (err) {
      root.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
  }

  function statusBadge(ok, okText, failText, warn) {
    const cls = ok ? 'badge-ok' : (warn ? 'badge-warn' : 'badge-neutral');
    const dot = ok ? 'dot-ok' : (warn ? 'dot-warn' : 'dot-neutral');
    return `<span class="badge ${cls}"><span class="dot ${dot}"></span>${esc(ok ? okText : failText)}</span>`;
  }

  async function withButtonBusy(btn, fn) {
    if (!btn) return fn();
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = '...';
    try {
      return await fn();
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  }

  // ==================== 1. OVERVIEW ====================
  async function renderOverview(root) {
    const d = await API.get('/api/overview');
    setTopbarModeBadge(d.routing_mode);

    const hy = d.hysteria || {};
    const wp = d.warp || {};
    const sys = d.system || {};
    const nat = d.last_native;
    const wrep = d.last_warp;
    const foState = d.failover_state || {};

    const warpUp =
      (wp.active_impl === 'official' && wp.official && wp.official.connected) ||
      ((wp.active_impl === 'usque-socks' || wp.active_impl === 'usque-l4') && wp.usque && wp.usque.service_active);

    root.innerHTML = `
      <div class="stack">
        ${foState.in_failover ? `<div class="alert alert-warn">Failover active: ${esc(foState.last_error || 'WARP health check failed')}</div>` : ''}
        ${hy.acl_conflict ? `<div class="alert alert-warn">Hysteria2 config uses <span class="mono">acl.${esc(hy.acl_mode)}</span>, which conflicts with managed inline ACL rules. Review Settings before switching modes.</div>` : ''}

        <div class="grid-4">
          <div class="metric-card">
            <div class="metric-label">${esc(t('overview.hy2'))}</div>
            <div class="metric-value">${statusBadge(hy.service_active, t('common.running'), hy.installed ? t('common.stopped') : t('common.notInstalled'))}</div>
            <div class="metric-sub mono">${esc(hy.version || hy.service_name || '--')} · ${esc(hy.listen || '--')}</div>
            <div class="metric-sub">${hy.managed_outbound ? `WARP → <span class="mono">${esc(hy.managed_outbound_addr || '--')}</span> (${hy.managed_rule_count || 0} ACL)` : 'Native Direct (0 WARP ACL)'}</div>
          </div>
          <div class="metric-card">
            <div class="metric-label">${esc(t('overview.warp'))}</div>
            <div class="metric-value">${statusBadge(warpUp, t('common.connected'), wp.active_impl === 'none' ? t('common.none') : t('common.disconnected'), wp.active_impl !== 'none' && !warpUp)}</div>
            <div class="metric-sub mono">${esc(wp.active_impl || 'none')} ${wp.active_addr ? '· ' + esc(wp.active_addr) : ''}</div>
          </div>
          <div class="metric-card">
            <div class="metric-label">${esc(t('overview.mode'))}</div>
            <div class="metric-value">${esc(t('mode.' + (d.routing_mode || 'direct')))}</div>
            <div class="metric-sub">${esc(d.rules_count || 0)} rules · UDP: ${esc(wp.supports_udp ? 'WARP' : (d.global_udp || 'direct'))}</div>
          </div>
          <div class="metric-card">
            <div class="metric-label">${esc(t('overview.sys'))}</div>
            <div class="metric-value num">${(sys.cpu_percent || 0).toFixed(1)}% / ${(sys.mem_percent || 0).toFixed(0)}%</div>
            <div class="metric-sub num">${(sys.mem_used_mb || 0).toFixed(0)} / ${(sys.mem_total_mb || 0).toFixed(0)} MB</div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div>
              <h3 class="panel-title">${esc(t('overview.mode'))}</h3>
              <p class="panel-desc">${esc(t('warp.activeDesc'))}</p>
            </div>
            <div class="btn-row">
              <label class="muted" for="ov-udp-policy">${esc(t('overview.udpPolicy'))}:</label>
              <select id="ov-udp-policy" style="width:auto">
                <option value="direct" ${d.global_udp === 'direct' ? 'selected' : ''}>${esc(t('overview.udpDirect'))}</option>
                <option value="reject" ${d.global_udp === 'reject' ? 'selected' : ''}>${esc(t('overview.udpReject'))}</option>
              </select>
            </div>
          </div>
          <div class="mode-grid">
            ${['direct', 'smart', 'global'].map((m) => `
              <button type="button" class="mode-option ${d.routing_mode === m ? 'selected' : ''}" data-mode="${m}">
                <div class="mode-option-title">${esc(t('mode.' + m))}</div>
                <div class="mode-option-desc">${esc(t('mode.' + m + 'Desc'))}</div>
              </button>
            `).join('')}
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <h3 class="panel-title">${esc(t('overview.egress'))}</h3>
            <button id="ov-probe-btn" type="button" class="btn btn-primary btn-sm">${esc(t('overview.probeNow'))}</button>
          </div>
          <div class="grid-2" id="ov-egress-cards">
            ${renderEgressSummaryCard('Native', nat)}
            ${renderEgressSummaryCard('WARP', wrep)}
          </div>
        </div>
      </div>
    `;

    root.querySelectorAll('.mode-option').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const mode = btn.getAttribute('data-mode');
        const globalUDP = document.getElementById('ov-udp-policy').value;
        try {
          btn.disabled = true;
          await API.post('/api/mode', { mode, global_udp: globalUDP });
          toast(`Mode switched to ${mode}`, 'ok');
          renderOverview(root);
        } catch (err) {
          toast(err.message, 'err');
          btn.disabled = false;
        }
      });
    });

    document.getElementById('ov-probe-btn').addEventListener('click', async (e) => {
      await withButtonBusy(e.currentTarget, async () => {
        try {
          const res = await API.post('/api/network/egress', { target: 'both' });
          document.getElementById('ov-egress-cards').innerHTML =
            renderEgressSummaryCard('Native', res.native) +
            renderEgressSummaryCard('WARP', res.warp);
          toast('Egress check completed', 'ok');
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    });
  }

  function renderEgressSummaryCard(label, rep) {
    if (!rep) {
      return `<div class="panel"><div class="panel-title">${esc(label)}</div><p class="muted" style="margin:8px 0 0">--</p></div>`;
    }
    return `
      <div class="panel">
        <div class="panel-head" style="margin-bottom:8px">
          <span class="panel-title">${esc(label)}</span>
          ${statusBadge(rep.available, rep.warp_status ? 'WARP: ' + rep.warp_status : 'OK', rep.error || 'Unavailable')}
        </div>
        <div class="kv-list">
          <div class="kv-row"><span class="kv-key">IPv4</span><span class="kv-val mono">${esc(rep.ipv4 || '--')}</span></div>
          <div class="kv-row"><span class="kv-key">IPv6</span><span class="kv-val mono">${esc(rep.ipv6 || '--')}</span></div>
          <div class="kv-row"><span class="kv-key">Location / Colo</span><span class="kv-val">${esc([rep.country, rep.city, rep.colo].filter(Boolean).join(' · ') || '--')}</span></div>
          <div class="kv-row"><span class="kv-key">ASN / ISP</span><span class="kv-val">${esc([rep.asn, rep.org].filter(Boolean).join(' ') || '--')}</span></div>
          <div class="kv-row"><span class="kv-key">Latency / DNS</span><span class="kv-val num">${rep.latency_ms ? rep.latency_ms + ' ms' : '--'} · DNS ${rep.dns_ok ? rep.dns_ms + ' ms' : '--'}</span></div>
        </div>
      </div>
    `;
  }

  // ==================== 2. WARP MANAGEMENT ====================
  async function renderWARP(root) {
    const [st, settings] = await Promise.all([API.get('/api/warp/status'), API.get('/api/settings')]);
    const off = st.official || {};
    const usq = st.usque || {};
    const ports = st.ports || { official: 40000, usque_socks: 40001, usque_l4: 40002 };
    const usqCfg = settings.usque || {};

    root.innerHTML = `
      <div class="stack">
        <div class="panel">
          <div class="panel-head">
            <div>
              <h3 class="panel-title">${esc(t('warp.activeSwitch'))}</h3>
              <p class="panel-desc">${esc(t('warp.activeDesc'))}</p>
            </div>
            <span class="badge badge-accent mono">${esc(st.active_impl)} ${st.active_addr ? '· ' + esc(st.active_addr) : ''}</span>
          </div>
          <div class="btn-row">
            ${[
              { id: 'official', label: `Official WARP (:${ports.official})` },
              { id: 'usque-socks', label: `usque SOCKS5 TCP+UDP (:${ports.usque_socks})` },
              { id: 'usque-l4', label: `usque L4-SOCKS TCP (:${ports.usque_l4})` },
              { id: 'none', label: t('common.none') }
            ].map((item) => `
              <button type="button" class="btn ${st.active_impl === item.id ? 'btn-primary' : ''}" data-switch-impl="${item.id}">${esc(item.label)}</button>
            `).join('')}
          </div>
        </div>

        <div class="grid-2">
          <!-- Official WARP -->
          <div class="panel stack">
            <div class="panel-head" style="margin-bottom:0">
              <h3 class="panel-title">${esc(t('warp.official'))}</h3>
              ${statusBadge(off.connected, t('common.connected'), off.installed ? (off.service_active ? t('common.disconnected') : t('common.stopped')) : t('common.notInstalled'))}
            </div>
            <div class="kv-list">
              <div class="kv-row"><span class="kv-key">Package</span><span class="kv-val">${esc(off.installed ? (off.version || t('common.installed')) : t('common.notInstalled'))}</span></div>
              <div class="kv-row"><span class="kv-key">Service (warp-svc)</span><span class="kv-val mono">${esc(off.service_state || '--')}</span></div>
              <div class="kv-row"><span class="kv-key">Proxy Address</span><span class="kv-val mono">${esc(off.listen_addr || '--')}</span></div>
              <div class="kv-row"><span class="kv-key">Status</span><span class="kv-val">${esc(off.status_text || '--')}</span></div>
            </div>
            <div class="btn-row">
              <button class="btn btn-primary btn-sm" data-off-act="install">Install</button>
              <button class="btn btn-sm" data-off-act="register">Register (Proxy)</button>
              <button class="btn btn-sm" data-off-act="connect">Connect</button>
              <button class="btn btn-sm" data-off-act="disconnect">Disconnect</button>
              <button class="btn btn-sm" data-off-act="restart">Restart</button>
              <button class="btn btn-sm" data-off-act="reregister">Re-register</button>
              <button class="btn btn-sm" data-off-act="update">Update</button>
              <button class="btn btn-danger btn-sm" data-off-act="uninstall">Uninstall</button>
            </div>
          </div>

          <!-- usque -->
          <div class="panel stack">
            <div class="panel-head" style="margin-bottom:0">
              <h3 class="panel-title">${esc(t('warp.usque'))}</h3>
              ${statusBadge(usq.service_active, t('common.running'), usq.installed ? t('common.stopped') : t('common.notInstalled'))}
            </div>
            <div class="kv-list">
              <div class="kv-row"><span class="kv-key">Binary / Version</span><span class="kv-val mono">${esc(usq.installed ? (usq.version || usq.binary_path) : t('common.notInstalled'))}</span></div>
              <div class="kv-row"><span class="kv-key">Service</span><span class="kv-val mono">${esc(usq.service_state || '--')} ${usq.active_mode ? '(' + esc(usq.active_mode) + ')' : ''}</span></div>
              <div class="kv-row"><span class="kv-key">MASQUE Registered</span><span class="kv-val">${usq.registered ? 'Yes (' + esc((usq.config && usq.config.ipv4) || 'enrolled') + ')' : 'No'}</span></div>
              <div class="kv-row"><span class="kv-key">Endpoint</span><span class="kv-val mono">${esc((usq.config && usq.config.endpoint_v4) || '--')}</span></div>
            </div>
            <div class="btn-row">
              <button class="btn btn-primary btn-sm" data-usq-act="install">Install / Update</button>
              <button class="btn btn-sm" data-usq-act="register">Register MASQUE</button>
              <button class="btn btn-sm" data-usq-act="start-socks">Start SOCKS5</button>
              <button class="btn btn-sm" data-usq-act="start-l4">Start L4-SOCKS</button>
              <button class="btn btn-sm" data-usq-act="restart">Restart</button>
              <button class="btn btn-sm" data-usq-act="stop">Stop</button>
              <button class="btn btn-danger btn-sm" data-usq-act="uninstall">Uninstall</button>
            </div>
          </div>
        </div>

        <div class="grid-2">
          <form id="warp-ports-form" class="panel form-stack">
            <h3 class="panel-title">${esc(t('warp.ports'))}</h3>
            <div class="form-row">
              <div class="field"><label>Official WARP Port</label><input id="port-official" type="number" min="1024" max="65535" value="${ports.official}"></div>
              <div class="field"><label>usque SOCKS5 Port</label><input id="port-usque-socks" type="number" min="1024" max="65535" value="${ports.usque_socks}"></div>
              <div class="field"><label>usque L4-SOCKS Port</label><input id="port-usque-l4" type="number" min="1024" max="65535" value="${ports.usque_l4}"></div>
            </div>
            <div><button type="submit" class="btn btn-secondary btn-sm">${esc(t('common.save'))}</button></div>
          </form>

          <form id="usque-cfg-form" class="panel form-stack">
            <h3 class="panel-title">usque Options</h3>
            <div class="form-row">
              <div class="field"><label>Device Name</label><input id="usq-dev" type="text" value="${esc(usqCfg.device_name || 'warp-manager')}"></div>
              <div class="field"><label>Custom DNS (Optional)</label><input id="usq-dns" type="text" placeholder="1.1.1.1" value="${esc(usqCfg.dns || '')}"></div>
            </div>
            <div class="form-row">
              <div class="field"><label>Local SOCKS User (Optional)</label><input id="usq-user" type="text" value="${esc(usqCfg.username || '')}"></div>
              <div class="field"><label>Local SOCKS Pass (Optional)</label><input id="usq-pass" type="password" placeholder="${usqCfg.has_password ? '••••••' : ''}"></div>
            </div>
            <div><button type="submit" class="btn btn-secondary btn-sm">${esc(t('common.save'))}</button></div>
          </form>
        </div>
      </div>
    `;

    root.querySelectorAll('[data-switch-impl]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const impl = btn.getAttribute('data-switch-impl');
        await withButtonBusy(btn, async () => {
          try {
            await API.post('/api/warp/switch', { implementation: impl });
            toast(`Switched active WARP implementation to ${impl}`, 'ok');
            renderWARP(root);
          } catch (err) {
            toast(err.message, 'err');
          }
        });
      });
    });

    root.querySelectorAll('[data-off-act]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const act = btn.getAttribute('data-off-act');
        if (act === 'uninstall' && !confirm('Uninstall official Cloudflare WARP package?')) return;
        await withButtonBusy(btn, async () => {
          try {
            await API.post('/api/warp/official/' + act, {});
            toast(`Official WARP ${act} succeeded`, 'ok');
            renderWARP(root);
          } catch (err) {
            toast(err.message, 'err');
          }
        });
      });
    });

    root.querySelectorAll('[data-usq-act]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const act = btn.getAttribute('data-usq-act');
        if (act === 'uninstall' && !confirm('Uninstall usque binary and service?')) return;
        await withButtonBusy(btn, async () => {
          try {
            await API.post('/api/warp/usque/' + act, {});
            toast(`usque ${act} succeeded`, 'ok');
            renderWARP(root);
          } catch (err) {
            toast(err.message, 'err');
          }
        });
      });
    });

    document.getElementById('warp-ports-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await API.put('/api/warp/ports', {
          official: parseInt(document.getElementById('port-official').value, 10),
          usque_socks: parseInt(document.getElementById('port-usque-socks').value, 10),
          usque_l4: parseInt(document.getElementById('port-usque-l4').value, 10)
        });
        toast('WARP ports saved', 'ok');
        renderWARP(root);
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    document.getElementById('usque-cfg-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await API.put('/api/warp/usque/config', {
          device_name: document.getElementById('usq-dev').value.trim(),
          dns: document.getElementById('usq-dns').value.trim(),
          username: document.getElementById('usq-user').value.trim(),
          password: document.getElementById('usq-pass').value
        });
        toast('usque options saved', 'ok');
      } catch (err) {
        toast(err.message, 'err');
      }
    });
  }

  // ==================== 3. ROUTING RULES ====================
  async function renderRules(root) {
    const [data, preview] = await Promise.all([API.get('/api/rules'), API.get('/api/rules/preview')]);
    state.rulesCache = data.rules || [];
    state.presetsCache = data.presets || [];
    state.conflictsCache = data.conflicts || [];

    const enabledGroups = new Set(state.rulesCache.map((r) => r.group));
    const q = state.ruleSearch.toLowerCase();
    const filtered = state.rulesCache.filter((r) =>
      !q || r.value.toLowerCase().includes(q) || (r.group || '').toLowerCase().includes(q) || (r.comment || '').toLowerCase().includes(q)
    );

    const appliedRules = preview.applied_rules || [];
    const compiledLines = preview.lines || [];

    root.innerHTML = `
      <div class="stack">
        ${state.conflictsCache.length ? `
          <div class="alert alert-warn">
            <strong>Rule Conflicts (${state.conflictsCache.length}):</strong>
            ${state.conflictsCache.map((c) => `<div>• ${esc(c.message)}</div>`).join('')}
          </div>
        ` : ''}

        <!-- Live Applied Status & Match Tester -->
        <div class="grid-2">
          <div class="panel stack">
            <div class="panel-head" style="margin-bottom:0">
              <h3 class="panel-title">${esc(t('rules.appliedTitle'))}</h3>
              ${statusBadge(preview.in_sync, t('rules.appliedInSync'), t('rules.appliedPending'), !preview.in_sync)}
            </div>
            <div class="kv-list">
              <div class="kv-row"><span class="kv-key">Hysteria2</span><span class="kv-val">${statusBadge(preview.hy2_active, t('common.running'), t('common.stopped'))}</span></div>
              <div class="kv-row"><span class="kv-key">Config File</span><span class="kv-val mono">${esc(preview.hy2_config_path || '--')}</span></div>
              <div class="kv-row"><span class="kv-key">Applied WARP Outbound</span><span class="kv-val mono">${preview.applied_outbound ? esc(preview.applied_outbound_addr || 'enabled') : 'Not mounted (Direct)'}</span></div>
              <div class="kv-row"><span class="kv-key">Applied Managed ACL</span><span class="kv-val num">${appliedRules.length} rules</span></div>
            </div>
            <div>
              <button type="button" id="rules-apply-top-btn" class="btn ${preview.in_sync ? 'btn-secondary' : 'btn-primary'} btn-sm">${esc(t('rules.applyHY2'))}</button>
            </div>
          </div>

          <form id="rule-test-form" class="panel form-stack">
            <div>
              <h3 class="panel-title">${esc(t('rules.testerTitle'))}</h3>
              <p class="panel-desc">${esc(t('rules.testerDesc'))}</p>
            </div>
            <div class="form-row">
              <div class="field" style="grid-column:span 2">
                <label>Domain / URL / IP</label>
                <input id="rule-test-target" type="text" placeholder="my.telegram.org / chatgpt.com / 149.154.167.51" required>
              </div>
              <div class="field">
                <label>Protocol</label>
                <select id="rule-test-proto">
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </div>
            </div>
            <div><button type="submit" class="btn btn-primary btn-sm">Test Match</button></div>
            <div id="rule-test-result" class="muted" style="font-size:12.5px"></div>
          </form>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div>
              <h3 class="panel-title">${esc(t('rules.presets'))}</h3>
              <p class="panel-desc">${esc(t('rules.presetNote'))}</p>
            </div>
          </div>
          <div class="preset-grid">
            ${state.presetsCache.filter((g) => g.id !== 'custom').map((g) => {
              const active = enabledGroups.has(g.id);
              const name = window.currentLang === 'zh' ? g.name_zh : g.name_en;
              const desc = window.currentLang === 'zh' ? g.desc_zh : g.desc_en;
              const warn = window.currentLang === 'zh' ? g.warning_zh : g.warning_en;
              return `
                <div class="preset-item ${active ? 'active' : ''}">
                  <div>
                    <div style="font-weight:600;font-size:13.5px">${esc(name)}</div>
                    <div class="muted" style="font-size:12px;margin-top:4px">${esc(desc)}</div>
                    ${warn ? `<div style="font-size:11.5px;color:var(--warn);margin-top:4px">${esc(warn)}</div>` : ''}
                  </div>
                  <div class="btn-row" style="justify-content:space-between">
                    <span class="muted mono">${g.rules.length} rules</span>
                    <button type="button" class="btn btn-sm ${active ? '' : 'btn-secondary'}" data-preset-id="${esc(g.id)}" data-preset-enable="${!active}">${active ? 'Remove' : 'Add'}</button>
                  </div>
                </div>
              `;
            }).join('')}
          </div>
        </div>

        <form id="add-rule-form" class="panel form-stack">
          <h3 class="panel-title">${esc(t('rules.addRule'))}</h3>
          <div class="form-row">
            <div class="field">
              <label>Type</label>
              <select id="rule-type">
                <option value="domain">Domain (Exact)</option>
                <option value="domain_suffix">Domain Suffix</option>
                <option value="ip">IP (v4 / v6)</option>
                <option value="cidr">CIDR (v4 / v6)</option>
              </select>
            </div>
            <div class="field">
              <label>Target</label>
              <input id="rule-value" type="text" placeholder="my.telegram.org / 149.154.160.0/20" required>
            </div>
            <div class="field">
              <label>Protocol</label>
              <select id="rule-proto">
                <option value="all">ALL</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </div>
            <div class="field">
              <label>Outbound</label>
              <select id="rule-action">
                <option value="WARP">WARP</option>
                <option value="DIRECT">DIRECT</option>
                <option value="REJECT">REJECT</option>
              </select>
            </div>
            <div class="field">
              <label>Priority</label>
              <input id="rule-prio" type="number" value="100" min="1" max="9999">
            </div>
          </div>
          <div class="btn-row">
            <button type="submit" class="btn btn-primary btn-sm">${esc(t('common.add'))}</button>
            <button type="button" id="rules-apply-btn" class="btn btn-secondary btn-sm">${esc(t('rules.applyHY2'))}</button>
            <button type="button" id="rules-export-btn" class="btn btn-sm">${esc(t('rules.export'))}</button>
            <label class="btn btn-sm" style="cursor:pointer">${esc(t('rules.import'))}<input id="rules-import-input" type="file" accept=".json" class="hidden"></label>
          </div>
        </form>

        <div class="panel">
          <div class="panel-head">
            <h3 class="panel-title">${esc(t('rules.title'))} (${filtered.length})</h3>
            <input id="rule-search" type="text" placeholder="Search domain, IP, group..." value="${esc(state.ruleSearch)}" style="max-width:260px">
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>On</th>
                  <th>Prio</th>
                  <th>Group</th>
                  <th>Type</th>
                  <th>Target</th>
                  <th>Proto</th>
                  <th>Outbound</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                ${filtered.map((r) => `
                  <tr>
                    <td><input type="checkbox" data-toggle-rule="${esc(r.id)}" ${r.enabled ? 'checked' : ''}></td>
                    <td class="num">${r.priority}</td>
                    <td class="muted">${esc(r.group)}</td>
                    <td class="mono">${esc(r.type)}</td>
                    <td class="mono">${esc(r.value)}</td>
                    <td class="mono">${esc(r.proto)}</td>
                    <td><span class="badge ${r.action === 'WARP' ? 'badge-accent' : (r.action === 'REJECT' ? 'badge-err' : 'badge-neutral')}">${esc(r.action)}</span></td>
                    <td class="btn-row">
                      <button type="button" class="btn btn-ghost btn-sm" data-prio-rule="${esc(r.id)}" data-delta="-5">&uarr;</button>
                      <button type="button" class="btn btn-ghost btn-sm" data-prio-rule="${esc(r.id)}" data-delta="5">&darr;</button>
                      <button type="button" class="btn btn-danger btn-sm" data-del-rule="${esc(r.id)}">${esc(t('common.delete'))}</button>
                    </td>
                  </tr>
                `).join('') || `<tr><td colspan="8" class="muted">No rules configured.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>

        <div class="grid-2">
          <div class="panel">
            <div class="panel-head"><h3 class="panel-title">${esc(t('rules.appliedRules'))}</h3></div>
            <pre class="code-block">${esc(appliedRules.join('\n') || '# No managed WARP ACL currently written in config.yaml')}</pre>
          </div>
          <div class="panel">
            <div class="panel-head"><h3 class="panel-title">${esc(t('rules.preview'))} (${esc(preview.mode)})</h3></div>
            <pre class="code-block">${esc(compiledLines.join('\n') || '# Direct mode: no managed ACL lines')}</pre>
          </div>
        </div>
      </div>
    `;

    root.querySelectorAll('[data-preset-id]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const group_id = btn.getAttribute('data-preset-id');
        const enable = btn.getAttribute('data-preset-enable') === 'true';
        try {
          await API.post('/api/rules/preset', { group_id, enable });
          toast(`Preset ${group_id} ${enable ? 'added' : 'removed'}`, 'ok');
          renderRules(root);
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    });

    document.getElementById('add-rule-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await API.post('/api/rules', {
          group: 'custom',
          type: document.getElementById('rule-type').value,
          value: document.getElementById('rule-value').value.trim(),
          proto: document.getElementById('rule-proto').value,
          action: document.getElementById('rule-action').value,
          priority: parseInt(document.getElementById('rule-prio').value, 10) || 100,
          enabled: true
        });
        toast('Rule added', 'ok');
        renderRules(root);
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    const doApplyHY2 = async (btn) => {
      await withButtonBusy(btn, async () => {
        try {
          await API.post('/api/hysteria/apply', {});
          toast('Applied rules to Hysteria2 successfully', 'ok');
          renderRules(root);
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    };

    document.getElementById('rules-apply-btn').addEventListener('click', (e) => doApplyHY2(e.currentTarget));
    document.getElementById('rules-apply-top-btn').addEventListener('click', (e) => doApplyHY2(e.currentTarget));

    document.getElementById('rule-test-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const target = document.getElementById('rule-test-target').value.trim();
      const proto = document.getElementById('rule-test-proto').value;
      const out = document.getElementById('rule-test-result');
      try {
        const r = await API.post('/api/rules/test', { target, proto });
        const badgeCls = r.outcome === 'WARP' ? 'badge-accent' : (r.outcome === 'REJECT' ? 'badge-err' : 'badge-neutral');
        out.innerHTML = `
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <span class="badge ${badgeCls}">${esc(r.outcome)}</span>
            <span class="mono">${esc(r.compiled_line)}</span>
          </div>
          <div style="margin-top:6px">${esc(r.reason)} <span class="mono muted">(${esc(r.matched_rule)})</span></div>
        `;
      } catch (err) {
        out.innerHTML = `<span class="badge badge-err">${esc(err.message)}</span>`;
      }
    });

    document.getElementById('rules-export-btn').addEventListener('click', () => {
      window.location.href = '/api/rules/export';
    });

    document.getElementById('rules-import-input').addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      try {
        const text = await file.text();
        const parsed = JSON.parse(text);
        await API.post('/api/rules/import', Array.isArray(parsed) ? { rules: parsed, replace: false } : parsed);
        toast('Rules imported', 'ok');
        renderRules(root);
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    document.getElementById('rule-search').addEventListener('input', (e) => {
      state.ruleSearch = e.target.value;
      renderRules(root);
    });

    root.querySelectorAll('[data-toggle-rule]').forEach((chk) => {
      chk.addEventListener('change', async () => {
        const id = chk.getAttribute('data-toggle-rule');
        const rule = state.rulesCache.find((x) => x.id === id);
        if (!rule) return;
        try {
          await API.put('/api/rules/' + encodeURIComponent(id), Object.assign({}, rule, { enabled: chk.checked }));
          renderRules(root);
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    });

    root.querySelectorAll('[data-prio-rule]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-prio-rule');
        const delta = parseInt(btn.getAttribute('data-delta'), 10);
        const rule = state.rulesCache.find((x) => x.id === id);
        if (!rule) return;
        const nextPrio = Math.max(1, (rule.priority || 100) + delta);
        try {
          await API.put('/api/rules/' + encodeURIComponent(id), Object.assign({}, rule, { priority: nextPrio }));
          renderRules(root);
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    });

    root.querySelectorAll('[data-del-rule]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-del-rule');
        try {
          await API.del('/api/rules/' + encodeURIComponent(id));
          toast('Rule deleted', 'ok');
          renderRules(root);
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    });
  }

  // ==================== 4. NETWORK DIAGNOSTICS ====================
  async function renderNetwork(root) {
    const qs = await API.get('/api/network/quick-sites');
    const sites = qs.sites || [];

    root.innerHTML = `
      <div class="stack">
        <div class="panel">
          <div class="panel-head">
            <h3 class="panel-title">${esc(t('network.egressTitle'))}</h3>
            <div class="btn-row">
              <button id="net-check-both" type="button" class="btn btn-primary btn-sm">Check Both</button>
              <button id="net-check-native" type="button" class="btn btn-sm">Native Only</button>
              <button id="net-check-warp" type="button" class="btn btn-sm">WARP Only</button>
            </div>
          </div>
          <div id="net-egress-results" class="grid-2">
            <div class="muted">Click "Check Both" to run real dual-egress probes.</div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <h3 class="panel-title">${esc(t('network.quickSites'))}</h3>
            <button id="net-check-all-sites" type="button" class="btn btn-secondary btn-sm">Test All Sites</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Site</th><th>URL</th><th>Native</th><th>WARP</th><th></th></tr></thead>
              <tbody id="quick-sites-body">
                ${sites.map((s) => `
                  <tr data-site-row="${esc(s.id)}">
                    <td><strong>${esc(s.name)}</strong></td>
                    <td class="mono muted">${esc(s.url)}</td>
                    <td class="site-nat">--</td>
                    <td class="site-warp">--</td>
                    <td><button type="button" class="btn btn-sm" data-test-site="${esc(s.id)}" data-site-url="${esc(s.url)}" data-site-name="${esc(s.name)}">Test</button></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>

        <div class="grid-2">
          <form id="custom-url-form" class="panel form-stack">
            <h3 class="panel-title">${esc(t('network.customURL'))}</h3>
            <div class="field">
              <label>Public HTTP/HTTPS URL</label>
              <input id="custom-url-input" type="url" placeholder="https://example.com" required>
            </div>
            <div><button type="submit" class="btn btn-primary btn-sm">Check URL</button></div>
            <div id="custom-url-result" class="muted"></div>
          </form>

          <div class="panel form-stack">
            <h3 class="panel-title">${esc(t('network.speedTest'))}</h3>
            <div class="btn-row">
              <select id="speed-size" style="width:auto">
                <option value="5">5 MB</option>
                <option value="10">10 MB</option>
              </select>
              <button id="speed-native-btn" type="button" class="btn btn-sm">Test Native</button>
              <button id="speed-warp-btn" type="button" class="btn btn-primary btn-sm">Test WARP</button>
            </div>
            <div id="speed-result" class="muted">Triggered on demand only. Max 10 MB, 12s timeout.</div>
          </div>
        </div>
      </div>
    `;

    const runEgress = async (target, btn) => {
      await withButtonBusy(btn, async () => {
        try {
          const res = await API.post('/api/network/egress', { target });
          let html = '';
          if (res.native) html += renderEgressSummaryCard('Native', res.native);
          if (res.warp) html += renderEgressSummaryCard('WARP', res.warp);
          document.getElementById('net-egress-results').innerHTML = html;
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    };

    document.getElementById('net-check-both').addEventListener('click', (e) => runEgress('both', e.currentTarget));
    document.getElementById('net-check-native').addEventListener('click', (e) => runEgress('native', e.currentTarget));
    document.getElementById('net-check-warp').addEventListener('click', (e) => runEgress('warp', e.currentTarget));

    const testSiteRow = async (id, name, url, btn) => {
      await withButtonBusy(btn, async () => {
        const row = root.querySelector(`[data-site-row="${id}"]`);
        try {
          const r = await API.post('/api/network/check-url', { name, url });
          row.querySelector('.site-nat').innerHTML = r.native_ok
            ? `<span class="badge badge-ok num">${r.native_code} · ${r.native_ms}ms</span>`
            : `<span class="badge badge-err">${esc(r.native_err || 'Fail')}</span>`;
          row.querySelector('.site-warp').innerHTML = r.warp_ok
            ? `<span class="badge badge-ok num">${r.warp_code} · ${r.warp_ms}ms</span>`
            : `<span class="badge badge-neutral">${esc(r.warp_err || 'N/A')}</span>`;
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    };

    root.querySelectorAll('[data-test-site]').forEach((btn) => {
      btn.addEventListener('click', () =>
        testSiteRow(btn.getAttribute('data-test-site'), btn.getAttribute('data-site-name'), btn.getAttribute('data-site-url'), btn)
      );
    });

    document.getElementById('net-check-all-sites').addEventListener('click', async (e) => {
      await withButtonBusy(e.currentTarget, async () => {
        for (const s of sites) {
          const btn = root.querySelector(`[data-test-site="${s.id}"]`);
          await testSiteRow(s.id, s.name, s.url, btn);
        }
      });
    });

    document.getElementById('custom-url-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const url = document.getElementById('custom-url-input').value.trim();
      const out = document.getElementById('custom-url-result');
      out.textContent = 'Testing...';
      try {
        const r = await API.post('/api/network/check-url', { url });
        out.innerHTML = `
          <div>Native: ${r.native_ok ? `<span class="badge badge-ok">${r.native_code} · ${r.native_ms}ms</span>` : `<span class="badge badge-err">${esc(r.native_err || 'Fail')}</span>`}</div>
          <div style="margin-top:6px">WARP: ${r.warp_ok ? `<span class="badge badge-ok">${r.warp_code} · ${r.warp_ms}ms</span>` : `<span class="badge badge-neutral">${esc(r.warp_err || 'N/A')}</span>`}</div>
        `;
      } catch (err) {
        out.innerHTML = `<span class="badge badge-err">${esc(err.message)}</span>`;
      }
    });

    const runSpeed = async (egress, btn) => {
      const size_mb = parseInt(document.getElementById('speed-size').value, 10) || 5;
      const out = document.getElementById('speed-result');
      await withButtonBusy(btn, async () => {
        out.textContent = `Running ${egress} speed test (${size_mb} MB)...`;
        try {
          const r = await API.post('/api/network/speedtest', { egress, size_mb });
          if (r.ok) {
            out.innerHTML = `<span class="badge badge-ok num">${esc(egress.toUpperCase())}: ${r.mbps.toFixed(2)} Mbps (${formatBytes(r.bytes)} in ${r.duration_ms} ms)</span>`;
          } else {
            out.innerHTML = `<span class="badge badge-err">${esc(r.error || 'Speed test failed')}</span>`;
          }
        } catch (err) {
          out.innerHTML = `<span class="badge badge-err">${esc(err.message)}</span>`;
        }
      });
    };

    document.getElementById('speed-native-btn').addEventListener('click', (e) => runSpeed('native', e.currentTarget));
    document.getElementById('speed-warp-btn').addEventListener('click', (e) => runSpeed('warp', e.currentTarget));
  }

  // ==================== 5. SYSTEM MONITOR ====================
  async function renderMonitor(root) {
    const draw = async () => {
      const m = await API.get('/api/monitor');
      const tr = m.traffic || {};
      const barCls = (pct) => (pct > 85 ? 'err' : (pct > 65 ? 'warn' : 'ok'));
      root.innerHTML = `
        <div class="stack">
          <div class="grid-4">
            <div class="metric-card">
              <div class="metric-label">CPU (${m.cpu_cores} cores)</div>
              <div class="metric-value num">${(m.cpu_percent || 0).toFixed(1)}%</div>
              <div class="bar-track"><div class="bar-fill ${barCls(m.cpu_percent)}" style="width:${Math.min(100, m.cpu_percent || 0)}%"></div></div>
              <div class="metric-sub num">Load: ${(m.load_1 || 0).toFixed(2)}, ${(m.load_5 || 0).toFixed(2)}, ${(m.load_15 || 0).toFixed(2)}</div>
            </div>
            <div class="metric-card">
              <div class="metric-label">Memory</div>
              <div class="metric-value num">${(m.mem_percent || 0).toFixed(1)}%</div>
              <div class="bar-track"><div class="bar-fill ${barCls(m.mem_percent)}" style="width:${Math.min(100, m.mem_percent || 0)}%"></div></div>
              <div class="metric-sub num">${(m.mem_used_mb || 0).toFixed(0)} / ${(m.mem_total_mb || 0).toFixed(0)} MB (Swap ${(m.swap_used_mb || 0).toFixed(0)}/${(m.swap_total_mb || 0).toFixed(0)} MB)</div>
            </div>
            <div class="metric-card">
              <div class="metric-label">Disk (/)</div>
              <div class="metric-value num">${(m.disk_percent || 0).toFixed(1)}%</div>
              <div class="bar-track"><div class="bar-fill ${barCls(m.disk_percent)}" style="width:${Math.min(100, m.disk_percent || 0)}%"></div></div>
              <div class="metric-sub num">${(m.disk_used_gb || 0).toFixed(1)} / ${(m.disk_total_gb || 0).toFixed(1)} GB</div>
            </div>
            <div class="metric-card">
              <div class="metric-label">Uptime / Panel Heap</div>
              <div class="metric-value num">${esc(formatUptime(m.uptime_seconds))}</div>
              <div class="metric-sub num">Heap ${(m.panel_alloc_mb || 0).toFixed(1)} MB · ${esc(m.platform)}</div>
            </div>
          </div>

          <div class="grid-2">
            <div class="panel">
              <div class="panel-head"><h3 class="panel-title">${esc(t('monitor.processes'))}</h3></div>
              <table>
                <thead><tr><th>Process</th><th>Status</th><th>PID</th><th>RSS</th></tr></thead>
                <tbody>
                  ${(m.processes || []).map((p) => `
                    <tr>
                      <td class="mono">${esc(p.name)}</td>
                      <td>${statusBadge(p.running, t('common.running'), t('common.stopped'))}</td>
                      <td class="num muted">${p.pid || '--'}</td>
                      <td class="num">${p.rss_mb ? p.rss_mb.toFixed(1) + ' MB' : '--'}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>

            <div class="panel">
              <div class="panel-head"><h3 class="panel-title">${esc(t('monitor.traffic'))}</h3></div>
              <div class="kv-list">
                <div class="kv-row"><span class="kv-key">Download Speed</span><span class="kv-val num">${esc(formatBytes(tr.rx_bytes_per_sec))}/s</span></div>
                <div class="kv-row"><span class="kv-key">Upload Speed</span><span class="kv-val num">${esc(formatBytes(tr.tx_bytes_per_sec))}/s</span></div>
                <div class="kv-row"><span class="kv-key">Host NIC Total RX</span><span class="kv-val num">${esc(formatBytes(tr.total_rx_bytes))}</span></div>
                <div class="kv-row"><span class="kv-key">Host NIC Total TX</span><span class="kv-val num">${esc(formatBytes(tr.total_tx_bytes))}</span></div>
                <div class="kv-row"><span class="kv-key">Per-Egress Split</span><span class="kv-val"><span class="badge badge-neutral">${tr.egress_split_supported ? 'Supported' : 'Not Supported'}</span></span></div>
              </div>
              <div class="alert alert-info" style="margin-top:12px;font-size:12px">${esc(tr.egress_split_note || '')}</div>
            </div>
          </div>
        </div>
      `;
    };
    await draw();
    state.monitorTimer = setInterval(() => {
      if (state.page === 'monitor') draw().catch(() => {});
    }, 5000);
  }

  // ==================== 6. LOGS ====================
  async function renderLogs(root) {
    root.innerHTML = `
      <div class="panel stack">
        <div class="panel-head" style="margin-bottom:0">
          <h3 class="panel-title">${esc(t('logs.title'))}</h3>
          <div class="btn-row">
            <select id="log-source" style="width:auto">
              <option value="">All Panel / Audit</option>
              <option value="panel">Panel</option>
              <option value="config">Config Changes</option>
              <option value="failover">Failover</option>
              <option value="hysteria2">Hysteria2 (journalctl)</option>
              <option value="warp">Official WARP (journalctl)</option>
              <option value="usque">usque (journalctl)</option>
            </select>
            <select id="log-level" style="width:auto">
              <option value="">All Levels</option>
              <option value="info">Info</option>
              <option value="warn">Warn</option>
              <option value="error">Error</option>
            </select>
            <input id="log-search" type="text" placeholder="Filter..." style="width:170px" value="${esc(state.logSearch)}">
            <button id="log-load-btn" type="button" class="btn btn-secondary btn-sm">${esc(t('common.refresh'))}</button>
          </div>
        </div>
        <div id="log-body"><span class="muted">${esc(t('common.loading'))}</span></div>
      </div>
    `;

    document.getElementById('log-source').value = state.logSource;
    document.getElementById('log-level').value = state.logLevel;

    const load = async () => {
      state.logSource = document.getElementById('log-source').value;
      state.logLevel = document.getElementById('log-level').value;
      state.logSearch = document.getElementById('log-search').value;
      const params = new URLSearchParams({ source: state.logSource, level: state.logLevel, search: state.logSearch, limit: '150' });
      const res = await API.get('/api/logs?' + params.toString());
      const body = document.getElementById('log-body');
      if (res.raw !== undefined) {
        body.innerHTML = (res.error ? `<div class="alert alert-warn" style="margin-bottom:10px">${esc(res.error)}</div>` : '') +
          `<pre class="code-block">${esc(res.raw || '(no logs)')}</pre>`;
        return;
      }
      const entries = res.entries || [];
      if (!entries.length) {
        body.innerHTML = `<div class="muted">No matching log entries.</div>`;
        return;
      }
      body.innerHTML = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Time</th><th>Source</th><th>Level</th><th>Action</th><th>Message</th></tr></thead>
            <tbody>
              ${entries.map((e) => `
                <tr>
                  <td class="mono muted" style="white-space:nowrap">${esc((e.timestamp || '').replace('T', ' ').slice(0, 19))}</td>
                  <td class="mono">${esc(e.source)}</td>
                  <td><span class="badge ${e.level === 'error' ? 'badge-err' : (e.level === 'warn' ? 'badge-warn' : 'badge-neutral')}">${esc(e.level)}</span></td>
                  <td class="mono">${esc(e.action || '--')}</td>
                  <td>${esc(e.message)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `;
    };

    document.getElementById('log-source').addEventListener('change', load);
    document.getElementById('log-level').addEventListener('change', load);
    document.getElementById('log-load-btn').addEventListener('click', load);
    document.getElementById('log-search').addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); });
    await load();
  }

  // ==================== 7. SETTINGS ====================
  async function renderSettings(root) {
    const [cfg, hy, bks, fo] = await Promise.all([
      API.get('/api/settings'),
      API.get('/api/hysteria/status'),
      API.get('/api/hysteria/backups'),
      API.get('/api/failover')
    ]);
    const fc = fo.config || {};
    const fs = fo.state || {};
    const backups = bks.backups || [];

    root.innerHTML = `
      <div class="stack">
        <!-- Hysteria2 Settings & Backups -->
        <div class="panel stack">
          <h3 class="panel-title">${esc(t('settings.hy2'))}</h3>
          <form id="hy2-settings-form" class="form-stack">
            <div class="form-row">
              <div class="field"><label>systemd Service Name</label><input id="hy2-svc" type="text" value="${esc(hy.service_name || 'hysteria-server')}"></div>
              <div class="field"><label>Config Path (.yaml)</label><input id="hy2-cfg" type="text" value="${esc(hy.config_path || '/etc/hysteria/config.yaml')}"></div>
              <div class="field"><label>Binary Path</label><input id="hy2-bin" type="text" value="${esc(hy.binary_path || '/usr/local/bin/hysteria')}"></div>
            </div>
            <label class="checkbox-row"><input id="hy2-manual" type="checkbox" ${cfg.hysteria && cfg.hysteria.manual_override ? 'checked' : ''}> Manual override (disable auto-detect)</label>
            <div><button type="submit" class="btn btn-primary btn-sm">${esc(t('common.save'))}</button></div>
          </form>

          <div>
            <div class="metric-label" style="margin-bottom:8px">Config Backups (${backups.length})</div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Backup File</th><th>Size</th><th>Created</th><th></th></tr></thead>
                <tbody>
                  ${backups.map((b) => `
                    <tr>
                      <td class="mono">${esc(b.name)}</td>
                      <td class="num">${formatBytes(b.size)}</td>
                      <td class="mono muted">${esc((b.created_at || '').replace('T', ' ').slice(0, 19))}</td>
                      <td><button type="button" class="btn btn-sm" data-restore-bk="${esc(b.name)}">Restore</button></td>
                    </tr>
                  `).join('') || `<tr><td colspan="4" class="muted">No backups yet. Backups are created automatically before any config edit.</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <!-- Failover Settings -->
        <form id="failover-form" class="panel form-stack">
          <div class="panel-head" style="margin-bottom:0">
            <div>
              <h3 class="panel-title">${esc(t('settings.failover'))}</h3>
              <p class="panel-desc">${esc(t('settings.failoverNote'))}</p>
            </div>
            ${statusBadge(!fs.in_failover, fc.enabled ? 'Healthy' : 'Disabled', 'In Failover', fs.in_failover)}
          </div>
          <label class="checkbox-row"><input id="fo-enabled" type="checkbox" ${fc.enabled ? 'checked' : ''}> Enable Automatic Health Check &amp; Failover</label>
          <div class="form-row">
            <div class="field"><label>Check Interval (sec)</label><input id="fo-interval" type="number" min="10" max="3600" value="${fc.check_interval_sec || 30}"></div>
            <div class="field"><label>Timeout (sec)</label><input id="fo-timeout" type="number" min="2" max="30" value="${fc.timeout_sec || 8}"></div>
            <div class="field"><label>Failure Threshold</label><input id="fo-fails" type="number" min="1" max="20" value="${fc.failure_threshold || 3}"></div>
            <div class="field"><label>Recovery Threshold</label><input id="fo-recov" type="number" min="1" max="20" value="${fc.recovery_threshold || 3}"></div>
            <div class="field"><label>Cooldown (sec)</label><input id="fo-cool" type="number" min="30" max="3600" value="${fc.cooldown_sec || 120}"></div>
            <div class="field">
              <label>Fallback Policy</label>
              <select id="fo-action">
                <option value="direct" ${fc.action === 'direct' ? 'selected' : ''}>Fallback to Native Direct</option>
                <option value="block" ${fc.action === 'block' ? 'selected' : ''}>Block (Prevent Native IP Leak)</option>
              </select>
            </div>
          </div>
          <label class="checkbox-row"><input id="fo-autorecover" type="checkbox" ${fc.auto_recover ? 'checked' : ''}> Automatically restore routing when WARP recovers</label>
          <div class="btn-row">
            <button type="submit" class="btn btn-primary btn-sm">${esc(t('common.save'))}</button>
            <button id="fo-check-now" type="button" class="btn btn-secondary btn-sm">Run Check Now</button>
          </div>
        </form>

        <div class="grid-2">
          <!-- Change Password -->
          <form id="pw-form" class="panel form-stack">
            <h3 class="panel-title">${esc(t('settings.security'))}</h3>
            <div class="field"><label>Current Password</label><input id="pw-cur" type="password" required></div>
            <div class="field"><label>New Password (min 10 chars)</label><input id="pw-new" type="password" minlength="10" required></div>
            <div><button type="submit" class="btn btn-primary btn-sm">Update Password</button></div>
          </form>

          <!-- Version & Update -->
          <div class="panel form-stack">
            <h3 class="panel-title">${esc(t('settings.update'))}</h3>
            <div class="kv-list">
              <div class="kv-row"><span class="kv-key">Version</span><span class="kv-val mono">${esc(cfg.version)}</span></div>
              <div class="kv-row"><span class="kv-key">Commit</span><span class="kv-val mono">${esc(cfg.commit)}</span></div>
              <div class="kv-row"><span class="kv-key">Build Date</span><span class="kv-val mono">${esc(cfg.build_date)}</span></div>
              <div class="kv-row"><span class="kv-key">Listen Address</span><span class="kv-val mono">${esc(cfg.panel && cfg.panel.listen_addr)}</span></div>
            </div>
            <div class="btn-row">
              <button id="check-update-btn" type="button" class="btn btn-secondary btn-sm">Check Latest Release</button>
            </div>
            <div id="update-result" class="muted" style="font-size:12.5px"></div>
          </div>
        </div>
      </div>
    `;

    document.getElementById('hy2-settings-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await API.put('/api/hysteria/settings', {
          service_name: document.getElementById('hy2-svc').value.trim(),
          config_path: document.getElementById('hy2-cfg').value.trim(),
          binary_path: document.getElementById('hy2-bin').value.trim(),
          manual_override: document.getElementById('hy2-manual').checked
        });
        toast('Hysteria2 settings updated', 'ok');
        renderSettings(root);
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    root.querySelectorAll('[data-restore-bk]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const name = btn.getAttribute('data-restore-bk');
        if (!confirm(`Restore Hysteria2 config from ${name} and restart service?`)) return;
        await withButtonBusy(btn, async () => {
          try {
            await API.post('/api/hysteria/restore', { name });
            toast('Backup restored successfully', 'ok');
          } catch (err) {
            toast(err.message, 'err');
          }
        });
      });
    });

    document.getElementById('failover-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await API.put('/api/failover', {
          enabled: document.getElementById('fo-enabled').checked,
          check_interval_sec: parseInt(document.getElementById('fo-interval').value, 10),
          timeout_sec: parseInt(document.getElementById('fo-timeout').value, 10),
          failure_threshold: parseInt(document.getElementById('fo-fails').value, 10),
          recovery_threshold: parseInt(document.getElementById('fo-recov').value, 10),
          cooldown_sec: parseInt(document.getElementById('fo-cool').value, 10),
          action: document.getElementById('fo-action').value,
          auto_recover: document.getElementById('fo-autorecover').checked
        });
        toast('Failover settings saved', 'ok');
        renderSettings(root);
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    document.getElementById('fo-check-now').addEventListener('click', async (e) => {
      await withButtonBusy(e.currentTarget, async () => {
        try {
          await API.post('/api/failover/check-now', {});
          toast('Failover check executed', 'ok');
          renderSettings(root);
        } catch (err) {
          toast(err.message, 'err');
        }
      });
    });

    document.getElementById('pw-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await API.post('/api/auth/password', {
          current_password: document.getElementById('pw-cur').value,
          new_password: document.getElementById('pw-new').value
        });
        toast('Password changed. Please sign in again.', 'ok');
        showLogin();
      } catch (err) {
        toast(err.message, 'err');
      }
    });

    document.getElementById('check-update-btn').addEventListener('click', async (e) => {
      const out = document.getElementById('update-result');
      await withButtonBusy(e.currentTarget, async () => {
        try {
          const r = await API.get('/api/update/check');
          if (r.error) {
            out.textContent = r.error;
          } else if (r.available) {
            out.innerHTML = `New release available: <strong>${esc(r.latest_version)}</strong>. Run <span class="mono">sudo warp-manager update</span> to upgrade safely.`;
          } else {
            out.textContent = `Up to date (${r.current_version}).`;
          }
        } catch (err) {
          out.textContent = err.message;
        }
      });
    });
  }

  // ==================== BOOTSTRAP ====================
  function bindShellEvents() {
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => navigate(btn.getAttribute('data-page')));
    });
    document.getElementById('refresh-page-btn').addEventListener('click', renderCurrentPage);
    document.getElementById('menu-btn').addEventListener('click', () => {
      document.getElementById('sidebar').classList.add('open');
      document.getElementById('sidebar-backdrop').classList.remove('hidden');
    });
    document.getElementById('sidebar-close').addEventListener('click', closeSidebar);
    document.getElementById('sidebar-backdrop').addEventListener('click', closeSidebar);

    const toggleLang = () => {
      applyLanguage(window.currentLang === 'zh' ? 'en' : 'zh');
      if (!document.getElementById('app-shell').classList.contains('hidden')) {
        API.put('/api/settings', { language: window.currentLang }).catch(() => {});
        renderCurrentPage();
      }
    };
    const toggleTheme = () => {
      applyTheme(state.theme === 'dark' ? 'light' : 'dark');
      if (!document.getElementById('app-shell').classList.contains('hidden')) {
        API.put('/api/settings', { theme: state.theme }).catch(() => {});
      }
    };
    document.getElementById('lang-toggle').addEventListener('click', toggleLang);
    document.getElementById('login-lang-btn').addEventListener('click', toggleLang);
    document.getElementById('theme-toggle').addEventListener('click', toggleTheme);
    document.getElementById('login-theme-btn').addEventListener('click', toggleTheme);

    document.getElementById('logout-btn').addEventListener('click', async () => {
      try { await API.post('/api/auth/logout', {}); } catch (_) {}
      API.setCSRF('');
      showLogin();
    });

    document.getElementById('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = document.getElementById('login-error');
      const btn = document.getElementById('login-submit');
      errEl.classList.add('hidden');
      await withButtonBusy(btn, async () => {
        try {
          const res = await API.post('/api/auth/login', {
            username: document.getElementById('login-user').value.trim(),
            password: document.getElementById('login-pass').value
          });
          API.setCSRF(res.csrf_token);
          state.user = res.username;
          document.getElementById('login-pass').value = '';
          const me = await API.get('/api/auth/me');
          state.version = me.version || state.version;
          showApp();
        } catch (err) {
          errEl.textContent = err.message;
          errEl.classList.remove('hidden');
        }
      });
    });
  }

  async function init() {
    applyTheme(state.theme);
    applyLanguage(window.currentLang);
    bindShellEvents();
    API.setUnauthorizedHandler(showLogin);
    try {
      const me = await API.get('/api/auth/me');
      API.setCSRF(me.csrf_token);
      state.user = me.username;
      state.version = me.version || state.version;
      if (me.language) applyLanguage(me.language);
      if (me.theme) applyTheme(me.theme);
      showApp();
    } catch (_) {
      showLogin();
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
