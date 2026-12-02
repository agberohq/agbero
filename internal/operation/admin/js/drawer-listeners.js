/**
 * js/drawer-listeners.js
 *
 * Route and backend drawer wiring.
 *
 * TYPE MAP (from alaye Go structs — critical, do not mix):
 *   Enabled fields → "on" | "off" | "unknown"   — check with isOn(v)
 *   bool fields    → true | false                — check === true
 *
 *   Enabled:  .enabled, protected, web.markdown.enabled, web.markdown.toc,
 *             web.markdown.unsafe, web.markdown.highlight.enabled,
 *             web.git.enabled, web.php.enabled, serverless.enabled,
 *             cache.enabled, cors.enabled, wasm.enabled, rate_limit.enabled,
 *             firewall.status, fallback.enabled, basic_auth.enabled,
 *             jwt_auth.enabled, forward_auth.enabled, oauth.enabled
 *
 *   bool:     web.listing, web.spa, web.no_cache, host.compression,
 *             cors.allow_credentials, health_check.accelerated_probing,
 *             health_check.synthetic_when_idle, rate_limit.ignore_global,
 *             firewall.ignore_global, forward_auth.allow_private
 */

import { listen, emit, on, clipboard, notify, query, modal, countdown } from '../lib/oja.full.esm.js';
import { store } from './store.js';
import { fmtNum, formatBytes, getHostHCL } from './api.js';
import { isOn } from './utils.js';
import { formatHCL, highlightHCL, injectHCSS } from './hcl.js';

// Escape user/config values before interpolating them into drawer HTML.
const _e = (v) => String(v ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// Drawer open / close
// All opens/closes through Oja modal so the stack stays consistent and
// the backdrop clears automatically when the stack empties.

function openDrawer(id)  { modal.open(id); }
function closeDrawer(id) { modal.closeById(id); }

on('[data-action="close-drawer"]', 'click', (e, btn) => closeDrawer(btn.dataset.target));

on('#drawerPerfBtn', 'click', (e, btn) => {
    const hostname = btn.dataset.hostname || query('#drawerHostName')?.dataset.host;
    if (hostname) emit('perf:open', { hostname });
});

on('[data-action="open-backend"]', 'click', (e, btn) => {
    emit('drawer:open-backend', {
        host:       btn.dataset.host,
        routeIdx:   parseInt(btn.dataset.routeIdx),
        backendIdx: parseInt(btn.dataset.backendIdx),
        type:       btn.dataset.type,
    });
});

on('[data-action="copy-url"]', 'click', (e, btn) => {
    e.stopPropagation();
    clipboard.write(btn.dataset.url)
        .then(() => notify.show('Copied', 'success'))
        .catch(() => {});
});

on('[data-action="perf-node"]', 'click', (e, btn) => {
    emit('perf:open', { hostname: btn.dataset.hostname });
});

// Drawer header actions (wired once; target comes from data attributes)

document.addEventListener('click', async (ev) => {
    const btn = ev.target?.closest?.('#drawerEditBtn, #drawerManageBtn');
    if (!btn) return;
    const host = btn.dataset.host, route = btn.dataset.route;
    if (!host) return;
    closeDrawer('backendDrawer');
    closeDrawer('routeDrawer');
    if (btn.id === 'drawerManageBtn') {
        emit('app:navigate', { path: '/routes?host=' + encodeURIComponent(host) + '&route=' + encodeURIComponent(route || '/') });
        return;
    }
    const hcl = await getHostHCL(host);
    if (hcl) emit('host:open-edit-hcl', { domain: host, hcl });
    else notify.show('Could not load HCL for ' + host, 'error');
});

// Listen for drawer open events

listen('drawer:open-route', ({ host, idx, type }) => {
    const hostCfg   = (store.get('lastConfig') || {}).hosts?.[host] || {};
    const hostStats = (store.get('hostsData')  || { stats: {} }).stats?.[host] || {};

    const item      = type === 'proxy' ? hostCfg.proxies?.[idx] : hostCfg.routes?.[idx];
    if (!item) return;
    const itemStats = type === 'proxy' ? hostStats.proxies?.[idx] : hostStats.routes?.[idx];

    const path = item.path || (item.name ? item.name.replace('*default*', '* (TCP)') : item.protocol || '*');
    const el   = query('#drawerRoutePath');
    const hn   = query('#drawerHostName');
    if (el) el.innerText = path;
    if (hn) {
        hn.dataset.host = host;
        const textNode = [...hn.childNodes].find(n => n.nodeType === Node.TEXT_NODE);
        if (textNode) textNode.textContent = host + ' ';
        else hn.firstChild && (hn.firstChild.textContent = host + ' ');
    }

    const body = query('#drawerBody');
    if (body) body.innerHTML = buildRouteHTML(host, item, itemStats || {}, type, store.get('certificates') || [], idx);

    // Read from data attributes so a reopened drawer never acts on the old route.
    for (const id of ['#drawerEditBtn', '#drawerManageBtn', '#drawerReloadBtn']) {
        const b = query(id);
        if (b) { b.dataset.host = host; b.dataset.route = type === 'proxy' ? 'proxy:' + (item.name || idx) : (item.path || '/'); }
    }

    // Logs: jump to the route manager's Logs tab for this host/route.
    const logsBtn = query('#drawerLogsBtn');
    if (logsBtn) {
        logsBtn.dataset.host = host;
        logsBtn.dataset.route = type === 'proxy' ? 'proxy:' + (item.name || idx) : (item.path || '/');
        logsBtn.onclick = () => {
            const target = `/routes?host=${encodeURIComponent(host)}&route=${encodeURIComponent(logsBtn.dataset.route)}&tab=logs`;
            const close = document.querySelector('[data-action="close-drawer"][data-target="routeDrawer"]');
            if (close) close.click();
            emit('app:navigate', { path: target });
        };
    }

    // Quick actions: reload host button
    const perfBtn = query('#drawerPerfBtn');
    let reloadBtn = query('#drawerReloadBtn');
    if (perfBtn && !reloadBtn) {
        // Add reload button next to perf button
        const container = perfBtn.parentElement;
        if (container) {
            reloadBtn = document.createElement('button');
            reloadBtn.id = 'drawerReloadBtn';
            reloadBtn.className = 'btn small';
            reloadBtn.style.cssText = 'font-size:10px;padding:3px 10px;';
            reloadBtn.textContent = '↻ Refresh';
            reloadBtn.title = 'Refresh configuration data';
            reloadBtn.dataset.host = host;
            reloadBtn.addEventListener('click', () => {
                emit('host:reload', { hostname: reloadBtn.dataset.host });
                reloadBtn.textContent = '...';
                setTimeout(() => { reloadBtn.textContent = '↻ Refresh'; }, 2000);
            });
            container.insertBefore(reloadBtn, perfBtn);
        }
    }

    openDrawer('routeDrawer');
});

listen('drawer:open-backend', ({ host, routeIdx, backendIdx, type }) => {
    const hostCfg   = (store.get('lastConfig') || {}).hosts?.[host] || {};
    const hostStats = (store.get('hostsData')  || { stats: {} }).stats?.[host] || {};

    const cfgItem = type === 'proxy'
        ? (hostCfg.proxies?.[routeIdx]?.backends?.[backendIdx]         || {})
        : (hostCfg.routes?.[routeIdx]?.backends?.servers?.[backendIdx] || {});
    const bStat = type === 'proxy'
        ? (hostStats.proxies?.[routeIdx]?.backends?.[backendIdx] || {})
        : (hostStats.routes?.[routeIdx]?.backends?.[backendIdx]  || {});

    const url = bStat.url || bStat.address || cfgItem.address || 'Unknown';
    const titleEl = query('#backendDrawerTitle');
    const urlEl   = query('#backendDrawerUrl');
    if (titleEl) titleEl.innerText = 'Backend Activity';
    if (urlEl)   urlEl.innerText   = url;

    const body = query('#backendDrawerBody');
    if (body) body.innerHTML = buildBackendHTML(cfgItem, bStat);

    openDrawer('backendDrawer');
});

// Primitive builders

function section(title, content) {
    if (!content || content.trim() === '') return '';
    return `<div class="detail-section">
        <div class="detail-title">${title}</div>
        ${content}
    </div>`;
}

function kvGrid(pairs) {
    const items = pairs
        .filter(p => p && p[1] !== null && p[1] !== undefined && p[1] !== '' && p[1] !== false && p[1] !== 0)
        .map(([label, value]) => `<div class="kv-item"><label>${label}</label><div>${value}</div></div>`)
        .join('');
    if (!items) return '';
    return `<div class="kv-grid">${items}</div>`;
}

function badge(text, cls = '') {
    return `<span class="badge ${cls}">${text}</span>`;
}

// Web / static file section
// Guard: web block has meaningful data when it has a root path OR git is enabled.
// DO NOT guard on web.enabled — that field defaults to "unknown" (not "on") in
// most HCL configs, so checking isOn(web.enabled) silently hides everything.

function webSection(web) {
    if (!web) return '';
    // Only render if there is actual web content
    const mounts   = web.mounts || [];
    const hasRoot  = !!web.root;
    const hasGit   = isOn(web.git?.enabled);
    const hasGitMount = mounts.some(m => isOn(m.git?.enabled));
    if (!hasRoot && !hasGit && !mounts.length) return '';

    const pairs = [];

    if (web.root)            pairs.push(['Root',    `<code class="mono" style="font-size:11px;word-break:break-all;">${web.root}</code>`]);
    if (web.index?.length)   pairs.push(['Index',   web.index.map(i => `<code>${i}</code>`).join(' ')]);

    // bool fields — check with === true
    if (web.listing)         pairs.push(['Listing',     badge('Directory listing', 'success')]);
    if (web.spa)             pairs.push(['SPA Mode',    badge('On', 'info')]);
    if (web.no_cache)        pairs.push(['No-Cache',    badge('headers set', 'warning')]);

    // Markdown — Enabled type
    const md = web.markdown;
    if (isOn(md?.enabled)) {
        const isBrowse  = md.view === 'browse';
        const mdParts   = [badge(isBrowse ? '📖 Browse' : '🌐 Website', isBrowse ? 'info' : '')];
        if (isOn(md.toc))              mdParts.push(badge('TOC', ''));
        if (isOn(md.unsafe))           mdParts.push(badge('Unsafe HTML', 'warning'));
        if (isOn(md.highlight?.enabled)) {
            mdParts.push(badge(md.highlight.theme || 'highlight', 'info'));
        }
        if (md.extensions?.length)     mdParts.push(`<span style="font-size:10px;color:var(--text-mute);">${md.extensions.join(', ')}</span>`);
        if (md.template)               mdParts.push(`<span style="font-size:10px;color:var(--text-mute);">tpl: ${md.template}</span>`);
        pairs.push(['Markdown', mdParts.join(' ')]);
    }

    // PHP — Enabled type
    if (isOn(web.php?.enabled)) {
        pairs.push(['PHP-FPM', badge(web.php.address || '127.0.0.1:9000', 'info')]);
    }

    // Mounts are sub-folders served by this route, not separate routes.
    if (mounts.length) {
        pairs.push(['Mounts', mounts.map(m => {
            const target = isOn(m.git?.enabled)
                ? `git <code>${_e(m.git.id)}</code>`
                : (m.root ? `<code>${_e(m.root)}</code>` : '—');
            return `<code>${_e(m.path)}</code> → ${target}`;
        }).join('<br>')]);
    }

    const isBrowse = isOn(md?.enabled) && md?.view === 'browse';
    const icon     = isBrowse ? '📖' : (hasGit || hasGitMount) ? '🐙' : '📂';
    const title    = (hasGit || hasGitMount) ? 'Git · Static File Server' : 'Static File Server';

    return section(`${icon} ${title}`, kvGrid(pairs));
}

// Git section

function gitSection(git, hostname, mountPath) {
    if (!isOn(git?.enabled)) return '';
    const gitStats = store.get('gitStats') || {};
    const gs       = gitStats[git.id]      || {};
    const state    = gs.state  || 'unknown';
    const commit   = gs.commit ? gs.commit.substring(0, 8) : 'none';
    const sCls     = state === 'healthy' ? 'success' : state === 'unavailable' ? 'warning' : 'error';

    const configuredMode = (git.mode || 'auto').toLowerCase();
    const hasSecret = !!(git.secret && (typeof git.secret === 'string' ? git.secret !== '' : git.secret.value));
    const hasInterval = !!(git.interval && git.interval !== '0s');
    const mode = configuredMode === 'auto'
        ? (hasInterval ? (hasSecret ? 'both' : 'pull') : 'push')
        : configuredMode;
    const modeColor = mode === 'pull' ? 'info' : mode === 'push' ? 'warning' : 'success';

    const pairs = [
        mountPath ? ['Mount', `<code>${_e(mountPath)}</code>`] : null,
        ['ID',      `<code>${git.id}</code>`],
        ['Mode',    badge(mode.toUpperCase(), modeColor)],
        ['URL',     git.url ? `<a href="${git.url}" target="_blank" rel="noopener" style="color:var(--accent);word-break:break-all;font-size:11px;">${git.url}</a>` : '—'],
        ['Branch',  git.branch || badge('default', '')],
        mode !== 'push' ? ['Interval', git.interval && git.interval !== '0s' ? git.interval : '—'] : null,
        ['State',   badge(state, sCls)],
        ['Commit',  commit !== 'none' ? `<code>${commit}</code>` : badge('none yet', 'warning')],
        ['Deploys', gs.deployments || 0],
        git.sub_dir    ? ['Sub Dir', `<code>${git.sub_dir}</code>`] : null,
        git.auth?.type ? ['Auth',    badge(git.auth.type, 'info')]  : null,
    ].filter(Boolean);

    // Webhook URL: host domain (not admin), only for push/both modes
    const showWebhook = mode === 'push' || mode === 'both';
    const whUrl = `${window.location.protocol}//${hostname}/.well-known/agbero/webhook/git/${git.id}`;
    const whHtml = showWebhook ? `
        <div style="margin-top:8px;">
            <label style="font-size:10px;color:var(--text-mute);text-transform:uppercase;letter-spacing:.5px;">Webhook URL</label>
            <div style="display:flex;gap:8px;align-items:center;margin-top:4px;">
                <code style="font-size:10px;padding:4px 6px;background:var(--panel-bg);border:1px solid var(--border);border-radius:4px;flex:1;overflow-x:auto;white-space:nowrap;">${whUrl}</code>
                <button class="btn small" data-action="copy-url" data-url="${whUrl}" style="flex-shrink:0;">Copy</button>
            </div>
        </div>` : '';

    return section('🐙 Git Deployment' + (mountPath ? ' · ' + _e(mountPath) : ''), kvGrid(pairs) + whHtml);
}

// Serverless section

function serverlessSection(serverless) {
    if (!isOn(serverless?.enabled)) return '';
    const workers = serverless.workers || [];
    const replay  = serverless.replay  || [];  // correct field name
    if (!workers.length && !replay.length) return '';

    let html = '';

    if (workers.length) {
        html += `<div style="font-size:11px;font-weight:500;color:var(--text-mute);text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px;">Workers (${workers.length})</div>`;
        html += workers.map(w => `
            <div class="handler-card" style="margin-bottom:6px;">
                <span class="handler-icon" style="font-size:16px;">⚙️</span>
                <div class="handler-info">
                    <strong>${w.name}</strong>
                    <span style="font-family:var(--font-mono);font-size:11px;word-break:break-all;"><code>${(w.command || []).join(' ')}</code></span>
                    <div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:4px;">
                        ${w.background  ? badge('background', 'info') : ''}
                        ${w.run_once    ? badge('run once', '') : ''}
                        ${w.restart     ? badge('restart: ' + w.restart, '') : ''}
                        ${w.schedule    ? badge('cron: ' + w.schedule, 'warning') : ''}
                        ${w.timeout && w.timeout !== '0s' ? badge('timeout: ' + w.timeout, '') : ''}
                        ${w.engine      ? badge('engine: ' + w.engine, '') : ''}
                        ${w.landlock === 'on' || w.landlock === true ? badge('landlock', 'info') : ''}
                    </div>
                </div>
            </div>`).join('');
    }

    if (replay.length) {
        html += `<div style="font-size:11px;font-weight:500;color:var(--text-mute);text-transform:uppercase;letter-spacing:.5px;margin:10px 0 6px;">Replay Proxies (${replay.length})</div>`;
        html += replay.map(r => `
            <div class="handler-card" style="margin-bottom:6px;">
                <span class="handler-icon" style="font-size:16px;">🔌</span>
                <div class="handler-info">
                    <div style="display:flex;align-items:center;gap:6px;">
                        <strong>${r.name}</strong>
                        ${(r.methods||[]).length ? badge((r.methods||[]).join('/'), 'info') : badge('ANY', 'info')}
                    </div>
                    ${r.url ? `<span style="font-size:11px;word-break:break-all;"><a href="${r.url}" target="_blank" rel="noopener" style="color:var(--accent);">${r.url}</a></span>` : badge('relay mode', 'warning')}
                    <div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:4px;">
                        ${r.timeout && r.timeout !== '0s' ? badge('timeout: ' + r.timeout, '') : ''}
                        ${isOn(r.forward_query) ? badge('fwd query', '') : ''}
                        ${isOn(r.strip_headers) ? badge('strip headers', '') : ''}
                        ${r.referer_mode && r.referer_mode !== 'auto' ? badge('referer: ' + r.referer_mode, '') : ''}
                    </div>
                </div>
            </div>`).join('');
    }

    return section('⚡ Serverless', html);
}

// Upstreams section

function backendRow(b, cfgB, bStat, hostname, routeIdx, bIdx, type) {
    const url  = bStat.url || bStat.address || cfgB.address || '';
    const w    = cfgB.weight !== undefined ? cfgB.weight : (bStat.url || bStat.address ? '—' : 1);
    const hSt  = bStat.health?.status || 'Unknown';

    let dc = 'warn', dt = 'No data';
    if (bStat.url || bStat.address) {
        if (!bStat.alive || hSt === 'Dead' || hSt === 'Unhealthy') { dc = 'down'; dt = hSt !== 'Unknown' ? hSt : 'Dead'; }
        else if (hSt === 'Degraded')                                { dc = 'warn'; dt = 'Degraded'; }
        else if (hSt === 'Healthy')                                 { dc = 'ok';   dt = 'Healthy'; }
        else                                                        { dc = bStat.alive ? 'info' : 'down'; dt = bStat.alive ? 'Unverified' : 'Dead'; }
    }

    const p99  = bStat.latency_us?.p99 ? (bStat.latency_us.p99 / 1000).toFixed(0) + 'ms' : '';
    const inf  = bStat.in_flight  || 0;
    const fail = bStat.failures   || 0;
    const reqs = bStat.total_reqs || 0;
    const wCls = dc === 'ok' ? 'success' : dc === 'warn' ? 'warning' : 'error';

    // Error breakdown: 4xx vs 5xx
    const err4xx = bStat.errors_4xx || 0;
    const err5xx = bStat.errors_5xx || 0;
    const hasErrorBreakdown = err4xx > 0 || err5xx > 0;

    // Connection pool usage
    const activeConn = bStat.active_connections || 0;
    const maxConn = cfgB.max_connections || 0;
    const hasConnPool = activeConn > 0 && maxConn > 0;
    const wsActive = bStat.websockets || 0;
    const bytesIn = bStat.bytes_in || 0;
    const bytesOut = bStat.bytes_out || 0;
    const datagrams = bStat.datagrams || 0;

    return `<div class="drawer-row clickable" data-action="open-backend"
            data-host="${hostname}" data-route-idx="${routeIdx}"
            data-backend-idx="${bIdx}" data-type="${type}">
        <div class="drawer-row-top">
            <div class="row-left">
                <span class="dot ${dc}" title="${dt}"></span>
                <span class="mono row-url" style="font-size:11px;word-break:break-all;">${url}</span>
            </div>
            <div class="row-right">
                ${inf  > 0 ? `<span class="be-tag be-tag-warn">⚡ ${inf} in flight</span>` : ''}
                ${fail > 0 ? `<span class="be-tag be-tag-danger">⚠️ ${fmtNum(fail)} fails</span>` : ''}
            </div>
        </div>
        <div class="drawer-row-bottom">
            ${p99 ? `<span class="be-tag be-tag-info">p99: ${p99}</span>` : ''}
            <span class="be-tag be-tag-${wCls}">W: ${w}</span>
            <span class="be-tag">${fmtNum(reqs)} reqs</span>
            ${hasConnPool ? `<span class="be-tag be-tag-info">conn: ${activeConn}/${maxConn}</span>` : ''}
            ${wsActive > 0 ? `<span class="be-tag be-tag-info">WS: ${wsActive}</span>` : ''}
            ${(bytesIn + bytesOut) > 0 ? `<span class="be-tag be-tag-info">${formatBytes(bytesIn)} in / ${formatBytes(bytesOut)} out</span>` : ''}
            ${datagrams > 0 ? `<span class="be-tag be-tag-info">${fmtNum(datagrams)} datagrams</span>` : ''}
            ${hasErrorBreakdown ? `<span class="be-tag be-tag-danger">4xx:${err4xx} 5xx:${err5xx}</span>` : ''}
        </div>
    </div>`;
}

function upstreamsSection(hostname, item, itemStats, routeIdx, type) {
    // Proxy backends are a flat array; route backends are under .servers
    const cfgBEs  = type === 'proxy'
        ? (item.backends || [])
        : (item.backends?.servers || []);
    const statBEs = itemStats?.backends || [];
    const display = statBEs.length ? statBEs : cfgBEs;
    if (!display.length) return '';

    const strategy  = item.backends?.strategy || item.strategy;
    const stratLabel = strategy
        ? strategy.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())
        : 'Round Robin';

    // Backend health summary — aggregate view at the top
    let healthy = 0, degraded = 0, dead = 0, total = display.length;
    let totalInFlight = 0, totalErrors = 0;
    display.forEach(b => {
        const st = b.health?.status || 'Unknown';
        if (st === 'Healthy') healthy++;
        else if (st === 'Degraded') degraded++;
        else if (st === 'Dead' || st === 'Unhealthy' || !b.alive) dead++;
        totalInFlight += b.in_flight || 0;
        totalErrors += b.failures || 0;
    });
    const healthSummary = `<div class="upstream-health-summary">
        <span class="upstream-health-dot ok" title="Healthy"><span class="dot ok"></span> ${healthy}</span>
        ${degraded > 0 ? `<span class="upstream-health-dot warn" title="Degraded"><span class="dot warn"></span> ${degraded}</span>` : ''}
        ${dead > 0 ? `<span class="upstream-health-dot down" title="Dead"><span class="dot down"></span> ${dead}</span>` : ''}
        <span class="upstream-health-total">${total} total</span>
        ${totalInFlight > 0 ? `<span class="upstream-health-inflight">⚡ ${totalInFlight} in flight</span>` : ''}
        ${totalErrors > 0 ? `<span class="upstream-health-errors">⚠ ${fmtNum(totalErrors)} errors</span>` : ''}
    </div>`;

    const rows = display.map((b, i) =>
        backendRow(b, cfgBEs[i] || {}, statBEs[i] || {}, hostname, routeIdx, i, type)
    ).join('');

    return section(`⬆️ Upstreams <span class="badge" style="margin-left:4px;">${stratLabel}</span>`, healthSummary + rows);
}

// HTTP features section

function httpFeaturesSection(item) {
    const parts = [];

    // Health check — Enabled type
    if (isOn(item.health_check?.enabled)) {
        const hc = item.health_check;
        const rows = [
            ['Path',     `<code>${hc.path}</code>`],
            ['Interval', hc.interval || '—'],
            ['Timeout',  hc.timeout  || '—'],
            ['Threshold',hc.threshold || '—'],
            ['Method',   hc.method   || 'GET'],
            hc.expected_status?.length ? ['Expected', hc.expected_status.join(', ')] : null,
            hc.accelerated_probing     ? ['Probing',  badge('Accelerated', 'info')] : null,
            hc.synthetic_when_idle     ? ['Idle',     badge('Synthetic', '')]       : null,
        ].filter(Boolean);
        parts.push(section('🩺 Health Check', kvGrid(rows)));
    }

    // Circuit breaker — Enabled type
    if (isOn(item.circuit_breaker?.enabled)) {
        const cb = item.circuit_breaker;
        parts.push(section('⚡ Circuit Breaker', kvGrid([
            ['Threshold',   cb.threshold + ' failures'],
            ['Reset after', cb.duration || '—'],
        ])));
    }

    // Timeouts — Enabled type
    if (isOn(item.timeouts?.enabled) && item.timeouts?.request) {
        parts.push(section('⏱️ Timeout', kvGrid([['Request', item.timeouts.request]])));
    }

    // Rate limit — Enabled type
    if (isOn(item.rate_limit?.enabled)) {
        const rl   = item.rate_limit;
        const rule = rl.rule || {};
        const rParts = [];
        if (rl.use_policy)      rParts.push(badge('policy: ' + rl.use_policy, 'info'));
        if (isOn(rule.enabled)) rParts.push(`${rule.requests}/${rule.window}${rule.burst > rule.requests ? ` burst ${rule.burst}` : ''}`);
        if (rl.ignore_global)   rParts.push(badge('ignores global', 'warning'));
        if (rParts.length) parts.push(section('🚦 Rate Limit', rParts.join(' ')));
    }

    // CORS — Enabled type
    if (isOn(item.cors?.enabled)) {
        const c = item.cors;
        const origins = c.allowed_origins?.length
            ? c.allowed_origins.slice(0, 3).join(', ') + (c.allowed_origins.length > 3 ? '…' : '')
            : '*';
        const corsParts = [badge('On', 'info')];
        if (origins !== '*')     corsParts.push(`<code style="font-size:10px;">${origins}</code>`);
        if (c.allow_credentials) corsParts.push(badge('credentials', 'warning'));
        parts.push(section('🌐 CORS', corsParts.join(' ')));
    }

    // Cache — Enabled type
    if (isOn(item.cache?.enabled)) {
        const ca = item.cache;
        parts.push(section('📦 Cache', [badge(ca.driver || 'memory', 'success'), ca.ttl ? `TTL ${ca.ttl}` : ''].filter(Boolean).join(' ')));
    }

    // Compression — Enabled type
    if (isOn(item.compression?.enabled)) {
        const cc = item.compression;
        parts.push(section('🗜️ Compression', badge(cc.type || 'gzip', '') + (cc.level ? ` level ${cc.level}` : '')));
    }

    // Firewall — uses .status (Enabled type)
    if (isOn(item.firewall?.enabled)) {
        const fw = item.firewall;
        const fwParts = [badge('Enabled', 'danger')];
        if (fw.ignore_global)         fwParts.push(badge('ignores global', 'warning'));
        if (fw.apply_rules?.length)   fwParts.push(`rules: ${fw.apply_rules.join(', ')}`);
        parts.push(section('🛡️ Firewall', fwParts.join(' ')));
    }

    // Fallback — Enabled type
    if (isOn(item.fallback?.enabled)) {
        const fb = item.fallback;
        parts.push(section('🔄 Fallback', badge(fb.type, '') + (fb.redirect_url ? ` → <code style="font-size:11px;">${fb.redirect_url}</code>` : '')));
    }

    // WASM — Enabled type
    if (isOn(item.wasm?.enabled)) {
        const wa = item.wasm;
        parts.push(section('🔮 WASM', kvGrid([
            ['Module', `<code style="font-size:10px;word-break:break-all;">${wa.module}</code>`],
            ['Access', wa.access?.length ? wa.access.join(', ') : 'none'],
        ])));
    }

    // Rewrites
    if (item.rewrites?.length) {
        const rws = item.rewrites.map(r =>
            `<div style="font-size:11px;font-family:var(--font-mono);margin-bottom:3px;"><span style="color:var(--text-mute);">${r.pattern}</span> → <span style="color:var(--accent);">${r.target}</span></div>`
        ).join('');
        parts.push(section(`✏️ Rewrites (${item.rewrites.length})`, rws));
    }

    // Strip prefixes
    if (item.strip_prefixes?.length) {
        parts.push(section('✂️ Strip Prefixes', item.strip_prefixes.map(p => `<code>${p}</code>`).join(' ')));
    }

    // IP filter
    if (item.allowed_ips?.length) {
        parts.push(section('🔒 IP Filter', item.allowed_ips.map(ip => `<code>${ip}</code>`).join(' ')));
    }

    return parts.join('');
}

// Auth section

function authSection(item) {
    const parts = [];

    if (isOn(item.basic_auth?.enabled)) {
        const count = item.basic_auth.users?.length || 0;
        parts.push(`<div class="mw-card security" style="margin-bottom:6px;">
            <div class="mw-head">Basic Auth</div>
            <div class="mw-body">${count} user${count !== 1 ? 's' : ''}</div>
            ${item.basic_auth.realm ? `<div class="mw-sub">realm: ${item.basic_auth.realm}</div>` : ''}
        </div>`);
    }

    if (isOn(item.jwt_auth?.enabled)) {
        const j = item.jwt_auth;
        parts.push(`<div class="mw-card security" style="margin-bottom:6px;">
            <div class="mw-head">JWT Auth</div>
            <div class="mw-body">${badge('Bearer token', 'info')}</div>
            ${j.issuer ? `<div class="mw-sub">issuer: ${j.issuer}</div>` : ''}
        </div>`);
    }

    if (isOn(item.forward_auth?.enabled)) {
        const f = item.forward_auth;
        parts.push(`<div class="mw-card security" style="margin-bottom:6px;">
            <div class="mw-head">Forward Auth</div>
            <div class="mw-body" style="font-size:11px;word-break:break-all;">${f.url}</div>
            <div class="mw-sub">
                ${badge('on_failure: ' + (f.on_failure || 'deny'), f.on_failure === 'allow' ? 'warning' : '')}
                ${f.allow_private ? badge('allow_private', 'warning') : ''}
            </div>
        </div>`);
    }

    if (isOn(item.oauth?.enabled)) {
        const o = item.oauth;
        parts.push(`<div class="mw-card security" style="margin-bottom:6px;">
            <div class="mw-head">OAuth</div>
            <div class="mw-body">${badge(o.provider || 'oidc', 'info')}</div>
        </div>`);
    }

    if (!parts.length) return '';
    return section('🔐 Authentication', `<div class="mw-grid">${parts.join('')}</div>`);
}

// Cert section

function certsSection(hostname, certificates) {
    if (!certificates?.length) return '';
    const cert = certificates.find(c => c.domain === hostname);
    if (!cert) return '';
    const color   = countdown.daysColor(cert.days_left);
    const label   = countdown.daysLabel(cert.days_left);
    const expDate = cert.expires_at ? new Date(cert.expires_at).toLocaleDateString() : '—';
    return section('🔑 Certificate', kvGrid([
        ['Expiry',  `<span style="color:${color};">${label}</span>`],
        ['Expires', expDate],
    ]));
}

// Remote links — the public URLs the relay exposes for the host's agent.
// Derived from the agent endpoint plus each expose, so the drawer doesn't make
// operators read the HCL to find out where the host is reachable.

function remoteLinks(hostname) {
    const cfg = (store.get('lastConfig') || {}).hosts?.[hostname] || {};
    const agents = cfg.agents || [];
    if (!agents.length) return [];
    const items = [...(cfg.routes || []), ...(cfg.proxies || [])];
    const out = [];
    const seen = new Set();
    for (const agent of agents) {
        let relay;
        try { relay = new URL(agent.relay); } catch { continue; }
        if (!/^https?:$/.test(relay.protocol) || !relay.hostname) continue;
        for (const route of items) {
            for (const ex of (route.exposes || [])) {
                if (!ex.id || ex.via !== agent.name) continue;
                const urls = [];
                if (ex.path)      urls.push(`https://${relay.hostname}/${ex.id}`);
                if (ex.subdomain) urls.push(`https://${ex.id}.${relay.hostname}`);
                for (const url of urls) {
                    if (seen.has(url)) continue;
                    seen.add(url);
                    out.push({ url, agent: agent.name });
                }
            }
        }
    }
    return out;
}

function remoteSection(hostname) {
    const links = remoteLinks(hostname);
    if (!links.length) return '';
    const rows = links.map(l => `<div class="remote-link-row">
        <a class="remote-link mono" href="${_e(l.url)}" target="_blank" rel="noopener">${_e(l.url)}</a>
        <button class="btn small" data-action="copy-url" data-url="${_e(l.url)}" title="Copy URL">Copy</button>
        <span class="remote-link-agent">${_e(l.agent)}</span>
    </div>`).join('');
    return section('🌐 Remote', `<div class="remote-links">${rows}</div>`);
}

// Host-level section

function hostLevelSection(hostname) {
    const hostCfg = (store.get('lastConfig') || {}).hosts?.[hostname] || {};
    const hostStats = (store.get('hostsData')?.stats || {})[hostname] || {};
    const items = [];

    if (hostStats.websockets > 0) items.push(['WebSockets', `${hostStats.websockets} active`]);
    if ((hostStats.bytes_in || 0) + (hostStats.bytes_out || 0) > 0) {
        items.push(['Bytes', `${formatBytes(hostStats.bytes_in || 0)} in / ${formatBytes(hostStats.bytes_out || 0)} out`]);
    }
    if (hostStats.datagrams > 0) items.push(['Datagrams', fmtNum(hostStats.datagrams)]);

    if (hostCfg.compression)                               items.push(['Compression', badge('Enabled', 'success')]);
    if (hostCfg.limits?.max_body_size)                     items.push(['Max Body', hostCfg.limits.max_body_size + ' B']);
    if (hostCfg.not_found_page)                            items.push(['404 Page', `<code style="font-size:10px;">${hostCfg.not_found_page}</code>`]);
    if (Object.keys(hostCfg.error_pages?.pages || {}).length) {
        items.push(['Error Pages', Object.keys(hostCfg.error_pages.pages).join(', ')]);
    }
    if (isOn(hostCfg.headers?.enabled)) {
        const req = Object.keys(hostCfg.headers?.request?.set  || {}).length
            + Object.keys(hostCfg.headers?.request?.add  || {}).length;
        const res = Object.keys(hostCfg.headers?.response?.set || {}).length
            + Object.keys(hostCfg.headers?.response?.add || {}).length;
        if (req + res > 0) items.push(['Headers', `${req} req, ${res} resp`]);
    }
    if (hostCfg.bind?.length) items.push(['Bind', hostCfg.bind.map(b => `<code>${b}</code>`).join(' ')]);
    if ((hostCfg.accept || []).length) {
        items.push(['Accept aliases', hostCfg.accept.map(a => {
            const name = typeof a === 'string' ? a : (a.host || '');
            const prefix = typeof a === 'object' && a && a.path && a.path !== '/' ? ' ' + a.path : '';
            return name ? `<code>${_e(name + prefix)}</code>` : '';
        }).filter(Boolean).join(' ')]);
    }
    if ((hostCfg.relays||[]).length) {
        items.push(['Relay Server', hostCfg.relays.map(r => `<code>${r.name||'agents'}</code> :${r.listen?.port||''}`).join(' ')]);
    }
    if ((hostCfg.agents||[]).length) {
        items.push(['Relay Agents', hostCfg.agents.map(a =>
            `<code>${_e(a.name || '')}</code> → ${a.relay ? `<span class="mono">${_e(a.relay)}</span>` : '—'}`
        ).join('<br>')]);
    }

    if (!items.length) return '';
    return section('🏠 Host Settings', kvGrid(items));
}

// Raw config section — always shown at the bottom

function rawSection(item, hostname) {
    const uid    = 'raw-' + Math.random().toString(36).slice(2, 8);
    const copyId = 'cp-'  + uid;
    const fmtId  = 'fm-'  + uid;

    const clean = JSON.parse(JSON.stringify(item, (k, v) => {
        if (v === 'unknown' || v === null) return undefined;
        if (Array.isArray(v)   && v.length === 0)           return undefined;
        if (typeof v === 'object' && v !== null && !Array.isArray(v) && Object.keys(v).length === 0) return undefined;
        return v;
    }));
    const fallback = JSON.stringify(clean, null, 2);

    const header = `<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;">
        <span style="font-size:10px;color:var(--text-mute);font-family:var(--font-mono);" id="${uid}-lbl">JSON</span>
        <span class="config-actions">
            <button class="btn small" id="${fmtId}" style="display:none;" title="Format this HCL">Format</button>
            <button class="btn small" id="${copyId}">Copy</button>
        </span>
    </div>`;
    const pre = `<pre id="${uid}" class="code-box" style="max-height:280px;overflow:auto;font-size:11px;line-height:1.6;margin:0;white-space:pre-wrap;overflow-wrap:anywhere;">${fallback.replace(/</g,'&lt;').replace(/>/g,'&gt;')}</pre>`;

    let _rawText = fallback;
    setTimeout(async () => {
        const preEl   = document.getElementById(uid);
        const copyBtn = document.getElementById(copyId);
        const fmtBtn  = document.getElementById(fmtId);
        const lblEl   = document.getElementById(uid + '-lbl');
        if (!preEl) return;

        if (hostname) {
            try {
                const hcl = await getHostHCL(hostname);
                if (hcl && preEl.isConnected) {
                    _rawText = hcl;
                    // highlightHCL escapes every token; safe for innerHTML.
                    try { injectHCSS(); preEl.innerHTML = highlightHCL(hcl); }
                    catch { preEl.textContent = hcl; }
                    if (lblEl) lblEl.textContent = 'HCL';
                    if (fmtBtn) {
                        fmtBtn.style.display = '';
                        fmtBtn.addEventListener('click', () => {
                            try {
                                _rawText = formatHCL(_rawText);
                                try { preEl.innerHTML = highlightHCL(_rawText); }
                                catch { preEl.textContent = _rawText; }
                            } catch {
                                fmtBtn.textContent = 'Invalid';
                                setTimeout(() => { fmtBtn.textContent = 'Format'; }, 1500);
                            }
                        });
                    }
                }
            } catch { /* keep JSON fallback */ }
        }

        if (copyBtn) {
            copyBtn.addEventListener('click', () => {
                clipboard.write(_rawText).then(() => {
                    copyBtn.textContent = 'Copied';
                    setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1500);
                }).catch(() => {
                    copyBtn.textContent = 'Failed';
                    setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1500);
                });
            });
        }
    }, 0);

    return section('{ } Config', header + pre);
}

// Main route drawer builder

// Route match info — shows path pattern and priority among sibling routes
// Helps operators understand which routes match and in what order

function routeMatchInfo(hostname, item, idx, type) {
    const hostCfg = (store.get('lastConfig') || {}).hosts?.[hostname] || {};
    const routes = type === 'proxy' ? hostCfg.proxies : hostCfg.routes;
    if (!routes || routes.length <= 1) return '';

    // Find all route paths for context
    const paths = routes.map((r, i) => {
        const p = r.path || (r.name ? r.name.replace('*default*', '* (TCP)') : r.protocol || '*');
        return { path: p, index: i, current: i === idx };
    });

    const html = paths.map(rp => {
        const cls = rp.current ? 'route-match-current' : 'route-match-other';
        const arrow = rp.current ? '→' : ' ';
        return `<span class="${cls}" title="${rp.current ? 'Current route' : 'Route #' + rp.index}">${arrow} ${rp.path}</span>`;
    }).join(' ');

    return `<div class="route-match-info">
        <span class="route-match-label">Routes:</span> ${html}
    </div>`;
}

// Route stats summary — quick overview bar at the top of the drawer
// Shows RPS, latency, active backends, and in-flight requests

function routeStatsSummary(itemStats, type) {
    const parts = [];
    const rps = itemStats.rps || 0;
    const p99 = itemStats.latency_us?.p99 ? (itemStats.latency_us.p99 / 1000).toFixed(0) + 'ms' : null;
    const inFlight = itemStats.in_flight || 0;
    const errors = itemStats.error_rate || 0;

    // Calculate backend health from stats
    const backends = itemStats.backends || [];
    let healthy = 0, degraded = 0, dead = 0, total = backends.length;
    backends.forEach(b => {
        const st = b.health?.status || 'Unknown';
        if (st === 'Healthy') healthy++;
        else if (st === 'Degraded') degraded++;
        else if (st === 'Dead' || st === 'Unhealthy' || !b.alive) dead++;
    });

    parts.push(`<div class="drawer-stats-summary">
        <div class="drawer-stat">
            <div class="drawer-stat-value">${fmtNum(rps)}</div>
            <div class="drawer-stat-label">req/s</div>
        </div>
        ${p99 ? `<div class="drawer-stat">
            <div class="drawer-stat-value">${p99}</div>
            <div class="drawer-stat-label">p99</div>
        </div>` : ''}
        ${inFlight > 0 ? `<div class="drawer-stat drawer-stat-active">
            <div class="drawer-stat-value">${inFlight}</div>
            <div class="drawer-stat-label">in flight</div>
        </div>` : ''}
        ${errors > 0 ? `<div class="drawer-stat drawer-stat-error">
            <div class="drawer-stat-value">${errors.toFixed(1)}%</div>
            <div class="drawer-stat-label">errors</div>
        </div>` : ''}
        ${total > 0 ? `<div class="drawer-stat">
            <div class="drawer-stat-value">
                <span class="dot ok" style="display:inline-block;"></span> ${healthy}
                ${degraded > 0 ? `<span class="dot warn" style="display:inline-block;"></span> ${degraded}` : ''}
                ${dead > 0 ? `<span class="dot down" style="display:inline-block;"></span> ${dead}` : ''}
            </div>
            <div class="drawer-stat-label">backends</div>
        </div>` : ''}
    </div>`);

    return parts.join('');
}

function buildRouteHTML(hostname, item, itemStats, type, certificates, routeIdx) {
    // TCP or UDP proxy
    if (type === 'proxy') {
        const isUDP = (item.protocol || itemStats?.protocol || '').toLowerCase() === 'udp';
        const protoLabel = isUDP ? '📡 UDP Proxy' : '📡 TCP Proxy';
        const proxyPairs = [
            ['Listen',        `<code>${item.listen}</code>`],
            ['Strategy',      item.strategy || 'round_robin'],
            ['SNI',           item.sni ? `<code>${item.sni}</code>` : null],
            ['Max Conn',      item.max_connections || null],
            ['Proxy Protocol',item.proxy_protocol ? badge('Enabled', 'info') : null],
        ];
        if (isUDP) {
            proxyPairs.push(
                ['Matcher',       item.matcher ? badge(item.matcher, 'info') : badge('src_port', '')],
                ['Session TTL',   item.session_ttl && item.session_ttl !== '0s' ? item.session_ttl : null],
                ['Max Sessions',  item.max_sessions ? fmtNum(item.max_sessions) : null],
            );
            if (itemStats?.active_sessions > 0) {
                proxyPairs.push(['Active Sessions', badge(fmtNum(itemStats.active_sessions), 'warning')]);
            }
            if (itemStats?.datagrams > 0) {
                proxyPairs.push(['Datagrams', fmtNum(itemStats.datagrams)]);
            }
            if ((itemStats?.bytes_in || 0) + (itemStats?.bytes_out || 0) > 0) {
                proxyPairs.push(['Bytes', `${formatBytes(itemStats.bytes_in || 0)} in / ${formatBytes(itemStats.bytes_out || 0)} out`]);
            }
        }
        return [
            routeStatsSummary(itemStats, type),
            section(protoLabel, kvGrid(proxyPairs)),
            remoteSection(hostname),
            upstreamsSection(hostname, item, itemStats, routeIdx, type),
            rawSection(item, hostname),
        ].filter(Boolean).join('');
    }

    // HTTP route — show everything, always
    return [
        routeMatchInfo(hostname, item, routeIdx, type),
        routeStatsSummary(itemStats, type),
        remoteSection(hostname),
        hostLevelSection(hostname),
        certsSection(hostname, certificates),
        // Web engine — web section and git section are separate:
        // webSection handles root/markdown/php/listing/spa
        // gitSection handles git deployment details
        webSection(item.web),
        gitSection(isOn(item.web?.git?.enabled) ? item.web.git : isOn(item.serverless?.git?.enabled) ? item.serverless.git : null, hostname),
        ...(item.web?.mounts || [])
            .filter(m => isOn(m.git?.enabled))
            .map(m => gitSection(m.git, hostname, m.path)),
        serverlessSection(item.serverless),
        upstreamsSection(hostname, item, itemStats, routeIdx, type),
        httpFeaturesSection(item),
        authSection(item),
        // Raw config — always at bottom for power users and debugging
        rawSection(item, hostname),
    ].filter(Boolean).join('');
}

// Backend drawer builder

function buildBackendHTML(cfg, stat) {
    const parts = [];

    if (stat.url || stat.address) {
        const p50  = stat.latency_us?.p50  ? (stat.latency_us.p50  / 1000).toFixed(1) + 'ms' : null;
        const p99  = stat.latency_us?.p99  ? (stat.latency_us.p99  / 1000).toFixed(1) + 'ms' : null;
        const p999 = stat.latency_us?.p999 ? (stat.latency_us.p999 / 1000).toFixed(1) + 'ms' : null;
        const hSt  = stat.health?.status || 'Unknown';
        const dotCls = (!stat.alive || hSt === 'Dead' || hSt === 'Unhealthy') ? 'down'
            : hSt === 'Degraded' ? 'warn'
                : hSt === 'Healthy'  ? 'ok' : 'info';
        const gaugeColor = dotCls === 'ok' ? 'var(--success)' : dotCls === 'down' ? 'var(--danger)' : 'var(--warning)';

        parts.push(section('📊 Live Metrics', `
            <div class="health-gauge">
                <div class="gauge-circle" style="background:${gaugeColor};">
                    ${stat.health?.score !== undefined ? stat.health.score : '?'}
                </div>
                <div>
                    <div class="gauge-status"><span class="dot ${dotCls}"></span> ${hSt}</div>
                    <div class="gauge-sub">${stat.total_reqs ? fmtNum(stat.total_reqs) + ' total requests' : 'No requests yet'}</div>
                </div>
            </div>
            ${kvGrid([
            ['p50',         p50],
            ['p99',         p99],
            ['p999',        p999],
            ['In Flight',   stat.in_flight  > 0 ? badge(stat.in_flight,            'warning') : null],
            ['Failures',    stat.failures   > 0 ? badge(fmtNum(stat.failures),     'error')   : null],
            ['Consecutive', stat.health?.consecutive_failures > 0 ? stat.health.consecutive_failures + ' fails' : null],
            ['Connections', (stat.active_connections || 0) > 0 ? `${stat.active_connections}${cfg.max_connections ? '/' + cfg.max_connections : ''}` : null],
            ['4xx Errors',  stat.errors_4xx > 0 ? badge(fmtNum(stat.errors_4xx), 'warning') : null],
            ['5xx Errors',  stat.errors_5xx > 0 ? badge(fmtNum(stat.errors_5xx), 'error') : null],
            ['WebSockets',  stat.websockets > 0 ? `${stat.websockets} active` : null],
            ['Bytes In',    stat.bytes_in > 0 ? formatBytes(stat.bytes_in) : null],
            ['Bytes Out',   stat.bytes_out > 0 ? formatBytes(stat.bytes_out) : null],
            ['Datagrams',   stat.datagrams > 0 ? fmtNum(stat.datagrams) : null],
        ])}
            ${stat.latency_history && stat.latency_history.length ? (() => {
                const data = stat.latency_history.map(Number);
                let max = 1;
                data.forEach(v => { if (v > max) max = v; });
                const w = 380, h = 40, pad = 2;
                const step = w / Math.max(1, data.length - 1);
                const pts = data.map((v, i) => {
                    const x = (i * step).toFixed(1);
                    const y = (h - (v / max) * (h - 4) - pad).toFixed(1);
                    return x + ',' + y;
                }).join(' ');
                return `
                <div style="margin-top:10px;">
                    <div style="font-size:10px;color:var(--text-mute);text-transform:uppercase;letter-spacing:.5px;margin-bottom:4px;">Latency trend (p99)</div>
                    <svg class="backend-sparkline" width="100%" height="40" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="Latency trend">
                        <polyline points="${pts}" fill="none" stroke="${gaugeColor}" stroke-width="1.5" vector-effect="non-scaling-stroke"/>
                    </svg>
                </div>`;
            })() : ''}
        `));
    }

    parts.push(section('⚙️ Configuration', kvGrid([
        ['Address',  `<code style="word-break:break-all;">${cfg.address || '—'}</code>`],
        ['Weight',   cfg.weight || 1],
        ['Max Conn', cfg.max_connections || null],
        cfg.criteria?.source_ips?.length ? ['Source IPs', cfg.criteria.source_ips.map(ip => `<code>${ip}</code>`).join(' ')] : null,
        cfg.streaming?.enabled ? ['Streaming', badge('Enabled', 'info')] : null,
    ].filter(Boolean))));

    return parts.join('');
}