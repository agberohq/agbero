/**
 * pages/routes.js — route manager.
 *
 * One place for everything about a single route, in tabs:
 *   Overview · Backends · Access (auth, embedded intercept page) ·
 *   Traffic policy · Cache · HCL
 *
 *   #/routes?host=example.com&route=/api&tab=backends
 *   #/routes?host=example.com&route=proxy:postgres
 */
import { Out, emit, notify, clipboard, chart } from '../lib/oja.full.esm.js';
import { highlightHCL, formatHCL } from '../js/hcl.js';

const TABS = ['overview', 'backends', 'mounts', 'access', 'relay', 'policy', 'cache', 'logs', 'hcl'];

export default async function({ find, findAll, on, onUnmount, ready, inject }) {
    const { store, api, utils } = inject('app');
    const isOn = utils?.isOn || (v => v === true || v === 'on' || v === 'true');
    const params = new URLSearchParams((window.location.hash.replace(/^#/, '').split('?')[1] || ''));
    const state = {
        host: params.get('host') || '',
        route: params.get('route') || '',
        tab: TABS.includes(params.get('tab')) ? params.get('tab') : 'overview',
        backend: '', range: 'live', hcl: '',
    };
    // Live series from /uptime polling, keyed "<route id>|<backend url>" and
    // "<route id>|*" for the route total. The stored history is sampled once a
    // minute server-side, so this is what shows load right away.
    const LIVE_POINTS = 120;           // 10 minutes at 5s
    const live = new Map();
    let prevTotals = null, prevAt = 0;
    const rates = new Map();
    let cfg = store.get('lastConfig') || null;
    let uptime = null, beChart = null, timer = null;

    const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const fmtNum = n => { n = Number(n || 0); return n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e4 ? (n / 1e3).toFixed(1) + 'k' : String(n); };
    const fmtMs = us => { const v = Number(us || 0) / 1000; return v ? (v < 10 ? v.toFixed(1) : Math.round(v)) + 'ms' : '—'; };

    function setURL() {
        const p = new URLSearchParams();
        if (state.host) p.set('host', state.host);
        if (state.route) p.set('route', state.route);
        if (state.tab !== 'overview') p.set('tab', state.tab);
        history.replaceState(null, '', '#/routes?' + p.toString());
    }

    // model
    const hostCfg = () => cfg?.hosts?.[state.host] || {};
    const hostStat = () => uptime?.hosts?.[state.host] || {};

    function entries() {
        const h = hostCfg();
        return [
            ...(h.routes || []).map((r, i) => ({ id: r.path || '/', kind: 'route', idx: i, cfg: r, label: r.path || '/' })),
            ...(h.proxies || []).map((p, i) => ({ id: 'proxy:' + (p.name || i), kind: 'proxy', idx: i, cfg: p, label: p.name || p.listen || 'proxy' })),
        ];
    }
    function current() {
        const list = entries();
        return list.find(e => e.id === state.route) || list[0] || null;
    }
    function statFor(e) {
        if (!e) return {};
        const s = hostStat();
        return (e.kind === 'proxy' ? s.proxies : s.routes)?.[e.idx] || {};
    }
    function engineOf(e) {
        const r = e.cfg;
        if (e.kind === 'proxy') return (r.protocol || 'tcp').toUpperCase() + ' proxy';
        if (r.serverless && isOn(r.serverless.enabled)) return 'Serverless';
        if (r.backends?.servers?.length) return r.backends.servers.length > 1 ? 'Load balancer' : 'Reverse proxy';
        if (r.web && (r.web.root || r.web.mounts?.length || isOn(r.web.git?.enabled))) return isOn(r.web.markdown?.enabled) ? 'Markdown' : 'Static web';
        if (r.exposes?.length) return 'Relay only';
        return 'Route';
    }
    // Only the engine the route uses: the API returns every block, and the unused
    // ones show up as rows of masked, empty secrets.
    function httpEngine(r) {
        const noGit = block => isOn(block.git?.enabled) ? block : { ...block, git: null };
        if (isOn(r.serverless?.enabled)) return { serverless: noGit(r.serverless) };
        if (r.backends?.servers?.length) return { backends: { strategy: r.backends.strategy, servers: r.backends.servers.map(s => s.address) } };
        return { web: r.web ? noGit(r.web) : null };
    }
    function backendState(b) {
        const s = b.health?.status || '';
        if (b.alive === false || s === 'Dead' || s === 'Unhealthy') return 'down';
        if (s === 'Degraded') return 'warn';
        return 'ok';
    }
    function backends(e) {
        const stat = statFor(e).backends || [];
        const conf = e.kind === 'proxy' ? (e.cfg.backends || []) : (e.cfg.backends?.servers || []);
        const n = Math.max(stat.length, conf.length);
        return Array.from({ length: n }, (_, i) => {
            const s = stat[i] || {}, c = conf[i] || {};
            return { url: s.url || s.address || c.address || '—', weight: c.weight ?? s.weight ?? 1, state: stat[i] ? backendState(s) : 'idle', health: s.health?.status || '', reqs: s.total_reqs || 0, fails: s.failures || 0, p50: s.latency_us?.p50, p99: s.latency_us?.p99, inflight: s.in_flight || 0 };
        });
    }

    function mountsOf(e) {
        return (e && e.cfg && e.cfg.web && e.cfg.web.mounts) || [];
    }
    function gitStatFor(id) {
        return (store.get('gitStats') || {})[id] || {};
    }
    function mountMode(m) {
        const g = m.git || {};
        if (!isOn(g.enabled)) return 'static';
        const mode = (g.mode || 'auto').toLowerCase();
        if (mode !== 'auto') return mode;
        const hasInterval = !!(g.interval && g.interval !== '0s');
        const hasSecret = !!(g.secret && (typeof g.secret === 'string' ? g.secret !== '' : true));
        return hasInterval ? (hasSecret ? 'both' : 'pull') : 'push';
    }

    let logsBusy = false;

    function normLogLevel(v) {
        const s = String(v || 'INFO').toUpperCase();
        if (s.startsWith('WARN')) return 'WARN';
        if (s === 'ERR' || s.startsWith('ERROR') || s === 'FATAL' || s === 'PANIC' || s === 'CRIT') return 'ERROR';
        if (s.startsWith('DEBUG') || s === 'TRACE') return 'DEBUG';
        return 'INFO';
    }
    function parseLogLine(raw) {
        let lvl = 'INFO', msg = '', ts = '', fields = {};
        try {
            const p = JSON.parse(raw);
            lvl = p.lvl || p.level || 'INFO';
            msg = p.msg || p.message || '';
            ts = p.ts || p.time || '';
            fields = p.fields ? { ...p.fields } : {};
        } catch { msg = String(raw); }
        if (ts.includes('T')) ts = ts.split('T')[1]?.split('.')[0] || ts;
        return { lvl: normLogLevel(lvl), ts, msg, fields };
    }
    function routeLogMatch(x, e) {
        if (!e) return false;
        const f = x.fields || {};
        const host = String(f.host || f.domain || '');
        if (host && state.host && host !== state.host && !host.startsWith(state.host + ':')) return false;
        const path = String(f.path || '');
        const routeField = String(f.route || '');
        const mounts = mountsOf(e);
        const mountPaths = mounts.map(m => m.path).filter(Boolean);
        const gitIDs = mounts.map(m => m.git?.id).filter(Boolean);
        const isUnder = p => path === p || path.startsWith(p.replace(/\/$/, '') + '/');
        // Git cook logs carry the git ID in `route` and may have no host field.
        if (routeField && (routeField === e.cfg.path || gitIDs.includes(routeField))) return true;
        if (!host) return false;
        if (path) {
            if (mountPaths.some(isUnder)) return true;
            if (routeField) return false;
            if (e.cfg.path === '/') {
                const others = (hostCfg().routes || []).map(r => r.path).filter(p => p && p !== '/');
                return !others.some(isUnder);
            }
            return isUnder(e.cfg.path);
        }
        return false;
    }
    async function renderLogs(e) {
        const box = find('#rmLogs'), note = find('#rmLogNote');
        if (!box) return;
        if (!e) { box.innerHTML = '<div class="rm-empty">No route selected.</div>'; return; }
        if (logsBusy) return;
        logsBusy = true;
        const limit = Number(find('#rmLogLines')?.value || 250);
        if (note) note.textContent = `Host ${state.host} · route ${e.cfg.path} · last ${limit} log lines (mount traffic included).`;
        try {
            const data = await api.fetchLogs(limit);
            if (!Array.isArray(data)) {
                box.innerHTML = `<div class="rm-empty">${esc(data?.error || 'Log endpoint unavailable. Enable logging.file in agbero.hcl.')}</div>`;
                return;
            }
            const rows = data.map(parseLogLine).filter(x => routeLogMatch(x, e));
            if (!rows.length) {
                box.innerHTML = `<div class="rm-empty">No log entries for this route in the last ${limit} lines.</div>`;
                return;
            }
            box.innerHTML = rows.map(x => {
                const f = x.fields || {};
                const method = f.method ? esc(f.method) + ' ' : '';
                const path = f.path ? esc(f.path) : '';
                const status = f.status ? ` [${esc(f.status)}]` : '';
                const dur = f.duration ? ` (${(Number(f.duration) / 1e6).toFixed(1)}ms)` : '';
                const cls = x.lvl === 'ERROR' ? 'danger' : x.lvl === 'WARN' ? 'warning' : x.lvl === 'DEBUG' ? '' : 'info';
                return `<div class="rm-log"><span class="rm-log-ts">${esc(x.ts || '')}</span>
                    <span class="badge ${cls}">${esc(x.lvl)}</span>
                    <span class="rm-log-msg">${esc(x.msg)} ${method}${path}${status}${dur}</span></div>`;
            }).join('');
        } finally {
            logsBusy = false;
        }
    }

    // flatten renders any config subtree as dotted key → value rows, so every
    // option set on the route is visible without a bespoke view per block.
    function flatten(obj, prefix = '', out = []) {
        if (obj == null) return out;
        if (Array.isArray(obj)) {
            if (!obj.length) return out;
            if (obj.every(v => v == null || typeof v !== 'object')) { out.push([prefix, obj.join(', ')]); return out; }
            obj.forEach((v, i) => flatten(v, `${prefix}[${i}]`, out));
            return out;
        }
        if (typeof obj === 'object') {
            for (const [k, v] of Object.entries(obj)) flatten(v, prefix ? `${prefix}.${k}` : k, out);
            return out;
        }
        if (obj === '' || obj === 0 || obj === false || obj === 'unknown' || obj === '0s') return out;
        out.push([prefix, String(obj)]);
        return out;
    }
    // Secrets never come back unredacted from the API; still, never echo
    // anything that looks like one.
    const secretKey = /secret|password|token|key$|passphrase/i;
    function kvBox(title, obj, empty = 'Not configured') {
        const rows = flatten(obj).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${secretKey.test(k) && !/^ss:\/\/|^env\./.test(v) ? '••••••' : esc(v)}</dd>`);
        return `<div class="rm-box"><h3><span>${esc(title)}</span></h3>${rows.length ? `<dl class="rm-kv">${rows.join('')}</dl>` : `<div class="rm-empty">${esc(empty)}</div>`}</div>`;
    }

    // render
    function renderHead(e) {
        const t = find('#rmTitle'), sub = find('#rmSub');
        if (t) t.textContent = e ? `${state.host}  ${e.label}` : state.host || 'Routes';
        if (sub) sub.textContent = e ? `${engineOf(e)} · ${hostCfg().source_file || 'config'}` : 'This host has no routes.';
        const chips = find('#rmChips');
        if (chips) chips.innerHTML = entries().map(x => `<button class="rm-chip${e && x.id === e.id ? ' active' : ''}" data-rm-route="${esc(x.id)}">${esc(x.label)}<small>${esc(engineOf(x))}</small></button>`).join('');
        const cnt = find('#rmBeCount');
        if (cnt) cnt.textContent = e ? String(backends(e).length || '') : '';
        const mcnt = find('#rmMountCount');
        if (mcnt) mcnt.textContent = e ? String(mountsOf(e).length || '') : '';
    }

    function renderOverview(e) {
        const el = find('#rmOverview');
        if (!el) return;
        if (!e) { el.innerHTML = '<div class="rm-empty">No routes on this host.</div>'; return; }
        const r = e.cfg, s = statFor(e), bes = backends(e);
        const reqs = bes.reduce((n, b) => n + b.reqs, 0) || s.total_reqs || 0;
        const fails = bes.reduce((n, b) => n + b.fails, 0);
        const up = bes.filter(b => b.state !== 'down').length;
        const p99s = bes.map(b => b.p99).filter(Boolean);
        const engine = e.kind === 'proxy'
            ? { listen: r.listen, protocol: r.protocol, sni: r.sni, strategy: r.strategy, matcher: r.matcher }
            : httpEngine(r);
        const shape = e.kind === 'proxy' ? {} : { strip_prefixes: r.strip_prefixes, rewrites: r.rewrites, timeouts: r.timeouts, env: r.env ? Object.keys(r.env) : null };
        const exposes = (r.exposes || []).map(x => `<span class="badge success">RELAY ${esc(x.via)} → /${esc(x.id)}${x.subdomain ? ' + sub' : ''}</span>`).join('');
        el.innerHTML = `
            <div class="rm-stats">
                <div class="rm-stat"><b>${fmtNum(reqs)}</b><span>Requests</span></div>
                <div class="rm-stat"><b style="color:${fails ? 'var(--danger)' : 'inherit'}">${fmtNum(fails)}</b><span>Failures</span></div>
                <div class="rm-stat"><b>${bes.length ? `${up}/${bes.length}` : '—'}</b><span>Backends up</span></div>
                <div class="rm-stat"><b>${p99s.length ? fmtMs(Math.max(...p99s)) : '—'}</b><span>Worst p99</span></div>
            </div>
            ${exposes ? `<div class="rm-badges" style="margin-bottom:12px;">${exposes}</div>` : ''}
            ${mountsOf(e).length ? `<div class="rm-box" style="margin-bottom:12px;">
                <h3><span>Mounts (${mountsOf(e).length})</span><button class="btn small" data-rm-goto="mounts">Details</button></h3>
                <table class="rm-table">
                    <thead><tr><th>Path</th><th>Source</th><th>State</th></tr></thead>
                    <tbody>${mountsOf(e).map(m => {
                        const g = m.git || {};
                        const gitOn = isOn(g.enabled);
                        const st = gitOn ? gitStatFor(g.id) : {};
                        return `<tr><td><code>${esc(m.path)}</code></td>
                            <td>${gitOn ? `git <code>${esc(g.id || '')}</code>` : `files <code>${esc(m.root || '')}</code>`}</td>
                            <td>${gitOn ? `<span class="badge ${st.state === 'healthy' ? 'success' : st.state === 'unavailable' ? 'warning' : ''}">${esc(st.state || 'unknown')}</span>` : '<span class="badge">static</span>'}</td></tr>`;
                    }).join('')}</tbody>
                </table>
            </div>` : ''}
            <div class="rm-grid">${kvBox('Engine', engine)}${kvBox('Request shaping', shape, 'No rewrites, prefix stripping or timeouts')}</div>
            <div class="rm-actions">
                <button class="btn small" data-rm-goto="backends">Backends</button>
                <button class="btn small" data-rm-goto="access">Access</button>
                <button class="btn small" data-rm-goto="policy">Traffic policy</button>
                <button class="btn small" data-rm-goto="logs">Logs</button>
                <button class="btn small" id="rmOpenDrawer">Quick view</button>
            </div>`;
    }

    function renderMounts(e) {
        const el = find('#rmMounts');
        if (!el) return;
        if (!e) { el.innerHTML = '<div class="rm-empty">No route selected.</div>'; return; }
        const mounts = mountsOf(e);
        if (!mounts.length) {
            el.innerHTML = `<div class="rm-box"><div class="rm-empty">This route has no mounts. Add a <code>mount "/path"</code> block under <code>web</code> in the host HCL.</div></div>`;
            return;
        }
        const host = state.host;
        const rows = mounts.map(m => {
            const g = m.git || {};
            const gitOn = isOn(g.enabled);
            const st = gitOn ? gitStatFor(g.id) : {};
            const mode = mountMode(m);
            const wh = `${window.location.protocol}//${host}/.well-known/agbero/webhook/git/${g.id || ''}`;
            const webhook = gitOn && (mode === 'push' || mode === 'both')
                ? `<code style="font-size:10px;">${esc(wh)}</code> <button class="btn small" data-rm-copy="${esc(wh)}">Copy</button>`
                : '—';
            return `<tr>
                <td><code>${esc(m.path)}</code></td>
                <td>${gitOn ? 'Git' : 'Files'}</td>
                <td>${gitOn ? `<code>${esc(g.id || '')}</code>` : `<code>${esc(m.root || '—')}</code>`}</td>
                <td>${gitOn ? `<span class="badge info">${esc(mode.toUpperCase())}</span>` : '—'}</td>
                <td>${gitOn ? esc(st.state || 'unknown') : 'static'}</td>
                <td>${gitOn ? `<code>${esc(String(st.commit || 'none').slice(0, 8))}</code>` : '—'}</td>
                <td><code style="font-size:10px;">${esc(g.work_dir || m.root || '—')}</code></td>
                <td>${webhook}</td>
            </tr>`;
        }).join('');
        el.innerHTML = `<div class="rm-box" style="overflow:auto;">
            <h3><span>Mounts on ${esc(e.label)}</span><span class="rm-sub">Served under the route prefix; each git mount also appears in the drawer.</span></h3>
            <table class="rm-table">
                <thead><tr><th>Path</th><th>Source</th><th>Git ID / Root</th><th>Mode</th><th>State</th><th>Commit</th><th>Work dir</th><th>Webhook</th></tr></thead>
                <tbody>${rows}</tbody>
            </table>
        </div>`;
    }

    function renderBackends(e) {
        const body = find('#rmBeTable tbody');
        if (!body) return;
        const bes = e ? backends(e) : [];
        if (!bes.length) { state.backend = '*'; body.innerHTML = `<tr><td colspan="9" class="rm-empty">${e ? 'No upstream backends: this route is served by the host itself. The chart shows the route total.' : '—'}</td></tr>`; return; }
        if (!bes.some(b => b.url === state.backend)) state.backend = bes[0].url;
        body.innerHTML = bes.map(b => `<tr class="${b.url === state.backend ? 'sel' : ''}" data-rm-be="${esc(b.url)}">
            <td class="mono"><span class="rm-dot ${b.state}"></span>${esc(b.url)}</td><td>${esc(b.health || b.state)}</td><td>${esc(b.weight)}</td>
            <td>${(rates.get(e.id + '|' + b.url) || 0).toFixed(1)}</td><td>${fmtNum(b.reqs)}</td><td style="color:${b.fails ? 'var(--danger)' : 'inherit'}">${fmtNum(b.fails)}</td>
            <td>${fmtMs(b.p50)}</td><td>${fmtMs(b.p99)}</td><td>${b.inflight || '—'}</td></tr>`).join('');
    }

    // telemetryKey mirrors how the server files backend samples
    // (alaye.Route.KeyBackend / alaye.Proxy.BackendKey): HTTP backends under
    // host + path, TCP under SNI (or "*") + proxy name, UDP under the listen
    // address + proxy name.
    function telemetryKey(e) {
        if (e.kind !== 'proxy') return { host: state.host, route: e.label };
        const udp = String(e.cfg.protocol || '').toLowerCase() === 'udp';
        return { host: udp ? (e.cfg.listen || '') : (e.cfg.sni || '*'), route: e.cfg.name || e.label };
    }

    async function loadBackendChart(e) {
        if (!e || !state.backend || state.tab !== 'backends') return;
        const title = find('#rmBeChartTitle'), note = find('#rmBeChartNote');
        const who = state.backend === '*' ? 'route total' : state.backend;
        if (title) title.textContent = `Requests / sec · ${who}`;
        if (!beChart) beChart = chart.line('#rmBeChart', [], [], { unit: '/s', color: 'var(--accent)' });
        const showLive = () => {
            const pts = live.get(e.id + '|' + state.backend) || [];
            beChart.update(pts.map(p => +p.v.toFixed(2)), pts.map(p => new Date(p.t).toLocaleTimeString()));
            if (note) note.textContent = pts.length ? `Live, every 5s since this page opened (${pts.length} points).` : 'Live: the first rate appears after the next poll (5s).';
        };
        if (state.range === 'live' || state.backend === '*') { showLive(); return; }
        const k = telemetryKey(e);
        const data = await api.fetchBackendTelemetry(k.host, k.route, state.backend, state.range);
        const sm = data?.samples || [];
        if (!sm.length) {
            showLive();
            if (note) note.textContent = 'No stored samples for this backend yet (the server stores one per minute, the first after restart is 0). Showing live data.';
            return;
        }
        beChart.update(sm.map(x => x.requests_sec), sm.map(x => new Date(x.ts * 1000).toLocaleTimeString()));
        if (note) note.textContent = `Stored history, ${sm.length} samples, one per minute.`;
    }

    function renderPolicy(e) {
        const el = find('#rmPolicy');
        if (!el) return;
        if (!e || e.kind === 'proxy') { el.innerHTML = `<div class="rm-empty">${e ? 'Traffic policy applies to HTTP routes.' : '—'}</div>`; return; }
        const r = e.cfg;
        el.innerHTML = `
            <div class="rm-actions" style="margin-bottom:12px;">
                <button class="btn small" id="rmBlockIp">Block IP…</button>
                <button class="btn small" data-rm-edit>Edit in HCL</button>
            </div>
            <div class="rm-grid">
                ${kvBox('Rate limit', isOn(r.rate_limit?.enabled) ? r.rate_limit : null, 'No rate limit')}
                ${kvBox('IP filter', r.allowed_ips?.length ? { allowed_ips: r.allowed_ips } : null, 'All client IPs allowed')}
                ${kvBox('Firewall / WAF', isOn(r.firewall?.enabled) ? r.firewall : null, 'Route firewall off (global rules still apply)')}
                ${kvBox('CORS', isOn(r.cors?.enabled) ? r.cors : null, 'CORS off')}
                ${kvBox('Headers', r.headers, 'No header changes')}
                ${kvBox('Compression', isOn(r.compression?.enabled) ? r.compression : null, 'Compression off')}
                ${kvBox('Health check', r.backends?.health_check || r.health_check, 'No active health check')}
                ${kvBox('Fallback', isOn(r.fallback?.enabled) ? r.fallback : null, 'No fallback')}
            </div>`;
    }

    async function renderCache(e) {
        const el = find('#rmCache');
        if (!el) return;
        const routeCache = e && e.kind !== 'proxy' && isOn(e.cfg.cache?.enabled) ? e.cfg.cache : null;
        const stats = await api.fetchCacheStats();
        el.innerHTML = `
            <div class="rm-grid">
                ${kvBox('This route', routeCache, 'Caching is off for this route')}
                ${kvBox('Cache store (all routes)', stats || null, 'Cache store not available')}
            </div>
            <div class="rm-box">
                <h3><span>Purge</span></h3>
                <div class="rm-actions">
                    <input id="rmPurgeTag" class="wz-input" placeholder="cache tag" style="max-width:260px;">
                    <button class="btn small" id="rmPurgeBtn">Purge tag</button>
                    <button class="btn small danger" id="rmClearCache">Clear entire cache…</button>
                </div>
            </div>`;
    }

    function extractRouteBlock(hcl, e) {
        if (!hcl || !e) return '';
        const head = e.kind === 'proxy' ? new RegExp(`^\\s*proxy\\s+"${(e.cfg.name || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\s*\\{`, 'm')
                                       : new RegExp(`^\\s*route\\s+"${e.label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\s*\\{`, 'm');
        const m = head.exec(hcl);
        if (!m) return '';
        let depth = 0, i = m.index, inStr = false;
        for (; i < hcl.length; i++) {
            const c = hcl[i];
            if (c === '"' && hcl[i - 1] !== '\\') inStr = !inStr;
            if (inStr) continue;
            if (c === '{') depth++;
            if (c === '}' && --depth === 0) { i++; break; }
        }
        return hcl.slice(m.index, i).replace(/^\s*\n/, '');
    }

    async function renderHCL(e) {
        const el = find('#rmHcl');
        if (!el) return;
        if (!state.hcl) state.hcl = (await api.getHostHCL(state.host)) || '';
        const block = extractRouteBlock(state.hcl, e) || (state.hcl ? '# route block not found — showing the whole host\n' + state.hcl : '# HCL unavailable');
        try { el.innerHTML = highlightHCL(block); } catch { el.textContent = block; }
        el.dataset.raw = block;
    }

    let accessKey = '';
    function renderAccess(e) {
        const el = find('#rmAccess');
        if (!el) return;
        const key = e ? state.host + '\u0000' + e.id : '';
        if (key === accessKey) return;
        accessKey = key;
        if (!e || e.kind === 'proxy') { el.innerHTML = '<div class="rm-empty">Access control applies to HTTP routes.</div>'; return; }
        const slot = document.createElement('div');
        el.replaceChildren(slot);
        Out.to(slot).module('/pages/intercept.js', '/pages/intercept.html', { embedded: true, host: state.host, route: e.label }).render();
    }

    // relay client: agents on the host, exposures on this route
    // Edits go to /api/v1/auth/{host}/relay/*, which patches the HCL in place
    // (comments survive) and validates the whole host before writing.
    // Secrets are write-only: the field is blank and blank means "keep".
    const ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
    function agentForm(a, isNew) {
        const k = isNew ? 'new' : esc(a.name);
        const v = f => esc(a?.[f] ?? '');
        return `<div class="rm-box" data-agent-form="${k}" style="margin-bottom:10px;">
            <h3><span>${isNew ? 'Add agent' : 'Agent ' + esc(a.name)}</span>${isNew ? '' : `<code style="font-size:10px;">agbero relay doctor ${esc(a.name)}</code>`}</h3>
            <div class="rm-form">
                <label>Name<input class="wz-input" data-f="name" value="${v('name')}" placeholder="alice" spellcheck="false"></label>
                <label>Relay URL<input class="wz-input" data-f="relay" value="${v('relay')}" placeholder="https://relay.example.com:8443" spellcheck="false"></label>
                <label>Enrollment secret<input class="wz-input" data-f="enroll" type="password" autocomplete="new-password" placeholder="${isNew ? 'ss://tunnel/relay' : 'stored — leave blank to keep'}"></label>
                <label>Local target<input class="wz-input" data-f="local" value="${v('local')}" placeholder="auto (https://127.0.0.1:443)" spellcheck="false"></label>
                <label>Local SNI<input class="wz-input" data-f="local_sni" value="${v('local_sni')}" placeholder="auto (first domain)" spellcheck="false"></label>
                <label class="rm-check"><input type="checkbox" data-f="local_insecure"${a?.local_insecure ? ' checked' : ''}> Skip TLS verify (local)</label>
                <label class="rm-check"><input type="checkbox" data-f="insecure"${a?.insecure ? ' checked' : ''}> Skip TLS verify (relay)</label>
            </div>
            <div class="rm-form-actions">
                ${isNew ? '' : `<button class="btn small danger" data-agent-del="${k}">Remove</button>`}
                <button class="btn small primary" data-agent-save="${k}">${isNew ? 'Add agent' : 'Save'}</button>
            </div></div>`;
    }
    function exposeForm(x, agents, isNew) {
        const k = isNew ? 'new' : esc(x.id);
        const opts = agents.map(a => `<option value="${esc(a.name)}"${x?.via === a.name ? ' selected' : ''}>${esc(a.name)}</option>`).join('');
        return `<div class="rm-box" data-expose-form="${k}" style="margin-bottom:10px;">
            <h3><span>${isNew ? 'Publish this route' : 'Exposure /' + esc(x.id)}</span></h3>
            <div class="rm-form">
                <label>Public ID<input class="wz-input" data-f="id" value="${esc(x?.id || '')}" placeholder="show" spellcheck="false"></label>
                <label>Via agent<select class="wz-input" data-f="via">${opts}</select></label>
                <label>Local host<input class="wz-input" data-f="local_host" value="${esc(x?.local_host || '')}" placeholder="${esc(state.host)}" spellcheck="false"></label>
                <label>Local path<input class="wz-input" data-f="local_path" value="${esc(x?.local_path || '')}" placeholder="/" spellcheck="false"></label>
                <label class="rm-check"><input type="checkbox" data-f="path"${x?.path !== false ? ' checked' : ''}> Path (relay/&lt;id&gt;)</label>
                <label class="rm-check"><input type="checkbox" data-f="subdomain"${x?.subdomain ? ' checked' : ''}> Subdomain (&lt;id&gt;.relay)</label>
            </div>
            <div class="rm-form-actions">
                ${isNew ? '' : `<button class="btn small danger" data-expose-del="${k}">Unpublish</button>`}
                <button class="btn small primary" data-expose-save="${k}">${isNew ? 'Publish' : 'Save'}</button>
            </div></div>`;
    }
    function renderRelay(e) {
        const el = find('#rmRelay');
        if (!el) return;
        const h = hostCfg(), agents = h.agents || [];
        if ((h.relays || []).length && !agents.length) {
            el.innerHTML = `<div class="rm-box"><h3><span>Relay server</span></h3><p class="rm-note">This host serves the relay <b>${esc(h.relays.map(r => r.name).join(', '))}</b>. Agents connect to it from their own machines; manage them on the Relay page.</p><div class="rm-actions"><button class="btn small" data-goto-relay>Open Relay console</button></div></div>`;
            return;
        }
        const exposes = e && e.kind !== 'proxy' ? (e.cfg.exposes || []) : [];
        el.innerHTML = `
            <p class="rm-note" style="margin:0 0 10px;">Agents dial out to a relay so this machine needs no public address. An agent name must be unique on its relay: two agbero instances with the same name replace each other's session.</p>
            ${agents.map(a => agentForm(a, false)).join('')}
            ${agentForm({ local_insecure: true }, true)}
            <h3 style="font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--text-mute);margin:18px 0 8px;">This route (${esc(e?.label || '—')})</h3>
            ${!e || e.kind === 'proxy' ? '<div class="rm-empty">Relay publishing for TCP/UDP is configured with tcp/udp blocks in HCL.</div>'
              : !agents.length ? '<div class="rm-empty">Add an agent above before publishing this route.</div>'
              : exposes.map(x => exposeForm(x, agents, false)).join('') + exposeForm({ via: agents[0].name, path: true }, agents, true)}`;
    }
    function readForm(box) {
        const out = {};
        box.querySelectorAll('[data-f]').forEach(i => { out[i.dataset.f] = i.type === 'checkbox' ? i.checked : i.value.trim(); });
        return out;
    }
    async function relayWrite(call, okMsg) {
        const res = await call();
        if (!api.hostOpOK(res)) { notify.show(api.hostOpError(res, 'Save failed'), 'error'); return false; }
        notify.show(okMsg, 'success');
        state.hcl = '';
        await loadConfig();
        renderAll();
        return true;
    }
    on('[data-agent-save]', 'click', async (ev, btn) => {
        const box = btn.closest('[data-agent-form]'), key = btn.dataset.agentSave, f = readForm(box);
        if (!ID_RE.test(f.name)) { notify.show('Agent name: lowercase letters, digits and dashes', 'error'); return; }
        if (!/^https?:\/\//.test(f.relay)) { notify.show('Relay URL must start with https://', 'error'); return; }
        const isNew = key === 'new';
        if (isNew && !f.enroll) { notify.show('An enrollment secret is required for a new agent', 'error'); return; }
        const body = { name: isNew ? f.name : key, relay: f.relay, local: f.local, local_sni: f.local_sni, local_insecure: f.local_insecure, insecure: f.insecure };
        if (!isNew && f.name !== key) body.rename = f.name;
        if (f.enroll) body.enroll = f.enroll;
        await relayWrite(() => api.setRelayAgent(state.host, body), isNew ? `Agent ${f.name} added` : `Agent ${f.name} saved`);
    });
    on('[data-agent-del]', 'click', (ev, btn) => {
        const name = btn.dataset.agentDel;
        emit('app:strict-delete', {
            message: `Remove agent <strong>${esc(name)}</strong>. Routes it publishes must be unpublished first.`,
            targetText: name,
            onConfirm: () => relayWrite(() => api.setRelayAgent(state.host, { name, delete: true }), `Agent ${name} removed`),
        });
    });
    on('[data-expose-save]', 'click', async (ev, btn) => {
        const e = current(); if (!e) return;
        const box = btn.closest('[data-expose-form]'), key = btn.dataset.exposeSave, f = readForm(box);
        if (!ID_RE.test(f.id) || ['admin', 'api', 'www', 'mail', 'relay'].includes(f.id)) { notify.show('Public ID: one DNS label, not a reserved name', 'error'); return; }
        if (!f.path && !f.subdomain) { notify.show('Choose path, subdomain, or both', 'error'); return; }
        const isNew = key === 'new';
        const body = { route: e.label, id: isNew ? f.id : key, via: f.via, path: f.path, subdomain: f.subdomain, local_host: f.local_host, local_path: f.local_path };
        if (!isNew && f.id !== key) body.rename = f.id;
        await relayWrite(() => api.setRelayExpose(state.host, body), isNew ? `Published /${f.id}` : `Saved /${f.id}`);
    });
    on('[data-expose-del]', 'click', (ev, btn) => {
        const e = current(); if (!e) return;
        const id = btn.dataset.exposeDel;
        relayWrite(() => api.setRelayExpose(state.host, { route: e.label, id, delete: true }), `Unpublished /${id}`);
    });
    on('[data-goto-relay]', 'click', () => emit('app:navigate', { path: '/relay' }));

    function setTab(name) {
        state.tab = TABS.includes(name) ? name : 'overview';
        findAll('[data-rm-tab]').forEach(b => b.classList.toggle('active', b.dataset.rmTab === state.tab));
        findAll('[data-rm-panel]').forEach(p => p.classList.toggle('active', p.dataset.rmPanel === state.tab));
        setURL();
        renderTab();
    }

    function renderTab() {
        const e = current();
        switch (state.tab) {
            case 'overview': renderOverview(e); break;
            case 'backends': renderBackends(e); loadBackendChart(e); break;
            case 'mounts':   renderMounts(e); break;
            case 'logs':     renderLogs(e); break;
            case 'access':   renderAccess(e); break;
            case 'relay':    renderRelay(e); break;
            case 'policy':   renderPolicy(e); break;
            case 'cache':    renderCache(e); break;
            case 'hcl':      renderHCL(e); break;
        }
    }

    function renderAll() {
        const e = current();
        if (e && state.route !== e.id) { state.route = e.id; setURL(); }
        renderHead(e);
        renderTab();
    }

    // load
    async function loadConfig() {
        const fresh = await api.fetchConfig();
        if (fresh?.hosts) { cfg = fresh; store.set('lastConfig', fresh); }
        const hosts = Object.keys(cfg?.hosts || {}).sort();
        if (!hosts.includes(state.host)) state.host = hosts[0] || '';
        const sel = find('#rmHost');
        if (sel) { sel.innerHTML = hosts.map(h => `<option value="${esc(h)}">${esc(h)}</option>`).join(''); sel.value = state.host; }
    }
    function sampleRates() {
        const now = Date.now(), totals = new Map();
        for (const e of entries()) {
            const bes = backends(e);
            const routeTotal = bes.length ? bes.reduce((n, b) => n + b.reqs, 0) : Number(statFor(e).total_reqs || 0);
            totals.set(e.id + '|*', routeTotal);
            bes.forEach(b => totals.set(e.id + '|' + b.url, b.reqs));
        }
        if (prevTotals && now > prevAt) {
            const dt = (now - prevAt) / 1000;
            totals.forEach((v, k) => {
                const p = prevTotals.get(k);
                const r = p == null ? 0 : Math.max(0, v - p) / dt;
                rates.set(k, r);
                const arr = live.get(k) || [];
                arr.push({ t: now, v: r });
                if (arr.length > LIVE_POINTS) arr.shift();
                live.set(k, arr);
            });
        }
        prevTotals = totals; prevAt = now;
    }

    async function loadStats() {
        uptime = await api.fetchUptime();
        sampleRates();
        if (state.tab === 'overview' || state.tab === 'backends') {
            const e = current(); renderHead(e);
            if (state.tab === 'overview') renderOverview(e);
            else { renderBackends(e); if (state.range === 'live') loadBackendChart(e); }
        }
        if (state.tab === 'logs') renderLogs(current());
    }

    // events
    on('#rmHost', 'change', (ev, el) => { state.host = el.value; state.route = ''; state.hcl = ''; setURL(); loadStats().then(renderAll); });
    on('[data-rm-route]', 'click', (ev, el) => { state.route = el.dataset.rmRoute; state.backend = ''; renderAll(); setURL(); });
    on('[data-rm-tab]', 'click', (ev, el) => setTab(el.dataset.rmTab));
    on('#rmLogRefresh', 'click', () => renderLogs(current()));
    on('#rmLogLines', 'change', () => renderLogs(current()));
    on('#rmLogOpen', 'click', () => window.open('/#/logs', '_blank'));
    on('[data-rm-copy]', 'click', (ev, el) => {
        clipboard.write(el.dataset.rmCopy).then(() => notify.show('Webhook URL copied', 'success')).catch(() => notify.show('Copy failed', 'error'));
    });
    on('[data-rm-goto]', 'click', (ev, el) => setTab(el.dataset.rmGoto));
    on('[data-rm-be]', 'click', (ev, el) => { state.backend = el.dataset.rmBe; renderBackends(current()); loadBackendChart(current()); });
    on('#rmBeRange', 'change', (ev, el) => { state.range = el.value; loadBackendChart(current()); });
    on('#rmFocus', 'click', () => window.open('/#/focus?host=' + encodeURIComponent(state.host), '_blank'));
    on('#rmOpenDrawer', 'click', () => { const e = current(); if (e) emit('drawer:open-route', { host: state.host, idx: e.idx, type: e.kind }); });
    on('#rmBlockIp', 'click', () => emit('firewall:open-rule', { host: state.host }));
    const editHCL = async () => {
        const hcl = state.hcl || await api.getHostHCL(state.host);
        if (!hcl) { notify.show('Could not load HCL', 'error'); return; }
        emit('host:open-edit-hcl', { domain: state.host, hcl });
    };
    on('#rmEditHcl', 'click', editHCL);
    on('#rmEditHcl2', 'click', editHCL);
    on('[data-rm-edit]', 'click', editHCL);
    on('#rmFormatHcl', 'click', () => {
        const el = find('#rmHcl'); if (!el) return;
        let out = el.dataset.raw || '';
        try { out = formatHCL(out); } catch (err) { notify.show('Format failed: ' + err.message, 'error'); return; }
        el.dataset.raw = out;
        try { el.innerHTML = highlightHCL(out); } catch { el.textContent = out; }
    });
    on('#rmCopyHcl', 'click', () => clipboard.write(find('#rmHcl')?.dataset.raw || '').then(() => notify.show('Copied', 'success')));
    on('#rmPurgeBtn', 'click', async () => {
        const tag = (find('#rmPurgeTag')?.value || '').trim();
        if (!tag) { notify.show('Enter a cache tag', 'error'); return; }
        const res = await api.purgeCacheTag(tag);
        notify.show(res ? `Purged "${tag}"` : 'Purge failed', res ? 'success' : 'error');
    });
    on('#rmClearCache', 'click', () => emit('app:strict-delete', {
        message: 'Clear <strong>every</strong> cached response for all hosts.',
        targetText: 'clear cache',
        onConfirm: async () => { const res = await api.clearCache(); notify.show(res ? 'Cache cleared' : 'Clear failed', res ? 'success' : 'error'); renderCache(current()); },
    }));

    await loadConfig();
    await loadStats();
    renderAll();
    setTab(state.tab);
    timer = setInterval(loadStats, 5000);
    onUnmount(() => clearInterval(timer));
    ready();
}
