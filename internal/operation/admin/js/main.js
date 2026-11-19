/**
 * js/main.js — Application bootstrap.
 */
import { Router, Out, layout, engine, auth, modal, emit, listen, keys,
    notify, query, make, hotkeys, Queue, Store, logger, progress,
    chart, countdown, clickmenu, pagination, Search, tabs, ui,
    clipboard, wizard, collapse } from '../lib/oja.full.esm.js';
import { store, getHost, setHost } from './store.js';
import { startMetricsPolling } from './metrics.js';
import {
    fetchConfig, fetchUptime, fetchCerts, parseCertificates,
    fetchSystem,
    getApi, apiSetToken, apiClearToken, reinitApi,
    fetchStatus, logout,
    fetchMCPStatus, createMCPToken, revokeMCPToken, fetchMCPAudit, createMCPHost, deleteMCPHost,
    refreshToken,
    fetchFirewall, addFirewallRule, deleteFirewallRule,
    addHost, addHostHCL, previewHost, deleteHost, updateHost, updateHostHCL, getHostHCL, checkHostExists,
    hostOpOK, hostOpError,
    fetchRouteAuth, updateRouteAuthConfig, addRouteAuthUser, resetRouteAuthUser, deleteRouteAuthUser,
    fetchLogs, uploadCert, deleteCert,
    keeperStatus, keeperUnlock, keeperLock, keeperList, keeperGet,
    keeperSet, keeperSetFile, keeperDelete,
    setupTOTP, fetchTelemetry, fetchBackendTelemetry, broadcastClusterRoute,
    fetchCacheStats, purgeCacheTag, clearCache, setRelayAgent, setRelayExpose,
    parseCertificates as _parseCertificates,
} from './api.js';
import {
    fmtNum, formatBytes, formatPercent, isOn, initials, parseDuration,
    debounce, validateKeeperKey, composeKeeperRef, splitKeeperKey, decodeKeeperValue,
} from './utils.js';
import './drawer-listeners.js';
import { initPerfListeners } from './perf.js';
import { initLogin, updateNodeDisplay, _loginReset, checkServerStatus } from './login.js';
import { formatHCL, highlightHCL, HCL_CSS } from './hcl.js';
import { buildHostConfig, buildHostHCL } from './host-builder.js';

const ERR = (...a) => {
    console.error('[agbero]', ...a);
    try { logger.error('main', String(a[0]), { detail: a.slice(1) }); } catch {}
};

let router = null;

let _isPolling   = false;
let _stopPolling = null;
let _configPollTimer = null;

function startPollingIfNeeded() {
    if (_isPolling) return;
    _isPolling = true;
    _stopPolling = startMetricsPolling(store);
    if (_configPollTimer) clearInterval(_configPollTimer);
    _configPollTimer = setInterval(loadConfigData, 30_000);
}

function stopPolling() {
    if (_stopPolling) { _stopPolling(); _stopPolling = null; }
    _isPolling = false;
    if (_configPollTimer) { clearInterval(_configPollTimer); _configPollTimer = null; }
}

export async function loadConfigData() {
    const [config, uptime, certs, system] = await Promise.all([
        fetchConfig(), fetchUptime(), fetchCerts(), fetchSystem(),
    ]);
    if (!config) return;
    store.set('lastConfig', config);
    // The header must show the binary build version, not the HCL `version`
    // attribute inside the global block.
    const rawVersion = system?.version || config.global?.build || '';
    store.set('sys.version', rawVersion
        ? (String(rawVersion).startsWith('v') ? String(rawVersion) : 'v' + rawVersion)
        : 'v—');
    const parsedCerts = parseCertificates(certs);
    store.set('certificates',   parsedCerts);
    store.set('certs.active',   parsedCerts.filter(c => c.days_left > 0).length);
    store.set('certs.expiring', parsedCerts.filter(c => c.days_left > 0 && c.days_left < 7).length);
    if (uptime) { store.set('lastUptime', uptime); store.set('gitStats', uptime.git || {}); }
}

let writeQueue = null;

function _initWriteQueue() {
    try {
        writeQueue = new Queue({
            api:     getApi(),
            store:   new Store('ag-write-queue', { prefer: 'local' }),
            retries: 3,
        });
        writeQueue.start();
        writeQueue.on('queued',   () => notify.info('Operation queued — will retry when online'));
        writeQueue.on('replayed', () => notify.success('Offline operation synced'));
        writeQueue.on('failed',   ({ error }) => logger.warn('queue', 'Write replay failed', { error: error?.message }));
    } catch (e) { ERR('Queue init failed:', e.message); }
}

async function _onLoginSuccess() {
    store.set('auth.isLoggedIn', true);
    modal.closeAll();
    startPollingIfNeeded();
    await loadConfigData();
    // Preserve the full route (including #/focus query parameters) across
    // login. The old path-only value sent operators back to the dashboard.
    let dest = auth.session.intendedPath();
    if (!dest) {
        const hashRoute = window.location.hash.replace(/^#/, '');
        dest = hashRoute || '/';
    }
    auth.session.clearIntendedPath();
    router.navigate(dest);
}

async function bootstrapApp() {
    logger.info('main', 'bootstrapApp start');

    engine.formatters.formatBytes   = formatBytes;
    engine.formatters.formatPercent = formatPercent;
    engine.formatters.fmtNum        = fmtNum;
    engine.formatters.loginText     = val => val ? 'Logout' : 'Login';
    engine.useStore(store);
    engine.enableAutoBind();

    router = new Router({ mode: 'hash', outlet: '#app' });
    _initWriteQueue();

    // App services — provided to all pages via inject('app')
    const appServices = {
        store,
        api: {
            fetchUptime, fetchConfig, fetchCerts, fetchFirewall, fetchLogs, fetchStatus,
            addHost, addHostHCL, previewHost, deleteHost, updateHost, updateHostHCL, getHostHCL, checkHostExists,
            hostOpOK, hostOpError,
            fetchRouteAuth, updateRouteAuthConfig, addRouteAuthUser, resetRouteAuthUser, deleteRouteAuthUser,
            uploadCert, deleteCert, addFirewallRule, deleteFirewallRule,
            broadcastClusterRoute,
            keeperStatus, keeperUnlock, keeperLock, keeperList,
            keeperGet, keeperSet, keeperSetFile, keeperDelete,
            setupTOTP, fetchTelemetry, fetchBackendTelemetry, logout,
            fetchCacheStats, purgeCacheTag, clearCache, setRelayAgent, setRelayExpose,
            fetchMCPStatus, createMCPToken, revokeMCPToken, fetchMCPAudit, createMCPHost, deleteMCPHost,
            parseCertificates: _parseCertificates,
        },
        utils: {
            fmtNum, formatBytes, formatPercent, isOn, initials,
            parseDuration, debounce, validateKeeperKey, composeKeeperRef,
            splitKeeperKey, decodeKeeperValue,
        },
        hcl:         { formatHCL, highlightHCL, HCL_CSS },
        hostBuilder: { buildHostConfig, buildHostHCL },
        writeQueue,
        logger,
        progress:    (channel) => progress(channel),
        oja:         { modal, emit, listen, notify, auth, query, make,
            chart, countdown, clickmenu, pagination, Search, tabs, ui,
            clipboard, wizard, collapse, hotkeys, Out },
    };

    auth.session.OnStart(async (token) => {
        apiSetToken(token);
        await _onLoginSuccess();
        _loginReset();
    });

    auth.session.OnExpiry(() => {
        store.set('auth.isLoggedIn', false);
        apiClearToken(); stopPolling();
        notify.warn('Session expired — please sign in again.');
        modal.open('loginModal');
        logger.warn('auth', 'Session expired');
    });

    auth.session.OnRenew((newToken) => { apiSetToken(newToken); logger.info('auth', 'Session renewed'); });

    listen('config:reload', () => loadConfigData());
    listen('host:reload', async ({ hostname } = {}) => {
        await loadConfigData();
        notify.show(hostname ? 'Refreshed ' + hostname : 'Configuration refreshed', 'success');
    });
    listen('auth:renew:request', async () => {
        try {
            const fresh = await refreshToken();
            if (fresh && fresh.token) {
                await auth.session.renew(fresh.token);
                notify.show('Session renewed', 'success');
            } else {
                notify.show('Could not renew the session', 'error');
            }
        } catch {
            notify.show('Could not renew the session', 'error');
        }
    });
    listen('app:navigate',  ({ path }) => { if (path) router.navigate(path); });

    initPerfListeners();

    hotkeys.register([
        { label: 'Dashboard',    action: () => router.navigate('/'),         keys: 'Ctrl+1', icon: '🏠' },
        { label: 'Hosts',        action: () => router.navigate('/hosts'),    keys: 'Ctrl+2', icon: '🖥'  },
        { label: 'Cluster',      action: () => router.navigate('/cluster'),  keys: 'Ctrl+3', icon: '🔗' },
        { label: 'Map',          action: () => router.navigate('/map'),      keys: 'Ctrl+4', icon: '🗺' },
        { label: 'Firewall',     action: () => router.navigate('/firewall'), keys: 'Ctrl+5', icon: '🛡' },
        { label: 'Logs',         action: () => router.navigate('/logs'),     keys: 'Ctrl+6', icon: '📄' },
        { label: 'Config',       action: () => router.navigate('/config'),   keys: 'Ctrl+7', icon: '⚙️'  },
        { label: 'Keeper',       action: () => router.navigate('/keeper'),   keys: 'Ctrl+8', icon: '🔐' },
        { label: 'Profile',      action: () => router.navigate('/profile'),  keys: 'Ctrl+9', icon: '👤' },
        { label: 'Certificates', action: () => router.navigate('/certs'),    keys: 'Ctrl+0', icon: '📜' },
        { label: 'Add Host',     action: () => router.navigate('/add-host'),              icon: '➕' },
    ]);

    // Mount shell layout — shell.js receives appServices via data.app
    // and calls scope.provide('app', data.app) so pages can inject('app')
    await layout.apply('#shell', {
        html: '/layouts/shell.html',
        js:   '/layouts/shell.js',
        data: { app: appServices },
    });

    listen('api:offline',      () => { store.set('sys.isOffline', true);  notify.banner('⚠️ Connection lost. Attempting to reconnect…', { type: 'warn' }); });
    listen('api:online',       () => { store.set('sys.isOffline', false); notify.dismissBanner(); });
    listen('api:unauthorized', () => {
        store.set('auth.isLoggedIn', false);
        apiClearToken(); stopPolling();
        emit('auth:icon:update', { loggedIn: false });
        emit('auth:expired');
    });

    engine.bindToggle('#offlineBanner', 'sys.isOffline', { activeClass: 'active' });

    keys({
        'escape': () => {
            const be = query('#backendDrawer');
            if (be?.classList.contains('active')) { modal.closeById('backendDrawer'); return; }
            const rd = query('#routeDrawer');
            if (rd?.classList.contains('active')) { modal.closeById('routeDrawer'); return; }
        },
        'r':      () => { const path = router.current(); if (path) router.refresh(); },
        '/':      () => query('#hostSearch')?.focus(),
        'ctrl+?': () => modal.open('shortcutsModal'),
    }, { preventDefault: true });

    auth.level('protected', () => auth.session.isActive());

    const appGroup = router.Group('/');
    appGroup.Use(async (ctx, next) => {
        if (!auth.guard('protected')) {
            try {
                const qs = new URLSearchParams(ctx.query || {}).toString();
                auth.session._metaStore?.set?.('intendedPath', ctx.path + (qs ? '?' + qs : ''));
            } catch {}
            modal.open('loginModal');
            return;
        }
        await next();
    });

    appGroup.Get('/',         Out.page('/pages/dashboard.html', '/pages/dashboard.js'));
    appGroup.Get('/hosts',    Out.page('/pages/hosts/index.html', '/pages/hosts/index.js'));
    appGroup.Get('/relay',    Out.page('/pages/relay.html', '/pages/relay.js'));
    appGroup.Get('/intercept', Out.page('/pages/intercept.html', '/pages/intercept.js'));
    appGroup.Get('/routes',   Out.page('/pages/routes.html', '/pages/routes.js'));
    appGroup.Get('/focus',    Out.page('/pages/focus.html', '/pages/focus.js'));
    appGroup.Get('/cluster',  Out.page('/pages/cluster.html', '/pages/cluster.js'));
    appGroup.Get('/map',      Out.page('/pages/map.html', '/pages/map.js'));
    appGroup.Get('/firewall', Out.page('/pages/firewall.html', '/pages/firewall.js'));
    appGroup.Get('/logs',     Out.page('/pages/logs.html', '/pages/logs.js'));
    appGroup.Get('/config',   Out.page('/pages/config.html', '/pages/config.js'));
    appGroup.Get('/keeper',   Out.page('/pages/keeper.html', '/pages/keeper.js'));
    appGroup.Get('/profile',  Out.page('/pages/profile.html', '/pages/profile.js'));
    appGroup.Get('/certs',    Out.page('/pages/certs.html', '/pages/certs.js'));
    appGroup.Get('/mcp',      Out.page('/pages/mcp.html', '/pages/mcp.js'));
    appGroup.Get('/add-host', Out.page('/pages/add-host/index.html', '/pages/add-host/index.js'));

    router.NotFound(Out.html('<div class="page active"><div class="empty-state">Page Not Found</div></div>'));

    // Restore the session BEFORE anything else touches the API.
    //
    // tokenSync() only reads the in-memory copy, which is empty after a page
    // reload — the token lives encrypted in storage. Using tokenSync() alone made
    // every request go out unauthenticated, and the vendored oja build answers a
    // 401 by trying auth.session.refresh() and then ENDING the session, so the UI
    // logged itself out within one polling cycle of any refresh. `await
    // auth.session.token()` decrypts and primes the in-memory copy, so the
    // synchronous accessor works afterwards.
    // When Focus is opened from an authenticated admin tab, hand the token
    // to the new tab in memory instead of forcing a second login.
    window.addEventListener('message', async (event) => {
        if (event.origin !== window.location.origin) return;
        if (event.data?.type !== 'agbero:auth-token-request') return;
        if (!auth.session.isActive()) return;
        try {
            const shared = await auth.session.token();
            if (shared && event.source) {
                event.source.postMessage({ type: 'agbero:auth-token', token: shared }, event.origin);
            }
        } catch {}
    });

    let token = auth.session.tokenSync();
    if (!token && window.opener?.postMessage) {
        token = await new Promise((resolve) => {
            const timer = setTimeout(() => resolve(null), 400);
            const onMessage = (event) => {
                if (event.origin !== window.location.origin) return;
                if (event.data?.type !== 'agbero:auth-token' || !event.data.token) return;
                clearTimeout(timer);
                window.removeEventListener('message', onMessage);
                resolve(event.data.token);
            };
            window.addEventListener('message', onMessage);
            try { window.opener.postMessage({ type: 'agbero:auth-token-request' }, window.location.origin); } catch {}
        });
        if (token) {
            try { await auth.session.start(token); } catch {}
        }
    }
    if (!token) {
        try { token = await auth.session.token(); }
        catch (e) { logger.warn('auth', 'Could not restore session token', e?.message); }
    }
    if (token) {
        apiSetToken(token);
        // oja's expiry/refresh watchers live in memory and are lost on reload, so
        // re-arm them: renew() rewrites the metadata and restarts both timers,
        // which keeps a long-lived tab renewing instead of silently 401-ing once
        // the token's exp passes.
        try { await auth.session.renew(token); }
        catch (e) { logger.warn('auth', 'Could not re-arm session timers', e?.message); }
        startPollingIfNeeded();
        loadConfigData();
        logger.info('main', 'Session restored from encrypted storage');
    }

    // The admin token is re-issued by the server (POST /refresh) rather than by a
    // refresh-token exchange, so the oja default refresh path (which expects a
    // stored refresh_token) must be bypassed: renew here and return false to stop
    // the library from calling its own refresh() and ending the session.
    auth.session.OnRefresh(async () => {
        try {
            const fresh = await refreshToken();
            if (fresh?.token) {
                await auth.session.renew(fresh.token);
                apiSetToken(fresh.token);
                logger.info('auth', 'Admin token renewed');
            }
        } catch (e) {
            logger.warn('auth', 'Token renewal failed', e?.message);
        }
        return false;
    });

    await router.start('/');
    logger.info('main', 'Router started');
}

bootstrapApp().catch(err => ERR('bootstrapApp fatal:', err.message));