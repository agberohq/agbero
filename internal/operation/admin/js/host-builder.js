/**
 * js/host-builder.js — buildHostConfig(wizardData) → alaye Host JSON
 *
 * Faithful mapping to alaye struct JSON tags (read from alaye/*.go).
 * See plan.md Appendix C for the full field mapping table.
 *
 * CHANGELOG (Phase 3):
 *   - TLS: custom_ca mode, letsencrypt email/staging, mTLS (client_auth + client_cas)
 *   - Host-level: protected, not_found_page, bind, compression, limits.max_header_bytes
 *   - TCP proxy: buildTcpProxy() from draft._tcp
 *   - Backend: backend.keys (consistent_hash / sticky)
 *   - Git: work_dir, sub_dir, ssh_key_passphrase
 *   - Markdown: extensions, template, highlight.theme
 *   - Web: nonce block
 *   - Extras: allowed_ips, strip_prefixes, rewrites, timeouts, cors.allow_credentials
 *   - Rate limit: ignore_global, use_policy, burst, key, custom key
 *   - Health check: threshold, accelerated_probing, synthetic_when_idle
 *   - Auth: OAuth (o_auth block)
 *   - Headers: per-route request/response header manipulation
 *   - Tunnels: backend.via / backend.tunnel / idempotent, servers[].max_connections
 *   - Auth: JWT audience + claims_to_headers (JSON claim_map); forward_auth
 *     on_failure / timeout / allow_private; OAuth provider overrides
 *   - Cache: redis block, memory.max_items, policy block (default / key_scope)
 *   - CORS: allowed_methods, allowed_headers, exposed_headers, max_age
 *   - Compression: type (gzip | brotli) + level
 *   - Firewall/WAF (route): apply_rules, ignore_global, mode, directives
 *   - error_pages (route), route env map, serverless root + git auth
 */

// Names that get a local certificate or none; Let's Encrypt cannot serve them.
const LOCAL_SUFFIXES = ['.localhost', '.local', '.internal', '.test', '.example'];

export function isLocalDomain(domain) {
    const h = String(domain || '').trim().toLowerCase();
    return h === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(h) ||
        LOCAL_SUFFIXES.some(s => h === s.slice(1) || h.endsWith(s));
}

// The API shows a placeholder for every stored credential and puts the real one
// back when the host is saved.
export function isHidden(value) {
    const s = String(value ?? '').trim();
    return s === '***' || s === '[REDACTED]' || s.endsWith(':***');
}

// splitCommand splits a command line into arguments; quotes keep spaces together.
export function splitCommand(line) {
    return [...String(line || '').matchAll(/(?:"((?:\\.|[^"\\])*)"|'([^']*)'|([^\s"']+))+/g)].map(m =>
        m[0].replace(/"((?:\\.|[^"\\])*)"|'([^']*)'/g, (_, d, q) => (d !== undefined ? d.replace(/\\(["\\])/g, '$1') : q)));
}

export function joinCommand(args) {
    return (Array.isArray(args) ? args : splitCommand(args))
        .map(a => (/^[^\s"'\\]+$/.test(a) ? a : '"' + String(a).replace(/(["\\])/g, '\\$1') + '"')).join(' ');
}

// buildTLS returns the tls block, or null to leave it to the server. "auto" (or
// no choice yet) means Let's Encrypt on public names and a local certificate on
// local ones, which is what the server does by itself.
function buildTLS(data, domain) {
    const mode = data.tls_mode || 'auto';
    const tls = {};
    if (mode === 'local') {
        tls.mode = 'local';
        tls.local = { enabled: 'on', cert_file: (data.tls_cert || '').trim(), key_file: (data.tls_key || '').trim() };
    } else if (mode === 'custom_ca') {
        tls.mode = 'custom_ca';
        tls.custom_ca = { enabled: 'on', root: (data.tls_ca_root || '').trim() };
    } else if (mode === 'none') {
        tls.mode = 'none';
    } else if (!isLocalDomain(domain)) {
        tls.mode = 'letsencrypt';
        // Without an email the host uses the account of the global configuration.
        const email = (data.tls_le_email || '').trim();
        const staging = data.tls_le_staging === 'on';
        if (staging && !email) throw new Error("The Let's Encrypt staging option needs an email address on this host.");
        if (email) tls.lets_encrypt = { enabled: 'on', email };
        if (staging) tls.lets_encrypt.staging = 'on';
    }
    if (mode !== 'none') {
        if (data.tls_client_auth?.trim()) tls.client_auth = data.tls_client_auth.trim();
        const cas = (Array.isArray(data.tls_client_cas) ? data.tls_client_cas : []).filter(Boolean);
        if (cas.length) tls.client_cas = cas;
    }
    if (!Object.keys(tls).length) return null;
    if (!tls.mode) tls.mode = 'auto';
    return tls;
}

// buildHostConfig throws when the draft holds something that cannot be saved as
// entered; nothing the user typed is left out silently.
export function buildHostConfig(data) {
    const domain  = (data.domain || '').trim().toLowerCase();

    const tls = buildTLS(data, domain);

    const extraDomains = (Array.isArray(data.extra_domains) ? data.extra_domains : [])
        .map(d => String(d || '').trim().toLowerCase()).filter(d => d && d !== domain);
    const host = { domains: [domain, ...extraDomains] };
    const acceptAliases = (Array.isArray(data.accept) ? data.accept : [])
        .map(a => String(a || '').trim()).filter(Boolean)
        .map(line => {
            const parts = line.split(/\s+/);
            const name = (parts[0] || '').toLowerCase();
            const path = parts[1] && parts[1] !== '/' ? parts[1] : '';
            if (!name) return null;
            return path ? { host: name, path, strip: true } : { host: name };
        }).filter(Boolean);
    if (acceptAliases.length) host.accept = acceptAliases;
    if (tls) host.tls = tls;

    const prot = data.host_protected;
    if (prot && prot !== 'unknown') host.protected = prot;
    if ((data.host_not_found_page || '').trim()) host.not_found_page = data.host_not_found_page.trim();
    if (Array.isArray(data.host_bind) && data.host_bind.length) host.bind = data.host_bind.filter(Boolean);
    if (data.host_compression === true) host.compression = true;
    // Host-level body-size limit. `alaye.Limit` has only max_body_size — header
    // size is a GLOBAL setting (general.max_header_bytes), not a host one.
    if (data.host_max_body_size > 0) host.limits = { max_body_size: Number(data.host_max_body_size) };

    const routesInput = data.routes;
    if (Array.isArray(routesInput) && routesInput.length > 0) {
        host.routes = routesInput.map(r => buildRoute(r, data.host_type));
    } else if (data.host_type !== 'tcp' && data.host_type !== 'relay') {
        host.routes = [buildLegacyRoute(data)];
    }

    if (data.host_type === 'tcp' && data._tcp) {
        host.proxies = [buildTcpProxy(data._tcp)];
    }

    applyRelay(host, data);

    return host;
}

// applyRelay adds the relay blocks chosen in the domain step.
//   relay_mode = 'agent'  → this host is published through a remote relay:
//                            one agent block + an expose on the first route.
//   relay_mode = 'server' → this host serves a relay that agents dial.
// alaye/relay.go is the source of the field names.
function applyRelay(host, data) {
    const mode = data.relay_mode || '';
    if (mode === 'agent') {
        const name = (data.relay_agent_name || '').trim();
        const agent = { name, relay: (data.relay_agent_url || '').trim() };
        const secret = (data.relay_agent_enroll || '').trim();
        if (secret) agent.enroll = secret;
        if ((data.relay_agent_local || '').trim()) agent.local = data.relay_agent_local.trim();
        if (data.relay_agent_local_insecure === true) agent.local_insecure = true;
        host.agents = [agent];

        const id = (data.relay_expose_id || '').trim();
        if (id && Array.isArray(host.routes) && host.routes.length) {
            const ex = { id, via: name, path: data.relay_expose_path !== false, subdomain: data.relay_expose_subdomain === true };
            const domain = (host.domains || [])[0];
            if (domain) ex.local_host = domain;
            host.routes[0].exposes = [ex];
        }
    } else if (mode === 'server') {
        const relay = {
            name: (data.relay_server_name || 'agents').trim() || 'agents',
            listen: {
                address: (data.relay_server_address || '0.0.0.0').trim() || '0.0.0.0',
                port: Number(data.relay_server_port) || 8443,
                protocol: 'https',
            },
            auth: { method: 'enrollment', token: (data.relay_server_token || '').trim() },
            policy: {
                allow_http: data.relay_server_allow_http !== false,
                allow_subdomain: data.relay_server_allow_subdomain === true,
                max_agents: Number(data.relay_server_max_agents) || 100,
                max_streams: Number(data.relay_server_max_streams) || 1000,
            },
        };
        const tcp = _csv(data.relay_server_tcp_ports), udp = _csv(data.relay_server_udp_ports);
        if (tcp.length) relay.policy.allow_tcp_ports = tcp;
        if (udp.length) relay.policy.allow_udp_ports = udp;
        host.relays = [relay];
    }
}

function buildTcpProxy(tcp) {
    const proxy = { name: (tcp.name || '').trim(), enabled: 'on', listen: (tcp.listen || '').trim() };
    if (tcp.sni?.trim())             proxy.sni             = tcp.sni.trim();
    if (tcp.strategy?.trim())        proxy.strategy        = tcp.strategy.trim();
    if (tcp.max_connections > 0)     proxy.max_connections = Number(tcp.max_connections);
    if (tcp.proxy_protocol === true) proxy.proxy_protocol  = true;
    // UDP-specific fields
    if (tcp.protocol?.trim())        proxy.protocol        = tcp.protocol.trim();
    if (tcp.matcher?.trim())         proxy.matcher         = tcp.matcher.trim();
    if (tcp.session_ttl?.trim())     proxy.session_ttl     = tcp.session_ttl.trim();
    if (tcp.max_sessions > 0)        proxy.max_sessions    = Number(tcp.max_sessions);

    // backends is a flat array of Server objects — NOT wrapped in {server: ...}
    const servers = (tcp.backends || [])
        .filter(b => b?.address?.trim())
        .map(b => ({ address: b.address.trim(), weight: Number(b.weight) || 1 }));
    if (servers.length) proxy.backends = servers;

    const hcEnabled = tcp.hc_interval?.trim() || tcp.hc_send?.trim() || tcp.hc_expect?.trim();
    if (hcEnabled) {
        proxy.health_check = { enabled: 'on' };
        if (tcp.hc_interval?.trim()) proxy.health_check.interval = tcp.hc_interval.trim();
        if (tcp.hc_timeout?.trim())  proxy.health_check.timeout  = tcp.hc_timeout.trim();
        if (tcp.hc_send?.trim())     proxy.health_check.send     = tcp.hc_send.trim();
        if (tcp.hc_expect?.trim())   proxy.health_check.expect   = tcp.hc_expect.trim();
    }
    return proxy;
}

function buildRoute(r, hostType) {
    try {
        return buildRouteBlocks(r, hostType);
    } catch (err) {
        throw new Error(`Route "${r.path || '/'}": ${err.message}`);
    }
}

function buildRouteBlocks(r, hostType) {
    const route  = { enabled: 'on', path: (r.path || '/').trim() || '/' };
    const ed     = r.engineData || {};
    const engine = hostType || 'proxy';
    if      (engine === 'web')        route.web        = buildWebBlock(ed);
    else if (engine === 'proxy')      route.backends   = buildBackendBlock(ed);
    else if (engine === 'serverless') route.serverless = buildServerlessBlock(ed);
    applyExtras (route, r.extras   || {});
    applyAuth   (route, r.authData || {});
    applyHeaders(route, r.headers  || {});
    return route;
}

function buildWebBlock(data) {
    const web = { enabled: 'on' };
    if (data.web_static_on) { const root = (data.web_root || '').trim(); if (root) web.root = root; }
    if (data.web_spa)     web.spa      = 'on';
    if (data.web_listing) web.listing  = 'on';
    if (data.web_nocache) web.no_cache = 'on';
    if (data.web_index) {
        const idx = data.web_index.split(',').map(s => s.trim()).filter(Boolean);
        if (idx.length) web.index = idx;
    } else if (data.web_static_on) {
        web.index = ['index.html', 'index.htm', 'index.php', 'index.md', 'README.md'];
    }
    if (data.php_enabled) {
        const phpAddr = (data.php_address || '').trim();
        if (!phpAddr) throw new Error('PHP is enabled but no FastCGI address is set (e.g. 127.0.0.1:9000).');
        web.php = { enabled: 'on', address: phpAddr };
    }
    if (data.git_enabled) {
        web.git = { enabled: 'on', url: (data.git_url || '').trim(), branch: (data.git_branch || 'main').trim() };
        if (data.git_mode?.trim())              web.git.mode              = data.git_mode.trim();
        if (data.git_id?.trim())                web.git.id                = data.git_id.trim();
        if (data.git_secret?.trim())            web.git.secret            = data.git_secret.trim();
        if (data.git_interval?.trim())          web.git.interval          = data.git_interval.trim();
        if (data.git_work_dir?.trim())          web.git.work_dir          = data.git_work_dir.trim();
        if (data.git_sub_dir?.trim())           web.git.sub_dir           = data.git_sub_dir.trim();
        const authType = (data.git_auth_type || '').trim();
        if (authType) {
            web.git.auth = { type: authType };
            if (authType === 'basic') {
                web.git.auth.username = (data.git_auth_user || '').trim();
                web.git.auth.password = (data.git_auth_pass || '').trim();
            } else if (authType === 'ssh-key') {
                web.git.auth.ssh_key            = (data.git_ssh_key            || '').trim();
                web.git.auth.ssh_key_passphrase = (data.git_ssh_key_passphrase || '').trim();
            }
        }
    }
    if (Array.isArray(data.mounts) && data.mounts.length) {
        const mounts = data.mounts.map(m => {
            const mountPath = (m.path || '').trim();
            if (!mountPath) return null;
            const out = { path: mountPath };
            const root = (m.root || '').trim();
            if (root) out.root = root;
            if (m.git_enabled) {
                out.git = { enabled: 'on', url: (m.git_url || '').trim(), branch: (m.git_branch || 'main').trim() };
                if (m.git_mode?.trim())     out.git.mode     = m.git_mode.trim();
                if (m.git_id?.trim())       out.git.id       = m.git_id.trim();
                if (m.git_interval?.trim()) out.git.interval = m.git_interval.trim();
                if (m.git_secret?.trim())   out.git.secret   = m.git_secret.trim();
                const authType = (m.git_auth_type || '').trim();
                if (authType) {
                    out.git.auth = { type: authType };
                    if (authType === 'basic') {
                        out.git.auth.username = (m.git_auth_user || '').trim();
                        out.git.auth.password = (m.git_auth_pass || '').trim();
                    } else if (authType === 'ssh-key') {
                        out.git.auth.ssh_key = (m.git_ssh_key || '').trim();
                        if (m.git_ssh_key_passphrase?.trim()) out.git.auth.ssh_key_passphrase = m.git_ssh_key_passphrase.trim();
                    }
                }
            }
            return out;
        }).filter(Boolean);
        if (mounts.length) web.mounts = mounts;
    }
    if (data.markdown_enabled) {
        web.markdown = { enabled: 'on' };
        if (data.markdown_view === 'browse') web.markdown.view = 'browse';
        if (data.markdown_toc)    web.markdown.toc    = 'on';
        if (data.markdown_unsafe) web.markdown.unsafe = 'on';
        if (data.markdown_highlight) {
            web.markdown.highlight = { enabled: 'on' };
            const theme = (data.markdown_highlight_theme || '').trim();
            if (theme) web.markdown.highlight.theme = theme;
        }
        if (data.markdown_extensions?.trim())
            web.markdown.extensions = data.markdown_extensions.split(',').map(s => s.trim()).filter(Boolean);
        if (data.markdown_template?.trim()) web.markdown.template = data.markdown_template.trim();
    }
    if (data.nonce_enabled) {
        const endpoints = (data.nonce_endpoints || '').split(',').map(s => s.trim()).filter(Boolean);
        if (!endpoints.length) throw new Error('Nonce is enabled but no endpoint is set.');
        web.nonce = { enabled: 'on', endpoints };
    }
    return web;
}

function buildBackendBlock(data) {
    const strategy = data.lb_strategy || 'round_robin';
    let servers = [];
    try { const raw = data.backends_list; servers = typeof raw === 'string' ? JSON.parse(raw) : (Array.isArray(raw) ? raw : []); } catch { servers = []; }
    servers = servers.filter(s => s?.address?.trim()).map(s => {
        const out = { address: s.address.trim(), weight: Number(s.weight) || 1 };
        const mc = Number(s.max_connections);
        if (mc > 0) out.max_connections = mc;
        return out;
    });
    // Only a user-enabled tunnel may contribute via/tunnel values. This keeps
    // stale draft/admin values from turning into a validation error for a host
    // that never selected SOCKS5.
    const tunnelEnabled = data.tunnel_enabled === true ||
        (data.tunnel_enabled === undefined && !!(data.backend_via || data.backend_tunnel));
    const via    = tunnelEnabled ? (data.backend_via    || '').trim() : '';
    const tunnel = tunnelEnabled ? (data.backend_tunnel || '').trim() : '';
    if (via && tunnel) {
        throw new Error('Set either a named tunnel (via) or an inline tunnel URL — not both. ' +
            'Define shared tunnels globally and reference them by name.');
    }
    // A tunnelled backend needs no server list: the tunnel is the upstream.
    if (!servers.length && !via && !tunnel) throw new Error('Add at least one backend address.');
    const block = { enabled: 'on', strategy, servers };
    if (via)          block.via        = via;
    else if (tunnel)  block.tunnel     = tunnel;   // mutually exclusive in alaye
    if (data.backend_idempotent) block.idempotent = true;
    const keysRaw = (data.backend_keys || '').trim();
    if (keysRaw) block.keys = keysRaw.split(',').map(s => s.trim()).filter(Boolean);
    return block;
}

function buildServerlessBlock(data) {
    const block = { enabled: 'on' };

    // Artifact root: where worker scripts and static assets are resolved from.
    if ((data.serverless_root || '').trim()) block.root = data.serverless_root.trim();

    // Git block for serverless (code source for workers)
    if (data.serverless_git_enabled) {
        const url = (data.serverless_git_url || '').trim();
        const id  = (data.serverless_git_id  || '').trim();
        if (!url) throw new Error('Serverless Git is enabled but no repository URL is set.');
        if (!id)  throw new Error('Serverless Git is enabled but no deploy ID is set (git.id is required).');
        // Git.Validate needs a pull interval (or a push secret); serverless git is
        // always pull-based, so default the poll interval.
        const interval = (data.serverless_git_interval || '').trim() || '5m';
        block.git = { enabled: 'on', url, id, branch: (data.serverless_git_branch || '').trim() || 'main', interval };
        const authType = (data.serverless_git_auth_type || '').trim();
        if (authType) {
            block.git.auth = { type: authType };
            if (authType === 'basic') {
                block.git.auth.username = (data.serverless_git_auth_user || '').trim();
                block.git.auth.password = (data.serverless_git_auth_pass || '').trim();
            } else if (authType === 'ssh-key') {
                block.git.auth.ssh_key            = (data.serverless_git_ssh_key || '').trim();
                block.git.auth.ssh_key_passphrase = (data.serverless_git_ssh_pass || '').trim();
            }
        }
    }

    // Replay proxies — JSON key is "replay" (not "rests")
    let replays = [];
    try {
        const raw = data.serverless_rests;  // internal draft key keeps "rests" for backwards compat
        replays = typeof raw === 'string' ? JSON.parse(raw) : (Array.isArray(raw) ? raw : []);
    } catch { replays = []; }
    const builtReplay = replays.map(r => {
        if (!r.name?.trim()) throw new Error('Every REST proxy needs a name.');
        const entry = { name: r.name.trim(), enabled: 'on' };
        if (r.url?.trim()) {
            entry.url = r.url.trim();
        } else {
            // Relay mode: the client names the URL, within these domains.
            entry.allowed_domains = (r.allowed_domains || []).map(d => String(d).trim()).filter(Boolean);
            if (!entry.allowed_domains.length) throw new Error(`REST proxy "${entry.name}" needs a URL or allowed domains.`);
        }
        if ((r.methods || []).length) entry.methods = r.methods;
        if (r.timeout?.trim())        entry.timeout = r.timeout.trim();
        if (r.referer_mode)           entry.referer_mode = r.referer_mode;
        if (r.referer_value?.trim())  entry.referer_value = r.referer_value.trim();
        if (r.forward_query)          entry.forward_query = 'on';
        if (r.strip_headers)          entry.strip_headers = 'on';
        const headers = {};
        (r.headers || []).forEach(h => { const k = (h.key || '').trim(), v = (h.value || '').trim(); if (k) headers[k] = v; });
        if (Object.keys(headers).length) entry.headers = headers;
        return entry;
    });
    if (builtReplay.length) block.replay = builtReplay;

    // Workers
    let workers = [];
    try {
        const raw = data.serverless_workers;
        workers = typeof raw === 'string' ? JSON.parse(raw) : (Array.isArray(raw) ? raw : []);
    } catch { workers = []; }
    const builtWorkers = workers.map(w => {
        const name = String(w.name || '').trim();
        if (!name) throw new Error('Every worker needs a name.');
        let command;
        if (Array.isArray(w.command)) {
            command = w.command.map(v => String(v).trim()).filter(Boolean);
        } else {
            command = splitCommand(w.command);
        }
        if (!command.length) throw new Error(`Worker "${name}" needs a command.`);
        const entry = { name, command };
        if (w.landlock !== false)    entry.landlock  = 'on';
        if (w.background)       entry.background = true;
        if (w.run_once)         entry.run_once   = true;
        if (w.restart?.trim())  entry.restart    = w.restart.trim();
        if (w.schedule?.trim()) entry.schedule   = w.schedule.trim();
        if (w.timeout?.trim())  entry.timeout    = w.timeout.trim();
        if (w.engine?.trim())   entry.engine     = w.engine.trim();
        return entry;
    }).filter(Boolean);
    if (builtWorkers.length) block.workers = builtWorkers;

    return block;
}

function applyExtras(route, data) {
    // Route-level env map — injected into worker processes (and available to
    // serverless replay proxies).
    const envVars = _kvNL(data.env_vars, 'Environment variables');
    if (Object.keys(envVars).length) route.env = envVars;
    if (data.cache_enabled) {
        route.cache = { enabled: 'on', driver: data.cache_driver || 'memory', ttl: data.cache_ttl || '5m' };
        if (data.cache_driver === 'redis') {
            route.cache.redis = {
                host:       (data.cache_redis_host   || 'localhost').trim(),
                port:       Number(data.cache_redis_port) || 6379,
                password:   (data.cache_redis_pass   || '').trim(),
                db:         Number(data.cache_redis_db) || 0,
                key_prefix: (data.cache_redis_prefix || 'agbero:cache:').trim(),
            };
        }
        if (data.cache_driver === 'memory' && Number(data.cache_memory_items) > 0) {
            route.cache.memory = { max_items: Number(data.cache_memory_items) };
        }
        if (data.cache_policy_enabled) {
            // JSON/HCL block name is `policy` (alaye/cache.go: TTLPolicy `hcl:"policy,block"`).
            route.cache.policy = { enabled: 'on', default: (data.cache_policy_default || '1m').trim() };
            const scope = _csv(data.cache_policy_scope);
            if (scope.length) route.cache.policy.key_scope = scope;
        }
    }
    if (data.cors_enabled) {
        const origins = (data.cors_origins || '*').split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
        route.cors = { enabled: 'on', allowed_origins: origins, allowed_methods: ['GET','POST','PUT','DELETE','OPTIONS'], allowed_headers: ['*'] };
        const methods = _csv(data.cors_methods);
        const headers = _csv(data.cors_headers);
        const exposed = _csv(data.cors_exposed);
        if (methods.length) route.cors.allowed_methods = methods;
        if (headers.length) route.cors.allowed_headers = headers;
        if (exposed.length) route.cors.exposed_headers = exposed;
        if (Number(data.cors_max_age) > 0) route.cors.max_age = Number(data.cors_max_age);
        if (data.cors_credentials) route.cors.allow_credentials = true;
    }
    if (data.rate_enabled) {
        route.rate_limit = { enabled: 'on' };
        if (data.rate_ignore_global)      route.rate_limit.ignore_global = true;
        if (data.rate_use_policy?.trim()) route.rate_limit.use_policy   = data.rate_use_policy.trim();
        const rateKey = ((data.rate_key === 'custom' ? data.rate_key_custom : data.rate_key) || '').trim() || 'ip';
        const reqs  = Number(data.rate_requests) || 100;
        const burst = Number(data.rate_burst) || 0;
        // alaye.RateRule.Validate rejects burst < requests (0 means "same as requests").
        if (burst > 0 && burst < reqs) {
            throw new Error(`Rate limit burst (${burst}) cannot be smaller than the request count (${reqs}). ` +
                'Leave burst empty to use the request count, or set it equal or higher.');
        }
        route.rate_limit.rule = { enabled: 'on', requests: reqs, window: (data.rate_window || '1m').trim(), burst, key: rateKey };
    }
    // Compression: gzip | brotli. The panel's switch drives `compression_on`;
    // legacy `gzip_enabled` and a bare `compression_type` are still honoured.
    const hasToggle = Object.prototype.hasOwnProperty.call(data, 'compression_on');
    const compOn = hasToggle
        ? !!data.compression_on
        : (!!data.compression_type && data.compression_type !== 'off') || !!data.gzip_enabled;
    if (compOn) {
        route.compression = { enabled: 'on', type: (data.compression_type || 'gzip').trim() };
        const lvl = Number(data.compression_level);
        if (lvl > 0) route.compression.level = lvl;
    }
    if (data.firewall_enabled) {
        route.firewall = { enabled: 'on' };
        if (data.firewall_ignore_global) route.firewall.ignore_global = true;
        const rules = _csv(data.firewall_apply_rules);
        if (rules.length) route.firewall.apply_rules = rules;
    }
    if (data.waf_enabled) {
        route.waf = { enabled: 'on' };
        if (data.waf_ignore_global) route.waf.ignore_global = true;
        if (data.waf_mode?.trim())  route.waf.mode = data.waf_mode.trim();
        const dirs = String(data.waf_directives || '').split('\n').map(s => s.trim()).filter(Boolean);
        if (dirs.length) route.waf.directives = dirs;
    }
    if (data.errorpages_enabled) {
        const pages = _kvLines(data.errorpages_pages, 'Error pages');
        route.error_pages = {};
        if (Object.keys(pages).length) route.error_pages.pages = pages;
        if (data.errorpages_default?.trim()) route.error_pages.default = data.errorpages_default.trim();
        if (!Object.keys(route.error_pages).length) throw new Error('Error pages are enabled but no page is set.');
    }
    if (data.health_enabled) {
        route.health_check = { enabled: 'on', path: (data.health_path || '/health').trim(), interval: (data.health_interval || '10s').trim(), timeout: (data.health_timeout || '5s').trim() };
        if (data.health_threshold > 0)   route.health_check.threshold             = Number(data.health_threshold);
        if (data.health_accel)           route.health_check.accelerated_probing   = true;
        if (data.health_synthetic)       route.health_check.synthetic_when_idle   = true;
    }
    if (data.cb_enabled) {
        route.circuit_breaker = { enabled: 'on', threshold: Number(data.cb_threshold) || 5, duration: (data.cb_duration || '30s').trim() };
    }
    if (data.timeouts_enabled) {
        route.timeouts = { enabled: 'on' };
        if (data.timeout_request?.trim()) route.timeouts.request = data.timeout_request.trim();
    }
    if (data.allowed_ips?.trim())
        route.allowed_ips = data.allowed_ips.split(',').map(s => s.trim()).filter(Boolean);
    const prefixes = _csv(data.strip_prefixes);
    const badPrefix = prefixes.find(p => !p.startsWith('/'));
    if (badPrefix) throw new Error(`Strip prefix "${badPrefix}" must start with /.`);
    if (prefixes.length) route.strip_prefixes = prefixes;
    if (Array.isArray(data.rewrites) && data.rewrites.length) {
        const rw = data.rewrites.filter(r => r.pattern?.trim() || r.target?.trim());
        if (rw.some(r => !r.pattern?.trim() || !r.target?.trim())) throw new Error('Every rewrite needs both a pattern and a target.');
        if (rw.length) route.rewrites = rw.map(r => ({ pattern: r.pattern.trim(), target: r.target.trim() }));
    }
    // Fallback — alaye.Fallback{Enabled, Type, StatusCode, Body, ContentType,
    // RedirectURL, ProxyURL, CacheTTL}. `type` is REQUIRED by Fallback.Validate(),
    // so it must always be emitted: static needs body, redirect needs redirect_url,
    // proxy needs proxy_url. There is no `timeout` field.
    if (data.fallback_enabled) {
        const ftype = (data.fallback_type || 'proxy').trim();
        const furl  = (data.fallback_url  || '').trim();
        route.fallback = { enabled: 'on', type: ftype };
        if (ftype === 'proxy' && furl)         route.fallback.proxy_url    = furl;
        if (ftype === 'redirect' && furl)      route.fallback.redirect_url = furl;
        if (ftype === 'static') {
            route.fallback.body        = (data.fallback_body || '').trim();
            route.fallback.status_code = Number(data.fallback_status_code) || 503;
            if (data.fallback_content_type?.trim())
                route.fallback.content_type = data.fallback_content_type.trim();
        }
        if (Number(data.fallback_cache_ttl) > 0)
            route.fallback.cache_ttl = Number(data.fallback_cache_ttl);
    }
    // Wasm — alaye.Wasm{ Enabled, Module, Config map, MaxBodySize, Access []string }
    if (data.wasm_enabled) {
        const mod = (data.wasm_module || '').trim();
        if (!mod) throw new Error('Wasm is enabled but no module path is set.');
        const access = [
            data.wasm_access_headers ? 'headers' : null,
            data.wasm_access_body    ? 'body'    : null,
            data.wasm_access_method  ? 'method'  : null,
            data.wasm_access_uri     ? 'uri'     : null,
            data.wasm_access_config  ? 'config'  : null,
        ].filter(Boolean);
        route.wasm = { enabled: 'on', module: mod, access };
        if (data.wasm_max_body > 0) route.wasm.max_body_size = Number(data.wasm_max_body);
    }
}

function applyAuth(route, data) {
    const basicRealm = (data.basic_realm || '').trim();
    const basicUsers = (data.basic_users || '').split(/\n+/).map(s => s.trim()).filter(Boolean);
    if (data.basic_enabled || basicRealm || basicUsers.length) {
        route.basic_auth = route.basic_auth || {};
        if (basicUsers.length) route.basic_auth.users = basicUsers;
        if (basicRealm) route.basic_auth.realm = basicRealm;
        // Only assert "on" when users exist: writing `enabled = off` for a
        // realm-only block rewrote the host on every save.
        if (data.basic_enabled && basicUsers.length) route.basic_auth.enabled = 'on';
    }
    if (data.jwt_enabled) {
        route.jwt_auth = { enabled: 'on', secret: (data.jwt_secret || '').trim() };
        if (data.jwt_issuer?.trim())   route.jwt_auth.issuer   = data.jwt_issuer.trim();
        // Audience is enforced server-side (invalid_audience) — the wizard could
        // not express it before, so shared-secret deployments had no audience check.
        if (data.jwt_audience?.trim()) route.jwt_auth.audience = data.jwt_audience.trim();
        // JSON tag is `claim_map` (alaye/auth_jwt.go); `claims_to_headers` is the
        // HCL attribute name only — using it in JSON dropped the whole map.
        const claims = _kvLines(data.jwt_claims, 'Claims to headers');
        if (Object.keys(claims).length) route.jwt_auth.claim_map = claims;
    }
    if (data.forward_enabled) {
        const forwardURL = (data.forward_url || '').trim();
        if (!isHidden(forwardURL) && !/^https?:\/\//i.test(forwardURL)) {
            throw new Error('Forward Auth URL must start with http:// or https://');
        }
        route.forward_auth = {
            enabled:    'on',
            url:        forwardURL,
            on_failure: (data.forward_on_failure || 'deny').trim(),
            timeout:    (data.forward_timeout || '10s').trim(),
        };
        // Required when the auth service lives on a private network.
        if (data.forward_allow_private) route.forward_auth.allow_private = true;
    }
    if (data.oauth_enabled) {
        // JSON key is `oauth` (alaye/route.go: json:"oauth"); the HCL block is
        // `o_auth`. Using the HCL name here made the whole block vanish silently
        // on POST, leaving the route unauthenticated.
        route.oauth = {
            enabled:       'on',
            provider:      (data.oauth_provider      || '').trim(),
            client_id:     (data.oauth_client_id     || '').trim(),
            client_secret: (data.oauth_client_secret || '').trim(),
            redirect_url:  (data.oauth_redirect_url  || '').trim(),
            cookie_secret: (data.oauth_cookie_secret || '').trim(),
        };
        if (data.oauth_auth_url?.trim())      route.oauth.auth_url     = data.oauth_auth_url.trim();
        if (data.oauth_token_url?.trim())     route.oauth.token_url    = data.oauth_token_url.trim();
        if (data.oauth_user_api_url?.trim())  route.oauth.user_api_url = data.oauth_user_api_url.trim();
        if (data.oauth_scopes?.trim())
            route.oauth.scopes = data.oauth_scopes.split(',').map(s => s.trim()).filter(Boolean);
        if (data.oauth_email_domains?.trim())
            route.oauth.email_domains = data.oauth_email_domains.split(',').map(s => s.trim()).filter(Boolean);
    }
}

function applyHeaders(route, data) {
    // A row that was added but never filled in has an empty name.
    const named  = m => Object.fromEntries(Object.entries(m || {}).map(([k, v]) => [k.trim(), v]).filter(([k]) => k));
    const clean  = side => ({ set: named(side?.set), add: named(side?.add), remove: (side?.remove || []).map(n => n.trim()).filter(Boolean) });
    const req    = clean(data.request), resp = clean(data.response);
    const filled = side => Object.keys(side.set).length || Object.keys(side.add).length || side.remove.length;
    const hasReq = filled(req), hasResp = filled(resp);
    if (!hasReq && !hasResp) return;
    route.headers = { enabled: 'on' };
    if (hasReq) {
        route.headers.request = { enabled: 'on' };
        if (Object.keys(req.set  || {}).length) route.headers.request.set    = req.set;
        if (Object.keys(req.add  || {}).length) route.headers.request.add    = req.add;
        if ((req.remove || []).length)          route.headers.request.remove = req.remove;
    }
    if (hasResp) {
        route.headers.response = { enabled: 'on' };
        if (Object.keys(resp.set  || {}).length) route.headers.response.set    = resp.set;
        if (Object.keys(resp.add  || {}).length) route.headers.response.add    = resp.add;
        if ((resp.remove || []).length)          route.headers.response.remove = resp.remove;
    }
}

function buildLegacyRoute(data) {
    const route = { enabled: 'on', path: (data.route_path || '/').trim() || '/' };
    const hostType = data.host_type || 'proxy';
    if      (hostType === 'web')        route.web        = buildWebBlock(data);
    else if (hostType === 'proxy')      route.backends   = buildBackendBlock(data);
    else if (hostType === 'serverless') route.serverless = buildServerlessBlock(data);
    applyExtras (route, data);
    applyAuth   (route, data);
    applyHeaders(route, data);
    return route;
}

// _csv splits a comma/newline separated string into trimmed non-empty parts.
function _csv(s) {
    return String(s || '').split(/[\n,]+/).map(v => v.trim()).filter(Boolean);
}

// _kvNL parses "key=value" pairs separated by newlines only (values may contain
// commas). Used for env maps.
function _kvNL(s, label) {
    const out = {};
    String(s || '').split('\n').forEach(pair => {
        if (!pair.trim()) return;
        const i = pair.indexOf('=');
        if (i < 1) throw new Error(`${label}: "${pair.trim()}" is not a name=value pair.`);
        const k = pair.slice(0, i).trim();
        const v = pair.slice(i + 1).trim();
        if (k) out[k] = v;
    });
    return out;
}

// _kvLines is _kvNL but also accepts comma-separated pairs — used for claim and
// error-page maps, which are short and comma-friendly.
function _kvLines(s, label) {
    const out = {};
    String(s || '').split(/[\n,]+/).forEach(pair => {
        if (!pair.trim()) return;
        const i = pair.indexOf('=');
        if (i < 1) throw new Error(`${label}: "${pair.trim()}" is not a name=value pair.`);
        const k = pair.slice(0, i).trim();
        const v = pair.slice(i + 1).trim();
        if (k) out[k] = v;
    });
    return out;
}
