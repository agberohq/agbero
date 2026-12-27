/**
 * js/host-draft.js — hostToDraft(host) → add-host wizard draft.
 *
 * The inverse of host-builder.js#buildHostConfig, so an existing host can be
 * edited in the form. It is deliberately not trusted on its own: the caller
 * rebuilds the config from this draft and lets the server render both the
 * original and the rebuilt host (previewHost). The form only opens when the
 * two renders are identical, so editing in the form can never silently drop a
 * setting the form does not model. See formEditCheck() below.
 */

const on = v => v === true || v === 'on' || v === 'true';
const csv = a => (Array.isArray(a) ? a : []).filter(Boolean).join(', ');
const kvLines = m => Object.entries(m || {}).map(([k, v]) => `${k}=${v}`).join('\n');
const DEFAULT_INDEX = ['index.html', 'index.htm', 'index.php', 'index.md', 'README.md'];

function hostType(h) {
    const routes = h.routes || [];
    if (!routes.length && (h.proxies || []).length) return 'tcp';
    const r = routes[0] || {};
    if (on(r.serverless?.enabled)) return 'serverless';
    if (r.web && (r.web.root || on(r.web.markdown?.enabled) || on(r.web.git?.enabled) || on(r.web.php?.enabled) || r.web.mounts?.length)) return 'web';
    if ((h.relays || []).length && !routes.length) return 'relay';
    return r.backends?.servers?.length || r.backends?.via || r.backends?.tunnel ? 'proxy' : (r.web ? 'web' : 'proxy');
}

function gitDraft(g, p) {
    if (!on(g?.enabled)) return {};
    const d = { [p + 'enabled']: true, [p + 'url']: g.url || '', [p + 'branch']: g.branch || '', [p + 'id']: g.id || '', [p + 'interval']: g.interval || '' };
    if (p === 'git_') Object.assign(d, { git_mode: g.mode || '', git_secret: g.secret || '', git_work_dir: g.work_dir || '', git_sub_dir: g.sub_dir || '' });
    const a = g.auth || {};
    if (a.type) {
        d[p + 'auth_type'] = a.type;
        d[p + 'auth_user'] = a.username || '';
        d[p + 'auth_pass'] = a.password || '';
        if (p === 'git_') { d.git_ssh_key = a.ssh_key || ''; d.git_ssh_key_passphrase = a.ssh_key_passphrase || ''; }
        else { d.serverless_git_ssh_key = a.ssh_key || ''; d.serverless_git_ssh_pass = a.ssh_key_passphrase || ''; }
    }
    return d;
}

function engineDraft(r, type) {
    if (type === 'web') {
        const w = r.web || {};
        const md = w.markdown || {};
        const idx = w.index || [];
        const d = {
            web_static_on: !!w.root, web_root: w.root || '', web_spa: on(w.spa), web_listing: on(w.listing), web_nocache: on(w.no_cache),
            web_index: w.root && idx.join(',') === DEFAULT_INDEX.join(',') ? '' : idx.join(','),
            php_enabled: on(w.php?.enabled), php_address: w.php?.address || '',
            markdown_enabled: on(md.enabled), markdown_view: md.view || '', markdown_toc: on(md.toc), markdown_unsafe: on(md.unsafe),
            markdown_highlight: on(md.highlight?.enabled), markdown_highlight_theme: md.highlight?.theme || '',
            markdown_extensions: csv(md.extensions), markdown_template: md.template || '',
            nonce_enabled: on(w.nonce?.enabled), nonce_endpoints: csv(w.nonce?.endpoints),
            ...gitDraft(w.git, 'git_'),
        };
        if ((w.mounts || []).length) d.mounts = w.mounts.map(m => ({ path: m.path || '', root: m.root || '', ...gitDraft(m.git, 'git_') }));
        return d;
    }
    if (type === 'serverless') {
        const s = r.serverless || {};
        return {
            serverless_root: s.root || '',
            ...gitDraft(s.git, 'serverless_git_'),
            serverless_rests: (s.replay || []).map(x => ({
                name: x.name || '', url: x.url || '', allowed_domains: x.allowed_domains || [], methods: x.methods || [],
                timeout: x.timeout || '', referer_mode: x.referer_mode || '', referer_value: x.referer_value || '',
                forward_query: on(x.forward_query), strip_headers: on(x.strip_headers),
                headers: Object.entries(x.headers || {}).map(([key, value]) => ({ key, value })),
            })),
            serverless_workers: (s.workers || []).map(w => ({
                name: w.name || '', command: w.command || [], landlock: on(w.landlock), background: !!w.background, run_once: !!w.run_once,
                restart: w.restart || '', schedule: w.schedule || '', timeout: w.timeout || '', engine: w.engine || '',
            })),
        };
    }
    const b = r.backends || {};
    return {
        lb_strategy: b.strategy || 'round_robin',
        backends_list: (b.servers || []).map(s => ({ address: s.address || '', weight: s.weight || 1, max_connections: s.max_connections || 0 })),
        tunnel_enabled: !!(b.via || b.tunnel), backend_via: b.via || '', backend_tunnel: b.tunnel || '',
        backend_idempotent: !!b.idempotent, backend_keys: csv(b.keys),
    };
}

// The key as the form's select shows it: '' is the client IP.
function rateKey(key) {
    if (!key || key === 'ip') return '';
    return ['header:X-API-Key', 'header:Authorization'].includes(key) ? key : 'custom';
}

function extrasDraft(r) {
    const c = r.cache || {}, co = r.cors || {}, rl = r.rate_limit || {}, rule = rl.rule || {}, cp = r.compression || {};
    const fb = r.fallback || {}, hc = r.health_check || {}, wasm = r.wasm || {}, acc = wasm.access || [];
    return {
        env_vars: kvLines(r.env),
        cache_enabled: on(c.enabled), cache_driver: c.driver || 'memory', cache_ttl: c.ttl || '',
        cache_redis_host: c.redis?.host || '', cache_redis_port: c.redis?.port || '', cache_redis_pass: c.redis?.password || '',
        cache_redis_db: c.redis?.db || 0, cache_redis_prefix: c.redis?.key_prefix || '', cache_memory_items: c.memory?.max_items || 0,
        cache_policy_enabled: on(c.policy?.enabled), cache_policy_default: c.policy?.default || '', cache_policy_scope: csv(c.policy?.key_scope),
        cors_enabled: on(co.enabled), cors_origins: (co.allowed_origins || []).join(', '), cors_methods: csv(co.allowed_methods),
        cors_headers: csv(co.allowed_headers), cors_exposed: csv(co.exposed_headers), cors_max_age: co.max_age || 0, cors_credentials: !!co.allow_credentials,
        rate_enabled: on(rl.enabled), rate_ignore_global: !!rl.ignore_global, rate_use_policy: rl.use_policy || '',
        rate_key: rateKey(rule.key), rate_key_custom: rateKey(rule.key) === 'custom' ? rule.key : '',
        rate_requests: rule.requests || 0, rate_window: rule.window || '', rate_burst: rule.burst || 0,
        compression_on: on(cp.enabled), compression_type: cp.type || 'gzip', compression_level: cp.level || 0,
        firewall_enabled: on(r.firewall?.enabled), firewall_ignore_global: !!r.firewall?.ignore_global, firewall_apply_rules: csv(r.firewall?.apply_rules),
        waf_enabled: on(r.waf?.enabled), waf_ignore_global: !!r.waf?.ignore_global, waf_mode: r.waf?.mode || '', waf_directives: (r.waf?.directives || []).join('\n'),
        errorpages_enabled: !!(r.error_pages && (Object.keys(r.error_pages.pages || {}).length || r.error_pages.default)),
        errorpages_pages: kvLines(r.error_pages?.pages), errorpages_default: r.error_pages?.default || '',
        health_enabled: on(hc.enabled), health_path: hc.path || '', health_interval: hc.interval || '', health_timeout: hc.timeout || '',
        health_threshold: hc.threshold || 0, health_accel: !!hc.accelerated_probing, health_synthetic: !!hc.synthetic_when_idle,
        cb_enabled: on(r.circuit_breaker?.enabled), cb_threshold: r.circuit_breaker?.threshold || 0, cb_duration: r.circuit_breaker?.duration || '',
        timeouts_enabled: on(r.timeouts?.enabled), timeout_request: r.timeouts?.request || '',
        allowed_ips: csv(r.allowed_ips), strip_prefixes: csv(r.strip_prefixes),
        rewrites: (r.rewrites || []).map(x => ({ pattern: x.pattern || '', target: x.target || '' })),
        fallback_enabled: on(fb.enabled), fallback_type: fb.type || 'proxy', fallback_url: fb.proxy_url || fb.redirect_url || '',
        fallback_body: fb.body || '', fallback_status_code: fb.status_code || 0, fallback_content_type: fb.content_type || '', fallback_cache_ttl: fb.cache_ttl || 0,
        wasm_enabled: on(wasm.enabled), wasm_module: wasm.module || '', wasm_max_body: wasm.max_body_size || 0,
        wasm_access_headers: acc.includes('headers'), wasm_access_body: acc.includes('body'), wasm_access_method: acc.includes('method'),
        wasm_access_uri: acc.includes('uri'), wasm_access_config: acc.includes('config'),
    };
}

function authDraft(r) {
    const b = r.basic_auth || {}, j = r.jwt_auth || {}, f = r.forward_auth || {}, o = r.oauth || {};
    return {
        basic_enabled: on(b.enabled), basic_users: (b.users || []).join('\n'), basic_realm: b.realm || '',
        jwt_enabled: on(j.enabled), jwt_secret: j.secret || '', jwt_issuer: j.issuer || '', jwt_audience: j.audience || '', jwt_claims: kvLines(j.claim_map),
        forward_enabled: on(f.enabled), forward_url: f.url || '', forward_on_failure: f.on_failure || '', forward_timeout: f.timeout || '', forward_allow_private: !!f.allow_private,
        oauth_enabled: on(o.enabled), oauth_provider: o.provider || '', oauth_client_id: o.client_id || '', oauth_client_secret: o.client_secret || '',
        oauth_redirect_url: o.redirect_url || '', oauth_cookie_secret: o.cookie_secret || '', oauth_auth_url: o.auth_url || '',
        oauth_token_url: o.token_url || '', oauth_user_api_url: o.user_api_url || '', oauth_scopes: csv(o.scopes), oauth_email_domains: csv(o.email_domains),
    };
}

function headersDraft(r) {
    const h = r.headers || {};
    const side = s => ({ set: { ...(s?.set || {}) }, add: { ...(s?.add || {}) }, remove: [...(s?.remove || [])] });
    return { request: side(h.request), response: side(h.response) };
}

export function hostToDraft(host) {
    const h = host || {};
    const type = hostType(h);
    const tls = h.tls || {};
    const mode = tls.mode === 'letsencrypt' ? 'auto' : (tls.mode || '');
    const d = {
        domain: (h.domains || [])[0] || '',
        // The form edits one name; the host's other domains ride along unchanged.
        extra_domains: (h.domains || []).slice(1),
        accept: (h.accept || []).map(a => {
            if (typeof a === 'string') return a;
            if (!a || !a.host) return '';
            return a.host + (a.path && a.path !== '/' ? ' ' + a.path : '');
        }).filter(Boolean),
        host_type: type,
        tls_mode: mode,
        tls_le_email: tls.lets_encrypt?.email || '', tls_le_staging: on(tls.lets_encrypt?.staging) ? 'on' : 'off',
        tls_cert: tls.local?.cert_file || '', tls_key: tls.local?.key_file || '', tls_ca_root: tls.custom_ca?.root || '',
        tls_client_auth: tls.client_auth || '', tls_client_cas: tls.client_cas || [],
        host_protected: h.protected && h.protected !== 'unknown' ? (on(h.protected) ? 'on' : 'off') : 'unknown',
        host_not_found_page: h.not_found_page || '', host_bind: h.bind || [], host_compression: !!h.compression,
        host_max_body_size: h.limits?.max_body_size || 0,
    };
    const agent = (h.agents || [])[0];
    const relay = (h.relays || [])[0];
    if (agent) {
        const ex = (h.routes || []).flatMap(r => r.exposes || [])[0] || {};
        Object.assign(d, {
            relay_mode: 'agent', relay_agent_name: agent.name || '', relay_agent_url: agent.relay || '',
            relay_agent_enroll: agent.enroll || agent.token || '', relay_agent_local: agent.local || '',
            relay_agent_local_insecure: !!agent.local_insecure, relay_expose_id: ex.id || '',
            relay_expose_path: ex.path !== false, relay_expose_subdomain: !!ex.subdomain,
        });
    } else if (relay) {
        const p = relay.policy || {};
        Object.assign(d, {
            relay_mode: 'server', relay_server_name: relay.name || 'agents', relay_server_address: relay.listen?.address || '',
            relay_server_port: relay.listen?.port || 8443, relay_server_token: relay.auth?.token || '',
            relay_server_allow_http: p.allow_http !== false, relay_server_allow_subdomain: !!p.allow_subdomain,
            relay_server_tcp_ports: csv(p.allow_tcp_ports), relay_server_udp_ports: csv(p.allow_udp_ports),
            relay_server_max_agents: p.max_agents || 100, relay_server_max_streams: p.max_streams || 1000,
        });
    }
    if (type === 'tcp') {
        const p = (h.proxies || [])[0] || {}, hc = p.health_check || {};
        d._tcp = {
            name: p.name || '', listen: p.listen || '', sni: p.sni || '', strategy: p.strategy || '', max_connections: p.max_connections || 0,
            proxy_protocol: !!p.proxy_protocol, protocol: p.protocol || '', matcher: p.matcher || '', session_ttl: p.session_ttl || '',
            max_sessions: p.max_sessions || 0, backends: (p.backends || []).map(b => ({ address: b.address || '', weight: b.weight || 1 })),
            ...(on(hc.enabled) ? { hc_interval: hc.interval || '', hc_timeout: hc.timeout || '', hc_send: hc.send || '', hc_expect: hc.expect || '' } : {}),
        };
    } else {
        d._routes = (h.routes || []).map((r, i) => ({
            id: 'r' + i + Math.random().toString(36).slice(2, 6), path: r.path || '/',
            engineData: engineDraft(r, type === 'relay' ? 'proxy' : type), extras: extrasDraft(r), authData: authDraft(r),
            headers: headersDraft(r), rewrites: [],
        }));
    }
    return d;
}

// formEditCheck decides whether a host can be edited in the form without loss.
// The rebuilt config is compared by the server against the host as stored, so the
// redacted copy the admin read (secrets are "***") can never leak into the check.
export async function formEditCheck(api, buildHostConfig, domain, host) {
    const draft = hostToDraft(host);
    let rebuilt;
    try {
        rebuilt = buildHostConfig({ ...draft, routes: draft._routes, _tcp: draft._tcp });
    } catch (e) {
        return { ok: false, draft, reason: e.message, diff: [] };
    }
    const check = await api.compareHostForm(domain, rebuilt);
    if (check?.identical) return { ok: true, draft };
    if (check?.error) return { ok: false, draft, reason: check.error, diff: check.diff || [] };
    return { ok: false, draft, reason: 'the form does not model every setting in this host', diff: check?.diff || [] };
}
