/**
 * pages/search.js — grouped admin search.
 *
 * Built on Oja's client-side Search over data already in the store
 * (lastConfig, host stats, certificates), so there is no server index.
 *
 * URLs are stripped of their scheme because Search matches token prefixes:
 * "https://relay.example.xyz" would tokenize to "https://relay" and never
 * match "relay".
 */
import { Search, emit } from '../../lib/oja.full.esm.js';

const GROUP_ORDER = ['Hosts', 'Relay servers', 'Relay clients', 'Routes', 'Certificates'];

const GROUP_LABEL = {
    'Host': 'Hosts',
    'Relay server': 'Relay servers',
    'Relay client': 'Relay clients',
    'Route': 'Routes',
    'Certificate': 'Certificates',
};

const cleanURL = (v) => String(v ?? '').replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');

export default async function({ find, on, ready, inject }) {
    const { store } = inject('app');

    const esc = (s) => String(s ?? '')
        .replace(/&/g, '&amp;').replace(/</g, '&lt;')
        .replace(/>/g, '&gt;').replace(/"/g, '&quot;');

    const input = find('#adminSearch');
    const clear = find('#adminSearchClear');
    const resultsEl = find('#adminSearchResults');
    const statsEl = find('#adminSearchStats');

    function docsFromStore() {
        const cfg = store.get('lastConfig') || {};
        const stats = (store.get('hostsData') || {}).stats || {};
        const certs = store.get('certificates') || [];
        const docs = [];

        for (const [hostname, h] of Object.entries(cfg.hosts || {})) {
            const domains = (h.domains || [hostname]).filter(Boolean);
            const accept = (h.accept || []).map(a => typeof a === 'string' ? a : a.host).filter(Boolean);
            const backends = ((stats[hostname] || {}).routes || [])
                .flatMap(r => (r.backends || []).map(b => b.url || b.address || ''));
            const paths = (h.routes || []).map(r => r.path || '/');
            const relays = (h.relays || []).map(r =>
                `${r.name || 'agents'} ${r.listen?.port || ''} ${cleanURL(r.domain)} ${r.auth?.method || ''}`);
            const agents = (h.agents || []).map(a =>
                `${a.name || ''} ${cleanURL(a.relay)} ${cleanURL(a.local)} ${(a.exposes || []).map(e => e.id || '').join(' ')}`);
            const relayTokens = [
                (h.relays || []).length ? 'relay relay-server server' : '',
                (h.agents || []).length ? 'relay relay-client agent agents' : '',
            ].filter(Boolean).join(' ');

            docs.push({
                id: 'host:' + hostname,
                kind: 'Host',
                title: hostname,
                subtitle: domains.length > 1 ? domains.join(', ') : '',
                keywords: [hostname, ...domains, ...accept, ...backends, ...paths,
                    ...relays, ...agents, relayTokens].join(' '),
                host: hostname,
            });

            for (const r of (h.relays || [])) {
                const name = r.name || 'agents';
                docs.push({
                    id: `relay:${hostname}:${name}`,
                    kind: 'Relay server',
                    title: name,
                    subtitle: `${hostname}${r.listen?.port ? ' :' + r.listen.port : ''}`,
                    keywords: ['relay', 'relay server', 'server', 'agent', hostname, name,
                        r.listen?.port, cleanURL(r.domain), r.auth?.method,
                        ...(r.policy?.allow_tcp_ports || [])].filter(Boolean).join(' '),
                    host: hostname,
                    search: hostname,
                    relayTab: 'servers',
                });
            }

            for (const a of (h.agents || [])) {
                const name = a.name || 'agent';
                const relay = cleanURL(a.relay);
                docs.push({
                    id: `agent:${hostname}:${name}`,
                    kind: 'Relay client',
                    title: name,
                    subtitle: `${hostname} → ${relay || '—'}`,
                    keywords: ['relay', 'relay client', 'client', 'agent', hostname, name,
                        relay, cleanURL(a.local),
                        ...(a.exposes || []).map(e => e.id || '')].filter(Boolean).join(' '),
                    host: hostname,
                    search: name,
                    relayTab: 'clients',
                });
            }

            for (const r of (h.routes || [])) {
                const path = r.path || '/';
                docs.push({
                    id: `route:${hostname}:${path}`,
                    kind: 'Route',
                    title: path,
                    subtitle: hostname,
                    keywords: ['route', 'route path', hostname, path,
                        ...((r.backends?.servers || []).map(s => s.address || ''))].filter(Boolean).join(' '),
                    host: hostname,
                });
            }
        }

        for (const c of certs) {
            const domain = c.domain || c.subject || '';
            if (!domain) continue;
            docs.push({
                id: 'cert:' + domain,
                kind: 'Certificate',
                title: domain,
                subtitle: [c.issuer, c.source].filter(Boolean).join(' · '),
                keywords: ['certificate', 'cert', 'tls', domain, c.issuer, c.subject, c.serial,
                    ...(c.sans || [])].filter(Boolean).join(' '),
                host: domain,
            });
        }

        return docs;
    }

    let docs = [];
    let index = null;
    let builtCfg = null;
    let builtCerts = null;

    function ensureIndex() {
        const cfg = store.get('lastConfig') || {};
        const certs = store.get('certificates') || [];
        if (index && cfg === builtCfg && certs === builtCerts) return;
        builtCfg = cfg;
        builtCerts = certs;
        docs = docsFromStore();
        index = new Search(docs, {
            fields: ['title', 'subtitle', 'kind', 'keywords'],
            weights: { title: 5, subtitle: 3, kind: 3, keywords: 1 },
            fuzzy: true,
            maxDistance: 2,
            minScore: 0.12,
        });
    }

    function actionFor(doc) {
        if (doc.kind === 'Relay server' || doc.kind === 'Relay client') {
            store.set('relay.tab', doc.relayTab || 'clients');
            store.set('relay.search', doc.search || doc.title);
            emit('app:navigate', { path: '/relay' });
            return;
        }
        if (doc.kind === 'Certificate') {
            store.set('certs.search', doc.title);
            emit('app:navigate', { path: '/certs' });
            return;
        }
        store.set('searchTerm', doc.host || doc.title);
        emit('app:navigate', { path: '/hosts' });
    }

    function rowHtml(doc, snippets) {
        const snippet = snippets?.[0];
        const body = snippet
            ? Search.highlightSnippet(snippet.text, snippet.positions)
            : esc(doc.subtitle || '');
        const kindLabel = GROUP_LABEL[doc.kind] || doc.kind;
        return `<div class="search-result" data-id="${esc(doc.id)}"
                    style="display:flex;align-items:flex-start;gap:10px;padding:9px 12px;border-bottom:1px solid var(--border);cursor:pointer;">
            <span class="badge info" style="flex-shrink:0;margin-top:1px;">${esc(kindLabel)}</span>
            <div style="min-width:0;flex:1;">
                <div style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(doc.title)}</div>
                <div style="font-size:11px;color:var(--text-mute);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${body}</div>
            </div>
            <span style="color:var(--text-mute);font-size:12px;flex-shrink:0;">↗</span>
        </div>`;
    }

    function render(term) {
        if (!resultsEl) return;
        ensureIndex();

        const q = (term || '').trim();
        if (clear) clear.style.display = q ? 'block' : 'none';

        const rows = q
            ? index.searchWithContext(q, { limit: 200 })
            : docs.map(doc => ({ doc }));

        if (!rows.length) {
            resultsEl.innerHTML = `<div class="empty-state" style="padding:40px 0;">
                <span>No matches for “${esc(q)}”</span>
                <span style="color:var(--text-mute);font-size:12px;">Search hosts, relay servers, relay clients, agents, routes, or certificates.</span>
            </div>`;
            if (statsEl) statsEl.textContent = '0 results';
            return;
        }

        const groups = new Map();
        for (const r of rows) {
            const group = GROUP_LABEL[r.doc.kind] || r.doc.kind;
            if (!groups.has(group)) groups.set(group, []);
            groups.get(group).push(r);
        }

        let html = '';
        for (const group of GROUP_ORDER) {
            const items = groups.get(group);
            if (!items?.length) continue;
            html += `<div style="margin-bottom:14px;">
                <div style="display:flex;align-items:center;gap:8px;padding:6px 2px;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--text-mute);">
                    <span>${esc(group)}</span><span class="badge">${items.length}</span>
                </div>
                <div style="border:1px solid var(--border);border-radius:6px;overflow:hidden;">
                    ${items.map(({ doc, snippets }) => rowHtml(doc, snippets)).join('')}
                </div>
            </div>`;
        }
        for (const [group, items] of groups) {
            if (GROUP_ORDER.includes(group)) continue;
            html += `<div style="margin-bottom:14px;"><div style="padding:6px 2px;font-size:12px;color:var(--text-mute);">${esc(group)} (${items.length})</div>
                ${items.map(({ doc, snippets }) => rowHtml(doc, snippets)).join('')}</div>`;
        }

        resultsEl.innerHTML = html;
        if (statsEl) statsEl.textContent = `${rows.length} result${rows.length === 1 ? '' : 's'}`;
    }

    on('#adminSearch', 'input', (e) => render(e.target.value));

    on('#adminSearchClear', 'click', () => {
        if (input) { input.value = ''; input.focus(); }
        render('');
    });

    on('#adminSearchResults', 'click', (e) => {
        const row = e.target.closest('[data-id]');
        if (!row) return;
        const doc = index?.get(row.dataset.id);
        if (doc) actionFor(doc);
    });

    render('');
    ready();
}
