/**
 * pages/add-host/step-routes.js — HTTP routes step.
 */
import { emit } from '../../lib/oja.full.esm.js';
import { tabs } from '../../lib/oja.full.esm.js';
import { extrasHTML, wireExtras }         from './panels/extras.js';
import { headersHTML, wireHeaders }        from './panels/headers.js';
import { splitCommand, joinCommand, isHidden } from '../../js/host-builder.js';
import { renderValueInput, wireValueInput } from './panels/value-input.js';

export default async function({ find, findAll, on, onUnmount, ready, props, inject }) {
    const { hostBuilder } = inject('app');
    const { wizard } = props;

    const hostType       = wizard.draftGet('host_type') || 'proxy';
    let   _routes        = wizard.getRoutes();
    let   _activeRouteId = _routes[0]?.id || '';

    function _esc(s) { return String(s||'').replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
    // List fields arrive as JSON strings from the wizard and as real arrays from
    // the edit-mode draft, so accept both.
    function _list(v) {
        if (Array.isArray(v)) return v;
        if (typeof v !== 'string' || !v) return [];
        try { const p = JSON.parse(v); return Array.isArray(p) ? p : []; } catch { return []; }
    }
    function _sync() { wizard.setRoutes(_routes); }

    function _wireToggleCards(container) {
        container.querySelectorAll('.wz-toggle-card input[type="checkbox"]').forEach(cb => {
            const card=cb.closest('.wz-toggle-card'), header=card?.querySelector('.wz-toggle-header[data-target]'), bodyId=header?.dataset.target, body=bodyId?(container.querySelector('#'+bodyId)??document.getElementById(bodyId)):null;
            if(!body)return;
            const _open=()=>{body.style.display='';}, _close=()=>{body.style.display='none';};
            if(cb.checked)_open();else _close();
            cb.addEventListener('change',()=>cb.checked?_open():_close());
            if(header)header.addEventListener('click',e=>{if(e.target.closest('.wz-switch'))return;e.stopPropagation();const nowOpen=body.style.display!=='none';if(nowOpen){_close();cb.checked=false;}else{_open();cb.checked=true;}cb.dispatchEvent(new Event('change',{bubbles:true}));});
        });
    }

    function _collect(el, route) {
        el.querySelectorAll('[data-wz-route-field]').forEach(inp=>{
            const key=inp.dataset.wzRouteField;if(!key)return;const[sec,field]=key.split('.');if(!route[sec])route[sec]={};
            if(inp.type==='checkbox')route[sec][field]=inp.checked;else if(inp.type==='radio'){if(inp.checked)route[sec][field]=inp.value;}else route[sec][field]=inp.value;
        });
    }

    // Engine HTML builders
    function _webEngineHTML(route) {
        const ed=route.engineData||{};
        return `<div class="wz-toggle-grid">
        <div class="wz-toggle-card"><div class="wz-toggle-header" data-target="wztStatic_${route.id}"><div><strong>Static Files</strong><span class="wz-toggle-sub">Serve a directory from disk</span></div><label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="engineData.web_static_on"${ed.web_static_on?' checked':''}><span class="wz-slider"></span></label></div>
        <div class="wz-toggle-body" id="wztStatic_${route.id}" style="display:none;"><input type="text" data-wz-route-field="engineData.web_root" class="wz-input" placeholder="/var/www/html" value="${_esc(ed.web_root||'')}"><div class="wz-hint">Full absolute server path</div><div class="wz-inline-checks" style="margin-top:8px;"><label class="wz-check"><input type="checkbox" data-wz-route-field="engineData.web_listing"${ed.web_listing?' checked':''}> Directory listing</label><label class="wz-check"><input type="checkbox" data-wz-route-field="engineData.web_spa"${ed.web_spa?' checked':''}> SPA mode (fallback to index.html)</label><label class="wz-check"><input type="checkbox" data-wz-route-field="engineData.web_nocache"${ed.web_nocache?' checked':''}> Disable caching headers</label></div><label class="wz-label" style="font-size:11px;margin-top:10px;">Index files (comma-separated)</label><input type="text" data-wz-route-field="engineData.web_index" class="wz-input" placeholder="index.html, index.php, index.md" value="${_esc(ed.web_index||'index.html, index.htm, index.php, index.md, README.md')}"><div class="wz-hint">Files tried in order when a directory is requested.</div></div></div>
        <div class="wz-toggle-card"><div class="wz-toggle-header" data-target="wztPHP_${route.id}"><div><strong>PHP</strong><span class="wz-toggle-sub">via PHP-FPM FastCGI</span></div><label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="engineData.php_enabled"${ed.php_enabled?' checked':''}><span class="wz-slider"></span></label></div>
        <div class="wz-toggle-body" id="wztPHP_${route.id}" style="display:none;"><label class="wz-label">FastCGI address <span style="color:var(--danger)">*</span></label><input type="text" data-wz-route-field="engineData.php_address" class="wz-input" placeholder="127.0.0.1:9000  or  /run/php/php8.1-fpm.sock" value="${_esc(ed.php_address||'')}"></div></div>
        <div class="wz-toggle-card"><div class="wz-toggle-header" data-target="wztGit_${route.id}"><div><strong>Git Deploy</strong><span class="wz-toggle-sub">Pull + optional webhook trigger</span></div><label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="engineData.git_enabled"${ed.git_enabled?' checked':''}><span class="wz-slider"></span></label></div>
        <div class="wz-toggle-body" id="wztGit_${route.id}" style="display:none;"><input type="text" data-wz-route-field="engineData.git_url" class="wz-input" placeholder="https://github.com/org/repo.git" value="${_esc(ed.git_url||'')}" style="margin-bottom:6px;"><div style="display:flex;gap:8px;margin-bottom:6px;"><input type="text" data-wz-route-field="engineData.git_branch" class="wz-input" placeholder="Branch (default: main)" value="${_esc(ed.git_branch||'')}" style="flex:1;"><input type="text" data-wz-route-field="engineData.git_id" class="wz-input" placeholder="Deploy ID (e.g. my-site)" value="${_esc(ed.git_id||'')}" style="flex:1;"></div><div style="margin-bottom:6px;"><label class="wz-label" style="font-size:11px;">Trigger mode</label><select data-wz-route-field="engineData.git_mode" class="wz-select-inline"><option value="auto"${!ed.git_mode||ed.git_mode==='auto'?' selected':''}>Auto (from interval / secret)</option><option value="pull"${ed.git_mode==='pull'?' selected':''}>Pull (poll interval)</option><option value="push"${ed.git_mode==='push'?' selected':''}>Push (webhook)</option><option value="both"${ed.git_mode==='both'?' selected':''}>Both (poll + webhook)</option></select></div><div style="display:flex;gap:8px;margin-bottom:6px;"><div style="flex:1;"><label class="wz-label" style="font-size:11px;">Poll interval</label><input type="text" data-wz-route-field="engineData.git_interval" class="wz-input" placeholder="5m — blank = webhook only" value="${_esc(ed.git_interval||'')}"></div><div style="flex:1;"><label class="wz-label" style="font-size:11px;">Webhook secret</label><input type="text" data-wz-route-field="engineData.git_secret" class="wz-input" placeholder="Must match GitHub/GitLab setting" value="${_esc(ed.git_secret||'')}"></div></div><label class="wz-label" style="font-size:11px;">Auth (private repos)</label><select data-wz-route-field="engineData.git_auth_type" class="wz-select-inline" style="margin-bottom:6px;"><option value="">None (public)</option><option value="basic"${ed.git_auth_type==='basic'?' selected':''}>Basic</option><option value="ssh-key"${ed.git_auth_type==='ssh-key'?' selected':''}>SSH Key</option><option value="ssh-agent"${ed.git_auth_type==='ssh-agent'?' selected':''}>SSH Agent</option></select><div class="wz-git-auth-fields"></div></div></div>
        <div class="wz-toggle-card"><div class="wz-toggle-header" data-target="wztMd_${route.id}"><div><strong>Markdown</strong><span class="wz-toggle-sub">Render .md files as HTML</span></div><label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="engineData.markdown_enabled"${ed.markdown_enabled?' checked':''}><span class="wz-slider"></span></label></div>
        <div class="wz-toggle-body" id="wztMd_${route.id}" style="display:none;"><div class="wz-radio-group" style="flex-direction:row;gap:16px;margin-bottom:8px;"><label class="wz-radio"><input type="radio" name="md_view_${route.id}" data-wz-route-field="engineData.markdown_view" value=""${!ed.markdown_view?' checked':''}> <span>Website</span></label><label class="wz-radio"><input type="radio" name="md_view_${route.id}" data-wz-route-field="engineData.markdown_view" value="browse"${ed.markdown_view==='browse'?' checked':''}> <span>Browse</span></label></div><div class="wz-inline-checks"><label class="wz-check"><input type="checkbox" data-wz-route-field="engineData.markdown_toc"${ed.markdown_toc?' checked':''}> Table of contents</label><label class="wz-check"><input type="checkbox" data-wz-route-field="engineData.markdown_highlight"${ed.markdown_highlight?' checked':''}> Syntax highlighting</label><label class="wz-check"><input type="checkbox" data-wz-route-field="engineData.markdown_unsafe"${ed.markdown_unsafe?' checked':''}> Allow raw HTML</label></div></div></div>
        </div>
        <div class="wz-section-heading" style="margin-top:18px;">Web Mounts</div>
        <div class="wz-hint" style="margin-bottom:8px;">Serve extra path prefixes from their own static root or Git deployment. The mount prefix is stripped before serving.</div>
        <div id="wzMounts_${route.id}" class="wz-mounts-list"></div>
        <button type="button" class="btn small wz-add-mount" style="margin-top:8px;">+ Add Mount</button>`;
    }

    function _mountsOf(route) {
        route.engineData = route.engineData || {};
        if (!Array.isArray(route.engineData.mounts)) route.engineData.mounts = [];
        return route.engineData.mounts;
    }

    function _renderMounts(route, listEl) {
        const mounts = _mountsOf(route);
        if (!mounts.length) {
            listEl.innerHTML = '<div class="wz-hint">No extra mounts. The primary web root/git deployment handles everything.</div>';
            return;
        }
        listEl.innerHTML = mounts.map((m, i) => {
            const gitOn = !!m.git_enabled;
            return `<div class="wz-mount-row" data-mount-idx="${i}" style="border:1px solid var(--border);border-radius:6px;padding:10px;margin-bottom:8px;">
                <div style="display:flex;gap:8px;align-items:end;">
                    <div style="flex:1;"><label class="wz-label" style="font-size:11px;">Path prefix</label><input data-mount-field="path" class="wz-input" placeholder="/site1" value="${_esc(m.path||'')}"></div>
                    <div style="flex:2;"><label class="wz-label" style="font-size:11px;">Static root (when Git is off)</label><input data-mount-field="root" class="wz-input" placeholder="/var/www/wo/site1" value="${_esc(m.root||'')}"></div>
                    <button type="button" class="btn small wz-mount-remove" style="color:var(--danger);">Remove</button>
                </div>
                <label class="wz-check" style="margin-top:8px;"><input type="checkbox" data-mount-field="git_enabled"${gitOn?' checked':''}> Git deployment</label>
                <div class="wz-mount-git-fields" style="display:${gitOn?'':'none'};margin-top:8px;">
                    <div style="display:flex;gap:8px;margin-bottom:6px;">
                        <div style="flex:1;"><label class="wz-label" style="font-size:11px;">Trigger mode</label><select data-mount-field="git_mode" class="wz-select-inline"><option value="auto"${!m.git_mode||m.git_mode==='auto'?' selected':''}>Auto</option><option value="pull"${m.git_mode==='pull'?' selected':''}>Pull</option><option value="push"${m.git_mode==='push'?' selected':''}>Push</option><option value="both"${m.git_mode==='both'?' selected':''}>Both</option></select></div>
                        <div style="flex:2;"><label class="wz-label" style="font-size:11px;">Repository URL</label><input data-mount-field="git_url" class="wz-input" placeholder="https://github.com/org/site1.git" value="${_esc(m.git_url||'')}"></div>
                    </div>
                    <div style="display:flex;gap:8px;margin-bottom:6px;">
                        <div style="flex:1;"><label class="wz-label" style="font-size:11px;">Branch</label><input data-mount-field="git_branch" class="wz-input" placeholder="main" value="${_esc(m.git_branch||'main')}"></div>
                        <div style="flex:1;"><label class="wz-label" style="font-size:11px;">Deploy ID</label><input data-mount-field="git_id" class="wz-input" placeholder="wo-site1" value="${_esc(m.git_id||'')}"></div>
                    </div>
                    <div style="display:flex;gap:8px;margin-bottom:6px;">
                        <div style="flex:1;"><label class="wz-label" style="font-size:11px;">Poll interval</label><input data-mount-field="git_interval" class="wz-input" placeholder="5m (pull/both)" value="${_esc(m.git_interval||'')}"></div>
                        <div style="flex:1;"><label class="wz-label" style="font-size:11px;">Webhook secret</label><input data-mount-field="git_secret" class="wz-input" placeholder="push/both" value="${_esc(m.git_secret||'')}"></div>
                    </div>
                    <div>
                        <label class="wz-label" style="font-size:11px;">Auth (private repos)</label>
                        <select data-mount-field="git_auth_type" class="wz-select-inline">
                            <option value=""${!m.git_auth_type?' selected':''}>None (public)</option>
                            <option value="basic"${m.git_auth_type==='basic'?' selected':''}>Token / username + password</option>
                            <option value="ssh-key"${m.git_auth_type==='ssh-key'?' selected':''}>SSH private key</option>
                            <option value="ssh-agent"${m.git_auth_type==='ssh-agent'?' selected':''}>SSH agent</option>
                        </select>
                        <div class="wz-mount-auth-fields" style="margin-top:6px;"></div>
                    </div>
                </div>
            </div>`;
        }).join('');

        listEl.querySelectorAll('.wz-mount-row').forEach(row => {
            const idx = Number(row.dataset.mountIdx);
            const m = mounts[idx];
            if (!m) return;
            const authSel = row.querySelector('[data-mount-field="git_auth_type"]');
            const authBox = row.querySelector('.wz-mount-auth-fields');
            const bindInput = (inp) => {
                if (inp.dataset.mountBound === '1') return;
                inp.dataset.mountBound = '1';
                const update = () => {
                    const field = inp.dataset.mountField;
                    m[field] = inp.type === 'checkbox' ? inp.checked : inp.value;
                    if (field === 'git_enabled') {
                        const gf = row.querySelector('.wz-mount-git-fields');
                        if (gf) gf.style.display = inp.checked ? '' : 'none';
                    }
                    _sync();
                };
                inp.addEventListener('input', update);
                inp.addEventListener('change', update);
            };
            const renderAuth = () => {
                if (!authBox) return;
                const type = (m.git_auth_type || '').trim();
                if (type === 'basic') {
                    authBox.innerHTML = `<input data-mount-field="git_auth_user" class="wz-input" placeholder="Username (e.g. x-access-token)" style="margin-bottom:4px;" value="${_esc(m.git_auth_user||'')}"><input data-mount-field="git_auth_pass" type="password" class="wz-input" placeholder="Personal access token / password" value="${_esc(m.git_auth_pass||'')}"><div class="wz-hint">The username is not the token. GitHub accepts any username for HTTPS; <code>x-access-token</code> is a common placeholder. Put the token in the password field.</div>`;
                } else if (type === 'ssh-key') {
                    authBox.innerHTML = `<textarea data-mount-field="git_ssh_key" class="wz-input" rows="3" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" style="font-family:var(--font-mono);font-size:11px;resize:vertical;">${_esc(m.git_ssh_key||'')}</textarea><input data-mount-field="git_ssh_key_passphrase" type="password" class="wz-input" placeholder="Key passphrase (optional)" style="margin-top:4px;" value="${_esc(m.git_ssh_key_passphrase||'')}">`;
                } else if (type === 'ssh-agent') {
                    authBox.innerHTML = '<div class="wz-hint">Uses <code>SSH_AUTH_SOCK</code> from the Agbero process environment.</div>';
                } else {
                    authBox.innerHTML = '';
                }
                authBox.querySelectorAll('[data-mount-field]').forEach(bindInput);
            };
            row.querySelectorAll('[data-mount-field]').forEach(bindInput);
            authSel?.addEventListener('change', renderAuth);
            renderAuth();
            row.querySelector('.wz-mount-remove')?.addEventListener('click', () => {
                mounts.splice(idx, 1);
                _renderMounts(route, listEl);
                _sync();
            });
        });
    }

    function _wireMounts(el, route) {
        const listEl = el.querySelector('.wz-mounts-list');
        if (!listEl) return;
        _renderMounts(route, listEl);
        el.querySelector('.wz-add-mount')?.addEventListener('click', () => {
            _mountsOf(route).push({
                path: '', root: '', git_enabled: false, git_mode: 'auto',
                git_url: '', git_branch: 'main', git_id: '', git_interval: '', git_secret: '',
                git_auth_type: '', git_auth_user: '', git_auth_pass: '',
                git_ssh_key: '', git_ssh_key_passphrase: '',
            });
            _renderMounts(route, listEl);
            _sync();
        });
    }

    function _wireWebEngine(el, route) {
        const authSel=el.querySelector('[data-wz-route-field="engineData.git_auth_type"]'),authBox=el.querySelector('.wz-git-auth-fields');
        function updateGitAuth(){if(!authBox)return;const v=authSel?.value||'',ed=route.engineData||{};authBox.innerHTML=v==='basic'?`<input type="text" data-wz-route-field="engineData.git_auth_user" class="wz-input" placeholder="Username (e.g. x-access-token)" style="margin-bottom:4px;" value="${_esc(ed.git_auth_user||'')}"><input type="password" data-wz-route-field="engineData.git_auth_pass" class="wz-input" placeholder="Personal access token / password" value="${_esc(ed.git_auth_pass||'')}"><div class="wz-hint">The username is not the token. GitHub accepts any username for HTTPS; <code>x-access-token</code> is a common placeholder. Put the token in the password field.</div>`:v==='ssh-key'?`<textarea data-wz-route-field="engineData.git_ssh_key" class="wz-input" rows="3" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" style="font-family:var(--font-mono);font-size:11px;resize:vertical;">${_esc(ed.git_ssh_key||'')}</textarea><input type="password" data-wz-route-field="engineData.git_ssh_key_passphrase" class="wz-input" placeholder="Key passphrase (optional)" style="margin-top:4px;" value="${_esc(ed.git_ssh_key_passphrase||'')}">`:'';}

        authSel?.addEventListener('change',updateGitAuth);updateGitAuth();
    }

    const ALL_STRATEGIES=[{val:'round_robin',label:'Round Robin',desc:'Balanced, default'},{val:'least_conn',label:'Least Connections',desc:'Lowest active load'},{val:'least_response_time',label:'Least Response Time',desc:'Fastest backend'},{val:'weighted_least_conn',label:'Weighted Least Conn',desc:'Weight-aware load'},{val:'sticky',label:'Sticky Sessions',desc:'Same client → same server'},{val:'ip_hash',label:'IP Hash',desc:'Consistent by client IP'},{val:'url_hash',label:'URL Hash',desc:'Consistent by request URL'},{val:'consistent_hash',label:'Consistent Hash',desc:'Hash on custom key'},{val:'power_of_two',label:'Power of Two',desc:'Two random, pick best'},{val:'random',label:'Random',desc:'Uniform random selection'},{val:'adaptive',label:'Adaptive',desc:'Auto-tune by health score'}];

    function _proxyEngineHTML(route) {
        const ed=route.engineData||{};
        const tunnelOn = ed.tunnel_enabled === true || (ed.tunnel_enabled === undefined && !!(ed.backend_via || ed.backend_tunnel));
        const s=ed.lb_strategy||'round_robin',needsKey=['consistent_hash','sticky'].includes(s);
        return `<div class="wz-section-heading">Backends</div><div class="wz-hint" style="margin-bottom:8px;">Add one or more upstream servers.</div><div id="wzProxyBackends_${route.id}" class="wz-backend-list"></div><button type="button" class="btn small wz-add-backend" style="margin-top:8px;">+ Add Backend</button><input type="hidden" data-wz-route-field="engineData.backends_list" class="wz-backends-field" value="${_esc(JSON.stringify(_list(ed.backends_list)))}">
        <div class="wz-section-heading" style="margin-top:20px;">Load Balancing Strategy</div><div class="wz-strategy-grid">${ALL_STRATEGIES.map(st=>`<label class="wz-strategy-opt"><input type="radio" name="lb_${route.id}" data-wz-route-field="engineData.lb_strategy" value="${st.val}"${s===st.val?' checked':''}><span><strong>${st.label}</strong><em>${st.desc}</em></span></label>`).join('')}</div>
        <div id="wzHashKeysRow_${route.id}" style="margin-top:10px;${needsKey?'':'display:none;'}"><label class="wz-label">Hash keys</label><input type="text" data-wz-route-field="engineData.backend_keys" class="wz-input" placeholder="ip, header:X-User-ID, cookie:session" value="${_esc(ed.backend_keys||'')}"></div>
        <div class="wz-toggle-card" style="margin-top:20px;">
            <div class="wz-toggle-header" data-target="wztTunnel_${route.id}">
                <div><strong>Upstream Tunnel</strong><span class="wz-toggle-sub">Route outbound connections through SOCKS5</span></div>
                <label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="engineData.tunnel_enabled"${tunnelOn?' checked':''}><span class="wz-slider"></span></label>
            </div>
            <div class="wz-toggle-body" id="wztTunnel_${route.id}" style="display:none;">
                <div class="wz-hint" style="margin-bottom:8px;">Set <em>either</em> a named tunnel (<code>via</code>) <em>or</em> an inline URL — not both. Leave disabled for direct connections.</div>
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
                    <div><label class="wz-label">Named tunnel (via)</label><input type="text" data-wz-route-field="engineData.backend_via" class="wz-input" placeholder="tor" value="${_esc(ed.backend_via||'')}"></div>
                    <div><label class="wz-label">Inline tunnel URL</label><input type="text" data-wz-route-field="engineData.backend_tunnel" class="wz-input" placeholder="socks5://127.0.0.1:9050" value="${_esc(ed.backend_tunnel||'')}"></div>
                </div>
            </div>
        </div>
        <label class="wz-check" style="margin-top:8px;"><input type="checkbox" data-wz-route-field="engineData.backend_idempotent"${ed.backend_idempotent?' checked':''}> Idempotent backend — safe for hedged requests (GET/HEAD only)</label>`;
    }

    function _wireProxyEngine(el, route) {
        let backends=_list(route.engineData?.backends_list);if(!backends.length)backends=[{address:'',weight:1}];
        const listEl=el.querySelector('#wzProxyBackends_'+route.id),fieldEl=el.querySelector('.wz-backends-field'),addBtn=el.querySelector('.wz-add-backend'),hashRow=el.querySelector('#wzHashKeysRow_'+route.id);
        const tunnelToggle=el.querySelector('[data-wz-route-field="engineData.tunnel_enabled"]'),tunnelBody=el.querySelector('#wztTunnel_'+route.id);
        if(route.engineData?.tunnel_enabled===undefined&&(route.engineData?.backend_via||route.engineData?.backend_tunnel))route.engineData.tunnel_enabled=true;
        function syncTunnel(){
            const on=!!route.engineData?.tunnel_enabled;
            if(tunnelBody)tunnelBody.style.display=on?'':'none';
            if(!on){route.engineData=route.engineData||{};delete route.engineData.backend_via;delete route.engineData.backend_tunnel;const via=el.querySelector('[data-wz-route-field="engineData.backend_via"]'),tun=el.querySelector('[data-wz-route-field="engineData.backend_tunnel"]');if(via)via.value='';if(tun)tun.value='';}
            else if(tunnelBody?.style.display===''){tunnelBody.style.display='';}
        }
        tunnelToggle?.addEventListener('change',()=>{route.engineData=route.engineData||{};route.engineData.tunnel_enabled=tunnelToggle.checked;syncTunnel();_sync();});
        syncTunnel();
        function syncField(){if(fieldEl){fieldEl.value=JSON.stringify(backends);route.engineData=route.engineData||{};route.engineData.backends_list=fieldEl.value;}}
        function renderBEs(){if(!listEl)return;listEl.innerHTML=backends.map((b,i)=>`<div class="wz-backend-row" data-idx="${i}"><input type="text" class="wz-input wz-be-addr" value="${_esc(b.address||'')}" placeholder="http://10.0.0.5:8080" style="flex:1;"><input type="number" class="wz-input-sm wz-be-weight" value="${b.weight||1}" min="1" max="100" style="width:60px;" title="Weight"><span class="wz-hint-inline" style="font-size:10px;white-space:nowrap;">weight</span><input type="number" class="wz-input-sm wz-be-maxconn" value="${b.max_connections||''}" min="0" placeholder="0" style="width:68px;" title="Max concurrent connections (0 = unlimited)"><span class="wz-hint-inline" style="font-size:10px;white-space:nowrap;">max conns</span><button type="button" class="btn small wz-be-remove" style="color:var(--danger);border-color:var(--danger);padding:4px 8px;">✕</button></div>`).join('');listEl.querySelectorAll('.wz-be-addr').forEach((inp,i)=>inp.addEventListener('input',()=>{backends[i].address=inp.value;syncField();}));listEl.querySelectorAll('.wz-be-weight').forEach((inp,i)=>inp.addEventListener('input',()=>{backends[i].weight=Number(inp.value)||1;syncField();}));listEl.querySelectorAll('.wz-be-maxconn').forEach((inp,i)=>inp.addEventListener('input',()=>{const v=Number(inp.value);if(v>0)backends[i].max_connections=v;else delete backends[i].max_connections;syncField();}));listEl.querySelectorAll('.wz-be-remove').forEach(btn=>btn.addEventListener('click',()=>{backends.splice(+btn.closest('[data-idx]').dataset.idx,1);renderBEs();}));}
        addBtn?.addEventListener('click',()=>{backends.push({address:'',weight:1});renderBEs();listEl?.querySelectorAll('.wz-be-addr')[backends.length-1]?.focus();});
        el.querySelectorAll(`[name="lb_${route.id}"]`).forEach(r=>r.addEventListener('change',()=>{if(hashRow)hashRow.style.display=['consistent_hash','sticky'].includes(r.value)?'':'none';}));
        renderBEs();syncField();
    }

    function _authPlaceholder(route) {
        const au=route.authData||{};
        return `<div class="wz-toggle-grid">
        <div class="wz-toggle-card"><div class="wz-toggle-header" data-target="wztBasicAuth_${route.id}"><div><strong>Basic Auth</strong><span class="wz-toggle-sub">Username / bcrypt password</span></div><label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="authData.basic_enabled"${au.basic_enabled?' checked':''}><span class="wz-slider"></span></label></div><div class="wz-toggle-body" id="wztBasicAuth_${route.id}" style="display:none;"><label class="wz-label" style="font-size:11px;">Realm</label><input type="text" data-wz-route-field="authData.basic_realm" class="wz-input" placeholder="Restricted (default)" value="${_esc(au.basic_realm||'')}" style="margin-bottom:8px;"><div class="wz-hint" style="margin-bottom:6px;">One entry per line: <code>username:$2y$10$…</code> — a bcrypt hash, not the password. Generate one with <code>agbero secret hash -p 'yourpassword'</code>, or reference a stored secret with <code>ss://namespace/key</code>.</div><textarea data-wz-route-field="authData.basic_users" class="wz-input" rows="3" placeholder="admin:$2y$10$hash" style="resize:vertical;font-family:var(--font-mono);font-size:11px;">${_esc(au.basic_users||'')}</textarea></div></div>
        <div class="wz-toggle-card"><div class="wz-toggle-header" data-target="wztJWT_${route.id}"><div><strong>JWT Auth</strong><span class="wz-toggle-sub">Validate Bearer tokens</span></div><label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="authData.jwt_enabled"${au.jwt_enabled?' checked':''}><span class="wz-slider"></span></label></div><div class="wz-toggle-body" id="wztJWT_${route.id}" style="display:none;">${renderValueInput(`jwt_secret_${route.id}`,au.jwt_secret||'',{label:'JWT Secret',required:true,password:true})}<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:6px;"><input type="text" data-wz-route-field="authData.jwt_issuer" class="wz-input" placeholder="Issuer (optional)" value="${_esc(au.jwt_issuer||'')}"><input type="text" data-wz-route-field="authData.jwt_audience" class="wz-input" placeholder="Audience (recommended)" value="${_esc(au.jwt_audience||'')}"></div><label class="wz-label" style="font-size:11px;margin-top:8px;">Claims → headers</label><textarea data-wz-route-field="authData.jwt_claims" class="wz-input" rows="2" placeholder="sub=X-User-ID&#10;email=X-User-Email" style="resize:vertical;font-family:var(--font-mono);font-size:11px;">${_esc(au.jwt_claims||'')}</textarea><div class="wz-hint">One <code>claim=header</code> pair per line. The claim is copied onto the upstream request.</div></div></div>
        <div class="wz-toggle-card"><div class="wz-toggle-header" data-target="wztForward_${route.id}"><div><strong>Forward Auth</strong><span class="wz-toggle-sub">Delegate auth to external service</span></div><label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="authData.forward_enabled"${au.forward_enabled?' checked':''}><span class="wz-slider"></span></label></div><div class="wz-toggle-body" id="wztForward_${route.id}" style="display:none;"><input type="text" data-wz-route-field="authData.forward_url" class="wz-input" placeholder="https://auth.example.com/validate" value="${_esc(au.forward_url||'')}"><div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:6px;"><div><label class="wz-label" style="font-size:11px;">On failure</label><select data-wz-route-field="authData.forward_on_failure" class="wz-select-inline"><option value="deny"${(au.forward_on_failure||'deny')==='deny'?' selected':''}>Deny (401)</option><option value="allow"${au.forward_on_failure==='allow'?' selected':''}>Allow (fail-open)</option></select></div><div><label class="wz-label" style="font-size:11px;">Timeout</label><input type="text" data-wz-route-field="authData.forward_timeout" class="wz-input" placeholder="10s" value="${_esc(au.forward_timeout||'')}"></div></div><label class="wz-check" style="margin-top:8px;"><input type="checkbox" data-wz-route-field="authData.forward_allow_private"${au.forward_allow_private?' checked':''}> Allow private-network auth URL</label><div class="wz-hint">Required when the auth service runs on localhost or an internal subnet.</div></div></div>
        <div class="wz-toggle-card"><div class="wz-toggle-header" data-target="wztOAuth_${route.id}"><div><strong>OAuth</strong><span class="wz-toggle-sub">SSO via Google, GitHub, GitLab, or custom</span></div><label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="authData.oauth_enabled"${au.oauth_enabled?' checked':''}><span class="wz-slider"></span></label></div><div class="wz-toggle-body" id="wztOAuth_${route.id}" style="display:none;"><div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px;"><div><label class="wz-label" style="font-size:11px;">Provider</label><select data-wz-route-field="authData.oauth_provider" class="wz-select-inline"><option value="google"${au.oauth_provider==='google'||!au.oauth_provider?' selected':''}>Google</option><option value="github"${au.oauth_provider==='github'?' selected':''}>GitHub</option><option value="gitlab"${au.oauth_provider==='gitlab'?' selected':''}>GitLab</option><option value="custom"${au.oauth_provider==='custom'?' selected':''}>Custom</option></select></div><div><label class="wz-label" style="font-size:11px;">Client ID <span style="color:var(--danger)">*</span></label><input type="text" data-wz-route-field="authData.oauth_client_id" class="wz-input" value="${_esc(au.oauth_client_id||'')}"></div></div><div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px;">${renderValueInput(`oauth_client_secret_${route.id}`,au.oauth_client_secret||'',{label:'Client Secret *',password:true})}${renderValueInput(`oauth_cookie_secret_${route.id}`,au.oauth_cookie_secret||'',{label:'Cookie Secret *',password:true,hint:'min 16 chars'})}</div><div><label class="wz-label" style="font-size:11px;">Redirect URL <span style="color:var(--danger)">*</span></label><input type="text" data-wz-route-field="authData.oauth_redirect_url" class="wz-input" placeholder="https://app.example.com/auth/callback" value="${_esc(au.oauth_redirect_url||'')}"></div><div class="wz-section-heading" style="margin-top:10px;font-size:11px;">Provider overrides</div><div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;"><input type="text" data-wz-route-field="authData.oauth_auth_url" class="wz-input" placeholder="Authorization URL" value="${_esc(au.oauth_auth_url||'')}"><input type="text" data-wz-route-field="authData.oauth_token_url" class="wz-input" placeholder="Token URL" value="${_esc(au.oauth_token_url||'')}"><input type="text" data-wz-route-field="authData.oauth_user_api_url" class="wz-input" placeholder="User info URL" value="${_esc(au.oauth_user_api_url||'')}"><input type="text" data-wz-route-field="authData.oauth_scopes" class="wz-input" placeholder="Scopes (comma-separated)" value="${_esc(au.oauth_scopes||'')}"></div><label class="wz-label" style="font-size:11px;margin-top:8px;">Allowed email domains</label><input type="text" data-wz-route-field="authData.oauth_email_domains" class="wz-input" placeholder="example.com, corp.example.com" value="${_esc(au.oauth_email_domains||'')}"><div class="wz-hint">Leave blank to allow any email domain. Required for <code>custom</code> providers (auth/token/user URLs).</div></div></div>
        </div>`;
    }

    function _buildServerlessEngine(el, route) {
        const tabNav=document.createElement('div'),workers=document.createElement('div'),rests=document.createElement('div');
        workers.style.paddingTop='10px'; rests.style.cssText='padding-top:10px;display:none;';
        el.appendChild(tabNav);el.appendChild(workers);el.appendChild(rests);
        tabs.render(tabNav,[{key:'workers',label:'Workers'},{key:'rests',label:'Replay Proxies'}],{active:'workers',variant:'pill',onChange:k=>{workers.style.display=k==='workers'?'':'none';rests.style.display=k==='rests'?'':'none';}});

        // Workers
        let wkList=_list(route.engineData?.serverless_workers);
        const wkEl=document.createElement('div');wkEl.className='wz-backend-list';
        const wkAddBtn=document.createElement('button');wkAddBtn.className='btn small';wkAddBtn.textContent='+ Add Worker';wkAddBtn.style.marginTop='8px';
        workers.innerHTML=`<div class="wz-hint" style="margin-bottom:8px;">Workers are managed OS processes — HTTP-triggered, cron, background daemons, or one-shot startup tasks.</div>
            <div class="wz-toggle-grid" style="margin-bottom:12px;">
                <div>
                    <label class="wz-label" style="font-size:11px;">Artifact root</label>
                    <input type="text" data-wz-route-field="engineData.serverless_root" class="wz-input" placeholder="/var/lib/agbero/apps/myapp" value="${_esc(route.engineData?.serverless_root||'')}">
                    <div class="wz-hint">Directory worker scripts and assets are resolved from.</div>
                </div>
            </div>
            <div class="wz-toggle-card">
                <div class="wz-toggle-header" data-target="wztSLGit_${route.id}">
                    <div><strong>Git Source</strong><span class="wz-toggle-sub">Pull worker code from a repository</span></div>
                    <label class="wz-switch" onclick="event.stopPropagation()"><input type="checkbox" data-wz-route-field="engineData.serverless_git_enabled"${route.engineData?.serverless_git_enabled?' checked':''}><span class="wz-slider"></span></label>
                </div>
                <div class="wz-toggle-body" id="wztSLGit_${route.id}" style="display:none;">
                    <input type="text" data-wz-route-field="engineData.serverless_git_url" class="wz-input" placeholder="https://github.com/org/repo.git" value="${_esc(route.engineData?.serverless_git_url||'')}">
                    <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-top:8px;">
                        <div><label class="wz-label" style="font-size:11px;">Deploy ID</label>
                            <input type="text" data-wz-route-field="engineData.serverless_git_id" class="wz-input" placeholder="myapp" value="${_esc(route.engineData?.serverless_git_id||'')}"></div>
                        <div><label class="wz-label" style="font-size:11px;">Branch</label>
                            <input type="text" data-wz-route-field="engineData.serverless_git_branch" class="wz-input" placeholder="main" value="${_esc(route.engineData?.serverless_git_branch||'')}"></div>
                        <div><label class="wz-label" style="font-size:11px;">Pull interval</label>
                            <input type="text" data-wz-route-field="engineData.serverless_git_interval" class="wz-input" placeholder="5m" value="${_esc(route.engineData?.serverless_git_interval||'')}"></div>
                    </div>
                    <label class="wz-label" style="font-size:11px;margin-top:8px;">Authentication</label>
                    <select data-wz-route-field="engineData.serverless_git_auth_type" id="wzSLGitAuth_${route.id}" class="wz-select-inline">
                        <option value=""${!route.engineData?.serverless_git_auth_type?' selected':''}>None (public)</option>
                        <option value="basic"${route.engineData?.serverless_git_auth_type==='basic'?' selected':''}>Basic (username/password)</option>
                        <option value="ssh-key"${route.engineData?.serverless_git_auth_type==='ssh-key'?' selected':''}>SSH key</option>
                        <option value="ssh-agent"${route.engineData?.serverless_git_auth_type==='ssh-agent'?' selected':''}>SSH agent</option>
                    </select>
                    <div id="wzSLGitBasic_${route.id}" style="display:${route.engineData?.serverless_git_auth_type==='basic'?'':'none'};margin-top:8px;">
                        <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
                            <input type="text" data-wz-route-field="engineData.serverless_git_auth_user" class="wz-input" placeholder="Username" value="${_esc(route.engineData?.serverless_git_auth_user||'')}">
                            <input type="password" data-wz-route-field="engineData.serverless_git_auth_pass" class="wz-input" placeholder="Password / token" value="${_esc(route.engineData?.serverless_git_auth_pass||'')}">
                        </div>
                    </div>
                    <div id="wzSLGitSSH_${route.id}" style="display:${route.engineData?.serverless_git_auth_type==='ssh-key'?'':'none'};margin-top:8px;">
                        <input type="text" data-wz-route-field="engineData.serverless_git_ssh_key" class="wz-input" placeholder="/root/.ssh/id_ed25519" value="${_esc(route.engineData?.serverless_git_ssh_key||'')}">
                        <input type="password" data-wz-route-field="engineData.serverless_git_ssh_pass" class="wz-input" placeholder="Key passphrase (optional)" value="${_esc(route.engineData?.serverless_git_ssh_pass||'')}" style="margin-top:6px;">
                    </div>
                </div>
            </div>`;
        workers.appendChild(wkEl);workers.appendChild(wkAddBtn);
        // Git auth type → show the matching credential fields.
        const gitAuthSel=workers.querySelector(`#wzSLGitAuth_${route.id}`),gitBasic=workers.querySelector(`#wzSLGitBasic_${route.id}`),gitSSH=workers.querySelector(`#wzSLGitSSH_${route.id}`);
        gitAuthSel?.addEventListener('change',()=>{const v=gitAuthSel.value;if(gitBasic)gitBasic.style.display=v==='basic'?'':'none';if(gitSSH)gitSSH.style.display=v==='ssh-key'?'':'none';});
        function syncW(){route.engineData=route.engineData||{};route.engineData.serverless_workers=JSON.stringify(wkList);}
        function renderWorkers(){wkEl.innerHTML=wkList.map((w,i)=>`<div class="wz-item-card" data-idx="${i}"><div class="wz-item-row"><input type="text" class="wz-input wz-wk-name" placeholder="Name (e.g. pdf-renderer)" value="${_esc(w.name||'')}" style="flex:1;min-width:0;"><input type="text" class="wz-input-sm wz-wk-engine" placeholder="Engine" value="${_esc(w.engine||'')}" style="width:90px;" title="Execution engine: node, python3, native, etc."><button type="button" class="btn small wz-wk-remove" style="color:var(--danger);border-color:rgba(255,59,48,0.4);flex-shrink:0;width:var(--btn-h-sm);padding:0;">✕</button></div><input type="text" class="wz-input wz-wk-command" placeholder="Command — e.g. node scripts/pdf.js" value="${_esc(joinCommand(w.command))}" style="margin-top:5px;"><div class="wz-item-row" style="margin-top:8px;gap:16px;flex-wrap:wrap;"><label class="wz-check"><input type="checkbox" class="wz-wk-bg"${w.background?' checked':''}> Background daemon</label><label class="wz-check"><input type="checkbox" class="wz-wk-once"${w.run_once?' checked':''}> Run once at startup</label><label class="wz-check"><input type="checkbox" class="wz-wk-landlock"${w.landlock!==false?' checked':''}> Landlock sandbox</label></div><div class="wz-item-row" style="margin-top:8px;gap:8px;"><div style="flex:1;"><label class="wz-label" style="font-size:11px;">Schedule (cron)</label><input type="text" class="wz-input wz-wk-schedule" placeholder="0 2 * * * or blank" value="${_esc(w.schedule||'')}"></div><div style="width:90px;flex-shrink:0;"><label class="wz-label" style="font-size:11px;">Timeout</label><input type="text" class="wz-input wz-wk-timeout" placeholder="30s" value="${_esc(w.timeout||'')}"></div><div style="width:90px;flex-shrink:0;"><label class="wz-label" style="font-size:11px;">Restart</label><select class="wz-select-inline wz-wk-restart" style="width:100%;"><option value=""${!w.restart?' selected':''}>No</option><option value="always"${w.restart==='always'?' selected':''}>Always</option><option value="on-failure"${w.restart==='on-failure'?' selected':''}>On failure</option></select></div></div></div>`).join('')||'<div class="wz-hint" style="padding:6px 0;">No workers yet.</div>';
        wkEl.querySelectorAll('[data-idx]').forEach(row=>{const i=+row.dataset.idx;row.querySelector('.wz-wk-name')?.addEventListener('input',e=>{wkList[i].name=e.target.value;syncW();});row.querySelector('.wz-wk-engine')?.addEventListener('input',e=>{wkList[i].engine=e.target.value;syncW();});row.querySelector('.wz-wk-command')?.addEventListener('input',e=>{wkList[i].command=splitCommand(e.target.value);syncW();});row.querySelector('.wz-wk-schedule')?.addEventListener('input',e=>{wkList[i].schedule=e.target.value;syncW();});row.querySelector('.wz-wk-timeout')?.addEventListener('input',e=>{wkList[i].timeout=e.target.value;syncW();});row.querySelector('.wz-wk-restart')?.addEventListener('change',e=>{wkList[i].restart=e.target.value;syncW();});row.querySelector('.wz-wk-bg')?.addEventListener('change',e=>{wkList[i].background=e.target.checked;syncW();});row.querySelector('.wz-wk-once')?.addEventListener('change',e=>{wkList[i].run_once=e.target.checked;syncW();});row.querySelector('.wz-wk-landlock')?.addEventListener('change',e=>{wkList[i].landlock=e.target.checked;syncW();});row.querySelector('.wz-wk-remove')?.addEventListener('click',()=>{wkList.splice(i,1);renderWorkers();syncW();});});}
        wkAddBtn.addEventListener('click',()=>{wkList.push({name:'',command:[],background:false,run_once:false,landlock:true,schedule:'',timeout:'',engine:'',restart:''});renderWorkers();syncW();});
        renderWorkers();

        // REST Proxies
        let restList=_list(route.engineData?.serverless_rests);
        const restEl=document.createElement('div');restEl.className='wz-backend-list';
        const restAddBtn=document.createElement('button');restAddBtn.className='btn small';restAddBtn.textContent='+ Add REST Proxy';restAddBtn.style.marginTop='8px';
        rests.innerHTML=`<div class="wz-hint" style="margin-bottom:8px;">Each Replay proxy forwards requests to an external API and injects credentials server-side. Leave the URL blank to let the client name it, within the allowed domains.</div>`;
        rests.appendChild(restEl);rests.appendChild(restAddBtn);
        function syncR(){route.engineData=route.engineData||{};route.engineData.serverless_rests=JSON.stringify(restList);}
        function renderRests(){restEl.innerHTML=restList.map((r,i)=>`<div class="wz-item-card" data-idx="${i}"><div class="wz-item-row"><input type="text" class="wz-input wz-rest-name" placeholder="Name (e.g. stripe)" value="${_esc(r.name||'')}" style="flex:1;min-width:0;"><input type="text" class="wz-input-sm wz-rest-methods" placeholder="GET, POST" title="Allowed methods, comma-separated. Blank allows all." value="${_esc((r.methods||[]).join(', '))}" style="width:120px;flex-shrink:0;"><button type="button" class="btn small wz-rest-remove" style="color:var(--danger);border-color:rgba(255,59,48,0.4);flex-shrink:0;width:var(--btn-h-sm);padding:0;">✕</button></div><input type="text" class="wz-input wz-rest-url" placeholder="https://api.example.com/endpoint" value="${_esc(r.url||'')}" style="margin-top:5px;"><input type="text" class="wz-input wz-rest-domains" placeholder="Allowed domains when the URL is blank, e.g. api.example.com, *.example.org" value="${_esc((r.allowed_domains||[]).join(', '))}" style="margin-top:5px;"><textarea class="wz-input wz-rest-headers" rows="2" placeholder="Authorization: Bearer env.API_KEY" title="Headers added to the upstream request, one Name: value per line" style="margin-top:5px;resize:vertical;font-family:var(--font-mono);font-size:11px;">${_esc((r.headers||[]).map(h=>h.key+': '+h.value).join('\n'))}</textarea><div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px;"><div><label class="wz-label" style="font-size:11px;">Timeout</label><input type="text" class="wz-input wz-rest-timeout" placeholder="30s" value="${_esc(r.timeout||'')}"></div><div><label class="wz-label" style="font-size:11px;">Referer mode</label><select class="wz-select-inline wz-rest-referer"><option value=""${!r.referer_mode?' selected':''}>Auto</option><option value="forward"${r.referer_mode==='forward'?' selected':''}>Forward</option><option value="none"${r.referer_mode==='none'?' selected':''}>None</option><option value="fixed"${r.referer_mode==='fixed'?' selected':''}>Fixed</option></select></div></div><div class="wz-item-row wz-rest-referer-val-row" style="margin-top:5px;${r.referer_mode==='fixed'?'':'display:none;'}"><input type="text" class="wz-input wz-rest-referer-val" placeholder="https://fixed-referer.example.com" value="${_esc(r.referer_value||'')}"></div><div class="wz-item-row" style="margin-top:8px;gap:16px;flex-wrap:wrap;"><label class="wz-check"><input type="checkbox" class="wz-rest-fwdq"${r.forward_query?' checked':''}> Forward query params</label><label class="wz-check"><input type="checkbox" class="wz-rest-striphdr"${r.strip_headers?' checked':''}> Replace the upstream's CORS and security headers</label></div></div>`).join('')||'<div class="wz-hint" style="padding:6px 0;">No REST proxies yet.</div>';
        restEl.querySelectorAll('[data-idx]').forEach(row=>{const i=+row.dataset.idx;row.querySelector('.wz-rest-name')?.addEventListener('input',e=>{restList[i].name=e.target.value;syncR();});row.querySelector('.wz-rest-url')?.addEventListener('input',e=>{restList[i].url=e.target.value;syncR();});row.querySelector('.wz-rest-timeout')?.addEventListener('input',e=>{restList[i].timeout=e.target.value;syncR();});row.querySelector('.wz-rest-methods')?.addEventListener('input',e=>{restList[i].methods=e.target.value.split(',').map(m=>m.trim().toUpperCase()).filter(Boolean);syncR();});row.querySelector('.wz-rest-domains')?.addEventListener('input',e=>{restList[i].allowed_domains=e.target.value.split(',').map(d=>d.trim()).filter(Boolean);syncR();});row.querySelector('.wz-rest-headers')?.addEventListener('input',e=>{restList[i].headers=e.target.value.split('\n').filter(l=>l.trim()).map(l=>{const at=l.indexOf(':');return at<0?{key:l.trim(),value:''}:{key:l.slice(0,at).trim(),value:l.slice(at+1).trim()};});syncR();});row.querySelector('.wz-rest-fwdq')?.addEventListener('change',e=>{restList[i].forward_query=e.target.checked;syncR();});row.querySelector('.wz-rest-striphdr')?.addEventListener('change',e=>{restList[i].strip_headers=e.target.checked;syncR();});row.querySelector('.wz-rest-remove')?.addEventListener('click',()=>{restList.splice(i,1);renderRests();syncR();});const refererSel=row.querySelector('.wz-rest-referer'),refererValRow=row.querySelector('.wz-rest-referer-val-row');refererSel?.addEventListener('change',e=>{restList[i].referer_mode=e.target.value;if(refererValRow)refererValRow.style.display=e.target.value==='fixed'?'':'none';syncR();});row.querySelector('.wz-rest-referer-val')?.addEventListener('input',e=>{restList[i].referer_value=e.target.value;syncR();});});}
        restAddBtn.addEventListener('click',()=>{restList.push({name:'',methods:[],url:'',allowed_domains:[],timeout:'',forward_query:false,strip_headers:false,referer_mode:'',referer_value:'',headers:[]});renderRests();syncR();});
        renderRests();
    }

    // Route panel builder
    function renderRoutePanel(route, panelsEl) {
        const div=document.createElement('div');div.setAttribute('data-tab',route.id);div.style.padding='2px 0';
        const pathRow=document.createElement('div');pathRow.className='wz-field-group';pathRow.innerHTML=`<label class="wz-label">Route Path</label><input type="text" class="wz-input wz-route-path" placeholder="/api" value="${_esc(route.path)}"><div class="wz-hint">Must start with <code>/</code></div>`;
        pathRow.querySelector('.wz-route-path').addEventListener('input',e=>{route.path=e.target.value;_sync();rebuildTabs();});
        div.appendChild(pathRow);

        const subTabNav=document.createElement('div');subTabNav.id='wzSubTabs_'+route.id;
        const subPanels=document.createElement('div');subPanels.id='wzSubPanels_'+route.id;
        div.appendChild(subTabNav);div.appendChild(subPanels);

        const enginePanel=document.createElement('div');enginePanel.style.paddingTop='12px';
        if(hostType==='web'){enginePanel.innerHTML=_webEngineHTML(route);_wireToggleCards(enginePanel);_wireWebEngine(enginePanel,route);_wireMounts(enginePanel,route);}
        else if(hostType==='proxy'){enginePanel.innerHTML=_proxyEngineHTML(route);_wireProxyEngine(enginePanel,route);_wireToggleCards(enginePanel);}
        else if(hostType==='serverless'){_buildServerlessEngine(enginePanel,route);_wireToggleCards(enginePanel);}

        const extrasPanel=document.createElement('div');extrasPanel.style.cssText='padding-top:12px;display:none;';extrasPanel.innerHTML=extrasHTML(route);_wireToggleCards(extrasPanel);wireExtras(extrasPanel,route,_sync);
        const authPanel=document.createElement('div');authPanel.style.cssText='padding-top:12px;display:none;';authPanel.innerHTML=_authPlaceholder(route);_wireToggleCards(authPanel);
        const headersPanel=document.createElement('div');headersPanel.style.cssText='padding-top:12px;display:none;';headersPanel.innerHTML=headersHTML(route);wireHeaders(headersPanel,route,_sync);

        subPanels.appendChild(enginePanel);subPanels.appendChild(extrasPanel);subPanels.appendChild(authPanel);subPanels.appendChild(headersPanel);

        tabs.render(subTabNav,[{key:'engine',label:'Engine'},{key:'extras',label:'Extras'},{key:'auth',label:'Auth'},{key:'headers',label:'Headers'}],{active:'engine',variant:'pill',onChange:k=>{enginePanel.style.display=k==='engine'?'':'none';extrasPanel.style.display=k==='extras'?'':'none';authPanel.style.display=k==='auth'?'':'none';headersPanel.style.display=k==='headers'?'':'none';}});

        div.addEventListener('change',()=>{_collect(div,route);_sync();});
        div.addEventListener('input', ()=>{_collect(div,route);_sync();});
        wireValueInput(div,`jwt_secret_${route.id}`,v=>{route.authData=route.authData||{};route.authData.jwt_secret=v;_sync();});
        wireValueInput(div,`oauth_client_secret_${route.id}`,v=>{route.authData=route.authData||{};route.authData.oauth_client_secret=v;_sync();});
        wireValueInput(div,`oauth_cookie_secret_${route.id}`,v=>{route.authData=route.authData||{};route.authData.oauth_cookie_secret=v;_sync();});
        panelsEl.appendChild(div);
    }

    // Tab management
    const tabNavEl=find('#wzRouteTabs'), panelsEl=find('#wzRoutePanels');

    function rebuildTabs(){if(tabNavEl)tabNavEl.innerHTML='';tabs.render(tabNavEl,_routes.map(r=>({key:r.id,label:r.path||'/'})),{panels:panelsEl,active:_activeRouteId,variant:'line',onChange:k=>{_activeRouteId=k;}});}

    _routes.forEach(r=>renderRoutePanel(r,panelsEl));
    rebuildTabs();

    on('#wzAddRouteBtn','click',()=>{const nr=wizard.newRoute('/new');_routes.push(nr);_activeRouteId=nr.id;renderRoutePanel(nr,panelsEl);rebuildTabs();_sync();});

    emit('wizard:set-validate',{validate:()=>{
        if(!_routes.length)return'Add at least one route';
        const seenPaths=new Set();
        for(const r of _routes){
            if(!r.path?.startsWith('/'))return'Route path must start with /';
            if(seenPaths.has(r.path.trim()))return`Two routes have the path "${r.path.trim()}"`;
            seenPaths.add(r.path.trim());
            if(r.engineData?.web_static_on&&!(r.engineData?.web_root||'').trim())return`Route "${r.path}": Static Files requires a root directory path`;
            const gitMode=(r.engineData?.git_mode||'auto').toLowerCase(),gitURL=(r.engineData?.git_url||'').trim(),gitInterval=(r.engineData?.git_interval||'').trim(),gitSecret=(r.engineData?.git_secret||'').trim();
            if(r.engineData?.git_enabled){
                if(gitMode==='auto'&&!gitURL)return`Route "${r.path}": Git Deploy requires a repository URL`;
                if(gitMode==='pull'&&(!gitURL||!gitInterval))return`Route "${r.path}": Git pull mode requires a repository URL and poll interval`;
                if(gitMode==='push'&&!gitSecret)return`Route "${r.path}": Git push mode requires a webhook secret`;
                if(gitMode==='both'&&(!gitURL||!gitInterval||!gitSecret))return`Route "${r.path}": Git both mode requires a repository URL, poll interval, and webhook secret`;
                if(gitMode==='pull'&&gitSecret)return`Route "${r.path}": Git pull mode cannot set a webhook secret — use Both`;
                if(gitMode==='push'&&gitInterval)return`Route "${r.path}": Git push mode cannot set a poll interval — use Both`;
            }
            const mounts=Array.isArray(r.engineData?.mounts)?r.engineData.mounts:[];
            const seenMounts=new Set(),seenMountGit=new Set();
            for(const m of mounts){
                const mp=(m.path||'').trim();
                if(!mp)return`Route "${r.path}": every web mount needs a path prefix`;
                if(!mp.startsWith('/'))return`Route "${r.path}": web mount "${mp}" must start with /`;
                if(mp.replace(/\/+$/,'')==='')return`Route "${r.path}": web mount "/" is not allowed — use the primary web root`;
                const key=mp.replace(/\/+$/,'');
                if(seenMounts.has(key))return`Route "${r.path}": duplicate web mount path "${key}"`;
                seenMounts.add(key);
                if(m.git_enabled){
                    const mm=(m.git_mode||'auto').toLowerCase(),mu=(m.git_url||'').trim(),mi=(m.git_interval||'').trim(),ms=(m.git_secret||'').trim(),mid=(m.git_id||'').trim();
                    if(!mid)return`Route "${r.path}": web mount "${mp}" Git deploy requires a deploy ID`;
                    if(seenMountGit.has(mid))return`Route "${r.path}": duplicate Git deploy ID "${mid}"`;
                    seenMountGit.add(mid);
                    if(mm==='auto'&&!mu)return`Route "${r.path}": web mount "${mp}" Git deploy requires a repository URL`;
                    if(mm==='auto'&&!mi&&!ms)return`Route "${r.path}": web mount "${mp}" Git deploy needs a poll interval or webhook secret`;
                    if(mm==='pull'&&(!mu||!mi))return`Route "${r.path}": web mount "${mp}" pull mode needs a URL and poll interval`;
                    if(mm==='push'&&!ms)return`Route "${r.path}": web mount "${mp}" push mode needs a webhook secret`;
                    if(mm==='both'&&(!mu||!mi||!ms))return`Route "${r.path}": web mount "${mp}" both mode needs a URL, interval, and secret`;
                    if(mm==='pull'&&ms)return`Route "${r.path}": web mount "${mp}" pull mode cannot set a webhook secret — use Both`;
                    if(mm==='push'&&mi)return`Route "${r.path}": web mount "${mp}" push mode cannot set a poll interval — use Both`;
                    const at=(m.git_auth_type||'').trim();
                    if(at==='basic'&&(!(m.git_auth_user||'').trim()||!(m.git_auth_pass||'').trim()))return`Route "${r.path}": web mount "${mp}" token auth needs a username and token/password`;
                    if(at==='ssh-key'&&!(m.git_ssh_key||'').trim())return`Route "${r.path}": web mount "${mp}" SSH auth needs a private key`;
                } else if(!(m.root||'').trim()){
                    return`Route "${r.path}": web mount "${mp}" needs a static root or Git deployment`;
                }
            }
            if(r.engineData?.php_enabled&&!(r.engineData?.php_address||'').trim())return`Route "${r.path}": PHP is enabled but FastCGI address is missing`;
            if(r.engineData?.tunnel_enabled){
                const via=(r.engineData.backend_via||'').trim(), tun=(r.engineData.backend_tunnel||'').trim();
                if(via&&tun)return`Route "${r.path}": use either a named tunnel or an inline tunnel URL, not both`;
                if(!via&&!tun)return`Route "${r.path}": Upstream Tunnel is enabled but no tunnel is configured`;
                if(tun&&!isHidden(tun)&&!/^socks5:\/\//i.test(tun))return`Route "${r.path}": inline tunnel URL must use socks5://`;
            }
            const ex=r.extras||{};
            if(ex.fallback_enabled){
                const ft=(ex.fallback_type||'proxy');
                if(ft!=='static'&&!(ex.fallback_url||'').trim())return`Route "${r.path}": ${ft} fallback requires a URL`;
                if(ft==='static'&&!(ex.fallback_body||'').trim())return`Route "${r.path}": static fallback requires a body`;
            }
            const au=r.authData||{};
            if(au.basic_enabled){
                const users=(au.basic_users||'').split(/\n+/).map(s=>s.trim()).filter(Boolean);
                if(!users.length)return`Route "${r.path}": Basic Auth needs at least one user`;
                for(const u of users){
                    const i=u.indexOf(':');
                    if(i<1)return`Route "${r.path}": Basic Auth entry must be "username:hash" — got "${u.slice(0,24)}"`;
                    const secret=u.slice(i+1);
                    // The middleware only accepts bcrypt hashes (or a secret ref);
                    // a plaintext password silently locks everyone out at runtime.
                    if(!isHidden(secret) && !/^\$2[aby]\$/.test(secret) && !/^(ss:\/\/|ss\.|keeper[.:])/.test(secret))
                        return`Route "${r.path}": "${u.slice(0,i)}" must use a bcrypt hash (\$2y\$…) or a secret ref. Generate one with: agbero secret hash -p 'yourpassword'`;
                }
            }
            if(au.jwt_enabled&&!(au.jwt_secret||'').trim())return`Route "${r.path}": JWT auth requires a secret`;
            if(au.forward_enabled){
                const fu=(au.forward_url||'').trim();
                if(!fu)return`Route "${r.path}": Forward Auth requires a URL`;
                if(!isHidden(fu)&&!/^https?:\/\//i.test(fu))return`Route "${r.path}": Forward Auth URL must start with http:// or https://`;
            }
            if(au.oauth_enabled){
                if(!(au.oauth_provider||'').trim())return`Route "${r.path}": OAuth provider is required`;
                if(!(au.oauth_client_id||'').trim())return`Route "${r.path}": OAuth client_id is required`;
                if(!(au.oauth_client_secret||'').trim())return`Route "${r.path}": OAuth client_secret is required`;
                if(!(au.oauth_redirect_url||'').trim())return`Route "${r.path}": OAuth redirect_url is required`;
                const cookie=(au.oauth_cookie_secret||'').trim();if(!isHidden(cookie)&&!/^(ss|keeper):\/\/|^env\./.test(cookie)&&cookie.length<16)return`Route "${r.path}": OAuth cookie secret must be at least 16 characters`;
            }
        }
        // Everything else that cannot be saved as entered is reported here rather
        // than on the review step.
        try{hostBuilder.buildHostConfig({...wizard.draftGet(),routes:_routes});}
        catch(err){return err.message;}
        return null;
    }});

    onUnmount(()=>{});
    ready();
}
