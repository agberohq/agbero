/**
 * js/login.js — Login modal state machine.
 *
 * Flow:
 *   open modal
 *     → probe GET /status
 *       → locked:true  → view:locked  (auto-retry every 15s, manual retry btn)
 *       → locked:false → view:creds
 *
 *   view:creds → POST /login {username, password}
 *     → 200 {token}              → session start → done
 *     → 202 {token, requirements}→ view:challenge
 *     → 401                      → error on creds view
 *     → 503                      → race: keeper just locked → view:locked
 *
 *   view:challenge → POST /login/challenge Bearer:<token> {key:value,...}
 *     → 200 {token}              → session start → done
 *     → 401                      → token consumed, back to view:creds
 *
 * Challenge segments:
 *   requirements[] drives what fields are rendered — no hardcoding.
 *   CHALLENGE_SEGMENTS maps requirement key → { render(), collect() }.
 *   Adding a new challenge type is adding one entry to that map.
 */
import { listen, auth } from '../lib/oja.full.esm.js';
import { login, loginChallenge, fetchStatus } from './api.js';

const $ = id => document.getElementById(id);

// Challenge segment registry
// Each entry: { label, render(container), collect(container) → value|null, autoSubmit? }
// render()   — builds the field HTML inside container
// collect()  — returns the value to send, or null if invalid (shows own error)
// autoSubmit — if true, submitting verify is triggered automatically when complete

const CHALLENGE_SEGMENTS = {
    totp: {
        label: 'Authenticator Code',
        render(el) {
            el.innerHTML = `
                <p style="font-size:11px;color:var(--text-mute);text-align:center;margin:0 0 10px;">
                    Enter the 6-digit code from your authenticator app
                </p>
                <input type="text" id="cseg_totp"
                       inputmode="numeric" autocomplete="one-time-code"
                       maxlength="6" placeholder="000000"
                       style="text-align:center;letter-spacing:.35em;font-size:28px;
                              font-family:var(--font-mono);width:100%;padding:12px 0;
                              box-sizing:border-box;border-radius:8px;">`;
            const inp = el.querySelector('#cseg_totp');
            inp?.addEventListener('input', e => {
                e.target.value = e.target.value.replace(/\D/g, '').slice(0, 6);
                if (e.target.value.length === 6) _submitChallenge();
            });
            setTimeout(() => inp?.focus(), 60);
        },
        collect(el) {
            const val = el.querySelector('#cseg_totp')?.value || '';
            return val.length === 6 ? val : null;
        },
        autoSubmit: true,
    },

    // Future segments added here — email, dob, security_question, etc.
    // Each is self-contained: render its own field, collect its own value.
};

// Views

const VIEWS = ['loginViewProbing', 'loginViewLocked', 'loginViewCreds', 'loginViewChallenge'];

function _showView(id) {
    VIEWS.forEach(v => { const e = $(v); if (e) e.style.display = v === id ? '' : 'none'; });
    _clearErr();
}

function _err(msg) {
    const e = $('loginError');
    if (e) { e.textContent = msg; e.style.display = 'block'; }
}

function _clearErr() {
    const e = $('loginError');
    if (e) { e.style.display = 'none'; e.textContent = ''; }
}

// Auto-retry timer (locked state)

let _retryTimer    = null;
let _retryCountdown = 0;
const RETRY_INTERVAL = 15;

function _startRetryTimer() {
    _stopRetryTimer();
    _retryCountdown = RETRY_INTERVAL;
    _updateRetryLabel();
    _retryTimer = setInterval(() => {
        _retryCountdown--;
        _updateRetryLabel();
        if (_retryCountdown <= 0) _probeStatus();
    }, 1000);
}

function _stopRetryTimer() {
    if (_retryTimer) { clearInterval(_retryTimer); _retryTimer = null; }
}

function _updateRetryLabel() {
    const el = $('loginRetryLabel');
    if (el) el.textContent = `Retrying in ${_retryCountdown}s…`;
}

// Status probe

async function _probeStatus() {
    _stopRetryTimer();
    _showView('loginViewProbing');

    let status;
    try {
        status = await fetchStatus();
    } catch {
        status = null;
    }

    const reachable = status?.status === 'ok';
    const title = $('loginLockedTitle'), msg = $('loginLockedMsg');
    if (title) title.textContent = reachable ? 'Secret store is locked' : 'Server is unreachable';
    if (msg) msg.textContent = reachable
        ? 'An administrator must unlock the secret store before login is available.'
        : 'agbero is not answering. It may be restarting.';

    if (!reachable) {
        _showView('loginViewLocked');
        _startRetryTimer();
        return;
    }

    if (status.locked) {
        _showView('loginViewLocked');
        _startRetryTimer();
        return;
    }

    _showView('loginViewCreds');
    // Never move the focus away from a field someone is already filling in: the
    // password would end up in the readable username field.
    setTimeout(() => {
        if (!$('loginViewCreds')?.contains(document.activeElement)) $('username')?.focus();
    }, 60);
}

// Login state

let _chalToken    = null;
let _requirements = [];

export function _loginReset() {
    _chalToken    = null;
    _requirements = [];
    _stopRetryTimer();
    const u = $('username'); if (u) u.value = '';
    const p = $('password'); if (p) p.value = '';
    const s = $('challengeSegments'); if (s) s.innerHTML = '';
    _probeStatus();
}

// Challenge rendering

function _buildChallengeView(requirements) {
    const container = $('challengeSegments');
    if (!container) return;
    container.innerHTML = '';

    requirements.forEach(key => {
        const seg = CHALLENGE_SEGMENTS[key];
        const wrap = document.createElement('div');
        wrap.dataset.segment = key;
        wrap.style.cssText = 'margin-bottom:14px;';

        if (seg) {
            // Known segment — render its field
            seg.render(wrap);
        } else {
            // Unknown segment — render a generic text input so the UI never breaks
            wrap.innerHTML = `
                <label style="font-size:11px;color:var(--text-mute);display:block;margin-bottom:6px;">
                    ${key.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())}
                </label>
                <input type="text" id="cseg_${key}" autocomplete="off"
                       style="width:100%;box-sizing:border-box;">`;
            setTimeout(() => wrap.querySelector('input')?.focus(), 60);
        }
        container.appendChild(wrap);
    });

    _showView('loginViewChallenge');
}

async function _submitChallenge() {
    const container = $('challengeSegments');
    if (!container) return;

    const payload = {};
    for (const key of _requirements) {
        const wrap = container.querySelector(`[data-segment="${key}"]`);
        const seg  = CHALLENGE_SEGMENTS[key];
        if (seg) {
            const val = seg.collect(wrap);
            if (val === null) return; // segment shows its own error
            payload[key] = val;
        } else {
            // Generic fallback
            const val = (wrap?.querySelector('input')?.value || '').trim();
            if (!val) { _err(`${key} is required`); return; }
            payload[key] = val;
        }
    }

    const btn = $('challengeVerifyBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Verifying…'; }
    _clearErr();

    try {
        const result = await loginChallenge(_chalToken, payload);
        if (btn) { btn.disabled = false; btn.textContent = 'Verify'; }
        await auth.session.start(result.token, null,
            result.token?.split('.').length === 3 ? {} : { expires: null });
        _loginReset();
    } catch (err) {
        if (btn) { btn.disabled = false; btn.textContent = 'Verify'; }
        _err(err.message || 'Verification failed — please sign in again');
        // Token is consumed on 401 — must restart from credentials
        setTimeout(_loginReset, 1800);
    }
}

// initLogin

export function initLogin() {

    // Retry button (locked view)
    $('loginRetryBtn')?.addEventListener('click', () => {
        _probeStatus();
    });

    // Credentials submit
    $('loginViewCreds')?.addEventListener('submit', async e => {
        e.preventDefault();
        const username = ($('username')?.value  || '').trim();
        const password =  $('password')?.value  || '';
        if (!username || !password) { _err('Username and password are required'); return; }

        const btn = $('loginSubmitBtn');
        if (btn) { btn.disabled = true; btn.textContent = 'Signing in…'; }
        _clearErr();

        try {
            const result = await login(username, password);
            if (btn) { btn.disabled = false; btn.textContent = 'Sign In'; }

            if (!result.challenge) {
                await auth.session.start(result.token, null,
                    result.token?.split('.').length === 3 ? {} : { expires: null });
                _loginReset();
                return;
            }

            _chalToken    = result.token;
            _requirements = result.requirements || [];
            _buildChallengeView(_requirements);

        } catch (err) {
            if (btn) { btn.disabled = false; btn.textContent = 'Sign In'; }
            if (err.status === 503) {
                // Keeper just locked — race condition
                _probeStatus();
            } else {
                _err(err.message || 'Login failed');
            }
        }
    });

    // Challenge verify
    $('challengeVerifyBtn')?.addEventListener('click', _submitChallenge);

    // Back to login — re-probe so we start fresh
    $('challengeBackBtn')?.addEventListener('click', _loginReset);

    // Start probing when modal opens
    listen('modal:open', ({ id }) => {
        if (id !== 'loginModal') return;
        _probeStatus();
    });

    listen('modal:close', ({ id }) => {
        if (id === 'loginModal') _stopRetryTimer();
    });
}
