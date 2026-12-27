/**
 * pages/add-host/step-review.js — Review & submit step.
 *
 * Flow:
 *  1. Build the JSON config from the draft; buildHostConfig throws when
 *     something cannot be saved as entered. There is nothing to submit then.
 *  2. POST it to /api/v1/discovery/preview: the server applies its defaults,
 *     validates, and returns the HCL that would be written, with the error if
 *     there is one.
 *  3. The user can edit the HCL, or switch to JSON, and submits what is shown.
 */
import { emit, notify } from '../../lib/oja.full.esm.js';

export default async function({ find, on, onUnmount, ready, props, inject }) {
    const { api, hostBuilder } = inject('app');
    const { wizard } = props;

    const hintEl     = find('#wzReviewHint');
    const modeEl     = find('#wzReviewMode');
    const toggleEl   = find('#wzReviewToggle');
    const ta         = find('#wzReviewEditor');
    const errBox     = find('#submitErrorBox');
    const submitBtn  = find('#wzSubmitBtn');
    if (wizard.draftGet('_edit') && submitBtn) submitBtn.textContent = 'Save changes';
    const formatBtn  = find('#wzFormatBtn');

    let _config      = null;   // JSON config object
    let _hcl         = '';     // current HCL string, rendered by the server
    let _json        = '';     // JSON string
    let _mode        = 'hcl';  // 'hcl' | 'json'
    let _startMode   = 'hcl';
    let _submitting  = false;  // guards double-click/concurrent submits

    // Helpers

    function _setLoading(msg) {
        if (ta)        { ta.value = ''; ta.placeholder = msg || 'Loading…'; ta.disabled = true; }
        if (submitBtn)   submitBtn.disabled = true;
        if (formatBtn)   formatBtn.disabled = true;
    }

    function _setReady() {
        if (ta)        { ta.placeholder = ''; ta.disabled = false; }
        if (submitBtn)   submitBtn.disabled = false;
        if (formatBtn)   formatBtn.disabled = false;
    }

    function _showError(msg) {
        if (errBox) { errBox.textContent = msg; errBox.classList.add('visible'); }
    }

    function _clearError() {
        if (errBox) { errBox.textContent = ''; errBox.classList.remove('visible'); }
    }

    function _showMode(mode) {
        _mode = mode;
        if (ta)       ta.value = mode === 'hcl' ? _hcl : _json;
        if (modeEl)   modeEl.textContent = mode === 'hcl' ? 'HCL' : 'JSON';
        if (toggleEl) toggleEl.textContent = mode === 'hcl' ? 'Switch to JSON' : 'Switch to HCL';
    }

    function _buildDraftData() {
        const draft  = wizard.draftGet();
        const isTcp  = draft.host_type === 'tcp';
        // A relay host has no routes of its own.
        const routes = isTcp || draft.host_type === 'relay' ? [] : wizard.getRoutes();
        const tcp    = isTcp ? wizard.getTcp() : undefined;
        return { draft, routes, tcp };
    }

    // Initial load

    if (hintEl) hintEl.textContent = 'Reviewing your config — the server is rendering the exact HCL that will be written to disk.';
    _setLoading('Generating preview…');

    try {
        const { draft, routes, tcp } = _buildDraftData();

        _config = hostBuilder.buildHostConfig({ ...draft, routes, _tcp: tcp });
        _json   = JSON.stringify(_config, null, 2);

        const domain = (draft.domain || '').trim().toLowerCase();

        // Try server-side preview first
        const preview = await api.previewHost(domain, _config);

        if (preview?.hcl) {
            _hcl = preview.hcl;
            if (hintEl) hintEl.textContent = 'Server-rendered HCL — exactly what will be written to disk. You can edit it before creating.';
        } else if (preview?.status === 'invalid') {
            // Validation error — show it but still let user see/edit the config
            _hcl = preview.invalidHCL;
            _showError('⚠ Validation: ' + preview.error);
            if (hintEl) hintEl.textContent = 'Fix the validation error above before creating.';
        } else {
            _startMode = 'json';
            _showError('Preview failed: ' + (preview?.error || 'no answer from the server'));
            if (hintEl) hintEl.textContent = 'The server could not render the HCL. The settings are shown as JSON.';
        }
    } catch (err) {
        // buildHostConfig threw (e.g. PHP enabled without address)
        _config = null;
        _showError(err.message);
        if (hintEl) hintEl.textContent = 'Go back and fix the error below.';
        if (ta) { ta.placeholder = ''; ta.style.display = 'none'; }
        if (toggleEl) toggleEl.style.display = 'none';
    }

    if (_config) {
        _setReady();
        _showMode(_startMode);
    }

    // Toggle HCL ↔ JSON

    toggleEl?.addEventListener('click', () => {
        // Snapshot edits before switching
        if (_mode === 'hcl') _hcl  = ta?.value ?? _hcl;
        else                 _json = ta?.value ?? _json;
        _showMode(_mode === 'hcl' ? 'json' : 'hcl');
    });

    // Format button
    // In HCL mode: re-call preview (or JS fallback) to get a clean version.
    // In JSON mode: pretty-print.

    on('#wzFormatBtn', 'click', async (_, btn) => {
        if (_mode === 'json') {
            try { if (ta) ta.value = JSON.stringify(JSON.parse(ta?.value || '{}'), null, 2); }
            catch (e) { notify.show('Invalid JSON: ' + e.message, 'error'); }
            return;
        }

        // HCL mode — re-call preview with current JSON
        btn.disabled = true; btn.textContent = '…';
        _clearError();
        try {
            const domain  = (wizard.draftGet('domain') || '').trim().toLowerCase();
            // The JSON the user may have edited, not the draft
            let   config  = _config;
            try   { config = JSON.parse(_json); } catch {}
            const preview = await api.previewHost(domain, config);
            if (preview?.hcl) {
                _hcl = preview.hcl;
                if (ta) ta.value = _hcl;
            } else {
                _showError(preview?.status === 'invalid' ? '⚠ Validation: ' + preview.error : 'Format failed: ' + preview?.error);
            }
        } catch (e) { notify.show('Format error: ' + e.message, 'error'); }
        btn.disabled = false; btn.textContent = '✨ Format';
    });

    // Submit

    on('#wzSubmitBtn', 'click', async (_, btn) => {
        if (_submitting) return;
        _submitting = true;
        _clearError();
        const editing = wizard.draftGet('_edit');
        btn.disabled = true; btn.textContent = editing ? 'Saving…' : 'Creating…';

        try {
            const domain = (wizard.draftGet('domain') || '').trim().toLowerCase();
            if (!domain) throw new Error('Domain is required');

            const raw = (ta?.value || '').trim();
            if (!raw) throw new Error('Configuration is empty');

            let result;
            if (_mode === 'hcl') {
                result = editing ? await api.updateHostHCL(domain, raw) : await api.addHostHCL(raw);
            } else {
                _json = raw;
                let config;
                try { config = JSON.parse(raw); }
                catch (e) { throw new Error('Invalid JSON: ' + e.message); }
                result = editing ? await api.updateHost(domain, config) : await api.addHost(domain, config);
            }

            // oja returns the 4xx body instead of throwing, so success has to be
            // decided from the response shape — otherwise a failed create was
            // reported as "created successfully" and the host silently vanished.
            if (!api.hostOpOK(result)) throw new Error(api.hostOpError(result, 'Failed to create host'));

            notify.show(domain + (editing ? ' saved' : ' created successfully'), 'success');
            emit('wizard:submit-success', { domain });
        } catch (err) {
            _submitting = false;
            btn.disabled = false; btn.textContent = editing ? 'Save changes' : 'Create Host';
            emit('wizard:submit-error', {});
            _showError(err.message || 'Failed to create host — check your configuration');
        }
    });

    onUnmount(() => {});
    ready();
}
