(() => {
    'use strict';
    const { __, sprintf } = wp.i18n;
    const severitySources = {
        'Não informado': __('Not reported', 'hacktiba-inspector'),
        'Crítica': __('Critical', 'hacktiba-inspector'),
        'Alta': __('High', 'hacktiba-inspector'),
        'Média': __('Medium', 'hacktiba-inspector'),
        'Baixa': __('Low', 'hacktiba-inspector'),
        'Nenhuma': __('None', 'hacktiba-inspector'),
    };
    const root = document.getElementById('hacktiba_pinspect');
    if (!root) return;
    const el = id => root.querySelector('#' + id);
    const consent = el('hacktiba_pinspect-consent');
    const progress = el('hacktiba_pinspect-progress');
    const search = el('hpi-search');
    const size = el('hpi-size');
    const category = el('hpi-category');
    const prev = el('hpi-prev');
    const next = el('hpi-next');
    const rows = Array.from(root.querySelectorAll('.hpi-item[data-plugin]'), node => ({node, state: 'pending', ids: []}));
    let page = 0, visible = [], running = false;
    const setStatus = (row, state, text) => {
        row.state = state;
        const status = row.node.querySelector('.hacktiba_pinspect-status');
        status.dataset.state = state;
        status.textContent = text;
    };
    function counts() {
        const values = {'general': 0, 'general-affected': 0, 'security': 0, 'security-affected': 0};
        for (const row of rows) {
            const key = row.node.dataset.category === 'security' ? 'security' : 'general';
            values[key]++;
            if (row.state === 'affected') values[key + '-affected']++;
        }
        for (const [key, value] of Object.entries(values)) el('hacktiba_pinspect-' + key).textContent = value;
    }
    function render() {
        const term = search.value.trim().toLocaleLowerCase();
        const filtered = rows.filter(row => {
            const matchesCategory = category.value === 'all' ||
                row.node.dataset.category === category.value;
            const name = row.node.querySelector('.hpi-item-name').textContent;
            const version = row.node.querySelector('.hacktiba_pinspect-version').textContent;
            return matchesCategory && (name + ' ' + version).toLocaleLowerCase().includes(term);
        });
        const perPage = [10, 25, 50].includes(Number(size.value)) ? Number(size.value) : 10;
        const pages = Math.max(1, Math.ceil(filtered.length / perPage));
        page = Math.max(0, Math.min(page, pages - 1));
        const start = page * perPage;
        visible = filtered.slice(start, start + perPage);
        const shown = new Set(visible);
        for (const row of rows) row.node.hidden = !shown.has(row);
        el('hpi-empty').hidden = filtered.length !== 0;
        prev.disabled = page === 0;
        next.disabled = page >= pages - 1;
        el('hpi-page-info').textContent = sprintf(__('Showing %1$d–%2$d of %3$d · Page %4$d of %5$d', 'hacktiba-inspector'), filtered.length ? start + 1 : 0, start + visible.length, filtered.length, page + 1, pages);
        void collect();
    }
    // Validate the response before using any values in the inventory.
    function isValidHit(hit) {
        const severities = [
            'Não informado', 'Crítica', 'Alta', 'Média', 'Baixa', 'Nenhuma'
        ];
        return hit &&
            typeof hit.cve === 'string' &&
            /^CVE-\d{4}-\d{4,12}$/.test(hit.cve) &&
            typeof hit.title === 'string' &&
            hit.title.length <= 500 &&
            severities.includes(hit.severity) &&
            (hit.score === null || (
                typeof hit.score === 'number' &&
                Number.isFinite(hit.score) &&
                hit.score >= 0 &&
                hit.score <= 10
            ));
    }

    function isValidSnapshot(data) {
        return data &&
            Array.isArray(data.hits) &&
            typeof data.version === 'string' &&
            typeof data.incomplete === 'boolean' &&
            typeof data.time === 'string' &&
            Number.isInteger(data.total_count) &&
            data.total_count >= data.hits.length &&
            data.total_count <= 100000 &&
            data.hits.length <= 200 &&
            data.hits.every(isValidHit);
    }

    async function lookup(row) {
        const cell = row.node.querySelector('.hacktiba_pinspect-cves');
        const history = row.node.querySelector('.hpi-total');
        history.dataset.kind = 'text';
        history.textContent = __('Checking…', 'hacktiba-inspector');
        setStatus(row, 'loading', __('Checking…', 'hacktiba-inspector'));
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 20000);
        try {
            const response = await fetch(root.dataset.ajax, {
                method: 'POST',
                mode: 'same-origin',
                credentials: 'same-origin',
                redirect: 'error',
                referrerPolicy: 'no-referrer',
                cache: 'no-store',
                signal: controller.signal,
                body: new URLSearchParams({
                    action: 'hacktiba_pinspect_snapshot',
                    nonce: root.dataset.nonce,
                    consent: '1',
                    plugin: row.node.dataset.plugin
                })
            });
            let json;
            try {
                json = await response.json();
            } catch (_) {
                throw new Error(__('Unexpected server response.', 'hacktiba-inspector'));
            }
            if (
                response.status === 429 &&
                json?.success === false &&
                json.data?.code === 'rate' &&
                Number.isInteger(json.data.retry_after) &&
                json.data.retry_after >= 1 &&
                json.data.retry_after <= 60
            ) {
                history.textContent = __('Awaiting lookup', 'hacktiba-inspector');
                setStatus(row, 'pending', __('Waiting for rate limit', 'hacktiba-inspector'));
                cell.textContent = '';
                return json.data.retry_after;
            }
            if (!response.ok || !json || json.success !== true) {
                let message = __('Lookup failed.', 'hacktiba-inspector');
                if (typeof json?.data === 'string') {
                    message = json.data;
                } else if (typeof json?.data?.message === 'string') {
                    message = json.data.message;
                }
                throw new Error(message);
            }
            const d = json.data;
            if (!isValidSnapshot(d)) {
                throw new Error(__('Invalid lookup data.', 'hacktiba-inspector'));
            }
            row.node.querySelector('.hacktiba_pinspect-version').textContent = d.version;
            history.dataset.kind = 'number';
            history.textContent = String(d.total_count);
            cell.replaceChildren();
            if (d.hits.length) {
                row.ids = d.hits.map(hit => hit.cve);
                setStatus(row, 'affected', __('Current CVEs identified', 'hacktiba-inspector'));
                const details = document.createElement('div');
                const summary = document.createElement('p');
                summary.className = 'hpi-current-count';
                summary.textContent = sprintf(__('Current CVEs: %d', 'hacktiba-inspector'), new Set(row.ids).size);
                const list = document.createElement('ul');
                list.className = 'hpi-cve-list';
                for (const hit of d.hits) {
                    const item = document.createElement('li');
                    const identifier = document.createElement('span');
                    identifier.className = 'hpi-cve-id';
                    identifier.textContent = hit.cve;
                    item.append(identifier, document.createTextNode(' · ' + severitySources[hit.severity] + (hit.score === null ? '' : ' · CVSS ' + hit.score.toFixed(1))));
                    const title = document.createElement('p');
                    title.className = 'hpi-cve-title';
                    title.textContent = hit.title;
                    item.append(title);
                    list.append(item);
                }
                details.append(summary, list);
                cell.append(details);
                if (d.incomplete) {
                    const note = document.createElement('p');
                    note.textContent = __('Not all version ranges could be interpreted.', 'hacktiba-inspector');
                    cell.append(note);
                }
            } else if (d.incomplete) {
                setStatus(row, 'unknown', __('Inconclusive data', 'hacktiba-inspector'));
                cell.textContent = __('Not all version ranges could be interpreted.', 'hacktiba-inspector');
            } else {
                setStatus(row, 'clean', __('No current CVE identified', 'hacktiba-inspector'));
            }
            const date = document.createElement('p');
            date.className = 'hpi-muted hpi-date';
            date.textContent = __('Local lookup:', 'hacktiba-inspector') + ' ' + d.time;
            cell.append(date);
        } catch (error) {
            row.ids = [];
            history.dataset.kind = 'text';
            history.textContent = __('Unavailable', 'hacktiba-inspector');
            setStatus(row, 'unknown', __('Inconclusive lookup', 'hacktiba-inspector'));
            cell.textContent = error instanceof Error ? error.message : __('Lookup failed.', 'hacktiba-inspector');
        } finally {
            clearTimeout(timer);
        }
        counts();
    }
    // One request at a time. Navigation replaces the pending selection, not the in-flight request.
    async function collect() {
        if (running || !consent.checked) return;
        running = true;
        try {
            let row;
            while (consent.checked && (row = visible.find(item => item.state === 'pending'))) {
                progress.textContent = __('Checking plugins on the current page…', 'hacktiba-inspector');
                const retry = await lookup(row);
                if (retry && consent.checked) {
                    progress.textContent = sprintf(__('Limit of 5 lookups per minute. Resuming in up to %d seconds.', 'hacktiba-inspector'), retry);
                    await new Promise(resolve => setTimeout(resolve, retry * 1000 + 250));
                }
            }
        } finally {
            running = false;
            progress.textContent = consent.checked ? __('Page lookup complete.', 'hacktiba-inspector') : __('External lookup not authorized.', 'hacktiba-inspector');
        }
    }
    search.addEventListener('input', () => { page = 0; render(); });
    size.addEventListener('change', () => { page = 0; render(); });
    category.addEventListener('change', () => { page = 0; render(); });
    function navigate(delta) {
        page += delta;
        render();
        // Keep keyboard focus predictable when the current control becomes disabled.
        if (document.activeElement?.disabled) el('hpi-inventory-title').focus();
    }
    prev.addEventListener('click', () => navigate(-1));
    next.addEventListener('click', () => navigate(1));
    consent.addEventListener('change', () => {
        if (consent.checked) void collect();
        else progress.textContent = __('Lookup stopped.', 'hacktiba-inspector');
    });
    el('hpi-controls').hidden = false;
    el('hpi-pagination').hidden = false;
    consent.disabled = false;
    counts();
    render();
})();
