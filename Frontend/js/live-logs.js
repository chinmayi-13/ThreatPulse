const websiteFilter = document.getElementById('logWebsiteFilter');
const statusFilter = document.getElementById('logStatusFilter');
const logRows = document.getElementById('logRows');
const logMessage = document.getElementById('logMessage');
let latestRequest = 0;
let loading = false;

// Get registered websites for the dropdown.
async function loadWebsiteFilter() {
    try {
        const response = await tpRequest('api/websites');
        const websites = await response.json();
        websiteFilter.replaceChildren(new Option('All websites', ''));
        for (const website of websites) {
            websiteFilter.add(new Option(website.website_name, website.website_id));
        }
    } catch (error) {
        logMessage.textContent = 'Unable to load website filter: ' + error.message;
        return false;
    }
    return true;
}

// Get matching database records and display them.
async function loadLogs() {
    const currentRequest = ++latestRequest;
    if (!statusFilter.checkValidity()) {
        loading = false;
        logRows.replaceChildren();
        logMessage.textContent = 'Enter a whole HTTP status code between 100 and 599.';
        return;
    }
    loading = true;
    const params = new URLSearchParams();
    if (websiteFilter.value) params.set('website_id', websiteFilter.value);
    if (statusFilter.value) params.set('status_code', String(Number(statusFilter.value)));

    try {
        const response = await tpRequest('api/logs?' + params.toString());
        const logs = await response.json();
        if (currentRequest !== latestRequest) return;
        logRows.replaceChildren();

        for (const log of logs) {
            const row = logRows.insertRow();
            row.insertCell().textContent = log.log_time ?? '—';
            row.insertCell().textContent = log.website_name ?? 'Unassigned';
            row.insertCell().textContent = log.source_ip ?? '—';
            row.insertCell().textContent = log.username || '—';
            row.insertCell().textContent = log.endpoint ?? '—';
            row.insertCell().textContent = log.status_code ?? '—';
        }

        if (logs.length === 0) {
            const cell = logRows.insertRow().insertCell();
            cell.colSpan = 6;
            cell.textContent = 'No matching logs.';
        }

        logMessage.textContent = 'Showing ' + logs.length + ' logs (latest 200 max). Last refreshed: '
            + new Date().toLocaleTimeString();
    } catch (error) {
        if (currentRequest !== latestRequest) return;
        logRows.replaceChildren();
        logMessage.textContent = 'Unable to load logs: ' + error.message;
    } finally {
        if (currentRequest === latestRequest) loading = false;
    }
}

websiteFilter.addEventListener('change', loadLogs);
statusFilter.addEventListener('change', loadLogs);
document.getElementById('refreshLogs').addEventListener('click', loadLogs);

async function startLogs() {
    if (!await loadWebsiteFilter()) return;
    await loadLogs();
}
startLogs();

// Poll only while the page is visible; don't overlap automatic requests.
setInterval(() => {
    if (!document.hidden && !loading) loadLogs();
}, 10000);
