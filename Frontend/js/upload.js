const websiteSelect = document.getElementById('logWebsite');
const fileInput = document.getElementById('fileInput');
const dropzone = document.getElementById('dropzone');
const fileRow = document.getElementById('fileRow');
const importButton = document.getElementById('analyzeBtn');
const sampleButton = document.getElementById('sampleBtn');
const message = document.getElementById('uploadMessage');
let selectedFile = null;
let uploading = false;

function updateButton() {
    importButton.disabled = uploading || !selectedFile || !websiteSelect.value;
}

function showUploadMessage(text, error = false) {
    message.textContent = text;
    message.style.color = error ? 'var(--critical)' : 'var(--text)';
}

async function loadWebsites() {
    try {
        const response = await tpRequest('api/websites');
        const websites = await response.json();
        websiteSelect.replaceChildren(new Option('Select a website', ''));
        for (const website of websites) {
            websiteSelect.add(new Option(website.website_name, website.website_id));
        }
        websiteSelect.disabled = websites.length === 0;
        if (websites.length === 0) {
            showUploadMessage('Register a website in Connected Websites first.', true);
        }
    } catch (error) {
        showUploadMessage(error.message, true);
    }
}

function clearFile() {
    selectedFile = null;
    fileInput.value = '';
    fileRow.classList.remove('show');
    updateButton();
}

function setFile(file) {
    if (uploading) return;
    showUploadMessage('');
    if (!file.name.toLowerCase().endsWith('.csv') || file.size === 0 || file.size > 2097152) {
        clearFile();
        showUploadMessage('Select a non-empty CSV file up to 2 MB.', true);
        return;
    }
    selectedFile = file;
    document.getElementById('fileName').textContent = file.name;
    document.getElementById('fileSize').textContent = (file.size / 1024).toFixed(1) + ' KB';
    fileRow.classList.add('show');
    updateButton();
}

websiteSelect.addEventListener('change', updateButton);
dropzone.addEventListener('click', () => { if (!uploading) fileInput.click(); });
dropzone.addEventListener('dragover', event => {
    event.preventDefault();
    if (!uploading) dropzone.classList.add('drag');
});
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('drag'));
dropzone.addEventListener('drop', event => {
    event.preventDefault();
    dropzone.classList.remove('drag');
    if (event.dataTransfer.files.length) setFile(event.dataTransfer.files[0]);
});
fileInput.addEventListener('change', () => {
    if (fileInput.files.length) setFile(fileInput.files[0]);
});
document.getElementById('fileRemove').addEventListener('click', () => {
    if (!uploading) { clearFile(); showUploadMessage(''); }
});

// Synthetic test data, not real website traffic.
sampleButton.addEventListener('click', () => {
    const csv = `timestamp,source_ip,user,endpoint,status_code,user_agent
2026-12-12 10:00:01,192.0.2.10,student,/login,200,Safari
2026-12-12 10:01:01,192.0.2.20,admin,/login,401,Chrome
2026-12-12 10:01:03,192.0.2.20,admin,/login,401,Chrome
2026-12-12 10:01:05,192.0.2.20,admin,/login,401,Chrome
2026-12-12 10:01:07,192.0.2.20,admin,/login,401,Chrome
2026-12-12 10:01:09,192.0.2.20,admin,/login,401,Chrome
2026-12-12 10:02:00,192.0.2.30,student,/home,200,Firefox
2026-12-12 10:02:05,192.0.2.30,student,/search,200,Firefox
`;
    setFile(new File([csv], 'threatpulse_sample_logs.csv', { type: 'text/csv' }));
});

importButton.addEventListener('click', async () => {
    if (uploading || !selectedFile || !websiteSelect.value) return;
    const data = new FormData();
    data.append('website_id', websiteSelect.value);
    data.append('file', selectedFile);

    uploading = true;
    websiteSelect.disabled = true;
    sampleButton.disabled = true;
    updateButton();
    showUploadMessage('Importing logs…');

    try {
        const response = await tpRequest('api/logs/upload', {
            method: 'POST',
            body: data
        });
        const result = await response.text();
        clearFile();
        showUploadMessage(result.trim());
    } catch (error) {
        showUploadMessage(error.message, true);
    } finally {
        uploading = false;
        websiteSelect.disabled = false;
        sampleButton.disabled = false;
        updateButton();
    }
});

loadWebsites();
