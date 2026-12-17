fillAnalyst();
const editor = document.getElementById('blockEditor');
const form = document.getElementById('blockForm');
const websiteInput = document.getElementById('blockWebsite');
const ipInput = document.getElementById('blockIp');
const reasonInput = document.getElementById('blockReason');
const durationInput = document.getElementById('blockDuration');
const submitButton = form.querySelector('button[type="submit"]');
const addButton = document.getElementById('addBlock');
const refreshButton = document.getElementById('refreshBlocks');

async function openEditor() {
  addButton.disabled = true;
  try {
    const [sites, policy] = await Promise.all([
      tpRequest('api/websites').then(r => r.json()),
      tpRequest('api/settings').then(r => r.json())
    ]);
    if (!sites.length) throw new Error('Register a website before requesting a block.');
    form.reset();
    websiteInput.replaceChildren();
    sites.forEach(site => websiteInput.add(new Option(site.website_name, site.website_id)));
    durationInput.value = policy.blockMinutes;
    editor.hidden = false;
    showMessage('blockError', '');
    ipInput.focus();
  } catch (error) { showMessage('blockMessage', error.message, true); }
  finally { addButton.disabled = false; }
}
function closeEditor() { editor.hidden = true; form.reset(); }
async function cancelRequest(block, button) {
  if (!confirm('Cancel the pending request for ' + block.ip_address + '?')) return;
  button.disabled = true;
  try {
    const result = await tpRequest('api/blocks', {method: 'POST', body: new URLSearchParams({
      action: 'cancel', block_id: block.block_id
    })});
    showMessage('blockMessage', await result.text());
    await renderBlocks();
  } catch (error) { showMessage('blockMessage', error.message, true); button.disabled = false; }
}
async function renderBlocks() {
  refreshButton.disabled = true;
  const body = document.getElementById('blockRows');
  body.replaceChildren();
  try {
    const blocks = await tpRequest('api/blocks').then(r => r.json());
    if (!blocks.length) {
      const cell = body.insertRow().insertCell(); cell.colSpan = 7; cell.textContent = 'No block requests yet.';
    }
    blocks.forEach(block => {
      const row = body.insertRow();
      const status = String(block.status || 'unknown');
      const label = status.charAt(0).toUpperCase() + status.slice(1);
      for (const value of [block.website_name, block.ip_address, block.reason,
        block.duration_minutes + ' min', block.expires_at ? fmtTime(block.expires_at) : '—', label]) {
        row.insertCell().textContent = value;
      }
      const actions = row.insertCell(); actions.className = 'table-actions';
      if (status === 'pending' && !block.blocked_at && !block.expires_at) {
        const button = document.createElement('button');
        button.className = 'btn btn-ghost btn-sm'; button.textContent = 'Cancel request';
        button.onclick = () => cancelRequest(block, button); actions.append(button);
      } else { actions.textContent = '—'; }
    });
  } catch (error) {
    const cell = body.insertRow().insertCell(); cell.colSpan = 7; cell.textContent = 'Unable to load requests.';
    showMessage('blockMessage', error.message, true);
  } finally { refreshButton.disabled = false; }
}
form.addEventListener('submit', async event => {
  event.preventDefault();
  const duration = Number(durationInput.value);
  if (!Number.isInteger(duration) || duration < 1 || duration > 1440) {
    showMessage('blockError', 'Duration must be 1–1440 minutes.', true); return;
  }
  submitButton.disabled = true;
  try {
    const response = await tpRequest('api/blocks', {method: 'POST', body: new URLSearchParams({
      action: 'request', website_id: websiteInput.value, ip_address: ipInput.value.trim(),
      reason: reasonInput.value.trim(), duration_minutes: String(duration)
    })});
    closeEditor(); showMessage('blockMessage', await response.text()); await renderBlocks();
  } catch (error) { showMessage('blockError', error.message, true); }
  finally { submitButton.disabled = false; }
});
addButton.onclick = openEditor;
document.getElementById('cancelBlock').onclick = closeEditor;
refreshButton.onclick = () => { showMessage('blockMessage', ''); renderBlocks(); };
renderBlocks();
