fillAnalyst();
let editingId = null;
const editor = document.getElementById('blockEditor');
const form = document.getElementById('blockForm');
const websiteInput = document.getElementById('blockWebsite');
const ipInput = document.getElementById('blockIp');
const reasonInput = document.getElementById('blockReason');
const durationInput = document.getElementById('blockDuration');

function openEditor(block) {
  const websites = getWebsites();
  if (!websites.length) {
    showMessage('blockMessage', 'Register a website before adding a block entry.', true); return;
  }
  editingId = block ? block.id : null;
  document.getElementById('blockTitle').textContent = block ? 'Edit block' : 'Add block';
  websiteInput.replaceChildren();
  websites.forEach(website => websiteInput.add(new Option(website.name, website.id)));
  websiteInput.value = block ? block.websiteId : websites[0].id;
  ipInput.value = block ? block.ip : '';
  reasonInput.value = block ? block.reason : '';
  durationInput.value = block ? block.duration : getPolicy().blockMinutes;
  editor.hidden = false;
  showMessage('blockError', '');
  ipInput.focus();
}
function closeEditor() { editor.hidden = true; editingId = null; form.reset(); }
function renderBlocks() {
  const blocks = getBlocks();
  const body = document.getElementById('blockRows');
  body.replaceChildren();
  if (!blocks.length) body.innerHTML = '<tr><td colspan="6">No block entries yet.</td></tr>';
  blocks.forEach(block => {
    const row = body.insertRow();
    row.insertCell().textContent = websiteName(block.websiteId);
    row.insertCell().textContent = block.ip;
    row.insertCell().textContent = block.reason;
    row.insertCell().textContent = fmtTime(block.expiresAt);
    row.insertCell().textContent = Date.parse(block.expiresAt) > Date.now() ? 'Requested' : 'Expired';
    const actions = row.insertCell();
    actions.className = 'table-actions';
    const edit = document.createElement('button');
    edit.className = 'btn btn-ghost btn-sm'; edit.textContent = 'Edit';
    edit.onclick = () => openEditor(block);
    const remove = document.createElement('button');
    remove.className = 'btn btn-danger btn-sm'; remove.textContent = 'Remove';
    remove.onclick = () => {
      if (!confirm('Remove block entry for ' + block.ip + '?')) return;
      saveBlocks(getBlocks().filter(item => item.id !== block.id));
      closeEditor(); renderBlocks();
      showMessage('blockMessage', 'Block entry removed.');
    };
    actions.append(edit, remove);
  });
}
form.addEventListener('submit', event => {
  event.preventDefault();
  const websiteId = websiteInput.value;
  const ip = ipInput.value.trim();
  const reason = reasonInput.value.trim();
  const duration = Number(durationInput.value);
  if (!getWebsites().some(site => site.id === websiteId) || !validIPv4(ip) || !reason || !Number.isInteger(duration) || duration < 1 || duration > 1440) {
    showMessage('blockError', 'Enter a valid IPv4 address, website, reason and duration (1–1440 minutes).', true); return;
  }
  const blocks = getBlocks();
  if (blocks.some(block => block.websiteId === websiteId && block.ip === ip && block.id !== editingId)) {
    showMessage('blockError', 'An entry already exists for this website and IP. Edit or remove it first.', true); return;
  }
  const previous = blocks.find(block => block.id === editingId);
  const entry = { id: editingId || newRecordId(), websiteId, ip, reason, duration,
    createdAt: previous ? previous.createdAt : new Date().toISOString(),
    expiresAt: new Date(Date.now() + duration * 60000).toISOString() };
  if (previous) blocks[blocks.indexOf(previous)] = entry; else blocks.push(entry);
  saveBlocks(blocks);
  closeEditor(); renderBlocks();
  showMessage('blockMessage', 'Block request saved.');
});
document.getElementById('addBlock').onclick = () => openEditor(null);
document.getElementById('cancelBlock').onclick = closeEditor;
renderBlocks();
