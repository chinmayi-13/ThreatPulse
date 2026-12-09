fillAnalyst();
let editingId = null;
const editor = document.getElementById('websiteEditor');
const form = document.getElementById('websiteForm');
const nameInput = document.getElementById('websiteName');
const urlInput = document.getElementById('websiteUrl');

function openEditor(website) {
  editingId = website ? website.id : null;
  document.getElementById('editorTitle').textContent = website ? 'Edit website' : 'Add website';
  nameInput.value = website ? website.name : '';
  urlInput.value = website ? website.url : '';
  showMessage('websiteError', '');
  editor.hidden = false;
  nameInput.focus();
}
function closeEditor() {
  editor.hidden = true;
  editingId = null;
  form.reset();
}
function renderWebsites() {
  const websites = getWebsites();
  const body = document.getElementById('websiteRows');
  body.replaceChildren();
  document.getElementById('websiteCount').textContent = websites.length + ' registered';
  if (!websites.length) body.innerHTML = '<tr><td colspan="4">No websites registered.</td></tr>';
  websites.forEach(website => {
    const row = body.insertRow();
    row.insertCell().textContent = website.name;
    row.insertCell().textContent = website.url;
    row.insertCell().textContent = 'Awaiting connection';
    const actions = row.insertCell();
    actions.className = 'table-actions';
    const edit = document.createElement('button');
    edit.className = 'btn btn-ghost btn-sm';
    edit.textContent = 'Edit';
    edit.onclick = () => openEditor(website);
    const remove = document.createElement('button');
    remove.className = 'btn btn-danger btn-sm';
    remove.textContent = 'Remove';
    remove.onclick = () => removeWebsite(website);
    actions.append(edit, remove);
  });
}
function removeWebsite(website) {
  if (getBlocks().some(block => block.websiteId === website.id)) {
    showMessage('websiteMessage', 'Remove the website’s blocklist entries first.', true);
    return;
  }
  if (!confirm('Remove ' + website.name + '? Incident history will be retained.')) return;
  saveWebsites(getWebsites().filter(item => item.id !== website.id));
  closeEditor();
  renderWebsites();
  showMessage('websiteMessage', 'Website removed.');
}
form.addEventListener('submit', event => {
  event.preventDefault();
  const name = nameInput.value.trim();
  let url;
  try { url = new URL(urlInput.value.trim()); } catch (error) {
    showMessage('websiteError', 'Enter a valid website URL.', true); return;
  }
  if (!name || !['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    showMessage('websiteError', 'Enter a name and a valid HTTP or HTTPS URL without credentials.', true); return;
  }
  const websites = getWebsites();
  if (websites.some(item => item.url.replace(/\/$/, '') === url.href.replace(/\/$/, '') && item.id !== editingId)) {
    showMessage('websiteError', 'This website is already registered.', true); return;
  }
  const updating = editingId !== null;
  if (updating) {
    const website = websites.find(item => item.id === editingId);
    if (!website) return;
    website.name = name;
    website.url = url.href;
  } else {
    websites.push({ id: newRecordId(), name: name, url: url.href });
  }
  saveWebsites(websites);
  closeEditor();
  renderWebsites();
  showMessage('websiteMessage', updating ? 'Website updated.' : 'Website registered.');
});
document.getElementById('addWebsite').onclick = () => openEditor(null);
document.getElementById('cancelWebsite').onclick = closeEditor;
renderWebsites();
