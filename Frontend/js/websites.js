fillAnalyst();

let editingId = null;

const editor = document.getElementById('websiteEditor');
const form = document.getElementById('websiteForm');
const nameInput = document.getElementById('websiteName');
const urlInput = document.getElementById('websiteUrl');

// Open Add or Edit form
function openEditor(website) {

    editingId = website ? website.website_id : null;

    document.getElementById('editorTitle').textContent =
        website ? 'Edit website' : 'Add website';

    nameInput.value = website ? website.website_name : '';
    urlInput.value = website ? website.website_url : '';

    showMessage('websiteError', '');

    editor.hidden = false;
    nameInput.focus();
}

// Close form
function closeEditor() {

    editor.hidden = true;
    editingId = null;
    form.reset();
}

// READ
async function renderWebsites() {

    const body = document.getElementById('websiteRows');

    try {

        const response = await fetch('api/websites', {
            cache: 'no-store'
        });

        if (!response.ok) {
            throw new Error('Unable to retrieve websites.');
        }

        const websites = await response.json();
        const clientsResponse = await fetch('api/website-owners', {cache: 'no-store'});
        if (!clientsResponse.ok) throw new Error('Unable to retrieve clients.');
        const clients = await clientsResponse.json();

        body.replaceChildren();

        document.getElementById('websiteCount').textContent =
            websites.length + ' registered';

        if (websites.length === 0) {

            body.innerHTML =
                '<tr><td colspan="5">No websites registered.</td></tr>';

            return;
        }

        websites.forEach(website => {

            const row = body.insertRow();

            row.insertCell().textContent = website.website_name;
            row.insertCell().textContent = website.website_url;
            row.insertCell().textContent = 'Awaiting connection';

            const ownerCell = row.insertCell();
            const owner = document.createElement('select');
            owner.className = 'input';
            owner.setAttribute('aria-label', 'Client owner for ' + website.website_name);
            owner.add(new Option('Unassigned', '0'));
            clients.forEach(client => owner.add(new Option(client.display_name + ' (' + client.username + ')', String(client.user_id))));
            const previous = String(website.owner_user_id || 0);
            if (![...owner.options].some(option => option.value === previous)) owner.add(new Option('Current owner unavailable', previous));
            owner.value = previous;
            const saveOwner = document.createElement('button');
            saveOwner.type = 'button'; saveOwner.className = 'btn btn-ghost btn-sm';
            saveOwner.textContent = 'Assign'; saveOwner.disabled = true;
            owner.onchange = () => { saveOwner.disabled = owner.value === previous; };
            saveOwner.onclick = async () => {
                if (!confirm('Change ownership? The selected client may receive access to this website and its historical security records. Verify authorization first.')) return;
                saveOwner.disabled = true;
                try {
                    const result = await tpRequest('api/website-owners', {method: 'POST', headers: {'X-Requested-With': 'XMLHttpRequest'}, body: new URLSearchParams({
                        website_id: website.website_id, owner_user_id: owner.value, previous_owner_id: previous
                    })});
                    await renderWebsites(); showMessage('websiteMessage', await result.text());
                } catch (error) { showMessage('websiteMessage', error.message, true); saveOwner.disabled = false; }
            };
            ownerCell.append(owner, saveOwner);
            const actions = row.insertCell();

            const editButton = document.createElement('button');
            editButton.type = 'button';
            editButton.textContent = 'Edit';
            editButton.onclick = () => openEditor(website);

            const removeButton = document.createElement('button');
            removeButton.type = 'button';
            removeButton.textContent = 'Remove';
            removeButton.onclick = () => removeWebsite(website);

            actions.append(editButton, ' ', removeButton);
        });

    } catch (error) {

        showMessage('websiteMessage', error.message, true);
    }
}

// CREATE and UPDATE
form.addEventListener('submit', async event => {

    event.preventDefault();

    const name = nameInput.value.trim();
    const url = urlInput.value.trim();

    if (!name || !url || name.length > 100 || url.length > 255) {
        showMessage('websiteError', 'Enter valid website details.', true);
        return;
    }

    try {

        const websiteUrl = new URL(url);

        if (!['http:', 'https:'].includes(websiteUrl.protocol) ||
            websiteUrl.username || websiteUrl.password) {

            throw new Error('Invalid URL');
        }

    } catch (error) {

        showMessage('websiteError', 'Enter a valid website URL.', true);
        return;
    }

    const updating = editingId !== null;

    const data = new URLSearchParams({
        name: name,
        url: url
    });

    try {

        let response;

        if (updating) {

            data.set('id', editingId);

            response = await fetch('api/websites?' + data, {
                method: 'PUT'
            });

        } else {

            response = await fetch('api/websites', {
                method: 'POST',
                body: data
            });
        }

        if (!response.ok) {
            throw new Error(await response.text());
        }

        closeEditor();
        await renderWebsites();

        showMessage(
            'websiteMessage',
            updating ? 'Website updated.' : 'Website registered.'
        );

    } catch (error) {

        showMessage('websiteError', error.message, true);
    }
});

// DELETE
async function removeWebsite(website) {

    if (!confirm('Remove ' + website.website_name + '?')) {
        return;
    }

    try {

        const response = await fetch(
            'api/websites?id=' + website.website_id,
            { method: 'DELETE' }
        );

        if (!response.ok) {
            throw new Error(await response.text());
        }

        closeEditor();
        await renderWebsites();

        showMessage('websiteMessage', 'Website removed.');

    } catch (error) {

        showMessage('websiteMessage', error.message, true);
    }
}

document.getElementById('addWebsite').onclick =
    () => openEditor(null);

document.getElementById('cancelWebsite').onclick =
    closeEditor;

renderWebsites();