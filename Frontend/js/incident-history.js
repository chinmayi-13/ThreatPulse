(() => {
  const el = id => document.getElementById(id);
  const size = 10;
  let incidents = [], page = 1, severity = '', loaded = false;
  const filters = ['searchInput', 'incidentWebsiteFilter', 'typeFilter', 'statusFilter'];
  function render() {
    if (!loaded) return;
    const q = el('searchInput').value.trim().toLowerCase();
    const status = el('statusFilter').value;
    const rows = incidents.filter(i =>
      (!severity || i.severity === severity) &&
      (!el('incidentWebsiteFilter').value || String(i.website_id) === el('incidentWebsiteFilter').value) &&
      (!el('typeFilter').value || i.threat_type === el('typeFilter').value) &&
      (!status || (status === 'active'
        ? ['open', 'acknowledged', 'escalated'].includes(i.status)
        : i.status === status)) &&
      (!q || `INC-${i.id} ${i.website_name || ''} ${i.source_ip || ''} ${i.username || ''} ${i.endpoint || ''}`.toLowerCase().includes(q)));
    const pages = Math.max(1, Math.ceil(rows.length / size));
    page = Math.min(page, pages);
    el('resultsCount').textContent = `${rows.length} incident${rows.length === 1 ? '' : 's'}`;
    el('tableBody').replaceChildren();
    el('emptyState').style.display = rows.length ? 'none' : 'block';
    for (const i of rows.slice((page - 1) * size, page * size)) {
      const tr = document.createElement('tr');
      function cell(value, className) {
        const td = tr.insertCell();
        td.textContent = value ?? '—';
        if (className) td.className = className;
        return td;
      }
      cell(`INC-${i.id}`, 'mono'); cell(i.detected_at ? fmtTime(i.detected_at) : '—');
      cell(i.website_name); cell(typeLabel(i.threat_type));
      const sev = cell('');
      if (['critical','high','medium','low'].includes(i.severity)) sev.innerHTML = severityBadge(i.severity);
      else sev.textContent = i.severity || '—';
      cell(i.risk_score == null ? '—' : `${i.risk_score}/100`);
      cell(i.source_ip, 'mono'); cell(i.username);
      cell('').innerHTML = statusBadge(i.status);
      const a = document.createElement('a');
      a.className = 'btn btn-ghost btn-sm'; a.textContent = 'View / edit';
      a.href = 'incident-details.html?id=' + encodeURIComponent(i.id);
      cell('').append(a);
      el('tableBody').append(tr);
    }
    el('pageInfo').textContent = `Page ${page} of ${pages}`;
    el('prevPage').disabled = page <= 1; el('nextPage').disabled = page >= pages;
  }
  for (const id of filters) el(id).addEventListener(id === 'searchInput' ? 'input' : 'change', () => { page = 1; render(); });
  el('severityChips').addEventListener('click', e => {
    const chip = e.target.closest('.chip'); if (!chip) return;
    el('severityChips').querySelectorAll('.chip').forEach(c => c.classList.toggle('active', c === chip));
    severity = chip.dataset.sev; page = 1; render();
  });
  el('prevPage').addEventListener('click', () => { if (page > 1) { page--; render(); } });
  el('nextPage').addEventListener('click', () => { page++; render(); });
  el('prevPage').disabled = el('nextPage').disabled = true;
  (async () => {
    try {
      const response = await tpRequest('api/incidents');
      incidents = await response.json();
      const websites = new Map(incidents.filter(i => i.website_id != null).map(i => [i.website_id, i.website_name || `Website ${i.website_id}`]));
      for (const [id, name] of websites) el('incidentWebsiteFilter').add(new Option(name, id));
      loaded = true; render();
    } catch (e) { el('resultsCount').textContent = e.message; }
  })();
})();
