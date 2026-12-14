(() => {
  const el = id => document.getElementById(id);
  const id = new URLSearchParams(location.search).get('id');
  let incident, busy = false;
  const text = (id, value) => { el(id).textContent = value ?? '—'; };
  const date = value => value ? new Date(value).toLocaleString() : '—';
  const message = value => text('incidentMessage', value);
  const endpoint = 'api/incidents?id=' + encodeURIComponent(id || '');
  function paint(loadNotes = false) {
    text('incId', `INC-${incident.id}`); text('incTitle', typeLabel(incident.threat_type));
    text('incMeta', `Detected ${date(incident.detected_at)}`);
    text('kvWebsite', incident.website_name); text('kvType', typeLabel(incident.threat_type));
    text('kvMethod', THREAT_TYPES[incident.threat_type]?.method || 'Unknown');
    if (['critical','high','medium','low'].includes(incident.severity)) el('kvSeverity').innerHTML = severityBadge(incident.severity);
    else text('kvSeverity', incident.severity);
    el('kvStatus').innerHTML = statusBadge(incident.status);
    text('kvIp', incident.source_ip); text('kvUser', incident.username); text('kvEndpoint', incident.endpoint);
    text('kvTime', date(incident.detected_at)); text('kvResolved', date(incident.resolved_at));
    text('kvScore', incident.risk_score ?? 'Not calculated');
    text('kvDetail', incident.description); text('aiExplain', incident.explanation);
    const log = incident.evidence;
    text('logExcerpt', log ? `Evidence log #${log.log_id}\nTime: ${date(log.log_time)}\nSource IP: ${log.source_ip}\nAccount: ${log.username ?? '—'}\nEndpoint: ${log.endpoint ?? '—'}\nHTTP status: ${log.status_code ?? '—'}` : 'No directly linked evidence log available.');
    el('actionList').replaceChildren();
    for (const action of RECOMMENDED_ACTIONS[incident.threat_type] || ['Review the recorded evidence.']) {
      const li = document.createElement('li'); li.textContent = action; el('actionList').append(li);
    }
    if (loadNotes) el('caseNotes').value = incident.notes || '';
    el('incidentActions').style.display = ''; el('incidentContent').style.display = '';
  }
  async function load(loadNotes) {
    const response = await tpRequest(endpoint); incident = await response.json(); paint(loadNotes);
  }
  async function update(values, success) {
    if (!incident || busy) return false;
    busy = true; message('Saving…');
    try {
      const body = new URLSearchParams({ id, ...values });
      await tpRequest('api/incidents', { method:'POST', headers:{'X-Requested-With':'XMLHttpRequest'}, body });
      try { await load(false); }
      catch (e) { message('Saved, but could not refresh. Reload this page.'); return false; }
      message(success); return true;
    } catch (e) { message(e.message); return false; }
    finally { busy = false; }
  }
  for (const [button, status] of [['ackBtn','acknowledged'],['escalateBtn','escalated'],['resolveBtn','resolved'],['falsePositiveBtn','false_positive']]) {
    el(button).addEventListener('click', () => update({action:'status', status}, 'Incident status updated.'));
  }
  el('editBtn').addEventListener('click', () => {
    if (!incident || busy) return;
    el('editSeverity').value = incident.severity; el('editStatus').value = incident.status;
    el('editPanel').style.display = 'block';
  });
  el('cancelEditBtn').addEventListener('click', () => { el('editPanel').style.display = 'none'; });
  el('saveEditBtn').addEventListener('click', async () => {
    if (await update({action:'edit', severity:el('editSeverity').value, status:el('editStatus').value}, 'Incident updated.')) el('editPanel').style.display = 'none';
  });
  el('saveNoteBtn').addEventListener('click', async () => {
    el('noteSaved').style.display = 'none';
    if (await update({action:'notes', notes:el('caseNotes').value}, 'Investigation notes saved.')) el('noteSaved').style.display = 'block';
  });
  if (!id || !/^\d+$/.test(id)) { message('Select an incident from Incident History.'); return; }
  load(true).catch(e => { text('incTitle', 'Unable to load incident'); message(e.message); });
})();
