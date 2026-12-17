// Dashboard uses only server records; common.js handles identity and logout.
(() => {
  const el = id => document.getElementById(id);
  const text = (id, value) => { el(id).textContent = value; };
  let timelineChart, severityChart, busy = false, lastUpdated = null;
  const statuses = ['open', 'acknowledged', 'escalated', 'resolved', 'false_positive'];
  const number = value => Number(value).toLocaleString();
  const color = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  function recentRows(items) {
    const list = el('recentList');
    list.replaceChildren();
    for (const item of items) {
      const row = list.insertRow();
      const link = document.createElement('a');
      link.href = 'incident-details.html?id=' + encodeURIComponent(item.id);
      link.textContent = 'INC-' + item.id + ' · ' + typeLabel(item.threat_type);
      row.insertCell().appendChild(link);
      row.insertCell().textContent = item.source_ip || '—';
      const severity = row.insertCell();
      if (SEVERITY_ORDER.includes(item.severity)) severity.innerHTML = severityBadge(item.severity);
      else severity.textContent = item.severity || '—';
      const status = row.insertCell();
      if (statuses.includes(item.status)) status.innerHTML = statusBadge(item.status);
      else status.textContent = item.status || '—';
      row.insertCell().textContent = item.detected_at ? fmtTime(item.detected_at) : '—';
    }
    if (!items.length) {
      const cell = list.insertRow().insertCell();
      cell.colSpan = 5; cell.textContent = 'No incidents to display.';
    }
  }

  function charts(data) {
    const days = data.timeline.map(d => d.date.slice(5));
    const incidentCounts = data.timeline.map(d => d.incidents);
    const logCounts = data.timeline.map(d => d.logs);
    const severities = [...SEVERITY_ORDER, ...Object.keys(data.severity).filter(s => !SEVERITY_ORDER.includes(s))];
    const counts = severities.map(s => data.severity[s] || 0);
    text('timelineNote', number(logCounts.reduce((a,b) => a+b, 0)) + ' logs · ' + number(incidentCounts.reduce((a,b) => a+b, 0)) + ' incidents in this period (database dates).');
    text('severityNote', severities.map((s,i) => (SEVERITY_ORDER.includes(s) ? SEVERITY_META[s].label : s) + ': ' + number(counts[i])).join(' · '));
    text('typeSummary', Object.keys(data.types).length ? 'Threat types: ' + Object.entries(data.types).map(([t,n]) => typeLabel(t) + ': ' + number(n)).join(' · ') : 'No threat findings.');
    if (typeof Chart === 'undefined') {
      el('timelineChartWrap').hidden = true; el('severityChartWrap').hidden = true;
      el('timelineNote').textContent += ' Chart library unavailable.';
      return;
    }
    Chart.defaults.animation = false;
    Chart.defaults.color = color('--text-dim');
    Chart.defaults.font.family = 'Segoe UI, Arial, sans-serif';
    Chart.defaults.font.size = 14;
    Chart.defaults.borderColor = color('--border-soft');
    if (timelineChart) timelineChart.destroy();
    if (severityChart) severityChart.destroy();
    timelineChart = new Chart(el('timelineChart'), {
      type: 'line', data: { labels: days, datasets: [
        { label: 'Incidents', data: incidentCounts, borderColor: color('--accent'), yAxisID: 'incidents', tension: 0, pointRadius: 2 },
        { label: 'Logs', data: logCounts, borderColor: color('--high'), yAxisID: 'logs', tension: 0, pointRadius: 2 }
      ] }, options: { responsive: true, maintainAspectRatio: false, scales: {
        x: { grid: { display: false } },
        incidents: { position: 'left', beginAtZero: true, ticks: { precision: 0 }, title: { display: true, text: 'Incidents' } },
        logs: { position: 'right', beginAtZero: true, ticks: { precision: 0 }, title: { display: true, text: 'Logs' }, grid: { drawOnChartArea: false } }
      } }
    });
    severityChart = new Chart(el('severityChart'), {
      type: 'doughnut', data: { labels: severities.map(s => SEVERITY_ORDER.includes(s) ? SEVERITY_META[s].label : s), datasets: [{
        data: counts, backgroundColor: severities.map(s => SEVERITY_ORDER.includes(s) ? color('--' + s) : color('--text-faint')),
        borderColor: color('--panel'), borderWidth: 2
      }] }, options: { responsive: true, maintainAspectRatio: false, cutout: '68%', plugins: { legend: { position: 'bottom', labels: { boxWidth: 10, padding: 14, font: { size: 13 } } } } }
    });
  }

  async function refresh() {
    if (busy) return;
    busy = true;
    try {
      const response = await tpRequest('api/dashboard');
      const data = await response.json();
      text('connectionSummary', number(data.websites) + ' registered · ' + number(data.reporting) + ' have submitted API logs (all time)');
      text('statLogs', number(data.logs));
      text('statThreats', number(data.incidents));
      text('statOpen', number(data.active_incidents));
      text('highActive', number(data.high_active) + ' high / critical active');
      text('statContained', number(data.active_blocks));
      text('pendingBlocks', number(data.pending_blocks) + ' pending block requests');
      recentRows(data.recent);
      charts(data);
      lastUpdated = new Date().toLocaleTimeString();
      text('dashboardMessage', 'Updated ' + lastUpdated);
    } catch (error) {
      text('dashboardMessage', lastUpdated ? 'Refresh failed · last update ' + lastUpdated : 'Unable to load dashboard. Check the server.');
      console.error('Dashboard:', error.message);
    } finally { busy = false; }
  }
  refresh();
  setInterval(refresh, 15000);
})();
