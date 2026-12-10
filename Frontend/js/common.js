// Shared functions for incidents, websites, settings and display.
// API routes are noted beside the functions that need server integration.

const API_BASE = '/api'; // Java servlet REST base path

const THREAT_TYPES = {
  brute_force: { label: 'Brute-force login', method: 'Rule-based' },
  dos_flood:   { label: 'Request flooding (DoS/bot)', method: 'Rule-based' },
  payload:     { label: 'Suspicious payload (SQLi/XSS)', method: 'Rule-based' },
  anomaly:     { label: 'Behavioral anomaly', method: 'Isolation Forest' },
};

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];

const SEVERITY_META = {
  critical: { label: 'Critical', class: 'badge-critical' },
  high:     { label: 'High',     class: 'badge-high' },
  medium:   { label: 'Medium',   class: 'badge-medium' },
  low:      { label: 'Low',      class: 'badge-low' },
};

const RECOMMENDED_ACTIONS = {
  brute_force: [
    'Lock the targeted account after policy-defined failed attempts',
    'Temporarily block the source IP at the edge/firewall',
    'Force a password reset and notify the account owner',
  ],
  dos_flood: [
    'Enable rate limiting / WAF challenge for the source range',
    'Add the source IP(s) to the temporary block list',
    'Scale or shed load on the affected endpoint if traffic persists',
  ],
  payload: [
    'Block the request at the WAF using the matched signature',
    'Review application logs for signs of successful exploitation',
    'Patch or sanitize the affected input field',
  ],
  anomaly: [
    'Verify the login/session with the account owner out-of-band',
    'Review recent activity from this session for unusual actions',
    'Flag the IP/geo combination for a watchlist if unconfirmed',
  ],
};

/* ---------------------------------------------------------------------- */
/* Sample incident records                                                */
/* ---------------------------------------------------------------------- */

// Test records for checking the incident screens.
// Replace these records with the incident API when it is ready.
function generateIncidents() {
  const records = [
    ['brute_force', 'high', 'open', '192.0.2.45', 'user01', '/login', '18 failed login attempts in 60 seconds', 0.9, 0],
    ['dos_flood', 'high', 'acknowledged', '192.0.2.61', 'guest', '/search', 'Request rate exceeded the configured limit', 0.8, 1],
    ['anomaly', 'medium', 'open', '192.0.2.72', 'user02', '/login', 'Login activity differs from the usual pattern', 0.72, 2],
    ['payload', 'critical', 'open', '192.0.2.83', 'guest', '/search', 'Suspicious SQL input detected', 0.95, 3],
    ['brute_force', 'high', 'resolved', '192.0.2.90', 'user03', '/login', 'Repeated failed login attempts', 0.85, 4],
    ['anomaly', 'low', 'resolved', '192.0.2.34', 'user04', '/account', 'Unusual session activity', 0.45, 6],
    ['payload', 'critical', 'acknowledged', '192.0.2.52', 'guest', '/search', 'Suspicious script input detected', 0.92, 8],
    ['dos_flood', 'medium', 'resolved', '192.0.2.24', 'guest', '/products', 'Unusually high request volume', 0.65, 11]
  ];
  const incidents = [];
  for (let i = 0; i < records.length; i++) {
    const row = records[i];
    incidents.push({
      id: 'INC-' + (1001 + i),
      websiteId: 'demo-portal',
      type: row[0],
      severity: row[1],
      status: row[2],
      ip: row[3],
      user: row[4],
      endpoint: row[5],
      detail: row[6],
      score: row[7],
      timestamp: new Date(Date.now() - row[8] * 86400000).toISOString(),
      geo: 'Unknown',
      aiExplanation: row[6] + '.'
    });
  }
  return incidents;
}

// TODO(API): GET /api/incidents?range=&severity=&type=&status=
// Replace this cached mock with a fetch to the Java servlet, which proxies
// to MySQL. Keep the same shape (array of incident objects above) so the
// rendering code below does not change.
const INCIDENTS_STORAGE_KEY = 'threatpulse_incidents';

function getIncidents() {
  if (!window.__THREATPULSE_INCIDENTS__) {
    const cached = sessionStorage.getItem(INCIDENTS_STORAGE_KEY);
    if (cached) {
      try {
        window.__THREATPULSE_INCIDENTS__ = JSON.parse(cached);
      } catch (e) {
        window.__THREATPULSE_INCIDENTS__ = generateIncidents();
      }
    } else {
      window.__THREATPULSE_INCIDENTS__ = generateIncidents();
    }
  }
  sessionStorage.setItem(INCIDENTS_STORAGE_KEY, JSON.stringify(window.__THREATPULSE_INCIDENTS__));
  return window.__THREATPULSE_INCIDENTS__;
}

// Call this after any create/update/delete so the change survives
// navigating to another page. Once the real API is wired in, this
// (and INCIDENTS_STORAGE_KEY) can be removed entirely.
function saveIncidents() {
  sessionStorage.setItem(INCIDENTS_STORAGE_KEY, JSON.stringify(getIncidents()));
}

/* ---------------------------------------------------------------------- */
/* Formatting helpers                                                      */
/* ---------------------------------------------------------------------- */

function fmtTime(iso) {
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function relTime(iso) {
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

function severityBadge(sev) {
  const m = SEVERITY_META[sev];
  return `<span class="badge ${m.class}">${m.label}</span>`;
}

function statusBadge(status) {
  if (status === 'false_positive') return '<span class="badge badge-neutral">False positive</span>';
  if (status === 'resolved') return '<span class="badge badge-safe">Resolved</span>';
  if (status === 'escalated') return '<span class="badge badge-high">Escalated</span>';
  if (status === 'acknowledged') return '<span class="badge badge-low">Acknowledged</span>';
  return '<span class="badge badge-neutral">Open</span>';
}

function typeLabel(type) {
  return THREAT_TYPES[type]?.label || type;
}

function qs(sel, root = document) { return root.querySelector(sel); }
function qsa(sel, root = document) { return Array.from(root.querySelectorAll(sel)); }

function setActiveNav() {
  const path = location.pathname.split('/').pop() || 'dashboard.html';
  qsa('.nav a').forEach(a => {
    if (a.getAttribute('href') === path) a.classList.add('active');
  });
}

document.addEventListener('DOMContentLoaded', setActiveNav);

/* ---------------------------------------------------------------------- */
/* Notification preferences (Settings page)                                */
/* ---------------------------------------------------------------------- */
const NOTIF_STORAGE_KEY = 'threatpulse_notifications';
const NOTIF_DEFAULTS = {
  criticalEmail: true,
  weeklySummary: true,
  browserAlerts: false,
};

function getNotificationPrefs() {
  try {
    const stored = JSON.parse(localStorage.getItem(NOTIF_STORAGE_KEY));
    return Object.assign({}, NOTIF_DEFAULTS, stored || {});
  } catch (e) {
    return Object.assign({}, NOTIF_DEFAULTS);
  }
}

function saveNotificationPrefs(prefs) {
  localStorage.setItem(NOTIF_STORAGE_KEY, JSON.stringify(prefs));
}

// Log values are text, not HTML.
function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[char]);
}

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.logout-link').forEach(link => {
    link.addEventListener('click', async (event) => {
      event.preventDefault();
      try {
        const response = await fetch('api/auth/logout', { method: 'POST' });
        if (!response.ok) throw new Error('Unable to sign out. Please retry.');
        Object.keys(sessionStorage).forEach(key => {
          if (key.startsWith('threatpulse_') || key.startsWith('tp_')) {
            sessionStorage.removeItem(key);
          }
        });
        localStorage.removeItem('threatpulse_display_name');
        localStorage.removeItem('threatpulse_role');
        window.location.replace('login.html');
      } catch (error) {
        alert(error.message);
      }
    });
  });
});

// Browser preview records. Replace these functions with the Java API later.
function readRecords(key, fallback) {
  const value = sessionStorage.getItem(key);
  if (value === null) return fallback;
  try { return JSON.parse(value); } catch (error) { return fallback; }
}
function saveRecords(key, value) {
  sessionStorage.setItem(key, JSON.stringify(value));
}
function getWebsites() {
  return readRecords('tp_websites', [{ id: 'demo-portal', name: 'Demo Shopping Website', url: 'http://localhost:8080/shop' }]);
}
function saveWebsites(websites) {
  // TODO(API): POST, PUT or DELETE /api/websites
  saveRecords('tp_websites', websites);
}
function getBlocks() {
  return readRecords('tp_blocks', []);
}
function saveBlocks(blocks) {
  // TODO(API): POST, PUT or DELETE /api/blocks
  saveRecords('tp_blocks', blocks);
}
function getPolicy() {
  return readRecords('tp_policy', { attempts: 10, windowSeconds: 60, blockMinutes: 30, automatic: false });
}
function savePolicy(policy) {
  // Local preview cache only; SettingsServlet persists the actual policy.
  saveRecords('tp_policy', policy);
}
function newRecordId() {
  return Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 9);
}
function websiteName(id) {
  const website = getWebsites().find(item => item.id === id);
  if (website) return website.name;
  return id === 'demo-portal' ? 'Demo Shopping Website (removed)' : 'Unassigned website';
}
function activeIncident(incident) {
  return incident.status !== 'resolved' && incident.status !== 'false_positive';
}
function validIPv4(ip) {
  const parts = ip.split('.');
  return parts.length === 4 && parts.every(part => /^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255);
}
function showMessage(id, message, error = false) {
  const element = document.getElementById(id);
  element.textContent = message;
  element.classList.toggle('error', error);
}
function fillAnalyst() {
  const name = localStorage.getItem('threatpulse_display_name') || sessionStorage.getItem('threatpulse_analyst') || 'Analyst';
  document.getElementById('analystNameLabel').textContent = name;
  document.getElementById('avatarInitial').textContent = name.charAt(0).toUpperCase();
}

// Shared authenticated requests for Profile and Settings.
async function tpRequest(path, options = {}) {
  const response = await fetch(path, { cache: 'no-store', ...options });
  if (response.status === 401) {
    window.location.replace('login.html');
    throw new Error('Sign in to continue.');
  }
  if (!response.ok) {
    const type = response.headers.get('Content-Type') || '';
    const message = type.startsWith('text/plain') ? await response.text() : '';
    throw new Error(message || 'Request failed (' + response.status + '). Check the server.');
  }
  return response;
}

function paintServerIdentity(profile) {
  document.getElementById('analystNameLabel').textContent = profile.displayName;
  document.getElementById('avatarInitial').textContent = profile.displayName.charAt(0).toUpperCase();
  const role = document.querySelector('.analyst-role');
  if (role) role.textContent = profile.role;
}

document.addEventListener('DOMContentLoaded', async () => {
  if (!document.getElementById('analystNameLabel') || location.pathname.endsWith('/profile.html')) return;
  try {
    const response = await tpRequest('api/profile');
    paintServerIdentity(await response.json());
  } catch (error) {
    console.error('Unable to load analyst profile:', error.message);
  }
});
