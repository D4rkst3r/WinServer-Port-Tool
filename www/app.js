// app.js - Frontend-Logik fuer den Port Manager

const $ = (id) => document.getElementById(id);

async function api(method, path, body) {
  const opt = { method, headers: {} };
  if (body) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const res = await fetch(path, opt);
  let data = {};
  try { data = await res.json(); } catch (e) { /* leerer Body */ }
  return { ok: res.ok, status: res.status, data };
}

// PowerShell/ConvertTo-Json macht aus 1-Element-Arrays Einzelwerte -> hier normalisieren.
function asArray(v) { return v == null ? [] : (Array.isArray(v) ? v : [v]); }

function parsePorts(str) {
  if (!str || !str.trim()) return [];
  return str.split(',')
    .map(s => parseInt(s.trim(), 10))
    .filter(n => !isNaN(n));
}

// --- Views ---
function showLogin() { $('login-view').classList.remove('hidden'); $('dash-view').classList.add('hidden'); }
function showDash(user) {
  $('login-view').classList.add('hidden');
  $('dash-view').classList.remove('hidden');
  $('who').textContent = user ? ('Angemeldet: ' + user) : '';
  loadAll();
}

let portStatus = { tcp: [], udp: [] };

async function loadAll() {
  const s = await api('GET', '/api/port-status');
  if (s.ok && s.data) portStatus = { tcp: asArray(s.data.tcp), udp: asArray(s.data.udp) };
  loadRules();
  loadOpenPorts();
  loadDuplicates();
}

function isListening(port, proto) {
  const n = parseInt(port, 10);
  if (isNaN(n)) return false;   // Bereiche/Keywords: kein Live-Check
  return (proto === 'TCP' ? portStatus.tcp : portStatus.udp).includes(n);
}

// Port-Badges mit Live-Indikator
function portBadges(ports, proto) {
  const arr = asArray(ports);
  if (!arr.length) return '<span class="badge muted">&ndash;</span>';
  return arr.map(p => {
    const live = isListening(p, proto);
    return `<span class="badge${live ? ' live' : ''}">${escapeHtml(String(p))}</span>`;
  }).join(' ');
}

// --- Login ---
$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('login-err').textContent = '';
  const r = await api('POST', '/api/login', {
    username: $('login-user').value,
    password: $('login-pass').value
  });
  if (r.ok) { $('login-pass').value = ''; showDash(r.data.user); }
  else { $('login-err').textContent = r.data.error || 'Login fehlgeschlagen.'; }
});

$('btn-logout').addEventListener('click', async () => {
  await api('POST', '/api/logout');
  showLogin();
});

$('btn-refresh').addEventListener('click', loadAll);
$('chk-system').addEventListener('change', loadOpenPorts);

// --- Regeln laden + rendern ---
async function loadRules() {
  const body = $('rules-body');
  const r = await api('GET', '/api/rules');
  if (r.status === 401) { showLogin(); return; }
  const rules = asArray(r.data.rules).sort((a, b) => a.name.localeCompare(b.name));

  let openPorts = 0, anyCount = 0;
  rules.forEach(ru => {
    openPorts += asArray(ru.tcp).length + asArray(ru.udp).length;
    if (!ru.remote || ru.remote === 'Any') anyCount++;
  });
  $('s-rules').textContent = rules.length;
  $('s-ports').textContent = openPorts;
  $('s-any').textContent = anyCount;

  if (rules.length === 0) {
    body.innerHTML = '<tr><td colspan="6" class="empty">Noch keine Regeln. Lege eine neue an.</td></tr>';
    return;
  }

  body.innerHTML = rules.map(ru => {
    const any = (!ru.remote || ru.remote === 'Any');
    const src = `<span class="${any ? 'src-any' : 'src-ip'}">${escapeHtml(ru.remote || 'Any')}</span>`;
    const n = escapeHtml(ru.name);
    const checked = ru.enabled ? 'checked' : '';
    return `<tr class="${ru.enabled ? '' : 'disabled'}">
      <td>${n}</td>
      <td>${portBadges(ru.tcp, 'TCP')}</td>
      <td>${portBadges(ru.udp, 'UDP')}</td>
      <td>${src}</td>
      <td><label class="switch"><input type="checkbox" data-toggle="${n}" ${checked}><span class="slider"></span></label></td>
      <td class="row-actions">
        <button class="icon-btn edit" data-edit="${n}" title="Bearbeiten">&#9998;</button>
        <button class="icon-btn" data-del="${n}" title="Loeschen">&#128465;</button>
      </td>
    </tr>`;
  }).join('');

  body.querySelectorAll('[data-del]').forEach(b =>
    b.addEventListener('click', () => deleteRule(b.getAttribute('data-del'))));
  body.querySelectorAll('[data-edit]').forEach(b =>
    b.addEventListener('click', () => openModal(rules.find(x => x.name === b.getAttribute('data-edit')))));
  body.querySelectorAll('[data-toggle]').forEach(t =>
    t.addEventListener('change', () => setEnabled(t.getAttribute('data-toggle'), t.checked, t)));
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// --- Bereits offene, nicht verwaltete Ports ---
async function loadOpenPorts() {
  const body = $('unmanaged-body');
  const sys = $('chk-system').checked ? '?system=1' : '';
  const r = await api('GET', '/api/open-ports' + sys);
  if (r.status === 401) { showLogin(); return; }
  const unmanaged = asArray(r.data.ports)
    .filter(p => !p.managed)
    .sort((a, b) => a.displayName.localeCompare(b.displayName));

  if (unmanaged.length === 0) {
    body.innerHTML = '<tr><td colspan="5" class="empty">Keine weiteren offenen Port-Regeln gefunden.</td></tr>';
    return;
  }

  body.innerHTML = unmanaged.map(p => {
    const proto = `<span class="badge ${p.protocol === 'UDP' ? 'udp' : ''}">${p.protocol}</span>`;
    const any = (!p.remote || p.remote === 'Any');
    const src = `<span class="${any ? 'src-any' : 'src-ip'}">${escapeHtml(p.remote || 'Any')}</span>`;
    return `<tr>
      <td>${escapeHtml(p.displayName)}</td>
      <td>${proto}</td>
      <td>${portBadges(p.ports, p.protocol)}</td>
      <td>${src}</td>
      <td class="row-actions"><button class="btn-adopt" data-adopt="${escapeHtml(p.ruleName)}">&Uuml;bernehmen</button></td>
    </tr>`;
  }).join('');

  body.querySelectorAll('[data-adopt]').forEach(b =>
    b.addEventListener('click', () => adoptRule(b.getAttribute('data-adopt'), b)));
}

// --- Aktivieren/Deaktivieren ---
async function setEnabled(name, enabled, el) {
  if (el) el.disabled = true;
  const r = await api('POST', '/api/rules/' + encodeURIComponent(name) + '/enabled', { enabled });
  if (r.ok) { loadRules(); }
  else {
    alert(r.data.error || 'Fehler beim Umschalten.');
    if (el) { el.checked = !enabled; el.disabled = false; }
  }
}

// --- Duplikate ---
async function loadDuplicates() {
  const banner = $('dup-banner');
  const r = await api('GET', '/api/duplicates');
  const dups = asArray(r.ok ? r.data.duplicates : []);
  if (dups.length === 0) { banner.classList.add('hidden'); return; }

  const extra = dups.reduce((s, d) => s + asArray(d.remove).length, 0);
  $('dup-text').textContent =
    `${dups.length} Duplikat-Gruppe(n) gefunden — ${extra} überzählige Regel(n) können entfernt werden.`;
  banner.dataset.list = JSON.stringify(dups);
  banner.classList.remove('hidden');
}

$('btn-dedup').addEventListener('click', async () => {
  const dups = asArray(JSON.parse($('dup-banner').dataset.list || '[]'));
  const lines = dups.map(d =>
    `- ${d.protocol} ${asArray(d.ports).join(',')} (${d.remote}): behalte „${d.keep}", entferne ${asArray(d.remove).length}`).join('\n');
  if (!confirm(`Folgende Duplikate aufräumen?\n\n${lines}\n\nJe Gruppe bleibt eine Regel erhalten.`)) return;

  const r = await api('POST', '/api/dedup', {});
  if (r.ok) {
    alert(`${asArray(r.data.removed).length} Regel(n) entfernt.`);
    loadAll();
  } else {
    alert(r.data.error || 'Fehler beim Aufräumen.');
  }
});

async function adoptRule(ruleName, btn) {
  if (btn) { btn.disabled = true; btn.textContent = '…'; }
  const r = await api('POST', '/api/rules/adopt', { ruleName });
  if (r.ok) { loadAll(); }
  else {
    alert(r.data.error || 'Fehler bei der Übernahme.');
    if (btn) { btn.disabled = false; btn.textContent = 'Übernehmen'; }
  }
}

// --- Modal ---
function openModal(rule) {
  $('rule-err').textContent = '';
  $('r-name').value = rule ? rule.name : '';
  $('r-tcp').value = rule ? asArray(rule.tcp).join(', ') : '';
  $('r-udp').value = rule ? asArray(rule.udp).join(', ') : '';
  $('r-remote').value = rule ? (rule.remote || 'Any') : 'Any';
  $('modal').classList.remove('hidden');
}
function closeModal() { $('modal').classList.add('hidden'); }

$('btn-add').addEventListener('click', () => openModal(null));
$('btn-cancel').addEventListener('click', closeModal);

$('rule-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('rule-err').textContent = '';
  const payload = {
    name: $('r-name').value.trim(),
    tcp: parsePorts($('r-tcp').value),
    udp: parsePorts($('r-udp').value),
    remote: $('r-remote').value.trim() || 'Any'
  };
  await submitRule(payload);
});

async function submitRule(payload) {
  const r = await api('POST', '/api/rules', payload);
  if (r.ok) { closeModal(); loadAll(); return; }

  // 409 = Port ist schon anderswo offen -> warnen, dann optional erzwingen
  if (r.status === 409 && r.data.conflicts) {
    const list = asArray(r.data.conflicts)
      .map(c => `- ${c.displayName} (${c.protocol} ${asArray(c.ports).join(', ')})`).join('\n');
    if (confirm(`Diese Ports sind bereits durch andere Regeln offen:\n\n${list}\n\nTrotzdem eine eigene Regel anlegen?`)) {
      await submitRule(Object.assign({}, payload, { force: true }));
    } else {
      $('rule-err').textContent = 'Abgebrochen wegen bestehender Regel(n).';
    }
    return;
  }
  $('rule-err').textContent = r.data.error || 'Fehler beim Speichern.';
}

async function deleteRule(name) {
  if (!confirm(`Regel "${name}" wirklich loeschen?`)) return;
  const r = await api('DELETE', '/api/rules/' + encodeURIComponent(name));
  if (r.ok) loadAll();
  else alert(r.data.error || 'Fehler beim Loeschen.');
}

// --- Init: Session pruefen ---
(async () => {
  const r = await api('GET', '/api/me');
  if (r.ok && r.data.user) showDash(r.data.user);
  else showLogin();
})();
