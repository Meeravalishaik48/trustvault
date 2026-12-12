const $ = (s) => document.querySelector(s);
let mode = 'login', activeDocTab = 'owned', ownedDocs = [], sharedDocs = [], activeShareDoc = null, activeSharesDoc = null;
const authView = $('#auth-view'), appView = $('#app-view'), toastBox = $('#toast');

async function api(url, options = {}) {
  const response = await fetch(url, { credentials: 'same-origin', ...options });
  const type = response.headers.get('content-type') || '';
  const data = type.includes('application/json') ? await response.json() : response;
  if (!response.ok) throw new Error(data.detail || data.message || `Request failed (${response.status})`);
  return data;
}
function notify(message) { toastBox.textContent = message; toastBox.classList.add('show'); setTimeout(() => toastBox.classList.remove('show'), 2900); }
function formBody(form) { return new FormData(form); }
function setMode(next) {
  mode = next;
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === mode));
  $('#auth-title').textContent = mode === 'login' ? 'Your secure space.' : 'Create your vault.';
  $('#auth-subtitle').textContent = mode === 'login' ? 'Sign in to manage your protected documents.' : 'Choose a username and a strong password to begin.';
  $('#auth-submit').innerHTML = mode === 'login' ? 'Continue <span>→</span>' : 'Create account <span>→</span>';
  $('#auth-form [name=password]').autocomplete = mode === 'login' ? 'current-password' : 'new-password';
}
document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => setMode(t.dataset.tab)));
$('#auth-form').addEventListener('submit', async e => {
  e.preventDefault(); const form = e.currentTarget; const endpoint = mode === 'login' ? '/api/login' : '/api/register';
  try { const result = await api(endpoint, { method: 'POST', body: formBody(form) });
    if (mode === 'register') { notify(result.message); setMode('login'); form.reset(); }
    else { form.reset(); await showApp(result.username); }
  } catch (err) { notify(err.message); }
});
async function showApp(username) {
  authView.classList.add('hidden'); appView.classList.remove('hidden'); $('#logout-btn').classList.remove('hidden');
  $('#user-label').textContent = username ? `Signed in as ${username}` : '';
  await refreshAll();
}
async function checkSession() { try { const me = await api('/api/me'); await showApp(me.username); } catch { authView.classList.remove('hidden'); appView.classList.add('hidden'); } }
$('#logout-btn').addEventListener('click', async () => { try { await api('/api/logout', { method: 'POST' }); } catch {} appView.classList.add('hidden'); authView.classList.remove('hidden'); $('#logout-btn').classList.add('hidden'); $('#user-label').textContent = ''; notify('You have signed out.'); });
$('#refresh-btn').addEventListener('click', refreshAll);
$('#file-input').addEventListener('change', async e => { if (e.target.files[0]) await upload(e.target.files[0]); e.target.value = ''; });
const drop = $('#upload-zone');
drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('dragging'); });
drop.addEventListener('dragleave', () => drop.classList.remove('dragging'));
drop.addEventListener('drop', async e => { e.preventDefault(); drop.classList.remove('dragging'); if (e.dataTransfer.files[0]) await upload(e.dataTransfer.files[0]); });
async function upload(file) { const fd = new FormData(); fd.append('file', file); try { const r = await api('/api/documents', { method: 'POST', body: fd }); notify(`${r.name} uploaded privately.`); await refreshAll(); } catch (err) { notify(err.message); } }
document.querySelectorAll('.doc-tab').forEach(t => t.addEventListener('click', () => { activeDocTab = t.dataset.docTab; document.querySelectorAll('.doc-tab').forEach(x => x.classList.toggle('active', x === t)); renderDocs(); }));
function sizeLabel(bytes) { if (bytes < 1024) return `${bytes} B`; if (bytes < 1048576) return `${(bytes/1024).toFixed(1)} KB`; return `${(bytes/1048576).toFixed(1)} MB`; }
function fileType(name) { const ext = (name.split('.').pop() || 'FILE').toUpperCase(); return ext.slice(0,4); }
function escapeHtml(value) { return String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function refreshAll() {
  try { const [docs, audit] = await Promise.all([api('/api/documents'), api('/api/audit')]); ownedDocs = docs.owned; sharedDocs = docs.shared;
    $('#owned-count').textContent = ownedDocs.length; $('#shared-count').textContent = sharedDocs.length; $('#event-count').textContent = audit.events.length;
    $('#owned-tab-count').textContent = ownedDocs.length; $('#shared-tab-count').textContent = sharedDocs.length;
    renderDocs(); renderAudit(audit.events);
  } catch (err) { notify(err.message); }
}
function renderDocs() {
  const docs = activeDocTab === 'owned' ? ownedDocs : sharedDocs; const target = $('#document-list');
  if (!docs.length) { target.innerHTML = `<div class="empty-state">${activeDocTab === 'owned' ? 'No documents yet. Upload a file to create your private library.' : 'Nothing has been shared with you yet.'}</div>`; return; }
  target.innerHTML = docs.map(d => `<div class="doc-row"><div class="file-icon">${escapeHtml(fileType(d.name))}</div><div class="doc-info"><b title="${escapeHtml(d.name)}">${escapeHtml(d.name)}</b><small>${sizeLabel(d.size_bytes)} · ${activeDocTab === 'owned' ? 'Owned by you' : `Shared by ${escapeHtml(d.shared_by)} · ${escapeHtml(d.access)} access`}</small></div><div class="doc-actions"><button class="mini-btn" data-action="view" data-id="${d.id}">View</button>${activeDocTab === 'owned' || d.access === 'download' ? `<button class="mini-btn" data-action="download" data-id="${d.id}">↓</button>` : ''}${activeDocTab === 'owned' ? `<button class="mini-btn" data-action="share" data-id="${d.id}">Share</button><button class="mini-btn" data-action="manage" data-id="${d.id}">Access</button><button class="mini-btn danger" data-action="delete" data-id="${d.id}">Delete</button>` : ''}</div></div>`).join('');
}
$('#document-list').addEventListener('click', async e => { const b = e.target.closest('button[data-action]'); if (!b) return; const {action,id} = b.dataset; const doc = [...ownedDocs,...sharedDocs].find(d => d.id === id); if (!doc) return;
  try {
    if (action === 'view') window.open(`/api/documents/${id}/view`, '_blank', 'noopener');
    if (action === 'download') window.location.href = `/api/documents/${id}/download`;
    if (action === 'share') await openShare(doc);
    if (action === 'manage') await openShares(doc);
    if (action === 'delete' && confirm(`Permanently delete “${doc.name}”? Shared access will also end.`)) { await api(`/api/documents/${id}`, {method:'DELETE'}); notify('Document deleted.'); await refreshAll(); }
  } catch (err) { notify(err.message); }
});
async function openShare(doc) {
  activeShareDoc = doc; $('#share-doc-name').textContent = doc.name;
  const {users} = await api('/api/users'); $('#recipient-select').innerHTML = '<option value="">Choose a user</option>' + users.map(u => `<option value="${escapeHtml(u.username)}">${escapeHtml(u.username)}</option>`).join('');
  $('#share-dialog').showModal();
}
$('#share-form').addEventListener('submit', async e => { e.preventDefault(); if (!activeShareDoc) return; try { const fd = formBody(e.currentTarget); await api(`/api/documents/${activeShareDoc.id}/shares`, {method:'POST',body:fd}); $('#share-dialog').close(); notify('Access granted.'); await refreshAll(); } catch(err) { notify(err.message); } });
async function openShares(doc) { activeSharesDoc = doc; $('#shares-doc-name').textContent = doc.name; const {shares} = await api(`/api/documents/${doc.id}/shares`); const list = $('#shares-list');
  list.innerHTML = shares.length ? shares.map(s => `<div class="share-row"><div><b>${escapeHtml(s.username)}</b><small>${escapeHtml(s.permission)} · ${s.revoked_at ? 'Revoked' : 'Active'}</small></div>${s.revoked_at ? '<span class="muted">Inactive</span>' : `<button class="mini-btn danger" data-revoke="${s.id}">Revoke</button>`}</div>`).join('') : '<div class="empty-state">No one has access yet.</div>';
  $('#shares-dialog').showModal();
}
$('#shares-list').addEventListener('click', async e => { const b = e.target.closest('[data-revoke]'); if (!b) return; try { await api(`/api/shares/${b.dataset.revoke}`, {method:'DELETE'}); notify('Access revoked immediately.'); await openShares(activeSharesDoc); await refreshAll(); } catch(err) { notify(err.message); } });
function renderAudit(events) { const target = $('#audit-list'); if (!events.length) { target.innerHTML = '<div class="empty-state">No activity recorded yet.</div>'; return; }
  target.innerHTML = events.slice(0,18).map(ev => `<div class="audit-row"><span class="audit-dot"></span><div><b>${escapeHtml(ev.actor)} · ${escapeHtml(ev.action)}</b><small>${escapeHtml(ev.document || 'Account activity')}<br>${new Date(ev.occurred_at).toLocaleString()}</small></div></div>`).join(''); }
$('#verify-btn').addEventListener('click', async () => { try { const result = await api('/api/audit/verify'); const el = $('#verify-result'); el.classList.remove('hidden','bad'); if (!result.valid) el.classList.add('bad'); el.textContent = result.valid ? `✓ ${result.message} · ${result.events_checked} of your visible events` : `! ${result.message}`; } catch(err) { notify(err.message); } });
checkSession();