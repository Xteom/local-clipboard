'use strict';

const el = id => document.getElementById(id);
const access = el('access');
const draft = el('draft');
const enter = el('enter');
const gateMsg = el('gateMsg');
const changeDialog = el('changeDialog');
const encoder = new TextEncoder();
const maxBytes = 16 * 1024;
let state = {};
let token = '';
let revision;
let polling = false;
let sharing = false;
let activity = Date.now();
let attempt = 0;

async function api(action, body = {}, key = token) {
  const headers = {'Content-Type': 'application/json'};
  if (key) headers.Authorization = 'Bearer ' + key;
  const response = await fetch('/api/' + action, {
    method: 'POST', headers, body: JSON.stringify(body),
    redirect: 'error', cache: 'no-store', credentials: 'omit',
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) throw response.status;
  return response.status === 204 ? null : response.json();
}

function resetBoard() {
  revision = undefined;
  el('clips').replaceChildren();
  el('count').textContent = '';
  el('empty').hidden = true;
  el('clear').disabled = true;
  el('feedback').textContent = '';
}

function lock(message = '') {
  const previous = token;
  token = '';
  attempt++;
  el('board').hidden = true;
  el('gate').hidden = false;
  document.querySelectorAll('dialog').forEach(d => d.close());
  resetBoard();
  access.reset();
  draft.value = '';
  el('connection').open = false;
  el('address').textContent = '';
  el('fingerprint').textContent = '';
  verify();
  gateMsg.textContent = message;
  if (previous) api('logout', {}, previous).catch(() => {});
}

function describeLogin() {
  const setup = state.setup;
  const waiting = setup && !state.desktop;
  const check = !state.desktop && state.temporary && !waiting;
  el('title').textContent = waiting ? 'Waiting for setup' : setup ? 'Create a password' : 'Open your clipboard';
  el('intro').textContent = waiting
    ? 'Set your password on the personal computer first, then try again.'
    : setup
      ? 'Choose a unique password of at least 14 characters. Use it on both devices until you change it.'
      : 'Enter the password you set on your personal computer.';
  el('verification').hidden = !check;
  el('verified').required = check;
  el('passwordLabel').textContent = setup ? 'New password' : 'Password';
  el('password').autocomplete = setup ? 'new-password' : 'off';
  el('confirmation').hidden = !setup;
  el('confirm').required = Boolean(setup);
  enter.textContent = setup ? 'Create password' : 'Open clipboard';
  access.hidden = Boolean(waiting);
  el('retry').hidden = !waiting;
  el('admin').hidden = !state.desktop;
  el('connection').hidden = !state.address;
  verify();
}

function verify() {
  const pending = el('verified').required && !el('verified').checked;
  el('password').disabled = pending;
  enter.disabled = pending;
}

async function initialize() {
  gateMsg.textContent = '';
  try {
    state = await api('status');
    describeLogin();
  } catch {
    el('title').textContent = 'Server unavailable';
    el('intro').textContent = 'Check the server on your personal computer and try again.';
    el('retry').hidden = false;
  }
}

function checkPassword(password, confirm) {
  if ([...password.trim()].length < 14) return 'Use at least 14 characters.';
  if (encoder.encode(password).length > 512) return 'Choose a shorter password (512 bytes maximum).';
  if (password !== confirm) return 'The passwords don’t match.';
  return '';
}

access.addEventListener('submit', async event => {
  event.preventDefault();
  if (enter.disabled) return;
  const password = el('password').value;
  gateMsg.textContent = state.setup ? checkPassword(password, el('confirm').value) : '';
  if (gateMsg.textContent) return;
  const id = ++attempt;
  enter.disabled = true;
  try {
    if (state.setup) {
      await api('password', { next: password });
      state.setup = false;
      describeLogin();
      enter.disabled = true;
    }
    const result = await api('login', { password });
    if (id !== attempt) return;
    token = result.token;
    activity = Date.now();
    access.reset();
    el('gate').hidden = true;
    el('board').hidden = false;
    el('address').textContent = state.address || '';
    el('fingerprint').textContent = state.fingerprint?.match(/.{1,4}/g).join(' ') || '';
    updateDraft();
    draft.focus();
    sync();
  } catch (status) {
    if (status === 401 && state.setup) await initialize();
    gateMsg.textContent = status === 401 ? 'Incorrect password. Try again.'
      : status === 429 ? 'Too many attempts. Wait a minute before trying again.'
      : status === 500 ? 'Could not save the password. Check file permissions on your computer.'
      : 'Cannot reach the server. Check your connection and try again.';
    el('password').value = '';
    el('confirm').value = '';
  } finally { verify(); }
});

function render(result) {
  if (document.hidden || !result || (revision !== undefined && result.revision <= revision)) return;
  revision = result.revision;
  const clips = result.clips || [];
  const rows = document.createDocumentFragment();
  for (const clip of clips) {
    const row = el('row').content.firstElementChild.cloneNode(true);
    const text = row.querySelector('.text');
    text.textContent = clip.text;
    const link = /^https?:\/\/\S+$/i.test(clip.text);
    text.classList.toggle('link', link);
    const created = new Date(clip.created);
    const time = created.toLocaleTimeString([], {hour:'numeric', minute:'2-digit'});
    row.querySelector('small').textContent = (link ? 'Link' : 'Text') + '  ·  ' + time;
    const copy = row.querySelector('.copy');
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(clip.text);
        copy.querySelector('span').textContent = 'Copied';
        setTimeout(() => { copy.querySelector('span').textContent = 'Copy'; }, 1600);
      } catch {
        if (!row.isConnected) return;
        window.getSelection().selectAllChildren(text);
        el('feedback').textContent = 'Text selected. Press Ctrl+C to copy.';
      }
    });
    row.querySelector('.remove').addEventListener('click', () => update('delete', {id:clip.id}));
    rows.append(row);
  }
  el('clips').replaceChildren(rows);
  el('count').textContent = clips.length;
  el('empty').hidden = clips.length !== 0;
  el('clear').disabled = !clips.length;
}

async function update(action, data) {
  const key = token;
  if (!key) return false;
  try {
    const result = await api(action, data, key);
    if (key !== token) return false;
    render(result);
    return true;
  } catch (status) {
    if (key !== token || status === 404) return false;
    if (status === 413) el('feedback').textContent = 'This clip exceeds 16 KB.';
    else lock(status === 401 ? 'Session ended. Sign in again.' : 'Connection lost. Reconnect to view your history.');
    return false;
  }
}

async function sync() {
  if (!token || polling) return;
  if (Date.now() - activity >= 30 * 60 * 1000) {
    lock('Locked after 30 minutes of inactivity.');
    return;
  }
  polling = true;
  try { await update('list', { revision }); }
  finally { polling = false; }
}

function updateDraft() {
  const bytes = encoder.encode(draft.value).length;
  const over = bytes > maxBytes;
  el('size').textContent = over ? (bytes - maxBytes) + ' bytes over limit' : '16 KB limit';
  el('size').classList.toggle('error', over);
  el('share').disabled = sharing || over || !draft.value.trim();
}

el('compose').addEventListener('submit', async event => {
  event.preventDefault();
  if (el('share').disabled) return;
  const text = draft.value;
  sharing = true;
  updateDraft();
  const sent = await update('share', {text});
  sharing = false;
  if (sent && draft.value === text) {
    draft.value = '';
    el('feedback').textContent = 'Added to history.';
    draft.focus();
  }
  updateDraft();
});

el('rotate').addEventListener('submit', async event => {
  event.preventDefault();
  const next = el('newPassword').value;
  const error = el('changeMsg');
  error.textContent = checkPassword(next, el('repeat').value);
  if (error.textContent) return;
  el('save').disabled = true;
  try {
    await api('password', {password:el('old').value, next});
    lock();
    el('intro').textContent = 'Password changed. Sign in again on each device.';
  } catch (status) {
    error.textContent = status === 401 ? 'Check your current password.' : 'Could not save the password.';
  } finally { el('save').disabled = false; }
});

draft.addEventListener('input', () => { el('feedback').textContent = ''; updateDraft(); });
draft.addEventListener('keydown', event => {
  if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
    event.preventDefault();
    el('compose').requestSubmit();
  }
});
el('shutdown').onclick = () => el('stopDialog').showModal();
el('stop').onclick = async () => {
  try {
    await api('stop');
    token = '';
    lock();
    access.hidden = true;
    el('title').textContent = 'Server stopped';
    el('intro').textContent = 'History cleared. Start Local Clipboard again from your computer when you need it.';
  } catch {
    lock('Could not confirm shutdown. Check the server on your computer.');
  }
};
el('change').onclick = () => changeDialog.showModal();
changeDialog.onclose = () => { el('rotate').reset(); el('changeMsg').textContent = ''; };
el('clear').onclick = () => el('eraseDialog').showModal();
el('erase').onclick = () => { el('eraseDialog').close(); update('clear'); };
document.querySelectorAll('[data-cancel]').forEach(b => b.onclick = () => b.closest('dialog').close());
el('lock').onclick = () => lock();
el('retry').onclick = initialize;
el('verified').onchange = verify;
for (const type of ['pointerdown','keydown']) {
  document.addEventListener(type, () => {
    if (!token) return;
    if (Date.now() - activity >= 30 * 60 * 1000) lock('Locked after 30 minutes of inactivity.');
    else activity = Date.now();
  });
}
window.addEventListener('pagehide', () => lock());
document.addEventListener('visibilitychange', () => {
  if (document.hidden) resetBoard();
  else sync();
});
setInterval(sync, 2000);
initialize();
