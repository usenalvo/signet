import { codeForAccount, secondsRemaining } from './core/otp.js';
import { issuerGlyph } from './js/icons.js';
import { esc } from './js/ui.js';
import { fillOtp } from './lib/fill.js';
import { matchesFor } from './lib/match.js';
import * as vault from './lib/vault.js';

const app = document.getElementById('app');
const view = { accounts: [], tab: null, query: '', codes: new Map(), timer: 0 };

const ICON = {
  lock: '<svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
  gear: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3h0a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8v0a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z"/></svg>',
  back: '<svg viewBox="0 0 24 24"><path d="M15 6l-6 6 6 6"/></svg>',
};

function toast(text) {
  const t = document.getElementById('toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 1600);
}

const header = (title, actions = '') =>
  `<header><span class="mark" aria-hidden="true"></span><h1>${esc(title)}</h1>${actions}</header>`;

async function route() {
  clearInterval(view.timer);
  const [stored, session] = await Promise.all([vault.stored(), vault.session()]);
  if (!stored) return renderImport();
  if (!session) return renderLock(stored);
  view.accounts = session.accounts;
  [view.tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  vault.touch();
  renderList();
}

// ---- Import --------------------------------------------------------------------

function renderImport({ replacing = false } = {}) {
  app.innerHTML = `
    ${header('Signet', replacing ? `<button class="icon-btn" data-back aria-label="Back">${ICON.back}</button>` : '')}
    <form class="pane" id="import">
      <h2>${replacing ? 'Replace vault' : 'Bring in your vault'}</h2>
      <p>In the Signet app, open Settings and choose <strong>Export encrypted backup</strong>. Then pick that file here. It stays encrypted in this browser.</p>
      <label class="file"><input type="file" name="file" accept=".signet,application/json" hidden><span data-file>Choose a <strong>.signet</strong> file</span></label>
      <label class="field">Backup passphrase<input type="password" name="p" autocomplete="off" required></label>
      <p class="error" role="alert" hidden></p>
      <button class="btn primary" type="submit">Import</button>
    </form>`;
  const form = app.querySelector('#import');
  app.querySelector('[data-back]')?.addEventListener('click', route);
  form.file.addEventListener('change', () => {
    form.querySelector('[data-file]').innerHTML = form.file.files[0] ? `<strong>${esc(form.file.files[0].name)}</strong>` : 'Choose a <strong>.signet</strong> file';
  });
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    busy(form, async () => {
      const file = form.file.files[0];
      if (!file) throw new Error('Choose your .signet backup file.');
      if (file.size > 10 * 1024 * 1024) throw new Error('That file is too large to be a Signet backup.');
      const n = await vault.importBackup(await file.text(), form.p.value);
      toast(`Imported ${n} account${n === 1 ? '' : 's'}`);
      route();
    });
  });
}

async function busy(form, fn) {
  const err = form.querySelector('.error');
  const btn = form.querySelector('[type=submit]');
  err.hidden = true;
  btn.disabled = true;
  try {
    await fn();
  } catch (ex) {
    err.textContent = ex.message;
    err.hidden = false;
  } finally {
    btn.disabled = false;
  }
}

// ---- Lock ----------------------------------------------------------------------

function renderLock(stored) {
  app.innerHTML = `
    ${header('Signet')}
    <form class="pane" id="unlock">
      <h2>Locked</h2>
      <p>${stored.count} account${stored.count === 1 ? '' : 's'}. Enter the passphrase of the backup you imported.</p>
      <label class="field">Passphrase<input type="password" name="p" autocomplete="off" required autofocus></label>
      <p class="error" role="alert" hidden></p>
      <button class="btn primary" type="submit">Unlock</button>
    </form>`;
  const form = app.querySelector('#unlock');
  form.p.focus();
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    busy(form, async () => {
      await vault.unlock(form.p.value);
      route();
    });
  });
}

// ---- Codes ---------------------------------------------------------------------

const canFill = () => /^https?:/.test(view.tab?.url ?? '');
const fmt = (c) => (c.length <= 5 ? c : c.length === 8 ? `${c.slice(0, 4)} ${c.slice(4)}` : `${c.slice(0, 3)} ${c.slice(3)}`);

function rowHtml(a) {
  const tail = a.type === 'hotp' ? `<span class="counter">#${a.counter}</span>` : '<svg class="ring" viewBox="0 0 20 20"><circle class="track" cx="10" cy="10" r="8"/><circle class="left" cx="10" cy="10" r="8" pathLength="100" stroke-dasharray="100" stroke-dashoffset="0"/></svg>';
  return `
    <div class="row" role="button" tabindex="0" data-id="${esc(a.id)}" title="Copy code">
      ${issuerGlyph(a.issuer || a.account, 'sm')}
      <span class="who"><div class="issuer">${esc(a.issuer || a.account)}</div>${a.issuer && a.account ? `<div class="acct">${esc(a.account)}</div>` : ''}</span>
      <span class="code" data-code>······</span>
      <span class="trail">${canFill() ? `<button class="fill" data-fill title="Fill into this page">Fill</button>` : ''}${tail}</span>
    </div>`;
}

function renderList() {
  app.innerHTML = `
    ${header('Signet', `<button class="icon-btn" data-settings aria-label="Settings">${ICON.gear}</button><button class="icon-btn" data-lock aria-label="Lock">${ICON.lock}</button>`)}
    <div class="search"><input type="search" placeholder="Search" aria-label="Search accounts" value="${esc(view.query)}" autofocus></div>
    <div class="list"></div>`;
  const search = app.querySelector('.search input');
  search.focus();
  search.addEventListener('input', () => {
    view.query = search.value;
    renderRows();
  });
  search.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') app.querySelector('.row')?.click();
  });
  app.querySelector('[data-lock]').addEventListener('click', async () => {
    await vault.lock();
    view.query = '';
    route();
  });
  app.querySelector('[data-settings]').addEventListener('click', renderSettings);
  const list = app.querySelector('.list');
  list.addEventListener('click', (e) => {
    const row = e.target.closest('.row');
    if (!row) return;
    const a = view.accounts.find((x) => x.id === row.dataset.id);
    if (e.target.closest('[data-fill]')) fill(a);
    else copy(a);
  });
  list.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.classList.contains('row')) e.target.click();
  });
  renderRows();
  view.timer = setInterval(tick, 250);
}

function renderRows() {
  const q = view.query.trim().toLowerCase();
  const all = view.accounts.filter((a) => !q || [a.issuer, a.account, ...(a.tags ?? [])].some((s) => String(s).toLowerCase().includes(q)));
  const here = canFill() && !q ? matchesFor(all, view.tab.url) : [];
  const rest = all.filter((a) => !here.includes(a));
  const host = here.length ? new URL(view.tab.url).hostname.replace(/^www\./, '') : '';
  app.querySelector('.list').innerHTML = all.length
    ? (here.length ? `<div class="group">For ${esc(host)}</div>${here.map(rowHtml).join('')}<div class="group">All accounts</div>` : '') + rest.map(rowHtml).join('')
    : `<div class="empty">${q ? 'No matches.' : 'This vault has no accounts.'}</div>`;
  view.codes.clear();
  tick();
}

async function tick() {
  const now = Date.now();
  for (const row of app.querySelectorAll('.row')) {
    const a = view.accounts.find((x) => x.id === row.dataset.id);
    if (!a) continue;
    const key = a.type === 'hotp' ? `h${a.counter}` : `t${Math.floor(now / 1000 / a.period)}`;
    if (view.codes.get(a.id)?.key !== key) {
      view.codes.set(a.id, { key, code: await codeForAccount(a, now) });
    }
    const { code } = view.codes.get(a.id);
    const el = row.querySelector('[data-code]');
    el.textContent = fmt(code);
    if (a.type !== 'hotp') {
      const left = secondsRemaining(now, a.period);
      el.classList.toggle('expiring', left <= 5);
      row.querySelector('.ring .left').setAttribute('stroke-dashoffset', String(100 - (left / a.period) * 100));
    }
  }
}

async function currentCode(a) {
  return codeForAccount(a, Date.now());
}

async function copy(a) {
  try {
    await navigator.clipboard.writeText(await currentCode(a));
    chrome.runtime.sendMessage({ type: 'copied' });
    toast('Copied');
    vault.touch();
  } catch {
    toast('Couldn’t reach the clipboard');
  }
}

async function fill(a) {
  const code = await currentCode(a);
  try {
    const results = await chrome.scripting.executeScript({ target: { tabId: view.tab.id, allFrames: true }, func: fillOtp, args: [code] });
    if (results.some((r) => r.result?.ok)) return window.close();
    await navigator.clipboard.writeText(code);
    chrome.runtime.sendMessage({ type: 'copied' });
    toast('No code field found. Copied instead');
  } catch {
    toast('This page can’t be filled');
  }
}

// ---- Settings ------------------------------------------------------------------

async function renderSettings() {
  clearInterval(view.timer);
  const [s, stored] = await Promise.all([vault.settings(), vault.stored()]);
  const opt = (v, cur, label) => `<option value="${v}" ${v === cur ? 'selected' : ''}>${label}</option>`;
  app.innerHTML = `
    ${header('Settings', `<button class="icon-btn" data-back aria-label="Back">${ICON.back}</button>`)}
    <div class="pane">
      <div class="setting"><span>Lock after</span><select data-k="autoLockMinutes">${[[5, '5 minutes'], [15, '15 minutes'], [60, '1 hour'], [0, 'Browser closes']].map(([v, l]) => opt(v, s.autoLockMinutes, l)).join('')}</select></div>
      <div class="setting"><span>Clear clipboard after 30 s</span><select data-k="clearClipboard">${opt('true', String(s.clearClipboard), 'On')}${opt('false', String(s.clearClipboard), 'Off')}</select></div>
      <p class="meta">Imported ${new Date(stored.importedAt).toLocaleString()}. Edits in the app don’t sync here; import a fresh backup after changes. Shortcuts: Alt+Shift+S opens Signet, Alt+Shift+F fills the code for this site.</p>
      <div class="footer-actions"><button class="btn" data-replace>Replace vault</button><button class="btn danger" data-forget>Remove</button></div>
    </div>`;
  app.querySelector('[data-back]').addEventListener('click', route);
  for (const sel of app.querySelectorAll('select[data-k]')) {
    sel.addEventListener('change', () => {
      const v = sel.dataset.k === 'clearClipboard' ? sel.value === 'true' : Number(sel.value);
      vault.saveSettings({ [sel.dataset.k]: v });
    });
  }
  app.querySelector('[data-replace]').addEventListener('click', () => renderImport({ replacing: true }));
  app.querySelector('[data-forget]').addEventListener('click', async (e) => {
    if (e.currentTarget.dataset.armed) {
      await vault.forget();
      return route();
    }
    e.currentTarget.dataset.armed = '1';
    e.currentTarget.textContent = 'Click again to remove';
  });
}

route();
