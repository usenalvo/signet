import { Store, loadPrefs, savePrefs } from './store.js';
import { selfTest, codeForAccount, totpCounter, secondsRemaining } from '../core/otp.js';
import {
  makeAccount, parseOtpauthUri, accountFingerprint, normalizeTags, toOtpauthUri, FIXED, TYPE_LABELS, needsPin,
} from '../core/account.js';
import { importAny, importGoogleMigration, PassphraseRequired } from '../core/importers.js';
import { encryptExport } from '../core/vault-crypto.js';
import { toOtpauthList, toAegisJson, toGoogleMigration } from '../core/exporters.js';
import { qrSvg } from '../core/qr.js';
import { base32Encode, base32Decode } from '../core/base32.js';
import { fromHex, toHex } from '../core/md5.js';
import { startScanner, decodeImageFile } from './scanner.js';
import { platformAuthenticatorAvailable, deviceUnlockLabel } from './webauthn.js';
import { issuerGlyph } from './icons.js';
import {
  esc, I, MARK, toast, openSheet, closeSheet, setSheetTitle, confirmDialog, promptDialog, closeModal,
  openMenu, closeMenu, initUi,
} from './ui.js';

const VERSION = '1.1.0';
const RING = 2 * Math.PI * 8; // circumference of the countdown ring (r = 8)
const MIN_PASSPHRASE = 8;

const store = new Store();
{
  const save = store.save.bind(store);
  store.save = async (...args) => {
    const r = await save(...args);
    syncWidget();
    return r;
  };
}
let prefs = loadPrefs();
const app = document.getElementById('app');
const view = {
  query: '',
  tag: null,
  revealed: new Map(), // id -> until (ms), privacy mode
  codes: new Map(), // id -> { k, code, next }
  selfTest: null,
  lastActive: Date.now(),
};

// ---- Boot ------------------------------------------------------------------

async function boot() {
  initUi();
  applyTheme();
  view.selfTest = await selfTest();
  if (!view.selfTest.ok) {
    renderFatal(
      'Signet stopped because its code generator failed the RFC 4226/6238 self-test in this browser. No codes are shown, because they could be wrong.',
      view.selfTest.failures.slice(0, 3).join('\n'),
    );
    return;
  }
  try {
    store.load();
  } catch {
    renderFatal('The data Signet stored on this device can’t be read.', 'If you have a backup, you can erase this device’s data and import it.', true);
    return;
  }
  route();
  setInterval(tick, 250);
  wireGlobalKeys();
  // Native shells (Tauri, Capacitor) bundle the files, so no offline cache is needed.
  const nativeShell = ['tauri.localhost', 'appassets.androidplatform.net'].includes(location.hostname) || /^(tauri|signet):$/.test(location.protocol);
  if ('serviceWorker' in navigator && location.protocol !== 'file:' && !nativeShell) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
}

function route() {
  closeMenu();
  const s = store.status;
  if (s === 'new') renderSetup();
  else if (s === 'locked') renderLock();
  else renderMain();
}

function applyTheme() {
  const t = prefs.theme === 'system' ? '' : prefs.theme;
  if (t) document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
  for (const m of document.querySelectorAll('meta[name="theme-color"]')) {
    const dark = t ? t === 'dark' : m.media.includes('dark');
    m.content = dark ? '#0b0c0e' : '#ffffff';
  }
}

function setPrefs(patch) {
  prefs = { ...prefs, ...patch };
  savePrefs(prefs);
}

function renderFatal(message, detail = '', offerWipe = false) {
  app.innerHTML = `
    <main class="gate">
      <div class="gate-inner">
        ${MARK(40)}
        <h1>Something’s wrong</h1>
        <p class="lede">${esc(message)}</p>
        ${detail ? `<pre class="detail">${esc(detail)}</pre>` : ''}
        ${offerWipe ? '<button class="btn danger" id="wipe">Erase Signet data on this device</button>' : ''}
      </div>
    </main>`;
  app.querySelector('#wipe')?.addEventListener('click', wipeEverything);
}

// ---- Passphrase strength -----------------------------------------------------

function strength(p) {
  if (!p) return 0;
  let classes = 0;
  for (const re of [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/]) if (re.test(p)) classes++;
  const words = p.trim().split(/[\s\-_.]+/).filter((w) => w.length >= 3).length;
  let score = 0;
  if (p.length >= MIN_PASSPHRASE) score = 1;
  if (p.length >= 12 && (classes >= 2 || words >= 3)) score = 2;
  if (p.length >= 16 && (classes >= 3 || words >= 4)) score = 3;
  if (p.length >= 22 && (classes >= 3 || words >= 5)) score = 4;
  return score;
}
const STRENGTH_LABEL = ['Too short', 'Weak', 'Fair', 'Strong', 'Very strong'];

function wireMeter(input, meter) {
  const update = () => {
    const s = strength(input.value);
    meter.dataset.score = input.value ? String(s) : '';
    meter.querySelector('.meter-label').textContent = input.value ? STRENGTH_LABEL[s] : '';
  };
  input.addEventListener('input', update);
  update();
}

const meterHtml = `<div class="meter" aria-hidden="true"><div class="bars"><i></i><i></i><i></i><i></i></div><span class="meter-label"></span></div>`;

function checkNewPassphrase(p, confirm) {
  if (!p || p.length < MIN_PASSPHRASE) throw new Error(`Use at least ${MIN_PASSPHRASE} characters.`);
  if (p !== confirm) throw new Error('The passphrases don’t match.');
}

// ---- Setup & lock screens --------------------------------------------------

function renderSetup() {
  app.innerHTML = `
    <main class="gate">
      <div class="gate-inner">
        ${MARK(40)}
        <h1>Set up Signet</h1>
        <p class="lede">Your two-factor codes stay on this device. Choose a passphrase to encrypt them.</p>
        <form id="setup" class="stack" novalidate>
          <label class="field">
            <span>Passphrase</span>
            <input type="password" name="p" autocomplete="new-password" required autofocus>
          </label>
          ${meterHtml}
          <label class="field">
            <span>Confirm passphrase</span>
            <input type="password" name="c" autocomplete="new-password" required>
          </label>
          <p class="error" role="alert" hidden></p>
          <button class="btn primary block" type="submit">Create encrypted vault</button>
        </form>
        <p class="fine">A forgotten passphrase can’t be recovered. Several unrelated words make a strong one that’s easy to remember.</p>
        <button class="link" id="skip" type="button">Continue without a passphrase</button>
      </div>
    </main>`;
  const form = app.querySelector('#setup');
  const err = form.querySelector('.error');
  wireMeter(form.p, form.querySelector('.meter'));
  form.p.focus();
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.hidden = true;
    const btn = form.querySelector('[type=submit]');
    try {
      checkNewPassphrase(form.p.value, form.c.value);
      btn.disabled = true;
      btn.classList.add('busy');
      await store.createEncrypted(form.p.value);
      navigator.storage?.persist?.().catch(() => {});
      route();
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
      btn.disabled = false;
      btn.classList.remove('busy');
    }
  });
  app.querySelector('#skip').addEventListener('click', async () => {
    const ok = await confirmDialog({
      title: 'Store codes without encryption?',
      body: '<p>Anyone who can use this browser profile, or software running as you, could read your secret keys. You can add a passphrase later in Settings.</p>',
      confirm: 'Continue unencrypted',
      danger: true,
    });
    if (!ok) return;
    await store.createPlain();
    navigator.storage?.persist?.().catch(() => {});
    route();
  });
}

async function renderLock() {
  const device = store.hasDevice;
  app.innerHTML = `
    <main class="gate">
      <div class="gate-inner">
        ${MARK(40)}
        <h1>Signet is locked</h1>
        <p class="lede">Enter your passphrase to show your codes.</p>
        <form id="unlock" class="stack" novalidate>
          <label class="field">
            <span>Passphrase</span>
            <input type="password" name="p" autocomplete="current-password" required autofocus>
          </label>
          <p class="error" role="alert" hidden></p>
          <button class="btn primary block" type="submit">Unlock</button>
          ${device ? `<button class="btn ghost block" type="button" id="device">${I.fingerprint}<span>Unlock with ${esc(deviceUnlockLabel())}</span></button>` : ''}
        </form>
      </div>
    </main>`;
  const form = app.querySelector('#unlock');
  const err = form.querySelector('.error');
  const btn = form.querySelector('[type=submit]');
  form.p.focus();
  const fail = (ex) => {
    err.textContent = ex.message;
    err.hidden = false;
    form.classList.remove('shake');
    void form.offsetWidth;
    form.classList.add('shake');
  };
  // Backoff after repeated failures. This slows someone guessing at the
  // keyboard; it can't stop an attacker who copies the stored data, which is
  // what the 600k PBKDF2 iterations are for.
  let throttleTimer = 0;
  const applyThrottle = () => {
    clearInterval(throttleTimer);
    const update = () => {
      const left = Math.ceil((throttleState().until - Date.now()) / 1000);
      if (left > 0) {
        btn.disabled = true;
        err.textContent = `Too many attempts. Try again in ${left < 60 ? `${left} s` : `${Math.ceil(left / 60)} min`}.`;
        err.hidden = false;
      } else {
        clearInterval(throttleTimer);
        btn.disabled = false;
        if (err.textContent.startsWith('Too many')) err.hidden = true;
      }
    };
    update();
    throttleTimer = setInterval(update, 1000);
  };
  applyThrottle();
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (throttleState().until > Date.now()) return applyThrottle();
    err.hidden = true;
    if (!form.p.value) return fail(new Error('Enter your passphrase.'));
    btn.disabled = true;
    btn.classList.add('busy');
    try {
      await store.unlockWithPassphrase(form.p.value);
      clearFailures();
      clearInterval(throttleTimer);
      view.lastActive = Date.now();
      route();
    } catch (ex) {
      const s = recordFailure();
      fail(s.fails >= 3 && s.until <= Date.now() ? new Error(`${ex.message} ${Math.max(0, 5 - s.fails)} more ${5 - s.fails === 1 ? 'try' : 'tries'} before a delay.`) : ex);
      form.p.select();
    } finally {
      btn.classList.remove('busy');
      btn.disabled = false;
      applyThrottle();
    }
  });
  app.querySelector('#device')?.addEventListener('click', async () => {
    err.hidden = true;
    try {
      await store.unlockWithDevice();
      view.lastActive = Date.now();
      route();
    } catch (ex) {
      if (ex.name === 'NotAllowedError') return; // user cancelled
      fail(ex);
    }
  });
}

const THROTTLE_KEY = 'signet.unlock.v1';
const FREE_TRIES = 5;

function throttleState() {
  try {
    return { fails: 0, until: 0, ...JSON.parse(localStorage.getItem(THROTTLE_KEY) || '{}') };
  } catch {
    return { fails: 0, until: 0 };
  }
}

function recordFailure() {
  const s = throttleState();
  s.fails += 1;
  if (s.fails >= FREE_TRIES) s.until = Date.now() + Math.min(15 * 60, 30 * 2 ** (s.fails - FREE_TRIES)) * 1000;
  localStorage.setItem(THROTTLE_KEY, JSON.stringify(s));
  return s;
}

function clearFailures() {
  localStorage.removeItem(THROTTLE_KEY);
}

function lockNow() {
  if (!store.encrypted) return;
  closeMenu();
  closeModal();
  closeSheet();
  store.lock();
  view.codes.clear();
  view.revealed.clear();
  route();
}

// ---- Main screen -------------------------------------------------------------

const accounts = () => store.vault.accounts;
const byId = (id) => accounts().find((a) => a.id === id);
const active = () => accounts().filter((a) => !a.deletedAt).sort((a, b) => a.order - b.order);
const trashed = () => accounts().filter((a) => a.deletedAt).sort((a, b) => b.deletedAt - a.deletedAt);
const displayName = (a) => a.issuer || a.account;

function allTags() {
  const set = new Map();
  for (const a of active()) for (const t of a.tags) if (!set.has(t.toLowerCase())) set.set(t.toLowerCase(), t);
  return [...set.values()].sort((a, b) => a.localeCompare(b));
}

function visible() {
  const q = view.query.trim().toLowerCase();
  return active().filter(
    (a) =>
      (!view.tag || a.tags.some((t) => t.toLowerCase() === view.tag.toLowerCase())) &&
      (!q || [a.issuer, a.account, ...a.tags].some((s) => s.toLowerCase().includes(q))),
  );
}

function renderMain() {
  app.innerHTML = `
    <div class="shell">
      <header class="topbar">
        <div class="brand">${MARK(22)}<span>Signet</span></div>
        <div class="top-actions">
          ${store.encrypted ? `<button class="icon-btn" data-act="lock" aria-label="Lock" title="Lock">${I.lock}</button>` : ''}
          <button class="icon-btn" data-act="settings" aria-label="Settings" title="Settings">${I.settings}</button>
          <button class="btn primary sm" data-act="add">${I.plus}<span>Add</span></button>
        </div>
      </header>
      ${store.encrypted ? '' : `
        <div class="banner" role="note">
          ${I.warn}
          <p><strong>Not encrypted.</strong> Your secret keys are stored in plain text on this device.</p>
          <button class="btn sm" data-act="set-passphrase">Add a passphrase</button>
        </div>`}
      <div class="search">
        ${I.search}
        <input id="q" type="search" placeholder="Search accounts" aria-label="Search accounts" autocomplete="off" spellcheck="false" value="${esc(view.query)}">
        <kbd aria-hidden="true">/</kbd>
      </div>
      <nav class="tabs" id="tabs" aria-label="Filter by tag"></nav>
      <section id="list" class="list" aria-label="Accounts"></section>
      <footer class="foot" id="foot"></footer>
    </div>`;
  const q = app.querySelector('#q');
  q.addEventListener('input', () => {
    view.query = q.value;
    renderList();
  });
  q.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && q.value) {
      e.preventDefault();
      q.value = view.query = '';
      renderList();
    }
    if (e.key === 'Enter') {
      const first = visible()[0];
      if (first) copyCode(first);
    }
  });
  app.querySelector('.shell').addEventListener('click', onMainClick);
  renderList();
}

function renderTabs() {
  const tabs = app.querySelector('#tabs');
  const tags = allTags();
  if (view.tag && !tags.some((t) => t.toLowerCase() === view.tag.toLowerCase())) view.tag = null;
  tabs.hidden = tags.length === 0;
  const count = (t) => active().filter((a) => a.tags.some((x) => x.toLowerCase() === t.toLowerCase())).length;
  tabs.innerHTML =
    `<button class="tab" aria-pressed="${!view.tag}" data-tag="">All <span>${active().length}</span></button>` +
    tags.map((t) => `<button class="tab" aria-pressed="${view.tag?.toLowerCase() === t.toLowerCase()}" data-tag="${esc(t)}">${esc(t)} <span>${count(t)}</span></button>`).join('');
}

function renderFoot() {
  const foot = app.querySelector('#foot');
  const n = trashed().length;
  foot.innerHTML = `
    <span>${store.encrypted ? 'Encrypted and stored only on this device.' : 'Stored only on this device.'}</span>
    ${n ? `<button class="link" data-act="trash">${I.trash}<span>Trash (${n})</span></button>` : ''}`;
}

function rowHtml(a) {
  const name = displayName(a);
  const cached = view.codes.get(a.id);
  const right =
    a.type !== 'hotp'
      ? `<span class="timer" aria-hidden="true"><svg viewBox="0 0 20 20"><circle class="track" cx="10" cy="10" r="8"/><circle class="prog" cx="10" cy="10" r="8" stroke-dasharray="${RING}"/></svg></span>`
      : `<button class="icon-btn sm" data-act="hotp-next" aria-label="Next code for ${esc(name)}" title="Next code">${I.refresh}</button>`;
  return `
    <li class="row" data-id="${a.id}">
      <button class="grip" type="button" aria-label="Drag to reorder ${esc(name)}" tabindex="-1">${I.grip}</button>
      ${issuerGlyph(name)}
      <div class="who">
        <div class="issuer">${esc(name)}</div>
        ${a.issuer && a.account ? `<div class="acct">${esc(a.account)}</div>` : ''}
      </div>
      <button class="code" type="button" data-act="copy" aria-label="Copy code for ${esc(name)}">
        <span class="digits">${cached ? fmt(cached.code) : placeholder(a.digits)}</span>
        <span class="next" aria-hidden="true"></span>
      </button>
      ${right}
      <button class="icon-btn sm more" type="button" data-act="more" aria-haspopup="menu" aria-label="Actions for ${esc(name)}">${I.more}</button>
    </li>`;
}

function renderList() {
  if (store.status !== 'unlocked' || !app.querySelector('#list')) return;
  renderTabs();
  renderFoot();
  const list = app.querySelector('#list');
  const all = active();
  if (all.length === 0) {
    list.innerHTML = `
      <div class="empty">
        <div class="empty-mark">${I.key}</div>
        <h2>No accounts yet</h2>
        <p>Scan the QR code a site shows when you turn on two-factor authentication, or enter its setup key.</p>
        <div class="empty-actions">
          <button class="btn primary" data-act="add-scan">${I.camera}<span>Scan QR code</span></button>
          <button class="btn" data-act="add-manual">${I.key}<span>Enter setup key</span></button>
        </div>
        <button class="link" data-act="import">Import from another app</button>
      </div>`;
    return;
  }
  const vis = visible();
  if (vis.length === 0) {
    list.innerHTML = `<p class="nomatch">No accounts match “${esc(view.query || view.tag)}”.</p>`;
    return;
  }
  const pinned = vis.filter((a) => a.pinned);
  const rest = vis.filter((a) => !a.pinned);
  let html = '';
  if (pinned.length) html += `<h2 class="section">Pinned</h2><ul class="rows" data-section="pinned">${pinned.map(rowHtml).join('')}</ul>`;
  if (rest.length) {
    if (pinned.length) html += `<h2 class="section">Accounts</h2>`;
    html += `<ul class="rows" data-section="rest">${rest.map(rowHtml).join('')}</ul>`;
  }
  list.innerHTML = html;
  for (const g of list.querySelectorAll('.grip')) g.addEventListener('pointerdown', startDrag);
  tick(true);
}

const placeholder = (digits) => fmt('–'.repeat(digits));
function fmt(code) {
  const c = [...code];
  if (c.length <= 5) return esc(code); // Steam's 5 characters read best unbroken
  const cut = c.length === 8 ? 4 : 3;
  return `${c.slice(0, cut).join('')}<span class="gap"></span>${c.slice(cut).join('')}`;
}

// ---- Live codes --------------------------------------------------------------

let ticking = false;
async function tick(force = false) {
  if (store.status !== 'unlocked') return;
  checkAutoLock();
  if (store.status !== 'unlocked' || (ticking && !force)) return;
  ticking = true;
  try {
    const now = Date.now();
    for (const row of app.querySelectorAll('.row')) {
      const a = byId(row.dataset.id);
      if (!a) continue;
      let remaining = Infinity;
      if (a.type !== 'hotp') {
        remaining = secondsRemaining(now, a.period);
        const prog = row.querySelector('.prog');
        if (prog) prog.style.strokeDashoffset = String(RING * (1 - remaining / a.period));
        row.classList.toggle('expiring', remaining <= 5);
      }
      const k = a.type !== 'hotp' ? `t${totpCounter(now, a.period)}` : `h${a.counter}`;
      let entry = view.codes.get(a.id);
      if (!entry || entry.k !== k) {
        const code = await codeForAccount(a, now);
        const next = a.type !== 'hotp' ? await codeForAccount(a, now, 1) : '';
        entry = { k, code, next };
        view.codes.set(a.id, entry);
        row.dataset.k = '';
      }
      const masked = prefs.privacy && !((view.revealed.get(a.id) ?? 0) > now);
      const stateKey = `${k}|${masked}|${remaining <= 10 && prefs.showNext}`;
      if (row.dataset.k !== stateKey) {
        row.dataset.k = stateKey;
        const btn = row.querySelector('.code');
        btn.classList.toggle('masked', masked);
        btn.querySelector('.digits').innerHTML = masked ? fmt('•'.repeat(a.digits)) : fmt(entry.code);
        const showNext = !masked && prefs.showNext && a.type !== 'hotp' && remaining <= 10;
        btn.querySelector('.next').innerHTML = showNext ? `next ${fmt(entry.next)}` : '';
        btn.setAttribute('aria-label', masked ? `Reveal code for ${displayName(a)}` : `Copy code ${entry.code} for ${displayName(a)}`);
      }
    }
  } finally {
    ticking = false;
  }
}

async function copyCode(a, row = app.querySelector(`.row[data-id="${a.id}"]`)) {
  if (prefs.privacy && !((view.revealed.get(a.id) ?? 0) > Date.now())) {
    view.revealed.set(a.id, Date.now() + 15_000);
    tick(true);
    return;
  }
  let code = view.codes.get(a.id)?.code;
  if (!code) code = await codeForAccount(a);
  try {
    if (window.SignetNative?.copy) window.SignetNative.copy(code);
    else await navigator.clipboard.writeText(code);
    toast(`Copied code for ${displayName(a)}`);
    row?.classList.add('copied');
    setTimeout(() => row?.classList.remove('copied'), 700);
    scheduleClipboardClear(code);
  } catch {
    toast('Couldn’t reach the clipboard', { tone: 'error' });
  }
}

// Best-effort clipboard clearing. Browsers only allow clipboard writes while
// the page has focus, so if Signet is in the background when the timer fires,
// the clear happens the next time it regains focus (within 10 minutes).
let clipTimer = 0;
let clipPending = null;
function scheduleClipboardClear(code) {
  clearTimeout(clipTimer);
  const seconds = prefs.clearClipboardSeconds;
  if (!seconds) return;
  clipPending = { code, expires: Date.now() + seconds * 1000 + 10 * 60_000 };
  clipTimer = setTimeout(tryClearClipboard, seconds * 1000);
}

async function tryClearClipboard() {
  const p = clipPending;
  if (!p) return;
  if (Date.now() > p.expires) {
    clipPending = null;
    return;
  }
  if (!document.hasFocus()) {
    addEventListener('focus', tryClearClipboard, { once: true });
    return;
  }
  clipPending = null;
  if (window.SignetNative?.clearClipboardIf) {
    if (window.SignetNative.clearClipboardIf(p.code)) toast('Clipboard cleared');
    return;
  }
  try {
    // Only clear if the clipboard still holds our code, when we're allowed to check.
    const perm = await navigator.permissions?.query({ name: 'clipboard-read' }).catch(() => null);
    if (perm?.state === 'granted' && (await navigator.clipboard.readText()) !== p.code) return;
    await navigator.clipboard.writeText('');
    toast('Clipboard cleared');
  } catch {
    /* the browser refused; nothing more we can do */
  }
}

// ---- Main screen actions -----------------------------------------------------

async function onMainClick(e) {
  const tabBtn = e.target.closest('.tab');
  if (tabBtn) {
    view.tag = tabBtn.dataset.tag || null;
    renderList();
    return;
  }
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const row = el.closest('.row');
  const a = row ? byId(row.dataset.id) : null;
  switch (el.dataset.act) {
    case 'lock': return lockNow();
    case 'settings': return openSettings();
    case 'add': return openAdd();
    case 'add-scan': return openAdd({ tab: 'scan' });
    case 'add-manual': return openAdd({ tab: 'manual' });
    case 'import': return pickImportFile();
    case 'trash': return openTrash();
    case 'set-passphrase': return setPassphraseFlow();
    case 'copy': return a && copyCode(a, row);
    case 'hotp-next':
      if (!a) return;
      a.counter += 1;
      a.updatedAt = Date.now();
      await store.save();
      tick(true);
      toast(`Counter advanced to ${a.counter}`);
      return;
    case 'more': return a && openRowMenu(el, a);
  }
}

function openRowMenu(anchor, a) {
  const section = visible().filter((x) => x.pinned === a.pinned);
  const idx = section.findIndex((x) => x.id === a.id);
  openMenu(anchor, [
    { label: 'Copy code', icon: I.copy, run: () => copyCode({ ...a }, anchor.closest('.row')) },
    { label: 'Edit', icon: I.edit, run: () => openEdit(a) },
    { label: 'Show QR code', icon: I.qr, run: () => showAccountQr(a) },
    { label: a.pinned ? 'Unpin' : 'Pin to top', icon: a.pinned ? I.unpin : I.pin, run: () => togglePin(a) },
    '-',
    { label: 'Move up', icon: I.up, disabled: idx <= 0, run: () => moveWithin(section, idx, idx - 1) },
    { label: 'Move down', icon: I.down, disabled: idx >= section.length - 1, run: () => moveWithin(section, idx, idx + 1) },
    '-',
    { label: 'Move to trash', icon: I.trash, danger: true, run: () => trashAccount(a) },
  ]);
}

async function togglePin(a) {
  a.pinned = !a.pinned;
  a.order = Math.max(0, ...active().map((x) => x.order)) + 1;
  a.updatedAt = Date.now();
  await store.save();
  renderList();
}

async function trashAccount(a) {
  a.deletedAt = Date.now();
  await store.save();
  view.codes.delete(a.id);
  renderList();
  toast(`${displayName(a)} moved to trash`);
}

/** Reorders a visible section: reassigns the section's own order values. */
async function moveWithin(section, from, to) {
  if (from === to) return;
  const slots = section.map((a) => a.order).sort((x, y) => x - y);
  const ids = section.map((a) => a.id);
  const [moved] = ids.splice(from, 1);
  ids.splice(to, 0, moved);
  ids.forEach((id, i) => {
    byId(id).order = slots[i];
  });
  await store.save();
  renderList();
  app.querySelector(`.row[data-id="${moved}"] .more`)?.focus();
}

// ---- Drag to reorder (pointer events: mouse, touch and pen) ------------------

function startDrag(e) {
  if (e.button !== 0) return;
  const grip = e.currentTarget;
  const row = grip.closest('.row');
  const ul = row.parentElement;
  const rows = [...ul.children];
  const from = rows.indexOf(row);
  const rects = rows.map((r) => r.getBoundingClientRect());
  const startY = e.clientY;
  const height = rects[from].height;
  let to = from;
  e.preventDefault();
  grip.setPointerCapture(e.pointerId);
  row.classList.add('dragging');
  ul.classList.add('sorting');

  const move = (ev) => {
    const minDy = rects[0].top - rects[from].top;
    const maxDy = rects[rects.length - 1].top - rects[from].top;
    const dy = Math.max(minDy, Math.min(maxDy, ev.clientY - startY));
    row.style.transform = `translateY(${dy}px)`;
    const center = rects[from].top + height / 2 + dy;
    to = from;
    for (let i = 0; i < rows.length; i++) {
      const mid = rects[i].top + rects[i].height / 2;
      if (i > from && center > mid) to = i;
      if (i < from && center < mid && to === from) to = i;
    }
    rows.forEach((r, i) => {
      if (r === row) return;
      let shift = 0;
      if (from < to && i > from && i <= to) shift = -height;
      if (to < from && i >= to && i < from) shift = height;
      r.style.transform = shift ? `translateY(${shift}px)` : '';
    });
  };
  const end = async () => {
    grip.removeEventListener('pointermove', move);
    grip.removeEventListener('pointerup', end);
    grip.removeEventListener('pointercancel', end);
    rows.forEach((r) => (r.style.transform = ''));
    row.classList.remove('dragging');
    ul.classList.remove('sorting');
    if (to !== from) {
      const section = rows.map((r) => byId(r.dataset.id));
      await moveWithin(section, from, to);
    }
  };
  grip.addEventListener('pointermove', move);
  grip.addEventListener('pointerup', end);
  grip.addEventListener('pointercancel', end);
}

// ---- Add / edit ----------------------------------------------------------------

function accountFormHtml(a = {}, { editing = false } = {}) {
  const type = a.type ?? 'totp';
  const opt = (v, cur, label = v) => `<option value="${v}" ${String(cur) === String(v) ? 'selected' : ''}>${label}</option>`;
  const advancedOpen = editing ? false : (a.algorithm && a.algorithm !== 'SHA1') || (a.digits && a.digits !== 6) || (a.period && a.period !== 30) || type === 'hotp';
  return `
    <form class="stack acct-form" novalidate>
      <div class="found" hidden></div>
      <label class="field"><span>Issuer</span>
        <input name="issuer" value="${esc(a.issuer ?? '')}" placeholder="GitHub" autocomplete="off" spellcheck="false"></label>
      <label class="field"><span>Account</span>
        <input name="account" value="${esc(a.account ?? '')}" placeholder="name@example.com" autocomplete="off" spellcheck="false"></label>
      <label class="field"><span>Secret key</span>
        <div class="with-btn">
          <input name="secret" class="mono" value="${esc(a.type === 'motp' && a.secret ? toHex(base32Decode(a.secret)) : a.secret ?? '')}" type="${editing ? 'password' : 'text'}" placeholder="JBSW Y3DP EHPK 3PXP" autocomplete="off" autocapitalize="characters" spellcheck="false">
          ${editing ? `<button type="button" class="icon-btn sm" data-reveal aria-label="Show secret key">${I.eye}</button>` : ''}
        </div>
      </label>
      <label class="field"><span>Tags <em>optional</em></span>
        <input name="tags" value="${esc((a.tags ?? []).join(', '))}" placeholder="Work, Personal" autocomplete="off" list="tag-suggest"></label>
      <datalist id="tag-suggest">${allTags().map((t) => `<option value="${esc(t)}">`).join('')}</datalist>
      <details class="advanced" ${advancedOpen ? 'open' : ''}>
        <summary>Advanced</summary>
        <div class="grid">
          <label class="field"><span>Type</span><select name="type">${Object.entries(TYPE_LABELS).map(([v, l]) => opt(v, type, l)).join('')}</select></label>
          <label class="field" data-for="totp hotp"><span>Algorithm</span><select name="algorithm">${opt('SHA1', a.algorithm ?? 'SHA1', 'SHA-1')}${opt('SHA256', a.algorithm, 'SHA-256')}${opt('SHA512', a.algorithm, 'SHA-512')}</select></label>
          <label class="field" data-for="totp hotp"><span>Digits</span><select name="digits">${opt(6, a.digits ?? 6)}${opt(7, a.digits)}${opt(8, a.digits)}</select></label>
          <label class="field" data-for="totp"><span>Period (s)</span><input name="period" type="number" min="1" max="3600" value="${esc(a.period ?? 30)}"></label>
          <label class="field" data-for="hotp"><span>Counter</span><input name="counter" type="number" min="0" value="${esc(a.counter ?? 0)}"></label>
          <label class="field" data-for="motp yandex"><span>PIN</span><input name="pin" type="password" inputmode="numeric" autocomplete="off" value="${esc(a.pin ?? '')}"></label>
        </div>
        <p class="hint" data-for="steam">Steam Guard codes use 5 characters and a 30-second period. Get the secret from a Steam Desktop Authenticator export.</p>
        <p class="hint" data-for="motp">mOTP uses a 10-second period. You can enter the secret in hex, as most mOTP tokens show it.</p>
        <p class="hint" data-for="yandex">Yandex Key generates 8 letters from your secret and PIN.</p>
      </details>
      <p class="error" role="alert" hidden></p>
      <div class="actions">
        <button type="button" class="btn ghost" data-close>Cancel</button>
        <button type="submit" class="btn primary">${editing ? 'Save changes' : 'Add account'}</button>
      </div>
    </form>`;
}

function fillForm(form, a) {
  for (const k of ['issuer', 'account', 'secret', 'algorithm', 'digits', 'period', 'counter', 'type', 'pin']) {
    if (a[k] !== undefined && form.elements[k]) form.elements[k].value = a[k];
  }
  if (a.algorithm !== 'SHA1' || a.digits !== 6 || a.period !== 30 || a.type !== 'totp') form.querySelector('.advanced').open = true;
  syncType(form);
}

function syncType(form) {
  const t = form.elements.type.value;
  for (const el of form.querySelectorAll('[data-for]')) el.hidden = !el.dataset.for.split(' ').includes(t);
}

/** mOTP secrets are usually shown in hex; accept that and store base32. */
function secretInput(type, value) {
  const v = String(value).replace(/\s/g, '');
  if (type === 'motp' && /^([0-9a-f]{2})+$/i.test(v)) {
    return base32Encode(fromHex(v), { padding: false });
  }
  return value;
}

function wireAccountForm(form, { existing = null, onDone }) {
  const err = form.querySelector('.error');
  syncType(form);
  form.elements.type.addEventListener('change', () => syncType(form));
  form.querySelector('[data-reveal]')?.addEventListener('click', (e) => {
    const s = form.elements.secret;
    s.type = s.type === 'password' ? 'text' : 'password';
    e.currentTarget.setAttribute('aria-label', s.type === 'password' ? 'Show secret key' : 'Hide secret key');
  });
  // Pasting a whole otpauth:// link anywhere fills the form.
  form.addEventListener('paste', (e) => {
    const text = e.clipboardData?.getData('text') ?? '';
    if (!/^\s*otpauth:\/\//i.test(text)) return;
    e.preventDefault();
    try {
      fillForm(form, parseOtpauthUri(text));
      err.hidden = true;
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
    }
  });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.hidden = true;
    const v = Object.fromEntries(new FormData(form));
    try {
      const input = {
        ...(existing ?? {}),
        type: v.type,
        issuer: v.issuer,
        account: v.account,
        secret: secretInput(v.type, v.secret),
        algorithm: FIXED[v.type]?.algorithm ?? v.algorithm,
        digits: Number(v.digits),
        period: v.type === 'totp' ? Number(v.period) : existing?.period ?? 30,
        counter: v.type === 'hotp' ? Number(v.counter) : existing?.counter ?? 0,
        pin: needsPin(v.type) ? v.pin : undefined,
        tags: normalizeTags(v.tags),
      };
      if (!needsPin(v.type)) delete input.pin;
      const a = makeAccount(input, { keepId: Boolean(existing) });
      const fp = accountFingerprint(a);
      const dupe = accounts().find((x) => x.id !== a.id && accountFingerprint(x) === fp);
      if (dupe) throw new Error(dupe.deletedAt ? 'This account is already in the trash. Restore it from there.' : 'This account is already in Signet.');
      if (existing) {
        Object.assign(existing, a, { createdAt: existing.createdAt, order: existing.order, pinned: existing.pinned, deletedAt: existing.deletedAt });
        view.codes.delete(existing.id);
      } else {
        a.order = Math.max(0, ...accounts().map((x) => x.order)) + 1;
        accounts().push(a);
      }
      await store.save();
      closeSheet();
      renderList();
      toast(existing ? 'Changes saved' : `Added ${displayName(a)}`);
      onDone?.(a);
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
    }
  });
}

function openEdit(a) {
  openSheet({
    title: `Edit ${displayName(a)}`,
    body: accountFormHtml(a, { editing: true }),
    onMount: (body) => wireAccountForm(body.querySelector('form'), { existing: a }),
  });
}

function openAdd({ tab = 'scan', migrationOnly = false } = {}) {
  let stopCamera = null;
  const stop = () => {
    stopCamera?.();
    stopCamera = null;
  };
  openSheet({
    title: migrationOnly ? 'Import from Google Authenticator' : 'Add account',
    onClose: stop,
    body: `
      ${migrationOnly ? '<p class="hint">In Google Authenticator, open the menu, choose Transfer accounts, then Export accounts. Scan each QR code it shows.</p>' : `
      <div class="seg" role="tablist">
        <button role="tab" type="button" data-tab="scan">${I.camera}<span>Scan QR code</span></button>
        <button role="tab" type="button" data-tab="manual">${I.key}<span>Enter setup key</span></button>
      </div>`}
      <div data-pane="scan">
        <div class="viewfinder">
          <video muted playsinline></video>
          <div class="reticle" aria-hidden="true"></div>
          <p class="vf-msg">Starting camera…</p>
        </div>
        <div class="scan-foot">
          <p class="hint">${migrationOnly ? 'You can also choose a screenshot of the QR code.' : 'Works with setup QR codes and Google Authenticator transfer codes.'}</p>
          <label class="btn sm">${I.upload}<span>Choose image</span><input type="file" accept="image/*" hidden></label>
        </div>
      </div>
      ${migrationOnly ? '' : `<div data-pane="manual" hidden>${accountFormHtml()}</div>`}`,
    onMount: (body) => {
      const video = body.querySelector('video');
      const msg = body.querySelector('.vf-msg');
      const form = body.querySelector('.acct-form');
      if (form) wireAccountForm(form, {});

      const handle = (text) => {
        stop();
        if (/^otpauth-migration:/i.test(text)) {
          try {
            const r = importGoogleMigration(text);
            const batch = r.batch?.size > 1 ? ` (code ${r.batch.index + 1} of ${r.batch.size})` : '';
            closeSheet();
            confirmImport({ format: `Google Authenticator${batch}`, ...r });
          } catch (ex) {
            msg.textContent = ex.message;
          }
          return;
        }
        if (migrationOnly) {
          msg.textContent = 'That’s a single account code. Use Add account for it.';
          return;
        }
        try {
          const a = parseOtpauthUri(text);
          show('manual');
          fillForm(form, a);
          const found = form.querySelector('.found');
          found.innerHTML = `${issuerGlyph(displayName(a), 'sm')}<span>Found <strong>${esc(displayName(a))}</strong>. Check the details, then add it.</span>`;
          found.hidden = false;
        } catch (ex) {
          msg.textContent = ex.message;
          msg.hidden = false;
        }
      };

      const start = async () => {
        stop();
        msg.textContent = 'Starting camera…';
        msg.hidden = false;
        try {
          stopCamera = await startScanner(video, handle, () => {
            msg.textContent = 'That QR code isn’t a two-factor setup code.';
            msg.hidden = false;
          });
          msg.hidden = true;
        } catch (ex) {
          msg.hidden = false;
          msg.textContent =
            ex.name === 'NotAllowedError'
              ? 'Camera access was blocked. Allow it in your browser, or choose an image instead.'
              : ex.name === 'NotFoundError'
                ? 'No camera found. Choose an image of the QR code instead.'
                : ex.message;
        }
      };

      body.querySelector('input[type=file]').addEventListener('change', async (e) => {
        const file = e.target.files[0];
        e.target.value = '';
        if (!file) return;
        try {
          handle(await decodeImageFile(file));
        } catch (ex) {
          msg.textContent = ex.message;
          msg.hidden = false;
        }
      });

      const show = (name) => {
        for (const b of body.querySelectorAll('[data-tab]')) b.setAttribute('aria-selected', String(b.dataset.tab === name));
        for (const p of body.querySelectorAll('[data-pane]')) p.hidden = p.dataset.pane !== name;
        if (name === 'scan') start();
        else {
          stop();
          form?.elements.issuer.focus();
        }
      };
      body.querySelector('.seg')?.addEventListener('click', (e) => {
        const b = e.target.closest('[data-tab]');
        if (b) show(b.dataset.tab);
      });
      show(migrationOnly ? 'scan' : tab);
    },
  });
}

// ---- Import / export -----------------------------------------------------------

function pickImportFile() {
  const input = document.createElement('input');
  input.type = 'file';
  input.accept = '.signet,.json,.2fas,.txt,.zip,application/json,text/plain,application/zip';
  input.addEventListener('change', async () => {
    const file = input.files[0];
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) return toast('That file is too large to be an export', { tone: 'error' });
    const bytes = new Uint8Array(await file.arrayBuffer());
    try {
      confirmImport(await importAny(bytes));
    } catch (ex) {
      if (!(ex instanceof PassphraseRequired)) return toast(ex.message, { tone: 'error' });
      const result = await promptDialog({
        title: `Import ${ex.format} backup`,
        body: `<p>${esc(ex.message)}</p>`,
        fields: [{ name: 'p', label: 'Password', autocomplete: 'off' }],
        confirm: 'Decrypt',
        onSubmit: async ({ p }) => importAny(bytes, { passphrase: p }),
      });
      if (result) confirmImport(result);
    }
  });
  input.click();
}

// ---- Plain exports and QR codes ------------------------------------------------

const PLAIN_WARNING = '<p>This file is <strong>not encrypted</strong>. Anyone who gets it can generate your codes. Import it into the other app right away, then delete it.</p>';

function download(text, filename, type) {
  // The Android shell can't save blob: URLs; it opens the system save dialog instead.
  if (window.SignetNative?.saveFile) return window.SignetNative.saveFile(filename, type, text);
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function confirmSecretsVisible(title, body) {
  // With an app lock, showing or writing secrets in the clear needs the passphrase again.
  if (!store.encrypted) return confirmDialog({ title, body, confirm: 'Continue', danger: true });
  const ok = await promptDialog({
    title,
    body,
    fields: [{ name: 'cur', label: 'Passphrase', autocomplete: 'current-password' }],
    confirm: 'Continue',
    danger: true,
    onSubmit: async ({ cur }) => {
      await store.verifyPassphrase(cur);
      return true;
    },
  });
  return Boolean(ok);
}

function openExportOther() {
  const list = active();
  if (!list.length) return toast('There’s nothing to export yet');
  openSheet({
    title: 'Export to another app',
    body: `
      <p class="hint">These formats are unencrypted. For backups, use Export encrypted backup instead.</p>
      <div class="choice-list">
        <button class="choice" data-x="uri">${I.download}<span><strong>otpauth:// links</strong><em>A text file most authenticators can import, including Aegis, Ente Auth and 2FAS.</em></span></button>
        <button class="choice" data-x="aegis">${I.download}<span><strong>Aegis JSON</strong><em>Keeps tags as groups and pins as favorites.</em></span></button>
        <button class="choice" data-x="ga">${I.qr}<span><strong>Google Authenticator</strong><em>Transfer QR codes to scan with Google Authenticator’s Import accounts.</em></span></button>
      </div>`,
    onMount: (body) => {
      body.addEventListener('click', async (e) => {
        const kind = e.target.closest('[data-x]')?.dataset.x;
        if (!kind) return;
        const date = new Date().toISOString().slice(0, 10);
        if (kind === 'ga') {
          const { uris, skipped } = toGoogleMigration(list);
          if (!uris.length) return toast('None of these accounts work in Google Authenticator', { tone: 'error' });
          const note = skipped.length ? `<p class="muted">${skipped.length} account${skipped.length === 1 ? '' : 's'} can’t be transferred (Google Authenticator supports only standard 30-second or counter codes).</p>` : '';
          if (!(await confirmSecretsVisible('Show transfer QR codes?', `<p>Anyone who sees or photographs these codes can copy your accounts.</p>${note}`))) return;
          return showQrPages(uris, 'Google Authenticator transfer', 'In Google Authenticator, choose Transfer accounts, then Import accounts, and scan each code.');
        }
        if (!(await confirmSecretsVisible('Export unencrypted file?', PLAIN_WARNING))) return;
        if (kind === 'uri') download(toOtpauthList(list), `signet-otpauth-${date}.txt`, 'text/plain');
        else download(toAegisJson(list), `signet-aegis-${date}.json`, 'application/json');
        toast(`Exported ${list.length} account${list.length === 1 ? '' : 's'}`);
      });
    },
  });
}

async function showAccountQr(a) {
  if (!(await confirmSecretsVisible(`Show QR code for ${displayName(a)}?`, '<p>The QR code contains the secret key. Anyone who sees or photographs it can generate your codes.</p>'))) return;
  showQrPages([toOtpauthUri(a)], displayName(a), 'Scan this with another authenticator app to add the same account there.');
}

function showQrPages(texts, title, hint) {
  let i = 0;
  openSheet({
    title,
    body: `
      <p class="hint">${esc(hint)}</p>
      <div class="qr-frame"></div>
      <div class="qr-nav" ${texts.length > 1 ? '' : 'hidden'}>
        <button class="btn sm" data-q="-1">${I.up}<span>Previous</span></button>
        <span class="qr-count"></span>
        <button class="btn sm" data-q="1"><span>Next</span>${I.down}</button>
      </div>`,
    onMount: (body) => {
      const frame = body.querySelector('.qr-frame');
      const show = () => {
        frame.innerHTML = qrSvg(texts[i], { label: `QR code ${i + 1} of ${texts.length}` });
        body.querySelector('.qr-count').textContent = `${i + 1} of ${texts.length}`;
        body.querySelector('[data-q="-1"]').disabled = i === 0;
        body.querySelector('[data-q="1"]').disabled = i === texts.length - 1;
      };
      body.addEventListener('click', (e) => {
        const d = Number(e.target.closest('[data-q]')?.dataset.q);
        if (!d) return;
        i = Math.max(0, Math.min(texts.length - 1, i + d));
        show();
      });
      show();
    },
  });
}

// ---- Home-screen widget (native shells only) ---------------------------------
//
// The widget runs outside the web view, so it can't use the vault's key. Each
// account the user picks is copied to the platform's secure storage (Android
// Keystore-encrypted preferences, iOS Keychain shared with the widget). Those
// accounts can then show codes while Signet is locked; the picker says so.

const WIDGET_TYPES = new Set(['totp', 'steam']);

function widgetBridge() {
  if (window.SignetNative?.setWidgetAccounts) return (json) => window.SignetNative.setWidgetAccounts(json);
  const ios = window.webkit?.messageHandlers?.signetWidget;
  if (ios) return (json) => ios.postMessage(json);
  return null;
}

const widgetIds = () => (prefs.widgetIds ?? []).filter((id) => active().some((a) => a.id === id));

function syncWidget() {
  const send = widgetBridge();
  if (!send || store.status !== 'unlocked') return;
  const picked = active().filter((a) => widgetIds().includes(a.id) && WIDGET_TYPES.has(a.type));
  send(JSON.stringify(picked.map(({ id, type, issuer, account, secret, algorithm, digits, period }) => ({ id, type, issuer, account, secret, algorithm, digits, period }))));
}

function openWidgetPicker() {
  const eligible = active().filter((a) => WIDGET_TYPES.has(a.type));
  openSheet({
    title: 'Widget accounts',
    body: `
      <p class="hint">The widget shows codes for the accounts you pick here, even while Signet is locked. Their secret keys are copied into this device’s secure storage so the widget can work. Pick only what you’re comfortable having one tap away.</p>
      <form class="widget-pick">
        <ul class="tag-list">${eligible.map((a) => `
          <li><label class="tag-name"><input type="checkbox" name="id" value="${esc(a.id)}" ${widgetIds().includes(a.id) ? 'checked' : ''}><span>${esc(displayName(a))}</span></label><span class="muted">${esc(a.issuer ? a.account : '')}</span></li>`).join('')}</ul>
        ${eligible.length ? '' : '<p class="hint center">No time-based accounts yet.</p>'}
        <p class="muted">Counter-based, mOTP and Yandex accounts can’t be shown on the widget.</p>
        <div class="actions"><button type="button" class="btn ghost" data-close>Cancel</button><button type="submit" class="btn primary">Save</button></div>
      </form>`,
    onMount: (body) => {
      body.querySelector('form').addEventListener('submit', (e) => {
        e.preventDefault();
        prefs.widgetIds = new FormData(e.target).getAll('id');
        savePrefs(prefs);
        syncWidget();
        closeSheet();
        toast(prefs.widgetIds.length ? `Widget shows ${prefs.widgetIds.length} account${prefs.widgetIds.length === 1 ? '' : 's'}` : 'Widget cleared');
      });
    },
  });
}

// ---- Tags ------------------------------------------------------------------------

function openTags() {
  const render = (body) => {
    const tags = allTags();
    const count = (t) => accounts().filter((a) => a.tags.some((x) => x.toLowerCase() === t.toLowerCase())).length;
    body.innerHTML = tags.length
      ? `<p class="hint">Renaming a tag to one that already exists merges them.</p>
         <ul class="tag-list">${tags.map((t) => `
           <li data-tag="${esc(t)}">
             <span class="tag-name">${I.tag}<span>${esc(t)}</span></span>
             <span class="muted">${count(t)}</span>
             <button class="btn sm" data-t="rename">Rename</button>
             <button class="icon-btn sm danger" data-t="remove" aria-label="Remove tag ${esc(t)}" title="Remove tag">${I.trash}</button>
           </li>`).join('')}</ul>`
      : '<p class="hint center">No tags yet. Add them when you edit an account.</p>';
  };
  openSheet({
    title: 'Tags',
    body: '',
    onMount: (body) => {
      render(body);
      body.addEventListener('click', async (e) => {
        const act = e.target.closest('[data-t]')?.dataset.t;
        const tag = e.target.closest('li[data-tag]')?.dataset.tag;
        if (!act || !tag) return;
        const same = (x) => x.toLowerCase() === tag.toLowerCase();
        if (act === 'rename') {
          const r = await promptDialog({
            title: `Rename “${tag}”`,
            fields: [{ name: 'name', label: 'New name', type: 'text', placeholder: tag }],
            confirm: 'Rename',
            onSubmit: async ({ name }) => {
              const next = normalizeTags([name])[0];
              if (!next) throw new Error('Enter a name.');
              return { next };
            },
          });
          if (!r) return;
          for (const a of accounts()) if (a.tags.some(same)) a.tags = normalizeTags(a.tags.map((x) => (same(x) ? r.next : x)));
          if (view.tag && same(view.tag)) view.tag = r.next;
          toast(`Renamed to ${r.next}`);
        } else {
          const ok = await confirmDialog({ title: `Remove the “${tag}” tag?`, body: '<p>Accounts keep everything else; only this tag is removed from them.</p>', confirm: 'Remove tag', danger: true });
          if (!ok) return;
          for (const a of accounts()) a.tags = a.tags.filter((x) => !same(x));
          toast(`Removed ${tag}`);
        }
        await store.save();
        render(body);
        renderList();
      });
    },
  });
}

async function confirmImport(result) {
  const existing = new Set(accounts().map(accountFingerprint));
  const fresh = [];
  let dupes = 0;
  for (const a of result.accounts) {
    const fp = accountFingerprint(a);
    if (existing.has(fp)) dupes++;
    else {
      existing.add(fp);
      fresh.push(a);
    }
  }
  const skipped = result.skipped ?? [];
  const lines = [];
  if (dupes) lines.push(`${dupes} already in Signet ${dupes === 1 ? 'is' : 'are'} skipped.`);
  if (skipped.length) {
    lines.push(`${skipped.length} couldn’t be read:`);
  }
  const body = `
    <p>${fresh.length ? `${fresh.length} new account${fresh.length === 1 ? '' : 's'} found in this ${esc(result.format)} export.` : `Nothing new to import from this ${esc(result.format)} export.`}</p>
    ${lines.length ? `<p class="muted">${lines.map(esc).join(' ')}</p>` : ''}
    ${skipped.length ? `<ul class="skips">${skipped.slice(0, 6).map((s) => `<li><strong>${esc(s.name)}</strong> ${esc(s.reason)}</li>`).join('')}${skipped.length > 6 ? `<li>and ${skipped.length - 6} more</li>` : ''}</ul>` : ''}`;
  if (!fresh.length) {
    await confirmDialog({ title: 'Import', body, confirm: 'Done' });
    return;
  }
  const ok = await confirmDialog({ title: 'Import accounts', body, confirm: `Import ${fresh.length}` });
  if (!ok) return;
  let order = Math.max(0, ...accounts().map((x) => x.order));
  for (const a of fresh) {
    a.order = ++order;
    accounts().push(a);
  }
  await store.save();
  closeSheet();
  renderList();
  toast(`Imported ${fresh.length} account${fresh.length === 1 ? '' : 's'}`);
}

async function exportFlow() {
  const list = active();
  if (!list.length) return toast('There’s nothing to export yet');
  const envelope = await promptDialog({
    title: 'Export encrypted backup',
    body: `<p>The file is encrypted with the passphrase you choose here. You’ll need it to import the backup or read it with the Signet CLI.</p>`,
    fields: [
      { name: 'p', label: 'Backup passphrase', autocomplete: 'new-password' },
      { name: 'c', label: 'Confirm passphrase', autocomplete: 'new-password' },
    ],
    confirm: 'Export',
    onSubmit: async ({ p, c }) => {
      checkNewPassphrase(p, c);
      return encryptExport({ accounts: list }, p);
    },
  });
  if (!envelope) return;
  download(JSON.stringify(envelope, null, 2), `signet-backup-${new Date().toISOString().slice(0, 10)}.signet`, 'application/json');
  toast(`Exported ${list.length} account${list.length === 1 ? '' : 's'}`);
}

// ---- Trash ---------------------------------------------------------------------

function relTime(ms) {
  const d = Math.round((Date.now() - ms) / 86_400_000);
  if (d <= 0) return 'today';
  if (d === 1) return 'yesterday';
  if (d < 30) return `${d} days ago`;
  return new Date(ms).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function openTrash() {
  const render = (body) => {
    const items = trashed();
    if (!items.length) {
      body.innerHTML = `<p class="hint center">Trash is empty.</p>`;
      return;
    }
    body.innerHTML = `
      <p class="hint">Deleted accounts stay here until you empty the trash.</p>
      <ul class="trash-list">
        ${items.map((a) => `
          <li data-id="${a.id}">
            ${issuerGlyph(displayName(a), 'sm')}
            <div class="who"><div class="issuer">${esc(displayName(a))}</div><div class="acct">${a.issuer && a.account ? `${esc(a.account)}, deleted` : 'Deleted'} ${relTime(a.deletedAt)}</div></div>
            <button class="btn sm" data-restore>${I.restore}<span>Restore</span></button>
            <button class="icon-btn sm danger" data-purge aria-label="Delete ${esc(displayName(a))} forever" title="Delete forever">${I.trash}</button>
          </li>`).join('')}
      </ul>
      <div class="actions"><button class="btn danger" data-empty>Empty trash</button></div>`;
  };
  openSheet({
    title: 'Trash',
    body: '',
    onMount: (body) => {
      render(body);
      body.addEventListener('click', async (e) => {
        const li = e.target.closest('li[data-id]');
        const a = li && byId(li.dataset.id);
        if (e.target.closest('[data-restore]') && a) {
          a.deletedAt = null;
          a.updatedAt = Date.now();
          await store.save();
          toast(`${displayName(a)} restored`);
        } else if (e.target.closest('[data-purge]') && a) {
          const ok = await confirmDialog({
            title: `Delete ${displayName(a)} forever?`,
            body: '<p>Its secret key is erased from this device. Make sure two-factor is turned off for this account, or that you have another way to sign in.</p>',
            confirm: 'Delete forever',
            danger: true,
          });
          if (!ok) return;
          store.vault.accounts = accounts().filter((x) => x.id !== a.id);
          await store.save();
        } else if (e.target.closest('[data-empty]')) {
          const n = trashed().length;
          const ok = await confirmDialog({
            title: `Permanently delete ${n} account${n === 1 ? '' : 's'}?`,
            body: '<p>This can’t be undone. Their secret keys are erased from this device.</p>',
            confirm: 'Empty trash',
            danger: true,
          });
          if (!ok) return;
          store.vault.accounts = active();
          await store.save();
        } else return;
        render(body);
        renderList();
      });
    },
  });
}

// ---- Settings --------------------------------------------------------------------

async function setPassphraseFlow() {
  const done = await promptDialog({
    title: 'Add a passphrase',
    body: '<p>Your vault will be encrypted with AES-256. A forgotten passphrase can’t be recovered, so keep a backup.</p>',
    fields: [
      { name: 'p', label: 'New passphrase', autocomplete: 'new-password' },
      { name: 'c', label: 'Confirm passphrase', autocomplete: 'new-password' },
    ],
    confirm: 'Encrypt vault',
    onSubmit: async ({ p, c }) => {
      checkNewPassphrase(p, c);
      await store.setPassphrase(p);
      return true;
    },
  });
  if (done) {
    toast('Vault encrypted');
    renderMain();
    if (document.getElementById('sheet').open) openSettings();
  }
}

async function openSettings() {
  const deviceAvailable = store.encrypted && (await platformAuthenticatorAvailable());
  const label = deviceUnlockLabel();
  const seg = (name, value, options) =>
    `<div class="seg small" data-pref="${name}">${options.map(([v, l]) => `<button type="button" data-v="${v}" aria-pressed="${String(value) === String(v)}">${l}</button>`).join('')}</div>`;
  const toggle = (name, on, text) =>
    `<label class="switch"><input type="checkbox" data-pref="${name}" ${on ? 'checked' : ''}><span class="track" aria-hidden="true"></span><span class="sr">${esc(text)}</span></label>`;

  openSheet({
    title: 'Settings',
    size: 'wide',
    body: `
      <section class="settings-group">
        <h3>Security</h3>
        <div class="setting">
          <div><div class="s-title">App lock</div>
            <div class="s-desc">${store.encrypted ? 'On. Your vault is encrypted with your passphrase.' : 'Off. Secret keys are stored unencrypted.'}</div></div>
          <div class="s-ctl">${store.encrypted
            ? `<button class="btn sm" data-s="change-pass">Change passphrase</button>`
            : `<button class="btn primary sm" data-s="set-pass">Add passphrase</button>`}</div>
        </div>
        ${store.encrypted ? `
        <div class="setting">
          <div><div class="s-title">Unlock with ${esc(label)}</div>
            <div class="s-desc">${store.hasDevice
              ? 'On for this browser. Your passphrase still works.'
              : deviceAvailable
                ? 'Uses a passkey on this device to unlock without typing your passphrase.'
                : 'Not available in this browser.'}</div></div>
          <div class="s-ctl">${store.hasDevice
            ? `<button class="btn sm" data-s="device-off">Turn off</button>`
            : `<button class="btn sm" data-s="device-on" ${deviceAvailable ? '' : 'disabled'}>Set up</button>`}</div>
        </div>
        <div class="setting">
          <div><div class="s-title">Auto-lock</div><div class="s-desc">Lock after a period with no activity.</div></div>
          <div class="s-ctl">
            <select data-pref="autoLockMinutes" aria-label="Auto-lock">
              ${[[1, '1 minute'], [5, '5 minutes'], [15, '15 minutes'], [60, '1 hour'], [0, 'Never']].map(([v, l]) => `<option value="${v}" ${prefs.autoLockMinutes === v ? 'selected' : ''}>${l}</option>`).join('')}
            </select>
          </div>
        </div>
        <div class="setting">
          <div><div class="s-title">Remove passphrase</div><div class="s-desc">Store your vault unencrypted on this device.</div></div>
          <div class="s-ctl"><button class="btn sm ghost danger-text" data-s="remove-pass">Remove</button></div>
        </div>` : ''}
      </section>

      <section class="settings-group">
        <h3>Display</h3>
        <div class="setting">
          <div><div class="s-title">Appearance</div></div>
          <div class="s-ctl">${seg('theme', prefs.theme, [['system', 'System'], ['light', 'Light'], ['dark', 'Dark']])}</div>
        </div>
        <div class="setting">
          <div><div class="s-title">Hide codes</div><div class="s-desc">Codes stay hidden until you tap them.</div></div>
          <div class="s-ctl">${toggle('privacy', prefs.privacy, 'Hide codes')}</div>
        </div>
        <div class="setting">
          <div><div class="s-title">Show next code</div><div class="s-desc">Preview the upcoming code in the last 10 seconds.</div></div>
          <div class="s-ctl">${toggle('showNext', prefs.showNext, 'Show next code')}</div>
        </div>
        <div class="setting">
          <div><div class="s-title">Clear clipboard</div><div class="s-desc">Erase a copied code after a delay. If Signet is in the background then, it clears when you return.</div></div>
          <div class="s-ctl">
            <select data-pref="clearClipboardSeconds" aria-label="Clear clipboard">
              ${[[15, 'After 15 s'], [30, 'After 30 s'], [60, 'After 1 min'], [0, 'Never']].map(([v, l]) => `<option value="${v}" ${prefs.clearClipboardSeconds === v ? 'selected' : ''}>${l}</option>`).join('')}
            </select>
          </div>
        </div>
        <div class="setting">
          <div><div class="s-title">Tags</div><div class="s-desc">${allTags().length ? `${allTags().length} in use. Rename or remove them everywhere.` : 'None yet.'}</div></div>
          <div class="s-ctl"><button class="btn sm" data-s="tags">Manage</button></div>
        </div>
      </section>

      ${widgetBridge() ? `
      <section class="settings-group">
        <h3>Home screen</h3>
        <div class="setting">
          <div><div class="s-title">Widget accounts</div><div class="s-desc">${widgetIds().length ? `${widgetIds().length} account${widgetIds().length === 1 ? '' : 's'} on the widget.` : 'Choose which codes the home-screen widget can show.'}</div></div>
          <div class="s-ctl"><button class="btn sm" data-s="widget">Choose</button></div>
        </div>
      </section>` : ''}

      <section class="settings-group">
        <h3>Backup and import</h3>
        <div class="setting">
          <div><div class="s-title">Export encrypted backup</div><div class="s-desc">A <code>.signet</code> file you can import here or read with the CLI.</div></div>
          <div class="s-ctl"><button class="btn sm" data-s="export">${I.download}<span>Export</span></button></div>
        </div>
        <div class="setting">
          <div><div class="s-title">Export to another app</div><div class="s-desc">Unencrypted <code>otpauth://</code> links, Aegis JSON, or Google Authenticator QR codes.</div></div>
          <div class="s-ctl"><button class="btn sm" data-s="export-other">Export</button></div>
        </div>
        <div class="setting">
          <div><div class="s-title">Import from a file</div><div class="s-desc">Signet, Aegis (including encrypted), 2FAS, Raivo ZIP or JSON, or a list of <code>otpauth://</code> links.</div></div>
          <div class="s-ctl"><button class="btn sm" data-s="import">${I.upload}<span>Import</span></button></div>
        </div>
        <div class="setting">
          <div><div class="s-title">Import from Google Authenticator</div><div class="s-desc">Scan its Transfer accounts QR codes.</div></div>
          <div class="s-ctl"><button class="btn sm" data-s="import-ga">${I.camera}<span>Scan</span></button></div>
        </div>
        <div class="setting">
          <div><div class="s-title">Trash</div><div class="s-desc">${trashed().length ? `${trashed().length} deleted account${trashed().length === 1 ? '' : 's'}.` : 'Empty.'}</div></div>
          <div class="s-ctl"><button class="btn sm" data-s="trash">Open</button></div>
        </div>
      </section>

      <section class="settings-group">
        <h3>About</h3>
        <dl class="about">
          <dt>Version</dt><dd>${VERSION}</dd>
          <dt>Code generator</dt><dd>${I.check} Passed all ${view.selfTest.total} RFC 4226 and RFC 6238 test vectors at startup</dd>
          <dt>Network</dt><dd>None. Signet has no server, and its content security policy blocks connections to other sites.</dd>
        </dl>
        <div class="setting">
          <div><div class="s-title">Erase all data</div><div class="s-desc">Delete Signet’s vault and settings from this browser.</div></div>
          <div class="s-ctl"><button class="btn sm danger" data-s="wipe">Erase</button></div>
        </div>
      </section>`,
    onMount: (body) => {
      body.addEventListener('click', async (e) => {
        const segBtn = e.target.closest('.seg[data-pref] button');
        if (segBtn) {
          const segEl = segBtn.parentElement;
          setPrefs({ [segEl.dataset.pref]: segBtn.dataset.v });
          for (const b of segEl.children) b.setAttribute('aria-pressed', String(b === segBtn));
          applyTheme();
          return;
        }
        const s = e.target.closest('[data-s]')?.dataset.s;
        if (!s) return;
        switch (s) {
          case 'set-pass': return setPassphraseFlow();
          case 'change-pass': return changePassphraseFlow();
          case 'remove-pass': return removePassphraseFlow();
          case 'device-on': return enrollDeviceFlow();
          case 'device-off': {
            const ok = await confirmDialog({ title: `Turn off ${label} unlock?`, body: '<p>You’ll unlock with your passphrase only.</p>', confirm: 'Turn off' });
            if (!ok) return;
            store.removeDevice();
            toast(`${label} unlock turned off`);
            return openSettings();
          }
          case 'export': return exportFlow();
          case 'export-other': return openExportOther();
          case 'tags': return openTags();
          case 'widget': return openWidgetPicker();
          case 'import': return pickImportFile();
          case 'import-ga': return openAdd({ migrationOnly: true });
          case 'trash': return openTrash();
          case 'wipe': return wipeEverything();
        }
      });
      body.addEventListener('change', (e) => {
        const el = e.target.closest('[data-pref]');
        if (!el) return;
        const name = el.dataset.pref;
        const value = el.type === 'checkbox' ? el.checked : Number(el.value);
        setPrefs({ [name]: value });
        view.revealed.clear();
        for (const row of app.querySelectorAll('.row')) row.dataset.k = '';
        tick(true);
      });
    },
  });
}

async function changePassphraseFlow() {
  const done = await promptDialog({
    title: 'Change passphrase',
    fields: [
      { name: 'cur', label: 'Current passphrase', autocomplete: 'current-password' },
      { name: 'p', label: 'New passphrase', autocomplete: 'new-password' },
      { name: 'c', label: 'Confirm new passphrase', autocomplete: 'new-password' },
    ],
    confirm: 'Change passphrase',
    onSubmit: async ({ cur, p, c }) => {
      checkNewPassphrase(p, c);
      await store.changePassphrase(cur, p);
      return true;
    },
  });
  if (done) toast('Passphrase changed');
}

async function removePassphraseFlow() {
  const done = await promptDialog({
    title: 'Remove passphrase?',
    body: '<p>Your secret keys will be stored unencrypted in this browser. Anyone with access to this browser profile could read them.</p>',
    fields: [{ name: 'cur', label: 'Current passphrase', autocomplete: 'current-password' }],
    confirm: 'Remove encryption',
    danger: true,
    onSubmit: async ({ cur }) => {
      await store.removePassphrase(cur);
      return true;
    },
  });
  if (done) {
    toast('Encryption removed');
    renderMain();
    openSettings();
  }
}

async function enrollDeviceFlow() {
  const label = deviceUnlockLabel();
  const done = await promptDialog({
    title: `Set up ${label} unlock`,
    body: `<p>Confirm your passphrase, then follow your device’s prompt. Signet creates a passkey whose secret wraps your vault key; nothing leaves this device.</p>`,
    fields: [{ name: 'cur', label: 'Passphrase', autocomplete: 'current-password' }],
    confirm: 'Continue',
    onSubmit: async ({ cur }) => {
      try {
        await store.enrollDevice(cur);
      } catch (ex) {
        if (ex.name === 'NotAllowedError') throw new Error('The device prompt was cancelled or timed out.');
        if (ex.name === 'InvalidStateError') throw new Error('A passkey for Signet already exists on this device. Remove it in your device settings and try again.');
        throw ex;
      }
      return true;
    },
  });
  if (done) {
    toast(`${label} unlock is on`);
    openSettings();
  }
}

async function wipeEverything() {
  const ok = await confirmDialog({
    title: 'Erase all Signet data?',
    body: '<p>Every account, the trash and your settings are permanently deleted from this browser. Export a backup first if you might need them.</p>',
    confirm: 'Erase everything',
    danger: true,
  });
  if (!ok) return;
  widgetBridge()?.('[]');
  Store.wipe();
  clearFailures();
  location.reload();
}

// ---- Global behavior -------------------------------------------------------------

function checkAutoLock() {
  if (!store.encrypted || store.status !== 'unlocked' || !prefs.autoLockMinutes) return;
  if (Date.now() - view.lastActive > prefs.autoLockMinutes * 60_000) lockNow();
}

function wireGlobalKeys() {
  const touch = () => (view.lastActive = Date.now());
  for (const ev of ['pointerdown', 'keydown', 'wheel', 'touchstart']) addEventListener(ev, touch, { capture: true, passive: true });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) checkAutoLock();
  });
  document.addEventListener('keydown', (e) => {
    if (store.status !== 'unlocked') return;
    const inField = e.target.closest?.('input, textarea, select, [contenteditable]');
    const dialogOpen = document.getElementById('sheet').open || document.getElementById('modal').open;
    if (e.key === '/' && !inField && !dialogOpen) {
      e.preventDefault();
      app.querySelector('#q')?.focus();
    }
  });
}

boot();
