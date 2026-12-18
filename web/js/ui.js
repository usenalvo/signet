// Small UI toolkit: escaping, icons, sheet/modal dialogs, popover menu, toast.

export const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const svg = (body, { fill = false } = {}) =>
  `<svg class="i" viewBox="0 0 24 24" aria-hidden="true" ${fill ? 'fill="currentColor" stroke="none"' : 'fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"'}>${body}</svg>`;

export const I = {
  plus: svg('<path d="M12 5v14M5 12h14"/>'),
  search: svg('<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/>'),
  settings: svg('<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>'),
  lock: svg('<rect x="5" y="11" width="14" height="9.5" rx="2"/><path d="M8.5 11V8a3.5 3.5 0 0 1 7 0v3"/>'),
  more: svg('<circle cx="6" cy="12" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="18" cy="12" r="1.4"/>', { fill: true }),
  grip: svg('<circle cx="9" cy="7" r="1.3"/><circle cx="15" cy="7" r="1.3"/><circle cx="9" cy="12" r="1.3"/><circle cx="15" cy="12" r="1.3"/><circle cx="9" cy="17" r="1.3"/><circle cx="15" cy="17" r="1.3"/>', { fill: true }),
  copy: svg('<rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5V6a1.5 1.5 0 0 0-1.5-1.5H6A1.5 1.5 0 0 0 4.5 6v8A1.5 1.5 0 0 0 6 15.5h2.5"/>'),
  pin: svg('<path d="M12 16.5V21M8.5 3.5h7l-1 5.5 3 3v2h-11v-2l3-3z"/>'),
  unpin: svg('<path d="M12 16.5V21M8.5 3.5h7l-1 5.5 3 3v2h-11v-2l3-3zM3.5 3.5l17 17"/>'),
  trash: svg('<path d="M4.5 7h15M10 11v6M14 11v6M6.5 7l.8 12.2a1.5 1.5 0 0 0 1.5 1.3h6.4a1.5 1.5 0 0 0 1.5-1.3L17.5 7M9.5 7V4.5h5V7"/>'),
  restore: svg('<path d="M4 12a8 8 0 1 0 2.4-5.7L4 8.5"/><path d="M4 4v4.5h4.5"/>'),
  camera: svg('<rect x="3" y="7" width="18" height="13" rx="2.5"/><path d="M8.5 7 10 4.5h4L15.5 7"/><circle cx="12" cy="13.5" r="3.5"/>'),
  key: svg('<circle cx="8" cy="15" r="4"/><path d="m11 12 8.5-8.5M16 7l2.5 2.5M14 9l2 2"/>'),
  upload: svg('<path d="M12 15.5V4M7 9l5-5 5 5M4.5 20h15"/>'),
  download: svg('<path d="M12 4v11.5M7 11l5 5 5-5M4.5 20h15"/>'),
  refresh: svg('<path d="M20 12a8 8 0 1 1-2.4-5.7L20 8.5"/><path d="M20 4v4.5h-4.5"/>'),
  close: svg('<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>'),
  warn: svg('<path d="M12 4 21 19.5H3z"/><path d="M12 10v4M12 17h.01"/>'),
  edit: svg('<path d="M4.5 19.5h4l10-10-4-4-10 10z"/><path d="m13 7 4 4"/>'),
  up: svg('<path d="M12 19V5M6 11l6-6 6 6"/>'),
  down: svg('<path d="M12 5v14M6 13l6 6 6-6"/>'),
  eye: svg('<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>'),
  check: svg('<path d="m5 12.5 4.5 4.5L19 7.5"/>'),
  fingerprint: svg('<path d="M7.5 19.5c1-2 1.5-4.3 1.5-7.5a3 3 0 0 1 6 0c0 1.6-.1 3-.4 4.4M12 12c0 3.6-.8 6.4-2.3 8.5M16.8 18.8c.5-2 .7-4.2.7-6.8a5.5 5.5 0 0 0-9.6-3.7M4.5 15.5c.3-1.1.5-2.3.5-3.5 0-1.3.3-2.6.9-3.7"/>'),
  qr: svg('<rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><path d="M14 14h2.5v2.5H14zM17.5 17.5H20V20h-2.5zM14 19.5h1M19.5 14v1"/>'),
  tag: svg('<path d="M3.5 12.2V4.5a1 1 0 0 1 1-1h7.7l8.3 8.3a1 1 0 0 1 0 1.4l-7.3 7.3a1 1 0 0 1-1.4 0z"/><circle cx="8" cy="8" r="1.3"/>'),
};

export const MARK = (size = 22) =>
  `<svg class="mark" width="${size}" height="${size}" viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="14.4" fill="var(--mark-bg)"/><circle cx="32" cy="32" r="16.3" fill="none" stroke="var(--mark-fg)" stroke-width="4.5"/><circle cx="32" cy="32" r="6.7" fill="var(--mark-fg)"/></svg>`;

// ---- Toast -----------------------------------------------------------------

let toastTimer = 0;
export function toast(message, { tone = '' } = {}) {
  const el = document.getElementById('toast');
  el.textContent = message;
  el.dataset.tone = tone;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 1800);
}

// ---- Sheet (primary dialog) ------------------------------------------------

const sheet = () => document.getElementById('sheet');
let sheetCleanup = null;

export function openSheet({ title, body, onMount, onClose, size = '' }) {
  closeSheet();
  const d = sheet();
  d.className = `sheet ${size}`;
  d.innerHTML = `
    <div class="sheet-head">
      <h2 id="sheet-title">${esc(title)}</h2>
      <button class="icon-btn" type="button" data-close aria-label="Close">${I.close}</button>
    </div>
    <div class="sheet-body">${body}</div>`;
  sheetCleanup = onClose ?? null;
  d.showModal();
  onMount?.(d.querySelector('.sheet-body'), d);
  return d.querySelector('.sheet-body');
}

let sheetSuppress = false;
export function closeSheet() {
  const d = sheet();
  if (!d.open) return;
  const fn = sheetCleanup;
  sheetCleanup = null;
  sheetSuppress = true; // the native close event fires later; it must not run the next sheet's cleanup
  d.close();
  fn?.();
}

export function setSheetTitle(title) {
  const h = sheet().querySelector('#sheet-title');
  if (h) h.textContent = title;
}

function wireDialog(d, dismiss) {
  d.addEventListener('click', (e) => {
    if (e.target === d || e.target.closest('[data-close]')) dismiss(); // backdrop or close button
  });
  d.addEventListener('cancel', (e) => {
    e.preventDefault(); // Escape
    dismiss();
  });
}

// ---- Modal (confirm / prompt) ---------------------------------------------

const modal = () => document.getElementById('modal');
let modalResolve = null;

function settleModal(value) {
  const r = modalResolve;
  modalResolve = null;
  r?.(value);
}

export function closeModal(value = null) {
  settleModal(value);
  const d = modal();
  if (d.open) d.close();
}

export function confirmDialog({ title, body = '', confirm = 'Confirm', danger = false, cancel = 'Cancel' }) {
  return new Promise((resolve) => {
    closeModal();
    const d = modal();
    modalResolve = resolve;
    d.innerHTML = `
      <form method="dialog" class="modal-form">
        <h2 id="modal-title">${esc(title)}</h2>
        ${body ? `<div class="modal-body">${body}</div>` : ''}
        <div class="actions">
          <button class="btn ghost" value="cancel" type="submit">${esc(cancel)}</button>
          <button class="btn ${danger ? 'danger' : 'primary'}" value="ok" type="submit" autofocus>${esc(confirm)}</button>
        </div>
      </form>`;
    d.querySelector('form').addEventListener('submit', (e) => {
      e.preventDefault();
      closeModal(e.submitter?.value === 'ok');
    });
    d.showModal();
  });
}

/**
 * Prompts for one or more fields. `onSubmit(values)` may be async and throw an
 * Error, whose message is shown inline; its return value resolves the promise.
 * Resolves null if cancelled.
 */
export function promptDialog({ title, body = '', fields, confirm = 'Continue', danger = false, onSubmit }) {
  return new Promise((resolve) => {
    closeModal();
    const d = modal();
    modalResolve = resolve;
    d.innerHTML = `
      <form class="modal-form" novalidate>
        <h2 id="modal-title">${esc(title)}</h2>
        ${body ? `<div class="modal-body">${body}</div>` : ''}
        <div class="stack">
          ${fields.map((f, i) => `
            <label class="field">
              <span>${esc(f.label)}</span>
              <input name="${esc(f.name)}" type="${esc(f.type ?? 'password')}" autocomplete="${esc(f.autocomplete ?? 'off')}"
                ${f.placeholder ? `placeholder="${esc(f.placeholder)}"` : ''} spellcheck="false" ${i === 0 ? 'autofocus' : ''}>
            </label>`).join('')}
        </div>
        <p class="error" role="alert" hidden></p>
        <div class="actions">
          <button class="btn ghost" type="button" data-cancel>Cancel</button>
          <button class="btn ${danger ? 'danger' : 'primary'}" type="submit">${esc(confirm)}</button>
        </div>
      </form>`;
    const form = d.querySelector('form');
    const err = d.querySelector('.error');
    d.querySelector('[data-cancel]').onclick = () => closeModal();
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const values = Object.fromEntries(new FormData(form));
      const btn = form.querySelector('[type=submit]');
      err.hidden = true;
      btn.disabled = true;
      btn.classList.add('busy');
      try {
        const result = onSubmit ? await onSubmit(values) : values;
        closeModal(result ?? values);
      } catch (ex) {
        err.textContent = ex.message;
        err.hidden = false;
        form.querySelector('input')?.select();
      } finally {
        btn.disabled = false;
        btn.classList.remove('busy');
      }
    });
    d.showModal();
  });
}

// ---- Menu ------------------------------------------------------------------

export function openMenu(anchor, items) {
  const m = document.getElementById('menu');
  m.innerHTML = items
    .filter(Boolean)
    .map((it) =>
      it === '-'
        ? '<hr>'
        : `<button role="menuitem" type="button" class="${it.danger ? 'danger' : ''}" ${it.disabled ? 'disabled' : ''} data-i="${items.indexOf(it)}">${it.icon ?? ''}<span>${esc(it.label)}</span></button>`,
    )
    .join('');
  m.hidden = false;
  const r = anchor.getBoundingClientRect();
  const mw = m.offsetWidth;
  const mh = m.offsetHeight;
  let top = r.bottom + 6;
  if (top + mh > innerHeight - 8) top = Math.max(8, r.top - mh - 6);
  m.style.top = `${top + scrollY}px`;
  m.style.left = `${Math.max(8, Math.min(r.right - mw, innerWidth - mw - 8)) + scrollX}px`;
  m.onclick = (e) => {
    const b = e.target.closest('button[data-i]');
    if (!b) return;
    closeMenu();
    items[Number(b.dataset.i)].run();
  };
  m.querySelector('button:not([disabled])')?.focus();
  anchor.setAttribute('aria-expanded', 'true');
  m._anchor = anchor;
}

export function closeMenu() {
  const m = document.getElementById('menu');
  if (m.hidden) return;
  m.hidden = true;
  m._anchor?.setAttribute('aria-expanded', 'false');
  m._anchor?.focus({ preventScroll: true });
}

export function initUi() {
  wireDialog(sheet(), closeSheet);
  sheet().addEventListener('close', () => {
    if (sheetSuppress) {
      sheetSuppress = false;
      return;
    }
    const fn = sheetCleanup;
    sheetCleanup = null;
    fn?.();
  });
  wireDialog(modal(), () => closeModal());
  document.addEventListener('pointerdown', (e) => {
    const m = document.getElementById('menu');
    if (!m.hidden && !m.contains(e.target) && !m._anchor?.contains(e.target)) closeMenu();
  });
  document.addEventListener('keydown', (e) => {
    const m = document.getElementById('menu');
    if (m.hidden) return;
    if (e.key === 'Escape') { e.preventDefault(); closeMenu(); }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const btns = [...m.querySelectorAll('button:not([disabled])')];
      const i = btns.indexOf(document.activeElement);
      btns[(i + (e.key === 'ArrowDown' ? 1 : -1) + btns.length) % btns.length]?.focus();
    }
  });
  addEventListener('resize', closeMenu);
}
