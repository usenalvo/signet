// The extension keeps its own copy of the vault: the encrypted .signet backup
// file exactly as exported (PBKDF2-SHA256 + AES-GCM), in chrome.storage.local.
// Unlocking decrypts it into chrome.storage.session, which lives in memory
// only, is cleared when the browser exits, and is readable only by the
// extension's own pages (never by web pages or content scripts).

import { decryptExport, isSignetExport } from '../core/vault-crypto.js';

export const DEFAULT_SETTINGS = { autoLockMinutes: 15, clearClipboard: true };

export async function settings() {
  const { settings: s } = await chrome.storage.local.get('settings');
  return { ...DEFAULT_SETTINGS, ...s };
}

export async function saveSettings(patch) {
  const next = { ...(await settings()), ...patch };
  await chrome.storage.local.set({ settings: next });
  await touch();
  return next;
}

export async function stored() {
  const { vault } = await chrome.storage.local.get('vault');
  return vault ?? null;
}

export async function session() {
  const { unlocked } = await chrome.storage.session.get('unlocked');
  return unlocked ?? null;
}

const live = (accounts) => (accounts ?? []).filter((a) => !a.deletedAt).sort((a, b) => b.pinned - a.pinned || a.order - b.order);

/** Replace the stored vault with a .signet file, verifying the passphrase first. */
export async function importBackup(text, passphrase) {
  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch {
    throw new Error('That isn’t a Signet backup file.');
  }
  if (!isSignetExport(envelope)) throw new Error('That isn’t a Signet backup file. In Signet, use Settings, then Export encrypted backup.');
  const payload = await decryptExport(envelope, passphrase);
  const accounts = live(payload.accounts);
  await chrome.storage.local.set({ vault: { envelope, importedAt: Date.now(), count: accounts.length } });
  await openSession(accounts);
  return accounts.length;
}

export async function unlock(passphrase) {
  const v = await stored();
  if (!v) throw new Error('No vault yet.');
  const payload = await decryptExport(v.envelope, passphrase);
  await openSession(live(payload.accounts));
}

async function openSession(accounts) {
  await chrome.storage.session.set({ unlocked: { accounts, at: Date.now() } });
  await touch();
}

/** Push the auto-lock deadline out. Called on popup activity. */
export async function touch() {
  if (!(await session())) return;
  const { autoLockMinutes } = await settings();
  await chrome.alarms.clear('autolock');
  if (autoLockMinutes > 0) await chrome.alarms.create('autolock', { delayInMinutes: autoLockMinutes });
}

export async function lock() {
  await chrome.storage.session.remove('unlocked');
  await chrome.alarms.clear('autolock');
}

export async function forget() {
  await lock();
  await chrome.storage.local.remove('vault');
}
