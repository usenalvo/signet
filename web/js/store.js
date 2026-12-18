// Local vault storage. One localStorage record holds everything:
//
//  plain:      { v, mode: 'plain', vault }
//  encrypted:  { v, mode: 'encrypted',
//                kdf: { name, hash, iterations, salt },
//                keys: { passphrase: {iv, ct}, device?: {credentialId, prfSalt, hkdfSalt, iv, ct} },
//                vault: {iv, ct} }
//
// The vault is encrypted under a random data key (DEK). The DEK is stored only
// wrapped, under the passphrase key and optionally under a device (WebAuthn
// PRF) key. While unlocked, the DEK lives in memory as a non-extractable
// CryptoKey; locking drops it and the decrypted vault.

import {
  PBKDF2_ITERATIONS, deriveKeyFromPassphrase, deriveKeyFromPrf, generateDek, importDek,
  wrapDek, unwrapDek, encryptVault, decryptVault,
} from '../core/vault-crypto.js';
import { randomBytes, toBase64, fromBase64 } from '../core/bytes.js';
import { clearKeyCache } from '../core/otp.js';
import { enrollDevice, evaluateDevice } from './webauthn.js';

const KEY = 'signet.store.v1';
const PREFS_KEY = 'signet.prefs.v1';

export const DEFAULT_PREFS = { theme: 'system', privacy: false, showNext: true, autoLockMinutes: 5, clearClipboardSeconds: 30 };

export function loadPrefs() {
  try {
    return { ...DEFAULT_PREFS, ...JSON.parse(localStorage.getItem(PREFS_KEY) || '{}') };
  } catch {
    return { ...DEFAULT_PREFS };
  }
}

export function savePrefs(prefs) {
  localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
}

const emptyVault = () => ({ version: 1, accounts: [] });

export class Store {
  constructor() {
    this.record = null;
    this.vault = null;
    this.dek = null;
    this.saving = Promise.resolve();
  }

  /** 'new' | 'locked' | 'unlocked' */
  get status() {
    if (!this.record) return 'new';
    return this.vault ? 'unlocked' : 'locked';
  }
  get encrypted() {
    return this.record?.mode === 'encrypted';
  }
  get hasDevice() {
    return Boolean(this.record?.keys?.device);
  }

  load() {
    const raw = localStorage.getItem(KEY);
    if (!raw) return this.status;
    this.record = JSON.parse(raw);
    if (this.record.mode === 'plain') this.vault = this.record.vault ?? emptyVault();
    return this.status;
  }

  write() {
    localStorage.setItem(KEY, JSON.stringify(this.record));
  }

  async createPlain() {
    this.record = { v: 1, mode: 'plain', vault: emptyVault() };
    this.vault = this.record.vault;
    this.write();
  }

  async createEncrypted(passphrase) {
    this.vault = this.vault ?? emptyVault();
    await this.#encryptWithNewDek(passphrase);
  }

  async #encryptWithNewDek(passphrase) {
    const { raw, key } = await generateDek();
    const salt = randomBytes(16);
    const kek = await deriveKeyFromPassphrase(passphrase, salt, PBKDF2_ITERATIONS);
    const record = {
      v: 1,
      mode: 'encrypted',
      kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: PBKDF2_ITERATIONS, salt: toBase64(salt) },
      keys: { passphrase: await wrapDek(kek, raw) },
      vault: await encryptVault(key, this.vault),
    };
    raw.fill(0);
    this.record = record;
    this.dek = key;
    this.write();
  }

  async #rawDekFromPassphrase(passphrase) {
    const { kdf, keys } = this.record;
    const kek = await deriveKeyFromPassphrase(passphrase, fromBase64(kdf.salt), kdf.iterations);
    try {
      return await unwrapDek(kek, keys.passphrase);
    } catch {
      throw new Error('That passphrase isn’t right.');
    }
  }

  async #open(raw) {
    const key = await importDek(raw);
    raw.fill(0);
    this.vault = await decryptVault(key, this.record.vault);
    this.dek = key;
  }

  async unlockWithPassphrase(passphrase) {
    await this.#open(await this.#rawDekFromPassphrase(passphrase));
  }

  async unlockWithDevice() {
    const d = this.record.keys.device;
    const output = await evaluateDevice(d.credentialId, d.prfSalt);
    const kek = await deriveKeyFromPrf(output, fromBase64(d.hkdfSalt));
    output.fill(0);
    let raw;
    try {
      raw = await unwrapDek(kek, d);
    } catch {
      throw new Error('Device unlock failed. Use your passphrase.');
    }
    await this.#open(raw);
  }

  lock() {
    if (!this.encrypted) return;
    this.vault = null;
    this.dek = null;
    clearKeyCache();
  }

  /** Persists the in-memory vault. Calls are serialized. */
  save() {
    this.saving = this.saving.then(async () => {
      if (!this.vault) return;
      if (this.record.mode === 'plain') this.record.vault = this.vault;
      else this.record.vault = await encryptVault(this.dek, this.vault);
      this.write();
    });
    return this.saving;
  }

  // ---- Passphrase management -----------------------------------------------

  async setPassphrase(passphrase) {
    if (this.encrypted) throw new Error('A passphrase is already set.');
    await this.saving;
    await this.#encryptWithNewDek(passphrase);
  }

  async changePassphrase(current, next) {
    await this.saving;
    const raw = await this.#rawDekFromPassphrase(current);
    const salt = randomBytes(16);
    const kek = await deriveKeyFromPassphrase(next, salt, PBKDF2_ITERATIONS);
    this.record.kdf = { name: 'PBKDF2', hash: 'SHA-256', iterations: PBKDF2_ITERATIONS, salt: toBase64(salt) };
    this.record.keys.passphrase = await wrapDek(kek, raw);
    raw.fill(0);
    this.write();
  }

  async removePassphrase(current) {
    await this.saving;
    const raw = await this.#rawDekFromPassphrase(current);
    raw.fill(0);
    this.record = { v: 1, mode: 'plain', vault: this.vault };
    this.dek = null;
    this.write();
  }

  async verifyPassphrase(passphrase) {
    const raw = await this.#rawDekFromPassphrase(passphrase);
    raw.fill(0);
  }

  // ---- Device unlock ---------------------------------------------------------

  async enrollDevice(passphrase) {
    const raw = await this.#rawDekFromPassphrase(passphrase);
    try {
      const { credentialId, prfSalt, output } = await enrollDevice();
      const hkdfSalt = randomBytes(16);
      const kek = await deriveKeyFromPrf(output, hkdfSalt);
      output.fill(0);
      const box = await wrapDek(kek, raw);
      this.record.keys.device = { credentialId, prfSalt, hkdfSalt: toBase64(hkdfSalt), ...box };
      this.write();
    } finally {
      raw.fill(0);
    }
  }

  removeDevice() {
    delete this.record.keys.device;
    this.write();
  }

  /** Erases everything stored by Signet on this device. */
  static wipe() {
    localStorage.removeItem(KEY);
    localStorage.removeItem(PREFS_KEY);
  }
}
