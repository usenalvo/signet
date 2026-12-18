// Encryption primitives for Signet.
//
// Two places use them:
//  1. At-rest storage in the browser: a random 256-bit data key (DEK) encrypts
//     the vault; the DEK is wrapped by one or more key-encryption keys (KEKs):
//     one derived from the passphrase (PBKDF2), optionally one derived from a
//     WebAuthn PRF output (HKDF).
//  2. Portable export files: the vault JSON encrypted directly under a key
//     derived from the export passphrase. Readable by the CLI.
//
// All ciphertext is AES-256-GCM with a fresh random 96-bit IV per encryption.

import { toBase64, fromBase64, randomBytes, utf8 } from './bytes.js';

const subtle = globalThis.crypto.subtle;

export const PBKDF2_ITERATIONS = 600_000; // OWASP 2023 guidance for PBKDF2-HMAC-SHA256
export const EXPORT_FORMAT = 'signet.vault';
export const EXPORT_VERSION = 1;

const AAD = {
  vault: utf8.encode('signet/vault/v1'),
  dek: utf8.encode('signet/dek/v1'),
  export: utf8.encode('signet/export/v1'),
};

export async function deriveKeyFromPassphrase(passphrase, salt, iterations = PBKDF2_ITERATIONS) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw new Error('Passphrase is empty.');
  const base = await subtle.importKey('raw', utf8.encode(passphrase.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/** KEK from a WebAuthn PRF output (32 bytes of authenticator-held secret). */
export async function deriveKeyFromPrf(prfOutput, salt) {
  const base = await subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8.encode('signet/webauthn-kek/v1') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptBytes(key, plaintext, aad) {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plaintext);
  return { iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)) };
}

export async function decryptBytes(key, box, aad) {
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(box.iv), additionalData: aad },
    key,
    fromBase64(box.ct),
  );
  return new Uint8Array(pt);
}

// ---- Data key (DEK) handling ---------------------------------------------

/** Creates a new random DEK. Returns raw bytes (caller wipes) and a non-extractable key. */
export async function generateDek() {
  const raw = randomBytes(32);
  const key = await importDek(raw);
  return { raw, key };
}

export function importDek(raw) {
  return subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export function wrapDek(kek, rawDek) {
  return encryptBytes(kek, rawDek, AAD.dek);
}

export async function unwrapDek(kek, box) {
  return decryptBytes(kek, box, AAD.dek); // raw bytes
}

export async function encryptVault(dek, vault) {
  return encryptBytes(dek, utf8.encode(JSON.stringify(vault)), AAD.vault);
}

export async function decryptVault(dek, box) {
  return JSON.parse(utf8.decode(await decryptBytes(dek, box, AAD.vault)));
}

// ---- Portable export envelope ---------------------------------------------

export async function encryptExport(vault, passphrase, { iterations = PBKDF2_ITERATIONS } = {}) {
  const salt = randomBytes(16);
  const key = await deriveKeyFromPassphrase(passphrase, salt, iterations);
  const payload = { exportedAt: new Date().toISOString(), accounts: vault.accounts };
  const box = await encryptBytes(key, utf8.encode(JSON.stringify(payload)), AAD.export);
  return {
    format: EXPORT_FORMAT,
    version: EXPORT_VERSION,
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations, salt: toBase64(salt) },
    cipher: { name: 'AES-GCM', iv: box.iv },
    data: box.ct,
  };
}

export function isSignetExport(obj) {
  return obj && typeof obj === 'object' && obj.format === EXPORT_FORMAT;
}

export async function decryptExport(envelope, passphrase) {
  if (!isSignetExport(envelope)) throw new Error('Not a Signet vault file.');
  if (envelope.version !== EXPORT_VERSION) throw new Error(`Unsupported vault file version ${envelope.version}.`);
  const { kdf, cipher } = envelope;
  if (kdf?.name !== 'PBKDF2' || kdf.hash !== 'SHA-256' || cipher?.name !== 'AES-GCM') {
    throw new Error('Unsupported vault file parameters.');
  }
  if (!(kdf.iterations >= 100_000 && kdf.iterations <= 10_000_000)) throw new Error('Unreasonable KDF iteration count.');
  const key = await deriveKeyFromPassphrase(passphrase, fromBase64(kdf.salt), kdf.iterations);
  let pt;
  try {
    pt = await decryptBytes(key, { iv: cipher.iv, ct: envelope.data }, AAD.export);
  } catch {
    throw new Error('Wrong passphrase, or the file is damaged.');
  }
  return JSON.parse(utf8.decode(pt));
}
