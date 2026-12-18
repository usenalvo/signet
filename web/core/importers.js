// Best-effort importers for other authenticators' export formats.
//
// Supported:
//   - Signet encrypted vault (.signet)                 -> needs passphrase
//   - Google Authenticator "Transfer accounts" QR       (otpauth-migration://)
//   - Aegis JSON export, plain or encrypted             (scrypt + AES-GCM)
//   - 2FAS backup (.2fas), plain or password-protected  (PBKDF2-SHA256 / AES-GCM)
//   - Raivo OTP export: the password-protected ZIP, or the JSON inside it
//   - Any text with one otpauth:// URI per line         (Ente Auth plain export, etc.)
// Steam Guard, mOTP and Yandex Key entries are imported where the source has them.
//
// Every importer returns { accounts, skipped: [{ name, reason }] }.

import { makeAccount, parseOtpauthUri } from './account.js';
import { base32Encode } from './base32.js';
import { fromBase64, utf8 } from './bytes.js';
import { decryptExport, isSignetExport } from './vault-crypto.js';
import { scrypt } from './scrypt.js';
import { fromHex } from './md5.js';
import { isZip, readZipEntries, readZipEntry, ZipPasswordError } from './zip.js';

export class PassphraseRequired extends Error {
  constructor(format) {
    super(`This ${format} file is encrypted. Enter its password to import.`);
    this.name = 'PassphraseRequired';
    this.format = format;
  }
}

function collect(items, toAccount) {
  const accounts = [];
  const skipped = [];
  for (const item of items) {
    try {
      const a = toAccount(item);
      if (a) accounts.push(a);
    } catch (e) {
      skipped.push({ name: describe(item), reason: e.message });
    }
  }
  return { accounts, skipped };
}

function describe(item) {
  if (typeof item === 'string') return item.slice(0, 40);
  return [item?.issuer, item?.name, item?.account].filter(Boolean).join(' / ') || 'Unnamed entry';
}

// ---- Google Authenticator migration (protobuf) ----------------------------

class ProtoReader {
  constructor(bytes) {
    this.b = bytes;
    this.i = 0;
  }
  eof() {
    return this.i >= this.b.length;
  }
  varint() {
    let result = 0n;
    let shift = 0n;
    for (;;) {
      if (this.i >= this.b.length) throw new Error('Truncated protobuf.');
      const byte = this.b[this.i++];
      result |= BigInt(byte & 0x7f) << shift;
      if (!(byte & 0x80)) return result;
      shift += 7n;
      if (shift > 63n) throw new Error('Varint too long.');
    }
  }
  bytes() {
    const len = Number(this.varint());
    if (this.i + len > this.b.length) throw new Error('Truncated protobuf.');
    const out = this.b.subarray(this.i, this.i + len);
    this.i += len;
    return out;
  }
  skip(wireType) {
    if (wireType === 0) this.varint();
    else if (wireType === 1) this.i += 8;
    else if (wireType === 2) this.bytes();
    else if (wireType === 5) this.i += 4;
    else throw new Error(`Unsupported wire type ${wireType}.`);
  }
  *fields() {
    while (!this.eof()) {
      const tag = Number(this.varint());
      yield { field: tag >>> 3, wire: tag & 7 };
    }
  }
}

const GA_ALG = { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512', 4: 'MD5' };
const GA_DIGITS = { 0: 6, 1: 6, 2: 8 };
const GA_TYPE = { 0: 'totp', 1: 'hotp', 2: 'totp' };

function decodeOtpParameters(bytes) {
  const r = new ProtoReader(bytes);
  const p = { secret: null, name: '', issuer: '', algorithm: 0, digits: 0, type: 0, counter: 0n };
  for (const { field, wire } of r.fields()) {
    if (field === 1 && wire === 2) p.secret = r.bytes().slice();
    else if (field === 2 && wire === 2) p.name = utf8.decode(r.bytes());
    else if (field === 3 && wire === 2) p.issuer = utf8.decode(r.bytes());
    else if (field === 4 && wire === 0) p.algorithm = Number(r.varint());
    else if (field === 5 && wire === 0) p.digits = Number(r.varint());
    else if (field === 6 && wire === 0) p.type = Number(r.varint());
    else if (field === 7 && wire === 0) p.counter = r.varint();
    else r.skip(wire);
  }
  return p;
}

export function decodeGoogleMigrationPayload(bytes) {
  const r = new ProtoReader(bytes);
  const out = { otp: [], version: 0, batchSize: 1, batchIndex: 0 };
  for (const { field, wire } of r.fields()) {
    if (field === 1 && wire === 2) out.otp.push(decodeOtpParameters(r.bytes()));
    else if (field === 2 && wire === 0) out.version = Number(r.varint());
    else if (field === 3 && wire === 0) out.batchSize = Number(r.varint());
    else if (field === 4 && wire === 0) out.batchIndex = Number(r.varint());
    else r.skip(wire);
  }
  return out;
}

export function importGoogleMigration(uri) {
  const m = /^otpauth-migration:\/\/offline\?(.*)$/i.exec(String(uri).trim());
  if (!m) throw new Error('Not a Google Authenticator export link.');
  const data = new URLSearchParams(m[1]).get('data');
  if (!data) throw new Error('The export link has no data.');
  const payload = decodeGoogleMigrationPayload(fromBase64(data));
  const result = collect(payload.otp, (p) => {
    if (!p.secret?.length) throw new Error('Missing secret.');
    const alg = GA_ALG[p.algorithm];
    if (alg === 'MD5') throw new Error('MD5 accounts are not supported.');
    let account = p.name;
    if (p.issuer && account.startsWith(p.issuer + ':')) account = account.slice(p.issuer.length + 1).trim();
    else if (!p.issuer && account.includes(':')) {
      const i = account.indexOf(':');
      p.issuer = account.slice(0, i).trim();
      account = account.slice(i + 1).trim();
    }
    return makeAccount({
      type: GA_TYPE[p.type] ?? 'totp',
      issuer: p.issuer,
      account,
      secret: base32Encode(p.secret, { padding: false }),
      algorithm: alg ?? 'SHA1',
      digits: GA_DIGITS[p.digits] ?? 6,
      period: 30,
      counter: Number(p.counter),
    });
  });
  result.batch = { index: payload.batchIndex, size: payload.batchSize };
  return result;
}

// ---- Aegis ----------------------------------------------------------------

/**
 * Opens an encrypted Aegis vault: scrypt(password) unwraps the master key from
 * a password slot (AES-256-GCM), which then decrypts the database.
 */
export async function decryptAegis(json, password) {
  const subtle = globalThis.crypto.subtle;
  const slots = (json.header?.slots ?? []).filter((s) => s.type === 1);
  if (!slots.length) throw new Error('This Aegis vault has no password slot (only biometric). Add a password in Aegis first.');
  const pw = utf8.encode(password);
  let masterKey = null;
  for (const slot of slots) {
    const derived = await scrypt(pw, fromHex(slot.salt), slot.n, slot.r, slot.p, 32);
    const kek = await subtle.importKey('raw', derived, 'AES-GCM', false, ['decrypt']);
    try {
      const wrapped = new Uint8Array([...fromHex(slot.key), ...fromHex(slot.key_params.tag)]);
      masterKey = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: fromHex(slot.key_params.nonce) }, kek, wrapped));
      break;
    } catch {
      /* try the next password slot */
    }
  }
  if (!masterKey) throw new Error('Wrong password for this Aegis vault.');
  const key = await subtle.importKey('raw', masterKey, 'AES-GCM', false, ['decrypt']);
  masterKey.fill(0);
  const ct = new Uint8Array([...fromBase64(json.db), ...fromHex(json.header.params.tag)]);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: fromHex(json.header.params.nonce) }, key, ct);
  return JSON.parse(utf8.decode(new Uint8Array(pt)));
}

export async function importAegis(json, password) {
  let db = json?.db;
  if (json?.header?.slots || typeof db === 'string') {
    if (!password) throw new PassphraseRequired('Aegis');
    db = await decryptAegis(json, password);
  }
  if (!db || !Array.isArray(db.entries)) throw new Error('This doesn’t look like an Aegis export.');
  const groupNames = new Map((db.groups ?? []).map((g) => [g.uuid, g.name]));
  return collect(db.entries, (e) => {
    const type = String(e.type).toLowerCase();
    if (!['totp', 'hotp', 'steam', 'motp', 'yandex'].includes(type)) throw new Error(`${e.type} entries aren’t supported.`);
    const tags = [];
    if (Array.isArray(e.groups)) for (const g of e.groups) if (groupNames.has(g)) tags.push(groupNames.get(g));
    if (typeof e.group === 'string' && e.group) tags.push(e.group); // older Aegis versions
    return makeAccount({
      type,
      issuer: e.issuer,
      account: e.name,
      secret: e.info?.secret,
      algorithm: e.info?.algo,
      digits: e.info?.digits,
      period: e.info?.period,
      counter: e.info?.counter,
      pin: e.info?.pin,
      pinned: e.favorite,
      tags,
    });
  });
}

// ---- 2FAS -----------------------------------------------------------------

async function decrypt2fas(servicesEncrypted, password) {
  const [ct, salt, iv] = String(servicesEncrypted).split(':').map(fromBase64);
  const subtle = globalThis.crypto.subtle;
  const base = await subtle.importKey('raw', utf8.encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 10000 },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  try {
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    return JSON.parse(utf8.decode(new Uint8Array(pt)));
  } catch {
    throw new Error('Wrong password for this 2FAS backup.');
  }
}

export async function import2fas(json, password) {
  let services = json?.services;
  if (json?.servicesEncrypted) {
    if (!password) throw new PassphraseRequired('2FAS');
    services = await decrypt2fas(json.servicesEncrypted, password);
  }
  if (!Array.isArray(services)) throw new Error('This doesn’t look like a 2FAS backup.');
  const groupNames = new Map((json.groups ?? []).map((g) => [g.id, g.name]));
  const sorted = [...services].sort((a, b) => (a.order?.position ?? 0) - (b.order?.position ?? 0));
  return collect(sorted, (s) => {
    const otp = s.otp ?? {};
    const tokenType = String(otp.tokenType ?? 'TOTP').toUpperCase();
    if (!['TOTP', 'HOTP', 'STEAM'].includes(tokenType)) throw new Error(`${tokenType} entries aren’t supported.`);
    return makeAccount({
      type: tokenType.toLowerCase(),
      issuer: otp.issuer || s.name,
      account: otp.account ?? otp.label ?? '',
      secret: s.secret,
      algorithm: otp.algorithm,
      digits: otp.digits,
      period: otp.period,
      counter: otp.counter,
      tags: s.groupId && groupNames.has(s.groupId) ? [groupNames.get(s.groupId)] : [],
    });
  });
}

// ---- Raivo ----------------------------------------------------------------

export function importRaivo(list) {
  if (!Array.isArray(list)) throw new Error('This doesn’t look like a Raivo export.');
  return collect(list, (r) =>
    makeAccount({
      type: String(r.kind ?? 'TOTP').toLowerCase(),
      issuer: r.issuer,
      account: r.account,
      secret: r.secret,
      algorithm: r.algorithm,
      digits: Number(r.digits ?? 6),
      period: Number(r.timer ?? 30),
      counter: Number(r.counter ?? 0),
      pinned: String(r.pinned) === 'true',
    }),
  );
}

// ---- Plain otpauth:// list ------------------------------------------------

export function importUriList(text) {
  const lines = String(text).split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const migration = lines.filter((l) => /^otpauth-migration:/i.test(l));
  const uris = lines.filter((l) => /^otpauth:/i.test(l));
  if (!uris.length && !migration.length) throw new Error('No otpauth:// links found.');
  const result = collect(uris, (u) => parseOtpauthUri(u));
  for (const m of migration) {
    const r = importGoogleMigration(m);
    result.accounts.push(...r.accounts);
    result.skipped.push(...r.skipped);
  }
  return result;
}

/** Raivo's export: a password-protected ZIP holding raivo-otp-export.json. */
export async function importRaivoZip(bytes, password) {
  const zip = readZipEntries(bytes);
  const entry = zip.entries.find((e) => /\.json$/i.test(e.name) && !e.name.startsWith('__MACOSX'));
  if (!entry) throw new Error('This ZIP has no Raivo export inside.');
  if (entry.flags & 1 && !password) throw new PassphraseRequired('Raivo');
  let data;
  try {
    data = await readZipEntry(zip, entry, password ?? null);
  } catch (e) {
    if (e instanceof ZipPasswordError) throw new Error('Wrong password for this Raivo export.');
    throw e;
  }
  return importRaivo(JSON.parse(utf8.decode(data)));
}

// ---- Detection ------------------------------------------------------------

/**
 * Detects the format of a file and imports it. Accepts text, or raw bytes
 * (needed for ZIP archives).
 * @returns {Promise<{format: string, accounts: object[], skipped: object[]}>}
 */
export async function importAny(input, { passphrase } = {}) {
  if (input instanceof Uint8Array || input instanceof ArrayBuffer) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    if (isZip(bytes)) return { format: 'Raivo', ...(await importRaivoZip(bytes, passphrase)) };
    input = utf8.decode(bytes);
  }
  const text = input;
  const trimmed = String(text).replace(/^\uFEFF/, '').trim();
  if (/^otpauth(-migration)?:\/\//i.test(trimmed)) {
    return { format: 'link list', ...importUriList(trimmed) };
  }
  let json;
  try {
    json = JSON.parse(trimmed);
  } catch {
    throw new Error('Unrecognized file. Supported: Signet, Aegis (unencrypted), 2FAS, Raivo JSON, or a list of otpauth:// links.');
  }
  if (isSignetExport(json)) {
    if (!passphrase) throw new PassphraseRequired('Signet');
    const payload = await decryptExport(json, passphrase);
    return {
      format: 'Signet',
      ...collect(payload.accounts ?? [], (a) => makeAccount({ ...a, deletedAt: null })),
    };
  }
  if (json?.header && json?.db !== undefined) return { format: 'Aegis', ...(await importAegis(json, passphrase)) };
  if (json?.schemaVersion !== undefined && (json.services || json.servicesEncrypted)) {
    return { format: '2FAS', ...(await import2fas(json, passphrase)) };
  }
  if (Array.isArray(json) && json.length && 'secret' in json[0] && ('timer' in json[0] || 'kind' in json[0])) {
    return { format: 'Raivo', ...importRaivo(json) };
  }
  throw new Error('Unrecognized JSON. Supported: Signet, Aegis (unencrypted), 2FAS, Raivo.');
}
