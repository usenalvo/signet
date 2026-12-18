// Exports to other apps' formats. All of these are UNENCRYPTED by nature;
// the UI makes the user confirm that before writing any of them.

import { toOtpauthUri } from './account.js';
import { base32Decode } from './base32.js';
import { toBase64, randomBytes, randomId, utf8 } from './bytes.js';
import { toHex } from './md5.js';

/** One otpauth:// URI per line. Read by Aegis, Ente Auth, 2FAS, Signet and most others. */
export function toOtpauthList(accounts) {
  return accounts.map(toOtpauthUri).join('\n') + '\n';
}

/** Unencrypted Aegis vault JSON (database version 3). */
export function toAegisJson(accounts) {
  const groups = new Map();
  for (const a of accounts) for (const t of a.tags ?? []) if (!groups.has(t)) groups.set(t, uuid());
  return JSON.stringify(
    {
      version: 1,
      header: { slots: null, params: null },
      db: {
        version: 3,
        entries: accounts.map((a) => ({
          type: a.type,
          uuid: uuid(),
          name: a.account,
          issuer: a.issuer,
          note: '',
          favorite: Boolean(a.pinned),
          icon: null,
          info: {
            secret: a.secret,
            algo: a.algorithm,
            digits: a.digits,
            period: a.period,
            ...(a.type === 'hotp' ? { counter: a.counter } : {}),
            ...(a.pin ? { pin: a.pin } : {}),
          },
          groups: (a.tags ?? []).map((t) => groups.get(t)),
        })),
        groups: [...groups].map(([name, id]) => ({ uuid: id, name })),
      },
    },
    null,
    2,
  );
}

function uuid() {
  const h = randomId();
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

// ---- Google Authenticator transfer QR (otpauth-migration://) --------------

function varint(n) {
  const out = [];
  let v = BigInt(n);
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return out;
}
const field = (num, wire, body) => [...varint((num << 3) | wire), ...body];
const bytesField = (num, bytes) => field(num, 2, [...varint(bytes.length), ...bytes]);
const intField = (num, v) => field(num, 0, varint(v));

const GA_ALG = { SHA1: 1, SHA256: 2, SHA512: 3 };

/** Whether Google Authenticator can represent an account. */
export function googleCompatible(a) {
  return (a.type === 'totp' || a.type === 'hotp') && (a.digits === 6 || a.digits === 8) && a.period === 30 && a.algorithm in GA_ALG;
}

/**
 * Builds otpauth-migration:// URIs, `perCode` accounts per QR code (Google
 * Authenticator itself uses about 10). Incompatible accounts are skipped.
 */
export function toGoogleMigration(accounts, perCode = 8) {
  const ok = accounts.filter(googleCompatible);
  const batches = [];
  for (let i = 0; i < ok.length; i += perCode) batches.push(ok.slice(i, i + perCode));
  const batchId = new DataView(randomBytes(4).buffer).getInt32(0) & 0x7fffffff;
  const uris = batches.map((batch, index) => {
    const body = [];
    for (const a of batch) {
      const name = a.issuer ? `${a.issuer}:${a.account}` : a.account;
      const p = [
        ...bytesField(1, base32Decode(a.secret)),
        ...bytesField(2, utf8.encode(name)),
        ...bytesField(3, utf8.encode(a.issuer ?? '')),
        ...intField(4, GA_ALG[a.algorithm]),
        ...intField(5, a.digits === 8 ? 2 : 1),
        ...intField(6, a.type === 'hotp' ? 1 : 2),
        ...(a.type === 'hotp' ? intField(7, a.counter ?? 0) : []),
      ];
      body.push(...bytesField(1, p));
    }
    body.push(...intField(2, 1), ...intField(3, batches.length), ...intField(4, index), ...intField(5, batchId));
    return `otpauth-migration://offline?data=${encodeURIComponent(toBase64(new Uint8Array(body)))}`;
  });
  return { uris, skipped: accounts.filter((a) => !googleCompatible(a)) };
}

export { toHex };
