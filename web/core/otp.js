// HOTP (RFC 4226) and TOTP (RFC 6238), implemented on Web Crypto HMAC.
// Works unchanged in browsers and in Node >= 20 (globalThis.crypto).

import { base32Decode } from './base32.js';
import { md5, toHex } from './md5.js';

export const ALGORITHMS = Object.freeze({
  SHA1: 'SHA-1',
  SHA256: 'SHA-256',
  SHA512: 'SHA-512',
});

export function normalizeAlgorithm(alg) {
  const a = String(alg ?? 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!(a in ALGORITHMS)) throw new Error(`Unsupported algorithm “${alg}”.`);
  return a;
}

const subtle = globalThis.crypto.subtle;
const keyCache = new Map(); // key: alg + secret bytes (memory only, cleared on lock)

export function clearKeyCache() {
  keyCache.clear();
}

async function hmacKey(secret, algorithm) {
  const cacheKey = algorithm + ':' + Array.prototype.join.call(secret, ',');
  let key = keyCache.get(cacheKey);
  if (!key) {
    key = await subtle.importKey(
      'raw',
      secret,
      { name: 'HMAC', hash: ALGORITHMS[algorithm] },
      false,
      ['sign'],
    );
    keyCache.set(cacheKey, key);
  }
  return key;
}

function counterBytes(counter) {
  let c = BigInt(counter);
  if (c < 0n) throw new Error('Counter must not be negative.');
  const msg = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    msg[i] = Number(c & 0xffn);
    c >>= 8n;
  }
  return msg;
}

/**
 * RFC 4226 HOTP.
 * @param {Uint8Array} secret raw key bytes
 * @param {number|bigint} counter moving factor
 */
export async function hotp(secret, counter, { algorithm = 'SHA1', digits = 6 } = {}) {
  const alg = normalizeAlgorithm(algorithm);
  if (!Number.isInteger(digits) || digits < 6 || digits > 10) {
    throw new Error('Digits must be between 6 and 10.');
  }
  const key = await hmacKey(secret, alg);
  const h = new Uint8Array(await subtle.sign('HMAC', key, counterBytes(counter)));
  // Dynamic truncation (RFC 4226 §5.3)
  const offset = h[h.length - 1] & 0x0f;
  const binary =
    ((h[offset] & 0x7f) * 0x1000000) +
    (h[offset + 1] << 16) +
    (h[offset + 2] << 8) +
    h[offset + 3];
  return String(binary % 10 ** digits).padStart(digits, '0');
}

export function totpCounter(timeMs, period = 30, t0 = 0) {
  if (!Number.isInteger(period) || period <= 0) throw new Error('Period must be a positive integer.');
  return Math.floor((Math.floor(timeMs / 1000) - t0) / period);
}

export function secondsRemaining(timeMs, period = 30) {
  const elapsed = (timeMs / 1000) % period;
  return period - elapsed;
}

/** RFC 6238 TOTP. */
export async function totp(secret, timeMs, { algorithm = 'SHA1', digits = 6, period = 30 } = {}) {
  return hotp(secret, totpCounter(timeMs, period), { algorithm, digits });
}

// ---- Non-RFC schemes ------------------------------------------------------

async function truncated31(secret, counter, algorithm) {
  const key = await hmacKey(secret, algorithm);
  const h = new Uint8Array(await subtle.sign('HMAC', key, counterBytes(counter)));
  const offset = h[h.length - 1] & 0x0f;
  return ((h[offset] & 0x7f) * 0x1000000) + (h[offset + 1] << 16) + (h[offset + 2] << 8) + h[offset + 3];
}

const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';

/** Steam Guard: TOTP-SHA1/30s, rendered as 5 characters from Steam's alphabet. */
export async function steam(secret, timeMs) {
  let v = await truncated31(secret, totpCounter(timeMs, 30), 'SHA1');
  let out = '';
  for (let i = 0; i < 5; i++) {
    out += STEAM_ALPHABET[v % 26];
    v = Math.floor(v / 26);
  }
  return out;
}

/** Mobile-OTP (motp.sourceforge.net): md5(epoch/10 + hex(secret) + pin), first 6 hex digits. */
export function motp(secret, pin, timeMs, { period = 10, digits = 6 } = {}) {
  const hex = toHex(secret);
  const t = Math.floor(timeMs / 1000 / period);
  return toHex(md5(new TextEncoder().encode(`${t}${hex}${pin}`))).slice(0, digits);
}

/** Yandex.Key: HMAC-SHA256 keyed by SHA-256(pin || secret[0..16]), 8 lowercase letters. */
export async function yandex(secret, pin, timeMs, { period = 30, digits = 8 } = {}) {
  const material = new Uint8Array([...new TextEncoder().encode(pin), ...secret.subarray(0, 16)]);
  let keyHash = new Uint8Array(await subtle.digest('SHA-256', material));
  if (keyHash[0] === 0) keyHash = keyHash.subarray(1);
  const key = await subtle.importKey('raw', keyHash, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const h = new Uint8Array(await subtle.sign('HMAC', key, counterBytes(totpCounter(timeMs, period))));
  const offset = h[h.length - 1] & 0x0f;
  h[offset] &= 0x7f;
  let v = 0n;
  for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(h[offset + i]);
  v %= 26n ** BigInt(digits);
  const chars = new Array(digits);
  for (let i = digits - 1; i >= 0; i--) {
    chars[i] = String.fromCharCode(97 + Number(v % 26n));
    v /= 26n;
  }
  return chars.join('');
}

export const TIME_BASED = new Set(['totp', 'steam', 'motp', 'yandex']);

/** Code for a stored account object (base32 secret). */
export async function codeForAccount(account, timeMs = Date.now(), offsetSteps = 0) {
  const secret = base32Decode(account.secret);
  const period = account.period ?? 30;
  const t = timeMs + offsetSteps * period * 1000;
  switch (account.type) {
    case 'hotp':
      return hotp(secret, account.counter ?? 0, { algorithm: account.algorithm, digits: account.digits });
    case 'steam':
      return steam(secret, t);
    case 'motp':
      return motp(secret, account.pin ?? '', t, { period, digits: account.digits });
    case 'yandex':
      return yandex(secret, account.pin ?? '', t, { period, digits: account.digits });
    default:
      return hotp(secret, totpCounter(timeMs, period) + offsetSteps, { algorithm: account.algorithm, digits: account.digits });
  }
}

// ---- Self-test against the RFC appendices --------------------------------

const enc = (s) => new TextEncoder().encode(s);

export const RFC4226_VECTORS = [
  '755224', '287082', '359152', '969429', '338314',
  '254676', '287922', '162583', '399871', '520489',
];

export const RFC6238_SEEDS = {
  SHA1: enc('12345678901234567890'),
  SHA256: enc('12345678901234567890123456789012'),
  SHA512: enc('1234567890123456789012345678901234567890123456789012345678901234'),
};

export const RFC6238_VECTORS = [
  // time (s), SHA1, SHA256, SHA512
  [59, '94287082', '46119246', '90693936'],
  [1111111109, '07081804', '68084774', '25091201'],
  [1111111111, '14050471', '67062674', '99943326'],
  [1234567890, '89005924', '91819424', '93441116'],
  [2000000000, '69279037', '90698825', '38618901'],
  [20000000000, '65353130', '77737706', '47863826'],
];

/** Runs every RFC 4226 Appendix D and RFC 6238 Appendix B vector. */
export async function selfTest() {
  const failures = [];
  const seed = RFC6238_SEEDS.SHA1;
  for (let i = 0; i < RFC4226_VECTORS.length; i++) {
    const got = await hotp(seed, i, { algorithm: 'SHA1', digits: 6 });
    if (got !== RFC4226_VECTORS[i]) failures.push(`HOTP count=${i}: got ${got}, want ${RFC4226_VECTORS[i]}`);
  }
  for (const [t, ...want] of RFC6238_VECTORS) {
    const algs = ['SHA1', 'SHA256', 'SHA512'];
    for (let i = 0; i < algs.length; i++) {
      const got = await totp(RFC6238_SEEDS[algs[i]], t * 1000, { algorithm: algs[i], digits: 8, period: 30 });
      if (got !== want[i]) failures.push(`TOTP ${algs[i]} t=${t}: got ${got}, want ${want[i]}`);
    }
  }
  return { ok: failures.length === 0, total: RFC4226_VECTORS.length + RFC6238_VECTORS.length * 3, failures };
}
