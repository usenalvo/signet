// The account model and otpauth:// URI parsing/generation.
// Key URI format: https://github.com/google/google-authenticator/wiki/Key-Uri-Format

import { base32Decode, normalizeBase32 } from './base32.js';
import { normalizeAlgorithm } from './otp.js';
import { randomId } from './bytes.js';

export const DEFAULTS = Object.freeze({ type: 'totp', algorithm: 'SHA1', digits: 6, period: 30, counter: 0 });

export const TYPES = ['totp', 'hotp', 'steam', 'motp', 'yandex'];

/** Fixed parameters for the non-RFC schemes. */
export const FIXED = Object.freeze({
  steam: { algorithm: 'SHA1', digits: 5, period: 30 },
  motp: { algorithm: 'MD5', digits: 6, period: 10 },
  yandex: { algorithm: 'SHA256', digits: 8, period: 30 },
});

export const TYPE_LABELS = { totp: 'Time-based', hotp: 'Counter-based', steam: 'Steam Guard', motp: 'mOTP', yandex: 'Yandex Key' };

export const needsPin = (type) => type === 'motp' || type === 'yandex';

/** Validates and normalizes a partial account; throws a readable Error. */
export function makeAccount(input, { keepId = false } = {}) {
  const type = String(input.type ?? DEFAULTS.type).toLowerCase();
  if (!TYPES.includes(type)) throw new Error(`Unsupported OTP type “${input.type}”.`);
  const secret = normalizeBase32(input.secret);
  const raw = base32Decode(secret); // throws if invalid
  if (type === 'yandex' && raw.length < 16) throw new Error('Yandex secrets must be at least 16 bytes.');
  const fixed = FIXED[type];
  const digits = fixed ? fixed.digits : Number(input.digits ?? DEFAULTS.digits);
  if (!fixed && ![6, 7, 8].includes(digits)) throw new Error('Digits must be 6, 7 or 8.');
  const period = fixed ? fixed.period : Number(input.period ?? DEFAULTS.period);
  if (!Number.isInteger(period) || period < 1 || period > 3600) throw new Error('Period must be between 1 and 3600 seconds.');
  const pin = needsPin(type) ? String(input.pin ?? '') : undefined;
  if (needsPin(type) && !pin) throw new Error(`${TYPE_LABELS[type]} accounts need a PIN.`);
  const counter = Number(input.counter ?? 0);
  if (!Number.isSafeInteger(counter) || counter < 0) throw new Error('Counter must be a non-negative integer.');
  const issuer = String(input.issuer ?? '').trim();
  const account = String(input.account ?? '').trim();
  if (!issuer && !account) throw new Error('Add an issuer or an account name.');
  const now = Date.now();
  return {
    id: keepId && input.id ? input.id : randomId(),
    type,
    issuer,
    account,
    secret,
    algorithm: fixed ? fixed.algorithm : normalizeAlgorithm(input.algorithm ?? DEFAULTS.algorithm),
    digits,
    period,
    counter,
    ...(pin !== undefined ? { pin } : {}),
    tags: normalizeTags(input.tags),
    pinned: Boolean(input.pinned),
    order: Number.isFinite(input.order) ? input.order : now,
    createdAt: input.createdAt ?? now,
    updatedAt: now,
    deletedAt: input.deletedAt ?? null,
  };
}

export function normalizeTags(tags) {
  const list = Array.isArray(tags) ? tags : String(tags ?? '').split(',');
  const seen = new Set();
  const out = [];
  for (const t of list) {
    const v = String(t).trim().replace(/\s+/g, ' ').slice(0, 40);
    if (v && !seen.has(v.toLowerCase())) {
      seen.add(v.toLowerCase());
      out.push(v);
    }
  }
  return out;
}

/** Parses an otpauth://totp|hotp/ URI into an account (not yet saved). */
export function parseOtpauthUri(uri) {
  const m = /^otpauth:\/\/(totp|hotp|steam|motp|yandex)\/([^?#]*)(?:\?([^#]*))?/i.exec(String(uri).trim());
  if (!m) throw new Error('That isn’t an otpauth:// link.');
  let type = m[1].toLowerCase();
  let label = '';
  try {
    label = decodeURIComponent(m[2]);
  } catch {
    label = m[2];
  }
  const params = new URLSearchParams(m[3] ?? '');
  let labelIssuer = '';
  let account = label;
  const colon = label.indexOf(':');
  if (colon >= 0) {
    labelIssuer = label.slice(0, colon).trim();
    account = label.slice(colon + 1).trim();
  }
  const secret = params.get('secret');
  if (!secret) throw new Error('The link has no secret.');
  if (type === 'hotp' && params.get('counter') == null) throw new Error('HOTP links must include a counter.');
  // KeePassXC and others mark Steam as totp + encoder=steam.
  if (type === 'totp' && params.get('encoder')?.toLowerCase() === 'steam') type = 'steam';
  return makeAccount({
    type,
    issuer: params.get('issuer') ?? labelIssuer,
    account,
    secret,
    algorithm: params.get('algorithm') ?? undefined,
    digits: params.get('digits') ?? undefined,
    period: params.get('period') ?? undefined,
    counter: params.get('counter') ?? undefined,
    pin: params.get('pin') ?? undefined,
  });
}

/**
 * Generates an otpauth:// URI for an account. Steam uses the widely read
 * totp + encoder=steam form; mOTP and Yandex use Aegis's type names and carry
 * the PIN, since the code can't be generated without it.
 */
export function toOtpauthUri(a) {
  const enc = encodeURIComponent;
  const label = a.issuer ? `${enc(a.issuer)}:${enc(a.account)}` : enc(a.account);
  const params = new URLSearchParams();
  params.set('secret', a.secret);
  if (a.issuer) params.set('issuer', a.issuer);
  params.set('algorithm', a.algorithm);
  params.set('digits', String(a.digits));
  if (a.type === 'hotp') params.set('counter', String(a.counter ?? 0));
  else params.set('period', String(a.period));
  if (a.type === 'steam') params.set('encoder', 'steam');
  if (needsPin(a.type)) params.set('pin', a.pin ?? '');
  const scheme = a.type === 'steam' ? 'totp' : a.type;
  // URLSearchParams encodes spaces as '+', which some apps read literally.
  return `otpauth://${scheme}/${label}?${params.toString().replace(/\+/g, '%20')}`;
}

/** Identity used to skip duplicates on import. */
export function accountFingerprint(a) {
  return [a.type, normalizeBase32(a.secret), (a.issuer || '').toLowerCase(), (a.account || '').toLowerCase()].join('|');
}
