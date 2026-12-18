// The account model and otpauth:// URI parsing/generation.
// Key URI format: https://github.com/google/google-authenticator/wiki/Key-Uri-Format

import { base32Decode, normalizeBase32 } from './base32.js';
import { normalizeAlgorithm } from './otp.js';
import { randomId } from './bytes.js';

export const DEFAULTS = Object.freeze({ type: 'totp', algorithm: 'SHA1', digits: 6, period: 30, counter: 0 });

/** Validates and normalizes a partial account; throws a readable Error. */
export function makeAccount(input, { keepId = false } = {}) {
  const type = String(input.type ?? DEFAULTS.type).toLowerCase();
  if (type !== 'totp' && type !== 'hotp') throw new Error(`Unsupported OTP type “${input.type}”.`);
  const secret = normalizeBase32(input.secret);
  base32Decode(secret); // throws if invalid
  const digits = Number(input.digits ?? DEFAULTS.digits);
  if (![6, 7, 8].includes(digits)) throw new Error('Digits must be 6, 7 or 8.');
  const period = Number(input.period ?? DEFAULTS.period);
  if (!Number.isInteger(period) || period < 1 || period > 3600) throw new Error('Period must be between 1 and 3600 seconds.');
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
    algorithm: normalizeAlgorithm(input.algorithm ?? DEFAULTS.algorithm),
    digits,
    period,
    counter,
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
  const m = /^otpauth:\/\/(totp|hotp)\/([^?#]*)(?:\?([^#]*))?/i.exec(String(uri).trim());
  if (!m) throw new Error('That isn’t an otpauth:// link.');
  const type = m[1].toLowerCase();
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
  return makeAccount({
    type,
    issuer: params.get('issuer') ?? labelIssuer,
    account,
    secret,
    algorithm: params.get('algorithm') ?? undefined,
    digits: params.get('digits') ?? undefined,
    period: params.get('period') ?? undefined,
    counter: params.get('counter') ?? undefined,
  });
}

/** Generates a canonical otpauth:// URI for an account. */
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
  // URLSearchParams encodes spaces as '+', which some apps read literally.
  return `otpauth://${a.type}/${label}?${params.toString().replace(/\+/g, '%20')}`;
}

/** Identity used to skip duplicates on import. */
export function accountFingerprint(a) {
  return [a.type, normalizeBase32(a.secret), (a.issuer || '').toLowerCase(), (a.account || '').toLowerCase()].join('|');
}
