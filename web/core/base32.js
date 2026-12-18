// RFC 4648 base32 (standard alphabet). Decoding is lenient about case,
// whitespace, hyphens and missing padding, because that is how secrets are
// shown to people; it is strict about the alphabet itself.

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const LOOKUP = new Map([...ALPHABET].map((c, i) => [c, i]));

export function normalizeBase32(input) {
  return String(input ?? '')
    .toUpperCase()
    .replace(/[\s-]/g, '')
    .replace(/=+$/, '');
}

export function base32Decode(input) {
  const s = normalizeBase32(input);
  if (s.length === 0) throw new Error('The secret key is empty.');
  // Lengths of 1, 3 or 6 (mod 8) can't come from a whole number of bytes.
  if ([1, 3, 6].includes(s.length % 8)) {
    throw new Error('The secret key has an invalid length.');
  }
  const out = new Uint8Array(Math.floor((s.length * 5) / 8));
  let bits = 0;
  let value = 0;
  let idx = 0;
  for (const ch of s) {
    const v = LOOKUP.get(ch);
    if (v === undefined) {
      throw new Error(`The secret key contains an invalid character (“${ch}”).`);
    }
    value = ((value << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out[idx++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  return out;
}

export function base32Encode(bytes, { padding = true } = {}) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  let bits = 0;
  let value = 0;
  for (const b of data) {
    value = ((value << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  if (padding) while (out.length % 8 !== 0) out += '=';
  return out;
}

export function isValidBase32(input) {
  try {
    return base32Decode(input).length > 0;
  } catch {
    return false;
  }
}
