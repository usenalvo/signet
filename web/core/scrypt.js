// scrypt (RFC 7914), needed to open encrypted Aegis vaults. Web Crypto has no
// scrypt, so this is a straightforward implementation: PBKDF2-HMAC-SHA256 (one
// iteration, built on SHA-256 digests so empty passwords work) around ROMix
// with Salsa20/8. Verified against the RFC 7914 §12 test vectors.

const subtle = globalThis.crypto.subtle;

async function sha256(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    buf.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await subtle.digest('SHA-256', buf));
}

/** HMAC-SHA256 from plain digests (Web Crypto rejects zero-length HMAC keys). */
async function hmacSha256Factory(key) {
  let k = key.length > 64 ? await sha256(key) : key;
  const block = new Uint8Array(64);
  block.set(k);
  const ipad = block.map((b) => b ^ 0x36);
  const opad = block.map((b) => b ^ 0x5c);
  return async (msg) => sha256(opad, await sha256(ipad, msg));
}

/** PBKDF2-HMAC-SHA256 with c = 1 (all scrypt needs). */
async function pbkdf2Once(password, salt, dkLen) {
  const hmac = await hmacSha256Factory(password);
  const out = new Uint8Array(dkLen);
  const blocks = Math.ceil(dkLen / 32);
  const jobs = [];
  for (let i = 1; i <= blocks; i++) {
    const msg = new Uint8Array(salt.length + 4);
    msg.set(salt);
    new DataView(msg.buffer).setUint32(salt.length, i);
    jobs.push(hmac(msg));
  }
  const results = await Promise.all(jobs);
  results.forEach((r, i) => out.set(r.subarray(0, Math.min(32, dkLen - i * 32)), i * 32));
  return out;
}

const R = (a, b) => (a << b) | (a >>> (32 - b));

function salsa20_8(B) {
  const x = B.slice();
  for (let i = 0; i < 8; i += 2) {
    x[4] ^= R(x[0] + x[12], 7); x[8] ^= R(x[4] + x[0], 9);
    x[12] ^= R(x[8] + x[4], 13); x[0] ^= R(x[12] + x[8], 18);
    x[9] ^= R(x[5] + x[1], 7); x[13] ^= R(x[9] + x[5], 9);
    x[1] ^= R(x[13] + x[9], 13); x[5] ^= R(x[1] + x[13], 18);
    x[14] ^= R(x[10] + x[6], 7); x[2] ^= R(x[14] + x[10], 9);
    x[6] ^= R(x[2] + x[14], 13); x[10] ^= R(x[6] + x[2], 18);
    x[3] ^= R(x[15] + x[11], 7); x[7] ^= R(x[3] + x[15], 9);
    x[11] ^= R(x[7] + x[3], 13); x[15] ^= R(x[11] + x[7], 18);
    x[1] ^= R(x[0] + x[3], 7); x[2] ^= R(x[1] + x[0], 9);
    x[3] ^= R(x[2] + x[1], 13); x[0] ^= R(x[3] + x[2], 18);
    x[6] ^= R(x[5] + x[4], 7); x[7] ^= R(x[6] + x[5], 9);
    x[4] ^= R(x[7] + x[6], 13); x[5] ^= R(x[4] + x[7], 18);
    x[11] ^= R(x[10] + x[9], 7); x[8] ^= R(x[11] + x[10], 9);
    x[9] ^= R(x[8] + x[11], 13); x[10] ^= R(x[9] + x[8], 18);
    x[12] ^= R(x[15] + x[14], 7); x[13] ^= R(x[12] + x[15], 9);
    x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18);
  }
  for (let i = 0; i < 16; i++) B[i] = (B[i] + x[i]) | 0;
}

function blockMix(B, Y, r) {
  const X = B.slice((2 * r - 1) * 16, 2 * r * 16);
  for (let i = 0; i < 2 * r; i++) {
    for (let j = 0; j < 16; j++) X[j] ^= B[i * 16 + j];
    salsa20_8(X);
    // Even blocks go to the first half of Y, odd blocks to the second.
    Y.set(X, ((i >> 1) + (i & 1) * r) * 16);
  }
  B.set(Y);
}

function roMix(block, N, r) {
  const words = 32 * r;
  const X = new Uint32Array(words);
  const dv = new DataView(block.buffer, block.byteOffset, block.byteLength);
  for (let i = 0; i < words; i++) X[i] = dv.getUint32(i * 4, true);
  const V = new Uint32Array(words * N);
  const Y = new Uint32Array(words);
  for (let i = 0; i < N; i++) {
    V.set(X, i * words);
    blockMix(X, Y, r);
  }
  for (let i = 0; i < N; i++) {
    const j = X[(2 * r - 1) * 16] & (N - 1);
    for (let k = 0; k < words; k++) X[k] ^= V[j * words + k];
    blockMix(X, Y, r);
  }
  for (let i = 0; i < words; i++) dv.setUint32(i * 4, X[i], true);
}

export async function scrypt(password, salt, N, r, p, dkLen) {
  if (!Number.isInteger(N) || N < 2 || (N & (N - 1)) !== 0) throw new Error('scrypt N must be a power of two.');
  if (N > 2 ** 20 || r > 32 || p > 16) throw new Error('scrypt parameters are too large.');
  const B = await pbkdf2Once(password, salt, p * 128 * r);
  for (let i = 0; i < p; i++) roMix(B.subarray(i * 128 * r, (i + 1) * 128 * r), N, r);
  return pbkdf2Once(password, B, dkLen);
}
