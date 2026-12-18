// Minimal ZIP reader for importing Raivo's password-protected export.
// Supports stored and deflated entries, traditional PKWARE encryption
// ("ZipCrypto") and WinZip AES (AE-1/AE-2, AES-128/192/256). Inflate uses the
// platform's DecompressionStream; AES uses Web Crypto.

const subtle = globalThis.crypto.subtle;
const MAX_ENTRY = 16 * 1024 * 1024;

export class ZipPasswordError extends Error {
  constructor(message = 'Wrong password for this ZIP file.') {
    super(message);
    this.name = 'ZipPasswordError';
  }
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(bytes, crc = 0xffffffff) {
  for (const b of bytes) crc = CRC_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8);
  return crc;
}
export const crc32Final = (bytes) => (crc32(bytes) ^ 0xffffffff) >>> 0;

/** Lists entries from the central directory. */
export function readZipEntries(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 0xffff); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('This isn’t a ZIP file.');
  const count = dv.getUint16(eocd + 10, true);
  let p = dv.getUint32(eocd + 16, true);
  const entries = [];
  const dec = new TextDecoder();
  for (let n = 0; n < count; n++) {
    if (dv.getUint32(p, true) !== 0x02014b50) throw new Error('Damaged ZIP central directory.');
    const flags = dv.getUint16(p + 8, true);
    const method = dv.getUint16(p + 10, true);
    const modTime = dv.getUint16(p + 12, true);
    const crc = dv.getUint32(p + 16, true);
    const compSize = dv.getUint32(p + 20, true);
    const size = dv.getUint32(p + 24, true);
    const nameLen = dv.getUint16(p + 28, true);
    const extraLen = dv.getUint16(p + 30, true);
    const commentLen = dv.getUint16(p + 32, true);
    const localOffset = dv.getUint32(p + 42, true);
    const name = dec.decode(bytes.subarray(p + 46, p + 46 + nameLen));
    const extra = bytes.subarray(p + 46 + nameLen, p + 46 + nameLen + extraLen);
    entries.push({ name, flags, method, modTime, crc, compSize, size, localOffset, extra });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return { bytes, dv, entries };
}

function aesExtra(extra) {
  const dv = new DataView(extra.buffer, extra.byteOffset, extra.byteLength);
  for (let i = 0; i + 4 <= extra.length; ) {
    const id = dv.getUint16(i, true);
    const len = dv.getUint16(i + 2, true);
    if (id === 0x9901 && len >= 7) {
      return { version: dv.getUint16(i + 4, true), strength: extra[i + 8], method: dv.getUint16(i + 9, true) };
    }
    i += 4 + len;
  }
  return null;
}

async function inflateRaw(data) {
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

// ---- Traditional PKWARE encryption ------------------------------------------

function zipCryptoDecrypt(data, password, checkByte) {
  let k0 = 0x12345678, k1 = 0x23456789, k2 = 0x34567890;
  const update = (c) => {
    k0 = CRC_TABLE[(k0 ^ c) & 0xff] ^ (k0 >>> 8);
    k1 = (k1 + (k0 & 0xff)) >>> 0;
    k1 = (Math.imul(k1, 134775813) + 1) >>> 0;
    k2 = CRC_TABLE[(k2 ^ (k1 >>> 24)) & 0xff] ^ (k2 >>> 8);
  };
  for (const c of password) update(c);
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) {
    const t = (k2 | 2) & 0xffff;
    const p = data[i] ^ ((Math.imul(t, t ^ 1) >>> 8) & 0xff);
    out[i] = p;
    update(p);
  }
  if (out[11] !== checkByte) throw new ZipPasswordError();
  return out.subarray(12);
}

// ---- WinZip AES ---------------------------------------------------------------

async function winzipAesDecrypt(data, password, strength) {
  const keyLen = { 1: 16, 2: 24, 3: 32 }[strength];
  if (!keyLen) throw new Error('Unsupported ZIP AES strength.');
  const saltLen = keyLen / 2;
  const salt = data.subarray(0, saltLen);
  const verifier = data.subarray(saltLen, saltLen + 2);
  const cipher = data.subarray(saltLen + 2, data.length - 10);
  const auth = data.subarray(data.length - 10);

  const base = await subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits']);
  const derived = new Uint8Array(
    await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-1', salt, iterations: 1000 }, base, (2 * keyLen + 2) * 8),
  );
  if (derived[2 * keyLen] !== verifier[0] || derived[2 * keyLen + 1] !== verifier[1]) throw new ZipPasswordError();

  const macKey = await subtle.importKey('raw', derived.subarray(keyLen, 2 * keyLen), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const mac = new Uint8Array(await subtle.sign('HMAC', macKey, cipher)).subarray(0, 10);
  if (mac.some((b, i) => b !== auth[i])) throw new Error('The ZIP entry failed its integrity check.');

  // WinZip uses a little-endian 128-bit counter starting at 1; Web Crypto's
  // AES-CTR counts big-endian, so each 16-byte keystream block is generated
  // from its own counter block.
  const aesKey = await subtle.importKey('raw', derived.subarray(0, keyLen), 'AES-CTR', false, ['encrypt']);
  const blocks = Math.ceil(cipher.length / 16);
  const zero = new Uint8Array(16);
  const jobs = [];
  for (let i = 0; i < blocks; i++) {
    const counter = new Uint8Array(16);
    let v = i + 1;
    for (let j = 0; v > 0 && j < 8; j++, v = Math.floor(v / 256)) counter[j] = v & 0xff;
    jobs.push(subtle.encrypt({ name: 'AES-CTR', counter, length: 64 }, aesKey, zero));
  }
  const stream = await Promise.all(jobs);
  const out = new Uint8Array(cipher.length);
  for (let i = 0; i < cipher.length; i++) out[i] = cipher[i] ^ new Uint8Array(stream[i >> 4])[i & 15];
  return out;
}

/** Reads one entry; `password` is a string or null. */
export async function readZipEntry(zip, entry, password = null) {
  const { bytes, dv } = zip;
  const lp = entry.localOffset;
  if (dv.getUint32(lp, true) !== 0x04034b50) throw new Error('Damaged ZIP entry.');
  const start = lp + 30 + dv.getUint16(lp + 26, true) + dv.getUint16(lp + 28, true);
  if (entry.compSize > MAX_ENTRY || entry.size > MAX_ENTRY) throw new Error('ZIP entry is too large.');
  let data = bytes.subarray(start, start + entry.compSize);
  let method = entry.method;
  const encrypted = entry.flags & 1;
  const pw = password == null ? null : new TextEncoder().encode(password);
  let checkCrc = true;

  if (encrypted) {
    if (!pw) throw new ZipPasswordError('This ZIP file is password-protected.');
    if (method === 99) {
      const aes = aesExtra(entry.extra);
      if (!aes) throw new Error('Damaged ZIP AES header.');
      data = await winzipAesDecrypt(data, pw, aes.strength);
      method = aes.method;
      checkCrc = aes.version === 1; // AE-2 stores no CRC
    } else {
      const check = entry.flags & 8 ? (entry.modTime >>> 8) & 0xff : entry.crc >>> 24;
      data = zipCryptoDecrypt(data, pw, check);
    }
  }
  let out;
  if (method === 0) out = data.slice();
  else if (method === 8) out = await inflateRaw(data);
  else throw new Error(`Unsupported ZIP compression method ${method}.`);
  if (checkCrc && crc32Final(out) !== entry.crc) {
    throw encrypted ? new ZipPasswordError() : new Error('The ZIP entry is damaged (CRC mismatch).');
  }
  return out;
}

export const isZip = (bytes) => bytes.length > 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
