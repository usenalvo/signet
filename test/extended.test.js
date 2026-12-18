import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { scrypt } from '../web/core/scrypt.js';
import { md5, toHex, fromHex } from '../web/core/md5.js';
import { steam, motp, yandex, codeForAccount } from '../web/core/otp.js';
import { base32Decode } from '../web/core/base32.js';
import { makeAccount, parseOtpauthUri, toOtpauthUri } from '../web/core/account.js';
import { importAny, importGoogleMigration, PassphraseRequired } from '../web/core/importers.js';
import { toOtpauthList, toAegisJson, toGoogleMigration } from '../web/core/exporters.js';
import { readZipEntries, readZipEntry } from '../web/core/zip.js';
import { qrMatrix } from '../web/core/qr.js';
import { toBase64, randomBytes, utf8 } from '../web/core/bytes.js';

const fixture = (name) => readFileSync(new URL(`fixtures/${name}`, import.meta.url));
const hex = (b) => Buffer.from(b).toString('hex');

test('scrypt: RFC 7914 §12 vectors', async () => {
  assert.equal(
    hex(await scrypt(new Uint8Array(), new Uint8Array(), 16, 1, 1, 64)),
    '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906',
  );
  assert.equal(
    hex(await scrypt(utf8.encode('password'), utf8.encode('NaCl'), 1024, 8, 16, 64)),
    'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640',
  );
});

test('MD5 (RFC 1321 examples)', () => {
  assert.equal(toHex(md5(utf8.encode(''))), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(toHex(md5(utf8.encode('abc'))), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(toHex(md5(utf8.encode('12345678901234567890123456789012345678901234567890123456789012345678901234567890'))), '57edf4a22be3c955ac49da2e2107b67a');
});

test('Steam Guard: KeePassXC vectors (captured from the Steam app)', async () => {
  const s = base32Decode('63BEDWCQZKTQWPESARIERL5DTTQFCJTK');
  assert.equal(await steam(s, 1511200518_000), 'FR8RV');
  assert.equal(await steam(s, 1511200714_000), '9P3VP');
  const a = parseOtpauthUri('otpauth://totp/test:test@example.com?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&issuer=Valve&algorithm=SHA1&digits=5&period=30&encoder=steam');
  assert.equal(a.type, 'steam');
  assert.equal(await codeForAccount(a, 1511200518_000), 'FR8RV');
});

test('Yandex Key: Aegis vectors', async () => {
  const cases = [
    ['5239', '6SB2IKNM6OBZPAVBVTOHDKS4FAAAAAAADFUTQMBTRY', 1641559648, 'umozdicq'],
    ['7586', 'LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI', 1581064020, 'oactmacq'],
    ['7586', 'LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI', 1581090810, 'wemdwrix'],
    ['5210481216086702', 'JBGSAU4G7IEZG6OY4UAXX62JU4AAAAAAHTSG4HRZPI', 1581091469, 'dfrpywob'],
    ['5210481216086702', 'JBGSAU4G7IEZG6OY4UAXX62JU4AAAAAAHTSG4HRZPI', 1581093059, 'vunyprpd'],
  ];
  for (const [pin, secret, t, want] of cases) assert.equal(await yandex(base32Decode(secret), pin, t * 1000), want);
});

test('mOTP: Aegis vectors', () => {
  assert.equal(motp(fromHex('e3152afee62599c8'), '1234', 165892298_000), 'e7d8b6');
  assert.equal(motp(fromHex('e3152afee62599c8'), '1234', 123456789_000), '4ebfb2');
});

test('new types: model validation and URI round-trip', async () => {
  assert.throws(() => makeAccount({ type: 'motp', issuer: 'x', secret: 'JBSWY3DPEHPK3PXP' }), /PIN/);
  const m = makeAccount({ type: 'motp', issuer: 'Corp', account: 'a', secret: 'JBSWY3DPEHPK3PXP', pin: '1234' });
  assert.deepEqual([m.digits, m.period, m.algorithm], [6, 10, 'MD5']);
  const back = parseOtpauthUri(toOtpauthUri(m));
  assert.equal(back.pin, '1234');
  assert.equal(await codeForAccount(back, 1e12), await codeForAccount(m, 1e12));
  const s = makeAccount({ type: 'steam', issuer: 'Steam', account: 'a', secret: '63BEDWCQZKTQWPESARIERL5DTTQFCJTK', digits: 6 });
  assert.equal(s.digits, 5);
  assert.match(toOtpauthUri(s), /^otpauth:\/\/totp\/.*encoder=steam/);
});

test('ZIP: reads bsdtar AES-256, AES-128 and ZipCrypto archives', async () => {
  const expected = JSON.parse(fixture('raivo-otp-export.json'));
  for (const f of ['raivo-aes256.zip', 'raivo-aes128.zip', 'raivo-zipcrypto.zip']) {
    const zip = readZipEntries(fixture(f));
    const out = JSON.parse(utf8.decode(await readZipEntry(zip, zip.entries[0], 'raivo pass')));
    assert.deepEqual(out, expected, f);
    await assert.rejects(readZipEntry(zip, zip.entries[0], 'wrong'), /Wrong password/, f);
  }
});

test('Raivo ZIP import through importAny', async () => {
  const bytes = new Uint8Array(fixture('raivo-aes256.zip'));
  await assert.rejects(importAny(bytes), PassphraseRequired);
  await assert.rejects(importAny(bytes, { passphrase: 'nope' }), /Wrong password/);
  const r = await importAny(bytes, { passphrase: 'raivo pass' });
  assert.equal(r.format, 'Raivo');
  assert.deepEqual(r.accounts.map((a) => a.issuer), ['Dropbox', 'Legacy VPN', 'Kraken']);
  assert.equal(r.accounts[1].type, 'hotp');
  assert.equal(r.accounts[1].counter, 5);
  assert.equal(r.accounts[0].pinned, true);
});

async function makeEncryptedAegis(db, password) {
  const subtle = globalThis.crypto.subtle;
  const master = randomBytes(32);
  const salt = randomBytes(32);
  const slotNonce = randomBytes(12);
  const dbNonce = randomBytes(12);
  const kek = await subtle.importKey('raw', await scrypt(utf8.encode(password), salt, 32768, 8, 1, 32), 'AES-GCM', false, ['encrypt']);
  const wrapped = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: slotNonce }, kek, master));
  const mk = await subtle.importKey('raw', master, 'AES-GCM', false, ['encrypt']);
  const enc = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: dbNonce }, mk, utf8.encode(JSON.stringify(db))));
  return {
    version: 1,
    header: {
      slots: [
        { type: 2, uuid: 'bio', key: '00', key_params: { nonce: '00', tag: '00' } },
        { type: 1, uuid: 'pw', key: hex(wrapped.subarray(0, 32)), key_params: { nonce: hex(slotNonce), tag: hex(wrapped.subarray(32)) }, n: 32768, r: 8, p: 1, salt: hex(salt), repaired: true },
      ],
      params: { nonce: hex(dbNonce), tag: hex(enc.subarray(enc.length - 16)) },
    },
    db: toBase64(enc.subarray(0, enc.length - 16)),
  };
}

test('encrypted Aegis vault import, including Steam/mOTP/Yandex entries', async () => {
  const db = {
    version: 3,
    groups: [{ uuid: 'g', name: 'Games' }],
    entries: [
      { type: 'steam', name: 'gabe', issuer: 'Steam', groups: ['g'], info: { secret: '63BEDWCQZKTQWPESARIERL5DTTQFCJTK', algo: 'SHA1', digits: 5, period: 30 } },
      { type: 'yandex', name: 'y', issuer: 'Yandex', info: { secret: '6SB2IKNM6OBZPAVBVTOHDKS4FAAAAAAADFUTQMBTRY', algo: 'SHA256', digits: 8, period: 30, pin: '5239' } },
      { type: 'motp', name: 'm', issuer: 'Corp', info: { secret: base32FromHex('e3152afee62599c8'), algo: 'MD5', digits: 6, period: 10, pin: '1234' } },
    ],
  };
  const file = JSON.stringify(await makeEncryptedAegis(db, 'aegis pw'));
  await assert.rejects(importAny(file), PassphraseRequired);
  await assert.rejects(importAny(file, { passphrase: 'wrong' }), /Wrong password/);
  const r = await importAny(file, { passphrase: 'aegis pw' });
  assert.equal(r.format, 'Aegis');
  assert.equal(r.accounts.length, 3);
  assert.deepEqual(r.accounts[0].tags, ['Games']);
  assert.equal(await codeForAccount(r.accounts[0], 1511200518_000), 'FR8RV');
  assert.equal(await codeForAccount(r.accounts[1], 1641559648_000), 'umozdicq');
  assert.equal(await codeForAccount(r.accounts[2], 165892298_000), 'e7d8b6');
});

function base32FromHex(h) {
  const bytes = fromHex(h);
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) { out += A[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits) out += A[(value << (5 - bits)) & 31];
  return out;
}

const sample = () => [
  makeAccount({ issuer: 'GitHub', account: 'octocat', secret: 'JBSWY3DPEHPK3PXP', tags: ['Work'], pinned: true }),
  makeAccount({ issuer: 'Big Corp', account: 'a b', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', algorithm: 'SHA256', digits: 8 }),
  makeAccount({ type: 'hotp', issuer: 'VPN', account: 'ada', secret: 'MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U', counter: 42 }),
  makeAccount({ type: 'steam', issuer: 'Steam', account: 'gabe', secret: '63BEDWCQZKTQWPESARIERL5DTTQFCJTK' }),
];
const essence = (a) => [a.type, a.issuer, a.account, a.secret, a.algorithm, a.digits, a.period, a.type === 'hotp' ? a.counter : 0].join('|');

test('export: otpauth list and Aegis JSON re-import losslessly', async () => {
  const accounts = sample();
  for (const text of [toOtpauthList(accounts), toAegisJson(accounts)]) {
    const r = await importAny(text);
    assert.deepEqual(r.accounts.map(essence), accounts.map(essence));
    assert.equal(r.skipped.length, 0);
  }
  const aegis = await importAny(toAegisJson(accounts));
  assert.deepEqual(aegis.accounts[0].tags, ['Work']);
  assert.equal(aegis.accounts[0].pinned, true);
});

test('export: Google Authenticator migration QR payloads round-trip', () => {
  const accounts = sample();
  const { uris, skipped } = toGoogleMigration(accounts, 2);
  assert.deepEqual(skipped.map((a) => a.type), ['steam']);
  assert.equal(uris.length, 2);
  const back = uris.flatMap((u) => importGoogleMigration(u).accounts);
  assert.deepEqual(back.map(essence), accounts.slice(0, 3).map(essence));
  assert.deepEqual(importGoogleMigration(uris[1]).batch, { index: 1, size: 2 });
});

test('QR encoder output decodes with jsQR', () => {
  const jsQR = createRequire(import.meta.url)('jsqr');
  const { uris } = toGoogleMigration(sample(), 8);
  for (const text of [toOtpauthUri(sample()[1]), uris[0]]) {
    const m = qrMatrix(text);
    const scale = 4, pad = 16, n = m.length * scale + pad * 2;
    const px = new Uint8ClampedArray(n * n * 4).fill(255);
    m.forEach((row, y) => row.forEach((d, x) => {
      if (!d) return;
      for (let i = 0; i < scale; i++) for (let j = 0; j < scale; j++) {
        const o = ((pad + y * scale + i) * n + pad + x * scale + j) * 4;
        px[o] = px[o + 1] = px[o + 2] = 0;
      }
    }));
    assert.equal(jsQR(px, n, n)?.data, text);
  }
});
