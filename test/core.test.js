import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseOtpauthUri, toOtpauthUri, makeAccount } from '../web/core/account.js';
import { encryptExport, decryptExport, generateDek, deriveKeyFromPassphrase, wrapDek, unwrapDek, importDek, encryptVault, decryptVault } from '../web/core/vault-crypto.js';
import { importAny, importGoogleMigration, PassphraseRequired } from '../web/core/importers.js';
import { toBase64, randomBytes, utf8 } from '../web/core/bytes.js';
import { codeForAccount } from '../web/core/otp.js';

test('parses a full otpauth:// URI', () => {
  const a = parseOtpauthUri('otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60');
  assert.equal(a.issuer, 'ACME Co');
  assert.equal(a.account, 'john.doe@email.com');
  assert.equal(a.algorithm, 'SHA256');
  assert.equal(a.digits, 8);
  assert.equal(a.period, 60);
  assert.equal(a.type, 'totp');
});

test('defaults to SHA1/6/30 and reads issuer from label', () => {
  const a = parseOtpauthUri('otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP');
  assert.deepEqual([a.issuer, a.account, a.algorithm, a.digits, a.period], ['GitHub', 'octocat', 'SHA1', 6, 30]);
});

test('issuer parameter wins over label prefix; hotp needs counter', () => {
  assert.equal(parseOtpauthUri('otpauth://totp/Old:me?secret=JBSWY3DPEHPK3PXP&issuer=New').issuer, 'New');
  assert.throws(() => parseOtpauthUri('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP'), /counter/);
  assert.equal(parseOtpauthUri('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=7').counter, 7);
  assert.throws(() => parseOtpauthUri('https://example.com'), /otpauth/);
  assert.throws(() => parseOtpauthUri('otpauth://totp/x?secret=0189'), /invalid character/);
});

test('URI round-trips', () => {
  const a = makeAccount({ issuer: 'Big Corp', account: 'a b@c.d', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA512', digits: 8, period: 45 });
  const b = parseOtpauthUri(toOtpauthUri(a));
  for (const k of ['issuer', 'account', 'secret', 'algorithm', 'digits', 'period', 'type']) assert.equal(b[k], a[k], k);
});

test('export envelope round-trips and rejects wrong passphrase', async () => {
  const vault = { accounts: [makeAccount({ issuer: 'X', account: 'y', secret: 'JBSWY3DPEHPK3PXP' })] };
  const env = await encryptExport(vault, 'correct horse', { iterations: 100_000 });
  assert.equal(env.format, 'signet.vault');
  assert.ok(!JSON.stringify(env).includes('JBSWY3DPEHPK3PXP'));
  const out = await decryptExport(env, 'correct horse');
  assert.equal(out.accounts[0].secret, 'JBSWY3DPEHPK3PXP');
  await assert.rejects(decryptExport(env, 'wrong'), /Wrong passphrase/);
});

test('DEK wrapping', async () => {
  const salt = randomBytes(16);
  const kek = await deriveKeyFromPassphrase('pw', salt, 100_000);
  const { raw, key } = await generateDek();
  const box = await wrapDek(kek, raw);
  const raw2 = await unwrapDek(kek, box);
  assert.deepEqual(raw2, raw);
  const vbox = await encryptVault(key, { accounts: [1, 2] });
  assert.deepEqual(await decryptVault(await importDek(raw2), vbox), { accounts: [1, 2] });
});

// Minimal protobuf encoder to build a Google Authenticator migration payload.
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
const lenField = (num, bytes) => field(num, 2, [...varint(bytes.length), ...bytes]);

test('imports a Google Authenticator migration link', async () => {
  const secret = utf8.encode('12345678901234567890');
  const otp = [
    ...lenField(1, secret), ...lenField(2, utf8.encode('Example:alice@example.com')), ...lenField(3, utf8.encode('Example')),
    ...field(4, 0, varint(1)), ...field(5, 0, varint(1)), ...field(6, 0, varint(2)),
  ];
  const payload = new Uint8Array([...lenField(1, otp), ...field(2, 0, varint(1)), ...field(3, 0, varint(1))]);
  const uri = 'otpauth-migration://offline?data=' + encodeURIComponent(toBase64(payload));
  const r = importGoogleMigration(uri);
  assert.equal(r.accounts.length, 1);
  const a = r.accounts[0];
  assert.equal(a.issuer, 'Example');
  assert.equal(a.account, 'alice@example.com');
  assert.equal(a.secret, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  // Same seed as RFC 6238 SHA-1: check a known code.
  assert.equal(await codeForAccount({ ...a, digits: 8 }, 59_000), '94287082');
});

test('imports Aegis, 2FAS, Raivo and URI lists', async () => {
  const aegis = { version: 1, header: { slots: null, params: null }, db: { version: 3, groups: [{ uuid: 'g1', name: 'Work' }], entries: [
    { type: 'totp', name: 'me', issuer: 'GitHub', favorite: true, groups: ['g1'], info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 } },
    { type: 'steam', name: 's', issuer: 'Steam', info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 5, period: 30 } },
  ] } };
  let r = await importAny(JSON.stringify(aegis));
  assert.equal(r.format, 'Aegis');
  assert.equal(r.accounts.length, 1);
  assert.equal(r.skipped.length, 1);
  assert.deepEqual(r.accounts[0].tags, ['Work']);
  assert.equal(r.accounts[0].pinned, true);

  const twofas = { schemaVersion: 4, groups: [], services: [{ name: 'Google', secret: 'JBSWY3DPEHPK3PXP', otp: { account: 'me@gmail.com', digits: 6, period: 30, algorithm: 'SHA1', tokenType: 'TOTP' }, order: { position: 0 } }] };
  r = await importAny(JSON.stringify(twofas));
  assert.equal(r.format, '2FAS');
  assert.equal(r.accounts[0].issuer, 'Google');

  const raivo = [{ issuer: 'Dropbox', account: 'me', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: '6', timer: '30', kind: 'TOTP', counter: '0', pinned: 'false' }];
  r = await importAny(JSON.stringify(raivo));
  assert.equal(r.format, 'Raivo');
  assert.equal(r.accounts[0].issuer, 'Dropbox');

  r = await importAny('otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP\n\notpauth://totp/C:d?secret=JBSWY3DPEHPK3PXQ\n');
  assert.equal(r.accounts.length, 2);

  await assert.rejects(importAny('{"hello":1}'), /Unrecognized/);
});

test('encrypted 2FAS backups', async () => {
  const services = [{ name: 'X', secret: 'JBSWY3DPEHPK3PXP', otp: { account: 'y', tokenType: 'TOTP' } }];
  const salt = randomBytes(32), iv = randomBytes(12);
  const subtle = globalThis.crypto.subtle;
  const base = await subtle.importKey('raw', utf8.encode('pw'), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 10000 }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, utf8.encode(JSON.stringify(services))));
  const file = JSON.stringify({ schemaVersion: 4, services: [], servicesEncrypted: [ct, salt, iv].map(toBase64).join(':') });
  await assert.rejects(importAny(file), PassphraseRequired);
  await assert.rejects(importAny(file, { passphrase: 'nope' }), /Wrong password/);
  const r = await importAny(file, { passphrase: 'pw' });
  assert.equal(r.accounts[0].issuer, 'X');
});

test('Signet export imports with passphrase', async () => {
  const env = await encryptExport({ accounts: [makeAccount({ issuer: 'Z', account: 'q', secret: 'JBSWY3DPEHPK3PXP' })] }, 'pw', { iterations: 100_000 });
  await assert.rejects(importAny(JSON.stringify(env)), PassphraseRequired);
  const r = await importAny(JSON.stringify(env), { passphrase: 'pw' });
  assert.equal(r.format, 'Signet');
  assert.equal(r.accounts[0].issuer, 'Z');
});
