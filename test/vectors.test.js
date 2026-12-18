import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  hotp, totp, totpCounter, selfTest,
  RFC4226_VECTORS, RFC6238_SEEDS, RFC6238_VECTORS,
} from '../web/core/otp.js';
import { base32Decode, base32Encode } from '../web/core/base32.js';

test('RFC 4226 Appendix D: HOTP vectors', async () => {
  for (let count = 0; count < RFC4226_VECTORS.length; count++) {
    assert.equal(
      await hotp(RFC6238_SEEDS.SHA1, count, { algorithm: 'SHA1', digits: 6 }),
      RFC4226_VECTORS[count],
      `count ${count}`,
    );
  }
});

test('RFC 6238 Appendix B: TOTP vectors (SHA-1, SHA-256, SHA-512)', async () => {
  const algs = ['SHA1', 'SHA256', 'SHA512'];
  for (const [t, ...expected] of RFC6238_VECTORS) {
    for (let i = 0; i < algs.length; i++) {
      const code = await totp(RFC6238_SEEDS[algs[i]], t * 1000, { algorithm: algs[i], digits: 8, period: 30 });
      assert.equal(code, expected[i], `${algs[i]} at T=${t}`);
    }
  }
});

test('RFC 6238 Appendix B: counter (T) values', () => {
  assert.equal(totpCounter(59_000).toString(16).padStart(16, '0'), '0000000000000001');
  assert.equal(totpCounter(1111111109_000).toString(16).padStart(16, '0'), '00000000023523ec');
  assert.equal(totpCounter(1234567890_000).toString(16).padStart(16, '0'), '000000000273ef07');
  assert.equal(totpCounter(20000000000_000).toString(16).padStart(16, '0'), '0000000027bc86aa');
});

test('built-in selfTest() agrees', async () => {
  const r = await selfTest();
  assert.deepEqual(r.failures, []);
  assert.equal(r.ok, true);
  assert.equal(r.total, 28);
});

test('RFC 4648 §10 base32 vectors', () => {
  const cases = [
    ['f', 'MY======'], ['fo', 'MZXQ===='], ['foo', 'MZXW6==='],
    ['foob', 'MZXW6YQ='], ['fooba', 'MZXW6YTB'], ['foobar', 'MZXW6YTBOI======'],
  ];
  for (const [plain, b32] of cases) {
    assert.equal(base32Encode(new TextEncoder().encode(plain)), b32);
    assert.equal(new TextDecoder().decode(base32Decode(b32)), plain);
    assert.equal(new TextDecoder().decode(base32Decode(b32.replace(/=/g, '').toLowerCase())), plain);
  }
});

test('base32 decode tolerates spacing and rejects junk', () => {
  assert.deepEqual(base32Decode('mzxw 6ytb-oi'), base32Decode('MZXW6YTBOI'));
  assert.throws(() => base32Decode('MZXW1YTB'), /invalid character/);
  assert.throws(() => base32Decode(''), /empty/);
  assert.throws(() => base32Decode('A'), /invalid length/);
});

test('digits and algorithm validation', async () => {
  await assert.rejects(hotp(RFC6238_SEEDS.SHA1, 0, { digits: 4 }), /Digits/);
  await assert.rejects(hotp(RFC6238_SEEDS.SHA1, 0, { algorithm: 'MD5' }), /Unsupported/);
  assert.equal(await hotp(RFC6238_SEEDS.SHA1, 0, { algorithm: 'sha-1', digits: 6 }), '755224');
});
