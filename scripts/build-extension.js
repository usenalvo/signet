// Makes extension/ loadable as-is (chrome://extensions → Developer mode →
// Load unpacked → pick extension/) by copying in the shared files from web/.
// The copies are git-ignored; rerun this after changing web/core or web/js.
import { cpSync, rmSync, mkdirSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const ext = new URL('extension/', root);

for (const dir of ['core', 'js', 'icons']) {
  rmSync(new URL(`${dir}/`, ext), { recursive: true, force: true });
  mkdirSync(new URL(`${dir}/`, ext), { recursive: true });
}
for (const f of ['base32.js', 'otp.js', 'md5.js', 'account.js', 'bytes.js', 'vault-crypto.js', 'issuer-icons.js']) {
  cpSync(new URL(`web/core/${f}`, root), new URL(`core/${f}`, ext));
}
for (const f of ['icons.js', 'ui.js']) cpSync(new URL(`web/js/${f}`, root), new URL(`js/${f}`, ext));
for (const s of [16, 32, 48, 128]) cpSync(new URL(`web/icons/icon-${s}.png`, root), new URL(`icons/icon-${s}.png`, ext));

console.log('Built extension/ (load this folder unpacked)');
