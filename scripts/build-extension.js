// Assembles the browser extension in dist/extension/ from extension/ plus the
// shared core in web/. Load that folder unpacked (chrome://extensions,
// Developer mode, Load unpacked) or zip it for a store.
import { cpSync, rmSync, mkdirSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const out = new URL('dist/extension/', root);
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

cpSync(new URL('extension/', root), out, { recursive: true });
for (const f of ['base32.js', 'otp.js', 'md5.js', 'account.js', 'bytes.js', 'vault-crypto.js', 'issuer-icons.js']) {
  cpSync(new URL(`web/core/${f}`, root), new URL(`core/${f}`, out));
}
for (const f of ['icons.js', 'ui.js']) cpSync(new URL(`web/js/${f}`, root), new URL(`js/${f}`, out));
for (const s of [16, 32, 48, 128]) cpSync(new URL(`web/icons/icon-${s}.png`, root), new URL(`icons/icon-${s}.png`, out));

console.log('Built dist/extension/');
