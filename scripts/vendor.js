// Copies third-party browser code into web/vendor so the app has no runtime
// network dependencies. Run: npm run vendor
import { copyFileSync, mkdirSync } from 'node:fs';

const dest = new URL('../web/vendor/', import.meta.url);
mkdirSync(dest, { recursive: true });
const nm = (p) => new URL(`../node_modules/${p}`, import.meta.url);

// jsQR (Apache-2.0): QR decoding fallback where BarcodeDetector is missing.
copyFileSync(nm('jsqr/dist/jsQR.js'), new URL('jsQR.js', dest));
copyFileSync(nm('jsqr/LICENSE'), new URL('jsQR.LICENSE.txt', dest));
// qrcode-generator (MIT, license header kept in the file): QR encoding.
copyFileSync(nm('qrcode-generator/dist/qrcode.mjs'), new URL('qrcode.esm.js', dest));
console.log('Vendored jsQR and qrcode-generator into web/vendor/');
