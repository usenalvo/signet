// Copies third-party browser code into web/vendor so the app has no runtime
// network dependencies. Run: npm run vendor
import { copyFileSync, mkdirSync } from 'node:fs';

const dest = new URL('../web/vendor/', import.meta.url);
mkdirSync(dest, { recursive: true });
copyFileSync(new URL('../node_modules/jsqr/dist/jsQR.js', import.meta.url), new URL('jsQR.js', dest));
copyFileSync(new URL('../node_modules/jsqr/LICENSE', import.meta.url), new URL('jsQR.LICENSE.txt', dest));
console.log('Vendored jsQR into web/vendor/');
