// Offline shell. Network-first for our own files (so updates arrive on the
// next load), falling back to the cache when offline. Nothing cross-origin is
// ever fetched. Bump VERSION when the file list changes.
const VERSION = 'signet-v1.1.0';
const FILES = [
  './', 'index.html', 'styles.css', 'manifest.webmanifest',
  'js/app.js', 'js/store.js', 'js/scanner.js', 'js/webauthn.js', 'js/icons.js', 'js/ui.js',
  'core/base32.js', 'core/otp.js', 'core/account.js', 'core/bytes.js', 'core/vault-crypto.js',
  'core/importers.js', 'core/issuer-icons.js', 'core/scrypt.js', 'core/md5.js', 'core/zip.js',
  'core/exporters.js', 'core/qr.js',
  'vendor/jsQR.js', 'vendor/qrcode.esm.js',
  'icons/icon.svg', 'icons/icon-192.png', 'icons/icon-512.png', 'icons/maskable-512.png', 'icons/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(VERSION).then((c) => c.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) return;
  event.respondWith(
    fetch(event.request)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(VERSION).then((c) => c.put(event.request, copy));
        }
        return res;
      })
      .catch(() => caches.match(event.request, { ignoreSearch: true })),
  );
});
