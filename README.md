# Signet

Signet is a two-factor authenticator in the Nalvo/Oriva family (alongside Wisp and Relay). It generates TOTP and HOTP codes, keeps them on your device, and talks to no server.

It comes in two parts:

- **The web app** (`web/`): an installable PWA for desktop and mobile browsers.
- **The CLI** (`cli/`): reads Signet's encrypted backup file and shows live codes in a terminal.

Both use the same core code in `web/core/` for OTP generation, base32, `otpauth://` parsing, encryption and importers. A behavior is implemented once.

---

## Quick start

Requirements: Node.js 20 or later. The app has **no runtime dependencies**. The two dev dependencies (`jsqr`, `simple-icons`) are only used to regenerate files that are already committed in `web/vendor/` and `web/core/issuer-icons.js`.

```sh
npm test          # RFC 4226 / RFC 6238 / RFC 4648 vectors, importers, crypto
npm run serve     # http://localhost:5173
```

`localhost` counts as a secure context, so the camera, Web Crypto, WebAuthn and the service worker all work without HTTPS. To use the app on another device, host the `web/` folder on any static HTTPS host. It's plain files with no build step. Then open it and choose **Install** (Chrome, Edge) or **Add to Home Screen** (Safari).

When you deploy, send these response headers too. The page's own `<meta>` CSP can't set them:

```
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY
Referrer-Policy: no-referrer
```

### Project layout

```
web/
  index.html, styles.css, sw.js, manifest.webmanifest
  core/          shared, platform-neutral (browser + Node)
    otp.js         RFC 4226 HOTP, RFC 6238 TOTP, built-in self-test
    base32.js      RFC 4648 base32
    account.js     account model, otpauth:// parse/generate
    vault-crypto.js PBKDF2 / HKDF / AES-GCM, export envelope
    importers.js   Google Authenticator, Aegis, 2FAS, Raivo, URI lists
    issuer-icons.js generated brand icons (simple-icons, CC0)
  js/            browser-only UI, storage, WebAuthn, QR scanning
  vendor/jsQR.js QR decoder fallback (Apache-2.0)
cli/signet.js
scripts/         dev server, icon/vendor generators
test/            node:test suites
```

---

## Features

- **Add by QR code.** Uses the camera, or a screenshot or image file. Signet uses the browser's native `BarcodeDetector` where it exists and falls back to a bundled jsQR elsewhere (Firefox, Safari).
- **Add manually.** Enter issuer, account and secret. Algorithm (SHA-1/256/512), digits (6/7/8), period, and TOTP vs HOTP sit under **Advanced** and default to SHA-1, 6 digits, 30 s. Pasting a full `otpauth://` link into the form fills every field.
- **Live codes.** A countdown ring shows time left, and codes turn red for the last 5 seconds. Optionally, the next code is previewed during the last 10 seconds.
- **Copy.** Click or tap a code to copy it. Enter in the search box copies the first result.
- **Search** across issuer, account and tags. Press `/` to focus it.
- **Tags.** Comma-separated per account, shown as filter tabs.
- **Pin and reorder.** Pinned accounts sit in their own section at the top. Drag the grip handle to reorder; it works with mouse, touch and pen. Keyboard users can use **Move up** / **Move down** in the row menu.
- **Issuer icons.** About 110 common issuers are matched to bundled brand marks. Matching handles aliases like "AWS", "Twitter" and "github.com". Anything else gets a tinted monogram.
- **App lock.** A passphrase (PBKDF2) is required before the vault is decrypted, with optional **Windows Hello / Touch ID / Face ID** unlock via a WebAuthn passkey. Auto-lock after 1, 5, 15 or 60 minutes of inactivity.
- **Hide codes** (privacy mode). Codes are masked until tapped, and a revealed code stays visible for 15 s.
- **Trash.** Deleted accounts go to the trash, where you can restore them, delete them one at a time, or empty the trash.
- **Encrypted export and import** of `.signet` files.
- **Import from other apps** (see below).
- **Light, dark or system** appearance.
- **Works offline** after the first load, via the service worker.

### Import support

Imports are best-effort. Entries Signet can't use are listed by name with a reason, and accounts you already have are skipped.

| Source | Status | Notes |
|---|---|---|
| Google Authenticator | ✅ | Scan the *Transfer accounts → Export* QR codes (Settings → Import from Google Authenticator). Exports split across several QR codes are scanned one at a time. Decoded with a hand-written protobuf reader. |
| Aegis | ✅ unencrypted JSON | ❌ Encrypted Aegis vaults use scrypt, which Web Crypto doesn't provide. Export unencrypted, import, then delete that file. Groups become tags; favorites become pins. Steam, mOTP and Yandex entries are skipped. |
| 2FAS | ✅ plain and password-protected `.2fas` | Encrypted backups use PBKDF2-SHA256 (10,000 iterations) with AES-GCM, which Signet decrypts. Groups become tags. Steam entries are skipped. |
| Raivo OTP | ✅ the JSON file | Raivo exports a password-protected ZIP. Extract `raivo-otp-export.json` first; Signet doesn't open ZIPs. |
| `otpauth://` list | ✅ | Any text file with one link per line. This covers Ente Auth's plain-text export and many others. |
| Signet `.signet` | ✅ | Asks for the backup passphrase. |

---

## Encryption design

### Threat model

Signet protects your secret keys **at rest**: from someone who copies the browser profile, reads the disk, or picks up a locked device. It can't protect against malware running as you while the vault is unlocked, or against a compromised browser. No local app can. The passphrase is the root of trust; there is no recovery.

### At rest (in the browser)

```
passphrase ──PBKDF2-HMAC-SHA256 (600,000 iters, 16-byte random salt)──► KEK_p ─┐
                                                                              ├─ AES-256-GCM wrap ─► DEK
WebAuthn PRF output ──HKDF-SHA256 (16-byte random salt)──────────────► KEK_d ─┘
                                                                                DEK ─ AES-256-GCM ─► vault JSON
```

- The vault (accounts, secrets, tags, trash) is encrypted under a random 256-bit **data key (DEK)** with AES-256-GCM and a fresh 96-bit IV on every save.
- The DEK is never stored in the clear. It is stored only *wrapped* (AES-GCM) under each **key-encryption key (KEK)**: one from the passphrase, plus one from the device authenticator if you enable it.
- Each ciphertext carries a distinct AES-GCM *additional authenticated data* label (`signet/vault/v1`, `signet/dek/v1`, `signet/export/v1`), so a blob can't be swapped into the wrong role.
- After unlocking, the DEK is imported as a **non-extractable** `CryptoKey` and the raw bytes are zeroed. Locking (manual or auto) drops the key, the decrypted vault and the cached HMAC keys from memory.
- Changing the passphrase re-wraps the same DEK under a new salt. Operations that need the raw DEK (changing the passphrase, enrolling a device) ask for the current passphrase again instead of keeping it extractable.
- Everything is one `localStorage` record (`signet.store.v1`). Non-secret preferences (theme, privacy mode, auto-lock) are kept separately in `signet.prefs.v1`, so the theme applies before unlocking. Signet asks the browser for persistent storage to reduce eviction risk.

**No passphrase?** You can skip it at setup. The vault is then stored as plain JSON, and a warning banner stays on the main screen until you add a passphrase (Settings or the banner itself).

### Device unlock (WebAuthn)

Signet creates a platform passkey and uses the **WebAuthn PRF extension**. After user verification, the authenticator returns `HMAC(credential secret, salt)`; that output goes through HKDF to become KEK_d. The secret never leaves the authenticator.

A plain WebAuthn assertion can't be verified without a server, so without PRF a "biometric unlock" would be a cosmetic gate with no key behind it. Signet doesn't fake it. If the browser or authenticator lacks PRF, setup fails with an explanation and the passphrase remains the only unlock. PRF is supported in current Chrome/Edge (including Windows Hello on recent Windows 11 builds), Safari 18+ on macOS and iOS, and Android. The passkey is bound to the site's origin, so it only works where you set it up.

### Export file (`.signet`)

```json
{
  "format": "signet.vault",
  "version": 1,
  "kdf":    { "name": "PBKDF2", "hash": "SHA-256", "iterations": 600000, "salt": "<base64>" },
  "cipher": { "name": "AES-GCM", "iv": "<base64>" },
  "data":   "<base64 ciphertext + tag>"
}
```

The export is encrypted directly under a key derived from a **backup passphrase you choose at export time** (fresh salt and IV each time), independent of the app lock. It contains active accounts only, not the trash. The CLI and the importer reject unknown versions and unreasonable iteration counts.

### What Signet never does

- **No network.** There is no server, analytics or telemetry. The page's Content-Security-Policy is `default-src 'none'` with `connect-src 'self'`, so the app can't send data to another origin even if a bug tried. Brand icons and the QR decoder are bundled, not fetched.
- **Never logs secrets.** There are no `console` calls in the app, and the CLI never prints secret keys (`list` shows metadata only).
- **Checks its own math.** On every launch, both the app and the CLI run all 28 RFC 4226 Appendix D and RFC 6238 Appendix B test vectors. If any fails, they refuse to show codes.

---

## CLI

```sh
node cli/signet.js <backup.signet>            # live codes, refreshing every second
node cli/signet.js <backup.signet> --once     # print once (default when piped)
node cli/signet.js <backup.signet> -f github  # filter by issuer, account or tag
node cli/signet.js codes <backup.signet> --json
node cli/signet.js list  <backup.signet>      # accounts and parameters, no codes
node cli/signet.js selftest                   # run the RFC test vectors
```

To get a `signet` command on your PATH, run `npm link` in this folder.

- The passphrase is prompted for without echo. For scripts, set `SIGNET_PASSPHRASE` instead, keeping in mind that environment variables are visible to other processes run as you.
- In live mode, press **1–9** to copy that row's code (uses `clip`, `pbcopy`, `wl-copy`, `xclip` or `xsel`). Press **q** to quit.
- `NO_COLOR` is respected.
- The CLI is read-only. HOTP codes are shown for the counter stored in the backup, and the CLI doesn't advance it.

Make a backup in the app: **Settings → Export encrypted backup**.

---

## Not in v1, and why

### Sync: deferred to v2 by design, not an oversight

Signet v1 has **no cloud sync and no multi-device sync.** This was a deliberate architecture decision. Sync that deserves trust needs real infrastructure: an end-to-end-encrypted storage service, account and device enrollment, key management (wrapping the vault key for each device, rotation, revocation when a device is lost), conflict resolution, and a recovery story that doesn't quietly reintroduce a server-side key. Doing that halfway would undermine the main thing a local-only authenticator promises.

For v1, the encrypted `.signet` export and import is the only way to move accounts between devices. The vault format (a random DEK wrapped by per-method KEKs) was chosen so sync can be added later by wrapping the same DEK for each enrolled device, without re-encrypting or migrating existing vaults.

### Other things left out

| Not implemented | Why |
|---|---|
| Browser extension and autofill | Out of scope for v1. It needs a separate extension codebase and a secure channel to the vault. |
| Native iOS, Android or desktop builds; home-screen widgets | Out of scope for v1. The PWA installs on all major platforms. |
| Encrypted Aegis import | Aegis uses scrypt, which isn't in Web Crypto. Adding it would mean shipping a hand-rolled scrypt implementation. |
| Raivo ZIP extraction | Raivo's ZIP is password-protected (ZipCrypto/AES), and Signet doesn't bundle a ZIP library. Extract the JSON first. |
| Steam Guard, mOTP, Yandex codes | These are non-RFC schemes. Importers skip them and say so. |
| Exporting to other apps' formats, or showing an account as a QR code | v1 exports only the encrypted `.signet` format, which reduces ways to leak secrets. The core already generates `otpauth://` links (`toOtpauthUri`), so this is easy to add later. |
| Clearing the clipboard after copying | Browsers only allow clipboard writes while the page has focus, so a reliable timed clear isn't possible. |
| Renaming tags globally | Tags are edited per account. |
| Advancing HOTP counters from the CLI | The CLI is read-only by design and never writes to the backup. |
| Rate-limiting passphrase attempts | Each attempt already costs 600k PBKDF2 iterations. An in-app attempt counter would be trivially bypassed by an attacker holding the stored data. |

---

## Development notes

- `npm run vendor` copies jsQR from `node_modules` into `web/vendor/`.
- `npm run build:icons` regenerates `web/core/issuer-icons.js` from simple-icons, and the PNG app icons from a tiny built-in rasterizer. Edit the slug list in `scripts/build-issuer-icons.js` to add issuers.
- When you add or rename a file under `web/`, update the precache list in `web/sw.js` and bump `VERSION`.

### Licenses

The bundled third-party code is jsQR (Apache-2.0, `web/vendor/jsQR.LICENSE.txt`) and the brand icon paths from simple-icons (CC0-1.0). Brand names and logos belong to their owners and are used only to identify accounts.
