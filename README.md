# Signet

**[Download Signet 1.1.0](https://github.com/usenalvo/signet/releases/latest)** for Windows, Android or your browser, or **[open the web app](https://usenalvo.github.io/signet/)** and install it from there. Details in [Download](#download).

Signet is a two-factor authenticator in the Nalvo/Oriva family (alongside Wisp and Relay). It generates TOTP and HOTP codes, keeps them on your device, and talks to no server.

It comes in several parts, all built on the same web app and core code:

- **The web app** (`web/`): an installable PWA for desktop and mobile browsers. This is the primary app.
- **The CLI** (`cli/`): reads Signet's encrypted backup file, shows live codes, advances HOTP counters, and draws QR codes in a terminal.
- **The browser extension** (`extension/`): codes in a toolbar popup and one-keystroke filling of two-factor fields (Chrome and Edge, Manifest V3).
- **Native shells**: a Windows/macOS/Linux desktop app (`desktop/`, Tauri), an Android app with a home-screen widget (`android/`), and an iOS app with a WidgetKit widget (`ios/`). All three run the same web app.

They share the code in `web/core/` for OTP generation, base32, `otpauth://` parsing, encryption, importers and exporters. A behavior is implemented once. The widgets are the exception, because they run outside the web view: each has a small native TOTP implementation (Kotlin, Swift), tested against the same RFC vectors.

---

## Download

- **Web app (recommended):** open **https://usenalvo.github.io/signet/** and choose **Install** (Chrome, Edge) or **Add to Home Screen** (Safari). It works offline after the first visit.
- **Everything else** is on the [latest release](https://github.com/usenalvo/signet/releases/latest). Direct links for 1.1.0:
  - [**Windows installer**](https://github.com/usenalvo/signet/releases/download/v1.1.0/signet-setup-1.1.0-x64.exe) (`signet-setup-1.1.0-x64.exe`, 1.2 MB), or the [**app without installing**](https://github.com/usenalvo/signet/releases/download/v1.1.0/signet-desktop-1.1.0-x64.exe) (`signet-desktop-1.1.0-x64.exe`, 3.1 MB). It isn't code-signed, so Windows SmartScreen will warn; choose **More info → Run anyway**.
  - [**Browser extension**](https://github.com/usenalvo/signet/releases/download/v1.1.0/signet-extension-1.1.0.zip) (`signet-extension-1.1.0.zip`) for Chrome and Edge. Unzip it, open `chrome://extensions`, turn on **Developer mode**, and **Load unpacked** the unzipped folder.
  - [**Android app**](https://github.com/usenalvo/signet/releases/download/v1.1.0/signet-android-1.1.0-debug-untested.apk) (`signet-android-1.1.0-debug-untested.apk`). **Untested:** it builds and its unit tests pass, but it has not been run on a phone yet. Debug-signed; Android will ask you to allow installs from your browser or file manager.
- **CLI:** clone the repo and run `node cli/signet.js` (Node 20+), or `npm link` for a `signet` command.

iOS and macOS builds aren't published yet. The iOS app needs to be built in Xcode (see [iOS app and widget](#ios-app-and-widget)).

GitHub Pages can't send custom response headers, so the hosted app relies on its `<meta>` Content-Security-Policy and can't set `frame-ancestors`/`X-Frame-Options`. Self-host with the headers below if that matters to you.

---

## Quick start

Requirements: Node.js 20 or later. The app has **no runtime dependencies**. The dev dependencies (`jsqr`, `qrcode-generator`, `simple-icons`) are only used to regenerate files that are already committed in `web/vendor/` and `web/core/issuer-icons.js`.

```sh
npm test          # RFC vectors, Steam/mOTP/Yandex vectors, scrypt, ZIP, importers, exporters, crypto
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
    otp.js         RFC 4226 HOTP, RFC 6238 TOTP, Steam, mOTP, Yandex, self-test
    base32.js      RFC 4648 base32
    account.js     account model, otpauth:// parse/generate
    vault-crypto.js PBKDF2 / HKDF / AES-GCM, export envelope
    importers.js   Google Authenticator, Aegis, 2FAS, Raivo, URI lists
    exporters.js   otpauth:// list, Aegis JSON, Google Authenticator transfer
    scrypt.js      RFC 7914 scrypt (for encrypted Aegis vaults)
    zip.js         ZIP reader: stored/deflate, ZipCrypto, WinZip AES
    md5.js         MD5 (for mOTP only)
    qr.js          QR code SVG and terminal rendering
    issuer-icons.js generated brand icons (simple-icons, CC0)
  js/            browser-only UI, storage, WebAuthn, QR scanning
  vendor/        jsQR (decoder, Apache-2.0), qrcode-generator (encoder, MIT)
cli/signet.js
extension/       browser extension (run npm run build:extension, then load this folder)
desktop/         Tauri shell for Windows, macOS, Linux
android/         Android shell (Kotlin, WebView) and widget
ios/             iOS shell (SwiftUI, WKWebView) and WidgetKit widget
scripts/         dev server, extension build, icon/vendor generators
test/            node:test suites
```

---

## Features

- **Add by QR code.** Uses the camera, or a screenshot or image file. Signet uses the browser's native `BarcodeDetector` where it exists and falls back to a bundled jsQR elsewhere (Firefox, Safari).
- **Add manually.** Enter issuer, account and secret. Algorithm (SHA-1/256/512), digits (6/7/8), period, and the code type sit under **Advanced** and default to SHA-1, 6 digits, 30 s. Pasting a full `otpauth://` link into the form fills every field.
- **Code types.** Standard TOTP and HOTP, plus three non-RFC schemes: **Steam Guard** (5 characters), **mOTP** (MD5, 10-second period, needs a PIN; the secret can be entered in hex) and **Yandex Key** (8 letters, needs a PIN). See [Non-standard code types](#non-standard-code-types).
- **Live codes.** A countdown ring shows time left, and codes turn red for the last 5 seconds. Optionally, the next code is previewed during the last 10 seconds.
- **Copy.** Click or tap a code to copy it. Enter in the search box copies the first result. The clipboard is **cleared after 15 s, 30 s or 1 min** (your choice; default 30 s) if it still holds the code. See [Clipboard clearing](#clipboard-clearing) for the limits.
- **Search** across issuer, account and tags. Press `/` to focus it.
- **Tags.** Comma-separated per account, shown as filter tabs. **Settings → Tags** renames or removes a tag across every account; renaming to an existing tag merges the two.
- **Pin and reorder.** Pinned accounts sit in their own section at the top. Drag the grip handle to reorder; it works with mouse, touch and pen. Keyboard users can use **Move up** / **Move down** in the row menu.
- **Issuer icons.** About 110 common issuers are matched to bundled brand marks. Matching handles aliases like "AWS", "Twitter" and "github.com". Anything else gets a tinted monogram.
- **App lock.** A passphrase (PBKDF2) is required before the vault is decrypted, with optional **Windows Hello / Touch ID / Face ID** unlock via a WebAuthn passkey. Auto-lock after 1, 5, 15 or 60 minutes of inactivity. After 5 wrong passphrases in a row, each further attempt waits 30 s, then 1, 2, 4 and 8 minutes, up to 15 minutes. See [Attempt limiting](#attempt-limiting).
- **Hide codes** (privacy mode). Codes are masked until tapped, and a revealed code stays visible for 15 s.
- **Trash.** Deleted accounts go to the trash, where you can restore them, delete them one at a time, or empty the trash.
- **Encrypted export and import** of `.signet` files.
- **Import from other apps** (see below), including encrypted Aegis vaults and Raivo's password-protected ZIP.
- **Export to other apps.** An `otpauth://` link list, Aegis JSON, or Google Authenticator transfer QR codes, paged 8 accounts per code. Each export warns that the result is unencrypted, and with an app lock set, asks for the passphrase again.
- **Show an account as a QR code** (row menu → Show QR code) to add it to another app. Also behind a passphrase prompt.
- **Light, dark or system** appearance.
- **Works offline** after the first load, via the service worker.

### Import support

Imports are best-effort. Entries Signet can't use are listed by name with a reason, and accounts you already have are skipped.

| Source | Status | Notes |
|---|---|---|
| Google Authenticator | ✅ | Scan the *Transfer accounts → Export* QR codes (Settings → Import from Google Authenticator). Exports split across several QR codes are scanned one at a time. Decoded with a hand-written protobuf reader. |
| Aegis | ✅ plain and encrypted | Encrypted vaults are opened with the password slot: scrypt (RFC 7914, implemented in `web/core/scrypt.js`, since Web Crypto has no scrypt) derives the key that unwraps Aegis's master key, which decrypts the database with AES-256-GCM. Biometric slots can't be used outside Aegis, so you need the password. Groups become tags; favorites become pins. Steam, mOTP and Yandex entries are imported, with their PINs. |
| 2FAS | ✅ plain and password-protected `.2fas` | Encrypted backups use PBKDF2-SHA256 (10,000 iterations) with AES-GCM, which Signet decrypts. Groups become tags. Steam entries are imported. |
| Raivo OTP | ✅ the ZIP, or the JSON inside it | Pick the `.zip` Raivo exported and enter its password. `web/core/zip.js` reads ZipCrypto and WinZip AES-128/256 archives (stored or deflated). |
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

### Attempt limiting

After 5 wrong passphrases in a row, the lock screen makes you wait before the next attempt: 30 seconds, then 1, 2, 4 and 8 minutes, capped at 15 minutes. A correct passphrase resets the count. The count is kept in `localStorage` (`signet.unlock.v1`), so reloading the page doesn't reset it.

This slows down someone guessing at your unlocked computer or phone. It is **not** protection against someone who has copied the stored data: they can skip the app and attack the ciphertext directly. Against that, what protects you is the passphrase's strength and the 600,000 PBKDF2 iterations each guess costs. A longer passphrase is worth far more than any attempt counter.

### Clipboard clearing

After you copy a code, Signet clears the clipboard after the delay you choose (default 30 s), but only if it still holds that code, so it won't wipe something else you copied since. Each platform has limits:

- **Browser (PWA):** a page can only write to the clipboard while it has focus. If Signet is in the background when the timer fires, the clear runs when you come back, as long as that's within 10 minutes. Checking that the clipboard still holds the code needs the clipboard-read permission; without it, Signet clears unconditionally once the timer fires.
- **Android app:** clears through the system clipboard at any time, and marks the copied code as sensitive (Android 13+), which hides it from the clipboard preview and keyboard suggestions.
- **CLI:** checks and clears with the platform's tools (`Get-Clipboard`/`clip`, `pbpaste`/`pbcopy`, `wl-paste`/`xclip`/`xsel`). `signet next --copy` waits for the clear; in live mode, quitting clears early. Set `SIGNET_CLEAR_CLIPBOARD=0` to keep codes, or a number of seconds.
- **Browser extension:** clears after 30 s (the shortest alarm Chrome allows). It has no clipboard-read permission, so it clears whatever is on the clipboard at that point. It can be turned off in the popup's settings.

Clipboard managers and cloud clipboard sync can keep their own copy, which Signet can't reach.

### Non-standard code types

| Type | How codes are made | Verified against |
|---|---|---|
| Steam Guard | TOTP-SHA1, 30 s. The 31-bit truncated value is written in base 26 using `23456789BCDFGHJKMNPQRTVWXY`, 5 characters. | Codes captured from the Steam app, published as test vectors in [KeePassXC's TestTotp.cpp](https://github.com/keepassxreboot/keepassxc/blob/develop/tests/TestTotp.cpp) |
| mOTP | `md5(⌊t / 10⌋ ‖ secret-hex ‖ PIN)`, first 6 hex characters. | Test vectors in Aegis's [MOTPTest.java](https://github.com/beemdevelopment/Aegis/blob/master/app/src/test/java/com/beemdevelopment/aegis/crypto/otp/MOTPTest.java) |
| Yandex Key | Key = SHA-256(PIN ‖ first 16 secret bytes), with a leading zero byte stripped. Then HMAC-SHA256 of the 30-second counter, dynamic truncation to 8 bytes (top bit masked), mod 26⁸, written as 8 letters a–z. | 5 test vectors in Aegis's [YAOTPTest.java](https://github.com/beemdevelopment/Aegis/blob/master/app/src/test/java/com/beemdevelopment/aegis/crypto/otp/YAOTPTest.java) |

`otpauth://` links for these follow what other apps accept: Steam is `otpauth://totp/…?encoder=steam` (also accepted as `otpauth://steam/…`), and mOTP and Yandex use `otpauth://motp/…` and `otpauth://yandex/…` with a `pin` parameter. Google Authenticator can't use any of them, so the Google transfer export skips them and says how many.

### What Signet never does

- **No network.** There is no server, analytics or telemetry. The page's Content-Security-Policy is `default-src 'none'` with `connect-src 'self'`, so the app can't send data to another origin even if a bug tried. Brand icons, the QR decoder and the QR encoder are bundled, not fetched. The extension has no host permissions. (The Android app declares the INTERNET permission only because WebView may need it to load its bundled `https://appassets.androidplatform.net` pages; the same CSP applies there.)
- **Never logs secrets.** There are no `console` calls in the app, and the CLI never prints secret keys (`list` shows metadata only). The two places that show a secret on purpose are the QR code views (app and `signet qr`), and both ask first.
- **Checks its own math.** On every launch, both the app and the CLI run all 28 RFC 4226 Appendix D and RFC 6238 Appendix B test vectors. If any fails, they refuse to show codes.

---

## CLI

```sh
node cli/signet.js <backup.signet>            # live codes, refreshing every second
node cli/signet.js <backup.signet> --once     # print once (default when piped)
node cli/signet.js <backup.signet> -f github  # filter by issuer, account or tag
node cli/signet.js codes <backup.signet> --json
node cli/signet.js list  <backup.signet>      # accounts and parameters, no codes
node cli/signet.js next  <backup.signet> -f vpn --copy   # advance a HOTP counter
node cli/signet.js qr    <backup.signet> -f github       # QR code in the terminal
node cli/signet.js selftest                   # run the RFC test vectors
```

To get a `signet` command on your PATH, run `npm link` in this folder.

- The passphrase is prompted for without echo. For scripts, set `SIGNET_PASSPHRASE` instead, keeping in mind that environment variables are visible to other processes run as you.
- In live mode, press **1–9** to copy that row's code (uses `clip`, `pbcopy`, `wl-copy`, `xclip` or `xsel`). Press **q** to quit. Copied codes are cleared after 30 s.
- `NO_COLOR` is respected.
- **`next`** is the only command that writes. It increments the counter of exactly one counter-based account (`-f` must match one), re-encrypts the backup with the same passphrase and iteration count (new salt and IV), decrypts the result to verify it, writes it to a temporary file and renames it over the original, so a crash can't leave a half-written backup. It then prints the new code. The app keeps its own counter, so import the updated backup if you use both.
- **`qr`** draws one account as a QR code with Unicode half-blocks, for scanning into another app. It asks before showing the secret (`--yes` skips the question).

Make a backup in the app: **Settings → Export encrypted backup**.

---

## Browser extension

Chrome and Edge (Manifest V3, version 120 or later). Firefox isn't packaged.

```sh
npm run build:extension   # copies the shared files from web/ into extension/
```

Then open `chrome://extensions` (or `edge://extensions`), turn on **Developer mode**, choose **Load unpacked**, and pick the `extension` folder. Run the build first: without it the folder is missing its icons and shared code, and the browser reports that it can't load `icons/icon-16.png`. Rerun it after changing anything in `web/core` or `web/js`, then reload the extension.

- **Your vault:** in the app, use **Settings → Export encrypted backup**, then pick that `.signet` file in the popup. The extension stores the file exactly as exported (still encrypted) in `chrome.storage.local`. Unlocking decrypts it into `chrome.storage.session`, which is memory-only, cleared when the browser exits, and readable only by the extension's own pages, not by websites.
- **Auto-lock** after 5, 15 or 60 minutes, or only when the browser closes. It also locks when the computer locks.
- **Popup:** search, live codes, click to copy. Accounts matching the current site are listed first.
- **Filling:** the **Fill** button, or **Alt+Shift+F** on the page, puts the code into the page's two-factor field. That covers single fields (`autocomplete="one-time-code"`, or names like *otp*, *verification*, *2fa*) and split one-character boxes. The shortcut fills only when exactly one account matches the site by issuer name; otherwise it opens the popup so you choose. If no field is found, the code is copied instead.
- **Permissions:** `activeTab` + `scripting` (the page is touched only when you click Fill or press the shortcut, and only that tab), `storage`, `alarms`, `idle` (lock with the computer), `offscreen` (clipboard clearing). No host permissions, no content scripts on pages you visit, and no record of which sites you use.
- It's a read-only copy. HOTP codes are shown for the stored counter and aren't advanced.

**Tested:** loaded unpacked in Edge 159 and driven through the DevTools protocol: import (wrong and right passphrase), codes matching Node, storage holding only ciphertext, search, lock/unlock, auto-lock, and the clipboard-clear alarm. Field detection was tested on sample pages (single field, split boxes, a plain "verification" field, and a page with no code field, where it correctly does nothing). Not tested: the keyboard shortcut and Fill on real sites, since `activeTab` needs a real user gesture.

## Desktop app (Windows, macOS, Linux)

A [Tauri 2](https://tauri.app) window around the same `web/` files, with no Tauri commands or plugins exposed to the page.

```sh
cd desktop
cargo build --release          # target/release/signet-desktop(.exe)
cargo install tauri-cli --version "^2" && cargo tauri build   # installers (NSIS/MSI, DMG, AppImage/deb)
```

Needs Rust, plus WebView2 on Windows (built into Windows 11), WebKitGTK on Linux. **Tested on Windows 11:** the release build ran, the page was a secure context, setup encrypted the vault, and a code matched Node. Not built on macOS or Linux, and installers weren't produced.

## Android app and widget

A Kotlin app (`android/`): a WebView serving the bundled `web/` from `https://appassets.androidplatform.net` via `WebViewAssetLoader`, plus a small bridge for things WebViews can't do (saving exports through the system file picker, a sensitive clipboard, the widget). Screenshots are blocked (`FLAG_SECURE`) and app data is excluded from cloud backup and device transfer.

```sh
cd android
./gradlew testDebugUnitTest assembleDebug   # app/build/outputs/apk/debug/app-debug.apk
```

Needs JDK 17+ and the Android SDK (put `sdk.dir=…` in `android/local.properties`). The build copies `../web` into the APK's assets.

**Widget:** in the app, open **Settings → Home screen → Widget accounts** (this section only appears in the native apps) and choose up to 4 time-based or Steam accounts. Their secrets are copied into storage encrypted with an AES-256-GCM key in the **Android Keystore**, because the widget has to work while Signet is locked; the picker says so. Codes on the widget are **hidden until you tap it**, then shown with a countdown until the period ends and hidden again. Android doesn't let widgets update every second, so the hide is an alarm that may arrive a few seconds late; the countdown makes an expired code obvious.

**Tested:** the Kotlin TOTP passes the RFC 6238 SHA-1/256/512 vectors and the Steam vectors (JVM unit tests), and the debug APK builds. **Not tested:** there was no emulator or device available, so the APK has not been run, and the widget has never been rendered. Treat it as untested until it has been on a phone.

## iOS app and widget

A SwiftUI app (`ios/`) with a `WKWebView` serving the bundled `web/` from a `signet://` scheme, and a WidgetKit widget. The widget's timeline holds one entry per code period for the next 30 minutes, with a system-animated countdown. Codes are marked `privacySensitive`, so iOS redacts them on a locked device. Widget accounts are stored in a Keychain item shared through a keychain access group (`AfterFirstUnlockThisDeviceOnly`, never synced).

```sh
brew install xcodegen
cd ios && xcodegen && open Signet.xcodeproj   # set your team, then run
```

**Not built or tested.** This was written on Windows with no Xcode or Swift toolchain, so it has never been compiled. It includes XCTest cases with the same RFC and Steam vectors. Expect to fix compile errors on first build.

---

## Not in v1, and why

### Sync: deferred to v2 by design, not an oversight

Signet v1 has **no cloud sync and no multi-device sync.** This was a deliberate architecture decision. Sync that deserves trust needs real infrastructure: an end-to-end-encrypted storage service, account and device enrollment, key management (wrapping the vault key for each device, rotation, revocation when a device is lost), conflict resolution, and a recovery story that doesn't quietly reintroduce a server-side key. Doing that halfway would undermine the main thing a local-only authenticator promises.

For v1, the encrypted `.signet` export and import is the only way to move accounts between devices. The vault format (a random DEK wrapped by per-method KEKs) was chosen so sync can be added later by wrapping the same DEK for each enrolled device, without re-encrypting or migrating existing vaults.

### Limits that remain

The items that v1 left out are now implemented (sections above and below). These limits are still true:

| Limit | Why |
|---|---|
| The extension, desktop, Android and iOS apps each have their **own copy** of your accounts | That's what "no sync" means in practice. Move accounts with an encrypted `.signet` backup. The extension is read-only and needs a fresh import after you change accounts in the app. |
| Attempt limiting is a UI deterrent | See [Attempt limiting](#attempt-limiting). |
| Clipboard clearing is best-effort | See [Clipboard clearing](#clipboard-clearing). |
| Widgets show only time-based and Steam accounts, up to 4 | A counter-based (HOTP) code changes only when you use it, so a widget can't show it safely. mOTP and Yandex need their PIN, which the widget doesn't have. |
| No WebAuthn device unlock in the Android and iOS apps | Their web views don't offer WebAuthn to bundled pages. Use the passphrase there; the PWA in the browser still has it. |
| Encrypted Aegis vaults need the password slot | Aegis's biometric slot key lives in the Android Keystore of the phone that made it. |

---

## Development notes

- `npm run vendor` copies jsQR and qrcode-generator from `node_modules` into `web/vendor/`.
- `npm run build:extension` copies the shared files from `web/` into `extension/core`, `extension/js` and `extension/icons` (git-ignored).
- Test fixtures `test/fixtures/raivo-*.zip` were made with Windows' bsdtar (`tar -a -cf … --options zip:encryption=aes256|aes128|zipcrypt`).
- `npm run build:icons` regenerates `web/core/issuer-icons.js` from simple-icons, and the PNG app icons from a tiny built-in rasterizer. Edit the slug list in `scripts/build-issuer-icons.js` to add issuers.
- When you add or rename a file under `web/`, update the precache list in `web/sw.js` and bump `VERSION`.

### Releasing

`.github/workflows/release.yml` builds and publishes a release when you push a version tag:

```sh
node scripts/version.js set 1.2.0      # updates the version everywhere, and the links in this README
git commit -am "Release 1.2.0"
git tag v1.2.0
git push origin main v1.2.0
```

It checks that every file has the tag's version, runs the tests, builds the Windows installer and app, the Android APK and the extension zip, then creates the GitHub release with checksums. To try a build without publishing, run the workflow by hand from the Actions tab; the files are attached to the run.

**Android signing key:** Android only updates an installed app when the new APK is signed with the same key. Store one key as the repository secret `ANDROID_DEBUG_KEYSTORE_BASE64` (a base64-encoded debug keystore, such as your own `~/.android/debug.keystore`) and keep a backup of it. Without the secret, each build uses a throwaway key and people would have to uninstall Signet, and lose its vault, to update.

### Licenses

The bundled third-party code is jsQR (Apache-2.0, `web/vendor/jsQR.LICENSE.txt`), qrcode-generator by Kazuhiko Arase (MIT, license header kept in `web/vendor/qrcode.esm.js`), and the brand icon paths from simple-icons (CC0-1.0). Brand names and logos belong to their owners and are used only to identify accounts.
