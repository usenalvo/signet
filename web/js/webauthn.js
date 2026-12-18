// Device unlock via a WebAuthn platform authenticator (Windows Hello,
// Touch ID, Face ID, Android screen lock) using the PRF extension.
//
// PRF lets the authenticator compute HMAC(credential-secret, salt) after user
// verification. That 32-byte output never leaves the device unless the user
// verifies, and it is what we derive a key-encryption key from. Without PRF a
// local-only app has no secret to gain from WebAuthn (an assertion alone can't
// be verified without a server), so we refuse to enroll rather than offer a
// cosmetic "biometric gate".

import { randomBytes, toBase64, fromBase64 } from '../core/bytes.js';

export async function platformAuthenticatorAvailable() {
  try {
    return Boolean(window.PublicKeyCredential) &&
      (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
  } catch {
    return false;
  }
}

export function deviceUnlockLabel() {
  const ua = navigator.userAgent;
  if (/Windows/i.test(ua)) return 'Windows Hello';
  if (/iPhone|iPad/i.test(ua)) return 'Face ID or Touch ID';
  if (/Macintosh/i.test(ua)) return 'Touch ID';
  if (/Android/i.test(ua)) return 'screen lock';
  return 'device unlock';
}

const NO_PRF =
  'This browser or authenticator doesn’t support the WebAuthn PRF extension, which Signet needs to derive an encryption key. Your passphrase still works.';

/** Creates a credential and returns its id, the PRF salt and the PRF output. */
export async function enrollDevice() {
  const prfSalt = randomBytes(32);
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'Signet' },
      user: { id: randomBytes(16), name: 'Signet vault', displayName: 'Signet vault' },
      challenge: randomBytes(32),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
        residentKey: 'preferred',
      },
      attestation: 'none',
      timeout: 60_000,
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  const ext = cred.getClientExtensionResults();
  if (!ext.prf || ext.prf.enabled === false) throw new Error(NO_PRF);
  let output = ext.prf.results?.first;
  if (!output) output = await evaluateDevice(cred.rawId, prfSalt);
  return { credentialId: toBase64(new Uint8Array(cred.rawId)), prfSalt: toBase64(prfSalt), output: new Uint8Array(output) };
}

/** Asks the authenticator for the PRF output for a stored credential. */
export async function evaluateDevice(credentialId, prfSalt) {
  const id = typeof credentialId === 'string' ? fromBase64(credentialId) : credentialId;
  const salt = typeof prfSalt === 'string' ? fromBase64(prfSalt) : prfSalt;
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      allowCredentials: [{ type: 'public-key', id }],
      userVerification: 'required',
      timeout: 60_000,
      extensions: { prf: { eval: { first: salt } } },
    },
  });
  const out = assertion.getClientExtensionResults().prf?.results?.first;
  if (!out) throw new Error(NO_PRF);
  return new Uint8Array(out);
}
