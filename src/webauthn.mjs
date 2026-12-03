/**
 * Zero-dependency W3C WebAuthn (Passkey / FIDO2 ES256) verification using pure node:crypto.
 * Supports Android Fingerprint, iOS FaceID/TouchID, macOS TouchID, and FIDO2 security keys.
 */
import crypto from 'node:crypto';

export function base64UrlEncode(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function base64UrlDecode(str) {
  const clean = String(str ?? '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
  return Buffer.from(clean + pad, 'base64');
}

export function generateChallenge(byteLength = 32) {
  return base64UrlEncode(crypto.randomBytes(byteLength));
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function parseAuthenticatorData(authDataBuf) {
  if (!Buffer.isBuffer(authDataBuf) || authDataBuf.length < 37) {
    throw new Error('Invalid WebAuthn authenticatorData (too short).');
  }
  const rpIdHash = authDataBuf.subarray(0, 32);
  const flags = authDataBuf[32];
  const signCount = authDataBuf.readUInt32BE(33);
  return {
    rpIdHash,
    flags,
    userPresent: Boolean(flags & 0x01),
    userVerified: Boolean(flags & 0x04),
    attestedCredentialData: Boolean(flags & 0x40),
    signCount,
  };
}

/**
 * Verifies a WebAuthn Level 2 registration response (using response.getPublicKey() SPKI DER + getAuthenticatorData()).
 * Requires ES256 (-7) and User Verification (fingerprint / biometric / device PIN).
 */
export function verifyPasskeyRegistration({
  credentialId,
  clientDataJSON,
  authenticatorData,
  publicKeySpki,
  publicKeyAlgorithm = -7,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
  requireUserVerification = true,
}) {
  if (!credentialId || !clientDataJSON || !authenticatorData || !publicKeySpki) {
    throw new Error('Incomplete WebAuthn registration payload.');
  }
  if (Number(publicKeyAlgorithm) !== -7) {
    throw new Error(`Unsupported Passkey algorithm (${publicKeyAlgorithm}). Only ES256 (-7) is supported.`);
  }

  const clientDataRaw = base64UrlDecode(clientDataJSON);
  let clientData;
  try {
    clientData = JSON.parse(clientDataRaw.toString('utf8'));
  } catch {
    throw new Error('Malformed WebAuthn clientDataJSON.');
  }

  if (clientData.type !== 'webauthn.create') {
    throw new Error(`Unexpected WebAuthn type "${clientData.type}".`);
  }
  if (clientData.challenge !== expectedChallenge) {
    throw new Error('WebAuthn registration challenge mismatch.');
  }
  if (clientData.origin !== expectedOrigin) {
    throw new Error(`WebAuthn origin mismatch (expected ${expectedOrigin}, got ${clientData.origin}).`);
  }

  const authDataBuf = base64UrlDecode(authenticatorData);
  const parsed = parseAuthenticatorData(authDataBuf);

  const expectedRpHash = sha256(Buffer.from(expectedRpId, 'utf8'));
  if (!crypto.timingSafeEqual(parsed.rpIdHash, expectedRpHash)) {
    throw new Error(`WebAuthn rpIdHash mismatch for rpId "${expectedRpId}".`);
  }
  if (!parsed.userPresent) {
    throw new Error('WebAuthn user presence (UP) flag was not set.');
  }
  if (requireUserVerification && !parsed.userVerified) {
    throw new Error('WebAuthn user verification (biometric/PIN UV flag) is required.');
  }

  const spkiBuf = base64UrlDecode(publicKeySpki);
  const keyObj = crypto.createPublicKey({ key: spkiBuf, format: 'der', type: 'spki' });
  if (keyObj.asymmetricKeyType !== 'ec') {
    throw new Error(`Expected EC public key for ES256, got ${keyObj.asymmetricKeyType}.`);
  }
  const publicKeyPem = keyObj.export({ format: 'pem', type: 'spki' }).toString();

  return {
    credentialId: String(credentialId),
    publicKeyPem,
    rpId: expectedRpId,
    signCount: parsed.signCount,
  };
}

/**
 * Verifies a WebAuthn authentication assertion against a stored Passkey public key.
 */
export function verifyPasskeyAuthentication({
  credentialId,
  clientDataJSON,
  authenticatorData,
  signature,
  storedPasskey,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
  requireUserVerification = true,
}) {
  if (!credentialId || !clientDataJSON || !authenticatorData || !signature) {
    throw new Error('Incomplete WebAuthn authentication payload.');
  }
  if (!storedPasskey || storedPasskey.credentialId !== credentialId) {
    throw new Error('Unknown Passkey credential ID.');
  }

  const clientDataRaw = base64UrlDecode(clientDataJSON);
  let clientData;
  try {
    clientData = JSON.parse(clientDataRaw.toString('utf8'));
  } catch {
    throw new Error('Malformed WebAuthn clientDataJSON.');
  }

  if (clientData.type !== 'webauthn.get') {
    throw new Error(`Unexpected WebAuthn type "${clientData.type}".`);
  }
  if (clientData.challenge !== expectedChallenge) {
    throw new Error('WebAuthn authentication challenge mismatch.');
  }
  if (clientData.origin !== expectedOrigin) {
    throw new Error(`WebAuthn origin mismatch (expected ${expectedOrigin}, got ${clientData.origin}).`);
  }

  const authDataBuf = base64UrlDecode(authenticatorData);
  const parsed = parseAuthenticatorData(authDataBuf);

  const expectedRpHash = sha256(Buffer.from(expectedRpId, 'utf8'));
  if (!crypto.timingSafeEqual(parsed.rpIdHash, expectedRpHash)) {
    throw new Error(`WebAuthn rpIdHash mismatch for rpId "${expectedRpId}".`);
  }
  if (!parsed.userPresent) {
    throw new Error('WebAuthn user presence (UP) flag was not set.');
  }
  if (requireUserVerification && !parsed.userVerified) {
    throw new Error('WebAuthn biometric/PIN verification (UV flag) is required.');
  }

  // Clone detection: synced passkeys (Android/iCloud) keep signCount == 0, hardware keys increment monotonically.
  const prevCount = Number(storedPasskey.signCount || 0);
  if ((prevCount > 0 || parsed.signCount > 0) && parsed.signCount <= prevCount) {
    throw new Error('WebAuthn signature counter regression detected (possible cloned authenticator).');
  }

  const clientDataHash = sha256(clientDataRaw);
  const signedData = Buffer.concat([authDataBuf, clientDataHash]);
  const sigBuf = base64UrlDecode(signature);

  const ok = crypto.verify('sha256', signedData, storedPasskey.publicKeyPem, sigBuf);
  if (!ok) {
    throw new Error('WebAuthn Passkey cryptographic signature verification failed.');
  }

  return {
    verified: true,
    credentialId,
    nextSignCount: parsed.signCount,
  };
}
