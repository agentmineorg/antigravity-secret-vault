/**
 * RFC 6238 TOTP (2FA) implementation using pure node:crypto.
 * Compatible with Google Authenticator, 1Password, Aegis, Bitwarden, Authy.
 * Includes strict replay protection via monotonic time-step tracking.
 */
import crypto from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let bits = 0;
  let value = 0;
  let output = '';

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(str) {
  const clean = String(str ?? '')
    .toUpperCase()
    .replace(/[\s=-]+/g, '');
  let bits = 0;
  let value = 0;
  const out = [];

  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: "${ch}"`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret(byteLength = 20) {
  return base32Encode(crypto.randomBytes(byteLength));
}

export function buildOtpAuthUri({
  secret,
  account = 'VaultAdmin',
  issuer = 'Antigravity Secret Vault',
  digits = 6,
  period = 30,
}) {
  const cleanSecret = String(secret ?? '').toUpperCase().replace(/\s+/g, '');
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const params = new URLSearchParams({
    secret: cleanSecret,
    issuer,
    algorithm: 'SHA1',
    digits: String(digits),
    period: String(period),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

export function generateHotpCode(secretBase32, counter, digits = 6) {
  const key = base32Decode(secretBase32);
  const counterBuf = Buffer.alloc(8);
  const big = BigInt(counter);
  counterBuf.writeBigUInt64BE(big, 0);

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const otp = binary % 10 ** digits;
  return String(otp).padStart(digits, '0');
}

export function getTimeStep(timestampMs = Date.now(), stepSeconds = 30) {
  return Math.floor(timestampMs / 1000 / stepSeconds);
}

export function generateTotpCode(secretBase32, { timestampMs = Date.now(), stepSeconds = 30, digits = 6 } = {}) {
  const step = getTimeStep(timestampMs, stepSeconds);
  return generateHotpCode(secretBase32, step, digits);
}

/**
 * Verifies a 6-digit TOTP code in constant time with replay protection.
 * Rejects any code whose time-step is <= lastUsedStep.
 */
export function verifyTotpCode(
  secretBase32,
  rawCode,
  { timestampMs = Date.now(), stepSeconds = 30, digits = 6, window = 1, lastUsedStep = -1 } = {}
) {
  const code = String(rawCode ?? '').replace(/[\s-]+/g, '');
  if (!new RegExp(`^\\d{${digits}}$`).test(code)) {
    return { valid: false, matchedStep: -1, reason: 'invalid_format' };
  }

  const currentStep = getTimeStep(timestampMs, stepSeconds);
  const codeBuf = Buffer.from(code, 'utf8');

  for (let delta = -window; delta <= window; delta++) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) continue;
    const expected = generateHotpCode(secretBase32, candidateStep, digits);
    const expectedBuf = Buffer.from(expected, 'utf8');
    if (expectedBuf.length === codeBuf.length && crypto.timingSafeEqual(expectedBuf, codeBuf)) {
      if (candidateStep <= lastUsedStep) {
        return { valid: false, matchedStep: candidateStep, reason: 'replayed' };
      }
      return { valid: true, matchedStep: candidateStep, reason: 'ok' };
    }
  }
  return { valid: false, matchedStep: -1, reason: 'mismatch' };
}
