const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const crypto = require('crypto');

// 2FA secrets and backup codes are encrypted at rest with this key, so it has
// to come from the environment. There is no fallback: a key written into the
// source would let anyone holding a database dump mint valid codes.
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || '';

if (ENCRYPTION_KEY.length < 32) {
  throw new Error(
    '[HawkEye] ENCRYPTION_KEY must be set to at least 32 characters. ' +
      'Generate one with: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
  );
}

// AES-256 takes a 32-byte key. A longer ENCRYPTION_KEY uses its first 32
// characters, which is exactly what the previous version did after padding and
// slicing, so existing data still decrypts. A shorter key is rejected above
// instead of being padded with zeros into something weak.
const KEY = Buffer.from(ENCRYPTION_KEY.slice(0, 32), 'utf8');

/**
 * Generate TOTP secret and QR code.
 *
 * The otpauth:// URI is built explicitly rather than taken from the library's
 * default: the issuer has to be in it, both as the label prefix and as the
 * issuer parameter, or an authenticator app files the entry under nothing and
 * the user cannot tell which account it belongs to.
 */
async function generateTwoFactorSecret(userEmail) {
  const secret = speakeasy.generateSecret({ length: 32 });

  // Built by hand rather than with the library helper: the helper leaves spaces
  // and colons unescaped in the label, which some authenticator apps refuse.
  // Key URI Format: otpauth://totp/Issuer:account?secret=...&issuer=Issuer
  const issuer = 'HawkEye Security';
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(userEmail)}`;
  // encodeURIComponent, not URLSearchParams: that one writes a space as "+",
  // and authenticator apps read the issuer literally, so it would show up as
  // "HawkEye+Security".
  const params = [
    ['secret', secret.base32],
    ['issuer', issuer],
    ['algorithm', 'SHA1'],
    ['digits', '6'],
    ['period', '30']
  ]
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join('&');
  const otpauthUrl = `otpauth://totp/${label}?${params}`;

  const qrCode = await QRCode.toDataURL(otpauthUrl);

  return {
    secret: secret.base32,
    otpauthUrl: otpauthUrl,
    qrCode: qrCode,
    backupCodes: generateBackupCodes()
  };
}

/**
 * Verify TOTP token
 */
function verifyTOTPToken(secret, token) {
  return speakeasy.totp.verify({
    secret: secret,
    encoding: 'base32',
    token: token,
    window: 2 // Allow 2 time windows (±30 seconds) for clock skew
  });
}

/**
 * Encrypt sensitive data (secret, backup codes).
 *
 * AES-256-GCM, so a tampered ciphertext fails to decrypt instead of producing
 * plausible garbage. New values are written as "v2:iv:tag:cipher"; the CBC
 * format used before ("iv:cipher") is still read, so existing secrets keep
 * working and are rewritten in the new format the next time they are saved.
 */
function encryptData(data) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
    let encrypted = cipher.update(data, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    const tag = cipher.getAuthTag().toString('hex');
    return `v2:${iv.toString('hex')}:${tag}:${encrypted}`;
}

/**
 * Decrypt sensitive data, new format or the old CBC one.
 */
function decryptData(encryptedData) {
    if (typeof encryptedData !== 'string' || !encryptedData) throw new Error('Nothing to decrypt');
    const parts = encryptedData.split(':');

    if (parts[0] === 'v2') {
        const [, ivHex, tagHex, cipherHex] = parts;
        const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, Buffer.from(ivHex, 'hex'));
        decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
        return decipher.update(cipherHex, 'hex', 'utf8') + decipher.final('utf8');
    }

    // Legacy CBC value written before the GCM switch.
    const iv = Buffer.from(parts[0], 'hex');
    const decipher = crypto.createDecipheriv('aes-256-cbc', KEY, iv);
    return decipher.update(parts[1], 'hex', 'utf8') + decipher.final('utf8');
}

/**
 * Decrypt, returning null instead of throwing when the stored value cannot be
 * decrypted (e.g. ENCRYPTION_KEY was changed after the secret was saved).
 */
function safeDecrypt(encryptedData) {
  try {
    return decryptData(encryptedData);
  } catch (e) {
    console.error('[2FA] Could not decrypt stored 2FA data:', e.message);
    return null;
  }
}

/**
 * Generate backup codes (10 codes, 8 characters each)
 */
function generateBackupCodes() {
  const codes = [];
  for (let i = 0; i < 10; i++) {
    const code = crypto.randomBytes(4).toString('hex').toUpperCase();
    codes.push(code);
  }
  return codes;
}

/**
 * Verify and consume backup code
 */
function verifyAndConsumeBackupCode(backupCodes, code) {
  const index = backupCodes.findIndex(bc => bc === code);
  if (index !== -1) {
    backupCodes.splice(index, 1);
    return true;
  }
  return false;
}

module.exports = {
  generateTwoFactorSecret,
  verifyTOTPToken,
  encryptData,
  decryptData,
  safeDecrypt,
  generateBackupCodes,
  verifyAndConsumeBackupCode
};
