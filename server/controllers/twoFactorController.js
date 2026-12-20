// server/controllers/twoFactorController.js
const User = require('../models/User');
const { setSessionCookie } = require('../utils/cookies');
const bcrypt = require('bcryptjs');
const {
  generateTwoFactorSecret,
  verifyTOTPToken,
  encryptData,
  safeDecrypt,
  generateBackupCodes,
  verifyAndConsumeBackupCode
} = require('../utils/twoFactorAuth');

// A half-finished setup should not stay valid forever.
const PENDING_SETUP_TTL_MS = Number(process.env.TWO_FA_SETUP_TTL_MS || 15 * 60 * 1000);

// Five wrong codes lock the challenge. Together with the per-IP limiter on
// /api/2fa/verify-login, that turns a six-digit space into something a stolen
// password cannot walk through. Both numbers are overridable so the lockout and
// its expiry can be tested without waiting fifteen minutes.
const MAX_LOGIN_ATTEMPTS = Number(process.env.TWO_FA_MAX_ATTEMPTS || 5);
const LOGIN_LOCK_MS = Number(process.env.TWO_FA_LOCK_MS || 15 * 60 * 1000);

const ISSUER = 'HawkEye Security';

/**
 * Check the account password when the account actually has one.
 * Google-only accounts have no passwordHash, so they are identified by Google.
 */
async function verifyAccountPassword(user, password) {
  if (!user.passwordHash) return { ok: true, skipped: true };
  if (!password) return { ok: false, error: 'Password is required' };
  const ok = await bcrypt.compare(password, user.passwordHash);
  return ok ? { ok: true } : { ok: false, error: 'Invalid password', status: 401 };
}

/**
 * Check a code against an account that already has 2FA enabled. Used by the
 * login challenge and by anything that changes the 2FA state, so disabling or
 * regenerating codes needs the same proof as signing in.
 */
function verifyExistingCode(user, token, useBackupCode) {
  if (!token) {
    return { ok: false, error: 'Enter the 6-digit code from your authenticator app' };
  }

  if (useBackupCode) {
    const codes = (user.twoFactorBackupCodes || []).map((c) => safeDecrypt(c)).filter(Boolean);
    const valid = verifyAndConsumeBackupCode(codes, String(token).trim().toUpperCase());
    return valid ? { ok: true, remainingBackupCodes: codes } : { ok: false, error: 'That backup code is not valid' };
  }

  const secret = safeDecrypt(user.twoFactorSecret);
  if (!secret) {
    return {
      ok: false,
      status: 500,
      error: 'Stored 2FA secret cannot be read. Check ENCRYPTION_KEY on the server.'
    };
  }
  const valid = verifyTOTPToken(secret, String(token).trim());
  return valid ? { ok: true } : { ok: false, error: 'Invalid verification code' };
}

/**
 * Initialize 2FA setup - generates secret and QR code and stores the pending secret.
 *
 * The response carries everything needed to enrol: the QR image, the otpauth://
 * URI behind it, and the base32 secret, so a camera that will not focus is not
 * the end of the setup.
 */
exports.initiate2FA = async (req, res) => {
  try {
    const user = await User.findById(req.userId);

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (user.twoFactorEnabled) {
      return res.status(400).json({ error: '2FA is already enabled for this account' });
    }

    const { secret, qrCode, otpauthUrl, backupCodes } = await generateTwoFactorSecret(user.email);

    // Keep the secret server-side: the next step has to verify the code against
    // the same secret the QR code was built from.
    user.twoFactorPendingSecret = encryptData(secret);
    user.twoFactorPendingBackupCodes = backupCodes.map((code) => encryptData(code));
    user.twoFactorPendingCreatedAt = new Date();
    await user.save();

    res.json({
      qrCode,
      otpauthUrl,
      secret,
      issuer: ISSUER,
      account: user.email,
      backupCodes,
      expiresInSeconds: Math.floor(PENDING_SETUP_TTL_MS / 1000),
      message: 'Scan the QR code or enter the key in your authenticator app, then verify the code to enable 2FA'
    });
  } catch (err) {
    console.error('2FA initiation error:', err);
    res.status(500).json({ error: 'Failed to initiate 2FA' });
  }
};

/**
 * Verify and enable 2FA
 */
exports.verify2FA = async (req, res) => {
  try {
    const { token } = req.body || {};

    if (!token) {
      return res.status(400).json({ error: 'Verification code is required' });
    }

    const user = await User.findById(req.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (user.twoFactorEnabled) {
      return res.status(400).json({ error: '2FA is already enabled' });
    }

    if (!user.twoFactorPendingSecret) {
      return res.status(400).json({ error: 'No 2FA setup in progress. Start the setup again.' });
    }

    const pendingAge = Date.now() - new Date(user.twoFactorPendingCreatedAt || 0).getTime();
    if (pendingAge > PENDING_SETUP_TTL_MS) {
      user.twoFactorPendingSecret = null;
      user.twoFactorPendingBackupCodes = [];
      user.twoFactorPendingCreatedAt = null;
      await user.save();
      return res.status(400).json({ error: 'This 2FA setup expired. Start the setup again.' });
    }

    const secret = safeDecrypt(user.twoFactorPendingSecret);
    if (!secret) {
      return res.status(500).json({ error: 'Stored 2FA secret cannot be read. Check ENCRYPTION_KEY on the server.' });
    }
    if (!verifyTOTPToken(secret, String(token).trim())) {
      return res.status(400).json({ error: 'Invalid verification code' });
    }

    // The backup codes come from the server, never from the request: a client
    // that could choose its own would be choosing its own way back in.
    const storedBackupCodes = (user.twoFactorPendingBackupCodes || [])
      .map((code) => safeDecrypt(code))
      .filter(Boolean);
    const codesToStore = storedBackupCodes.length
      ? user.twoFactorPendingBackupCodes
      : generateBackupCodes().map((code) => encryptData(code));

    user.twoFactorSecret = user.twoFactorPendingSecret;
    user.twoFactorBackupCodes = codesToStore;
    user.twoFactorEnabled = true;
    user.twoFactorVerified = true;
    user.twoFactorPendingSecret = null;
    user.twoFactorPendingBackupCodes = [];
    user.twoFactorPendingCreatedAt = null;
    user.twoFactorFailedAttempts = 0;
    user.twoFactorLockedUntil = null;

    await user.save();

    res.json({
      message: '2FA enabled successfully',
      backupCodes: codesToStore.length === storedBackupCodes.length
        ? storedBackupCodes
        : codesToStore.map((c) => safeDecrypt(c)).filter(Boolean)
    });
  } catch (err) {
    console.error('2FA verification error:', err);
    res.status(500).json({ error: 'Failed to verify 2FA' });
  }
};

/**
 * Disable 2FA.
 *
 * Needs both the account password and a current code: a session alone is not
 * enough to switch off the second factor, or the thing it protects against
 * (a stolen session) could remove it.
 */
exports.disable2FA = async (req, res) => {
  try {
    const { password, token, useBackupCode } = req.body || {};

    const user = await User.findById(req.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (!user.twoFactorEnabled) {
      return res.status(400).json({ error: '2FA is not enabled' });
    }

    const check = await verifyAccountPassword(user, password);
    if (!check.ok) {
      return res.status(check.status || 400).json({ error: check.error });
    }

    const codeCheck = verifyExistingCode(user, token, useBackupCode);
    if (!codeCheck.ok) {
      return res.status(codeCheck.status || 400).json({
        error: codeCheck.error,
        code: 'TWO_FACTOR_CODE_REQUIRED'
      });
    }

    user.twoFactorEnabled = false;
    user.twoFactorSecret = null;
    user.twoFactorBackupCodes = [];
    user.twoFactorVerified = false;
    user.twoFactorPendingSecret = null;
    user.twoFactorPendingBackupCodes = [];
    user.twoFactorPendingCreatedAt = null;
    user.twoFactorFailedAttempts = 0;
    user.twoFactorLockedUntil = null;

    await user.save();

    res.json({ message: '2FA disabled successfully' });
  } catch (err) {
    console.error('2FA disable error:', err);
    res.status(500).json({ error: 'Failed to disable 2FA' });
  }
};

/**
 * Verify 2FA token during login
 */
exports.verify2FALogin = async (req, res) => {
  try {
    const { userId, token, useBackupCode } = req.body || {};

    if (!userId || !token) {
      return res.status(400).json({ error: 'User ID and token are required' });
    }

    const user = await User.findById(userId).catch(() => null);

    // An unknown id and an account without 2FA get the same answer as a wrong
    // code: this endpoint is unauthenticated, so it must not tell anyone which
    // addresses exist or which of them use 2FA.
    if (!user || !user.twoFactorEnabled) {
      return res.status(401).json({ error: 'Invalid verification code' });
    }

    // Locked out after too many wrong codes: refuse before touching the secret.
    const lockedUntil = user.twoFactorLockedUntil ? new Date(user.twoFactorLockedUntil).getTime() : 0;
    if (lockedUntil > Date.now()) {
      const msLeft = lockedUntil - Date.now();
      const minutesLeft = Math.max(1, Math.ceil(msLeft / 60000));
      return res.status(429).json({
        error: `Too many incorrect codes. Try again in ${minutesLeft} minute${minutesLeft === 1 ? '' : 's'}.`,
        code: 'TWO_FACTOR_LOCKED',
        lockedUntil: user.twoFactorLockedUntil,
        retryAfterSeconds: Math.ceil(msLeft / 1000)
      });
    }

    // The lock has expired: the budget starts again, otherwise the very next
    // wrong code would lock the account for another full window.
    if (user.twoFactorLockedUntil && lockedUntil <= Date.now()) {
      user.twoFactorLockedUntil = null;
      user.twoFactorFailedAttempts = 0;
    }

    const check = verifyExistingCode(user, token, useBackupCode);

    if (!check.ok) {
      const attempts = Number(user.twoFactorFailedAttempts || 0) + 1;
      user.twoFactorFailedAttempts = attempts;
      const remaining = Math.max(0, MAX_LOGIN_ATTEMPTS - attempts);

      if (attempts >= MAX_LOGIN_ATTEMPTS) {
        user.twoFactorLockedUntil = new Date(Date.now() + LOGIN_LOCK_MS);
        await user.save();
        const minutes = Math.max(1, Math.round(LOGIN_LOCK_MS / 60000));
        return res.status(429).json({
          error: `Too many incorrect codes. Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`,
          code: 'TWO_FACTOR_LOCKED',
          lockedUntil: user.twoFactorLockedUntil,
          retryAfterSeconds: Math.round(LOGIN_LOCK_MS / 1000)
        });
      }

      await user.save();
      return res.status(401).json({
        error: check.error,
        attemptsRemaining: remaining
      });
    }

    // A backup code was consumed on the way through, so it has to be written
    // back; the failure counters are cleared at the same time.
    if (check.remainingBackupCodes) {
      user.twoFactorBackupCodes = check.remainingBackupCodes.map((code) => encryptData(code));
    }
    user.twoFactorFailedAttempts = 0;
    user.twoFactorLockedUntil = null;
    await user.save();

    const jwt = require('jsonwebtoken');
    const authToken = jwt.sign(
      { id: user._id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    // The session goes into the httpOnly cookie, the same way /auth/login does
    // it, so the second factor ends with one kind of session and not two.
    setSessionCookie(res, authToken);
    res.json({
      user: { id: user._id, name: user.name, email: user.email },
      usedBackupCode: Boolean(useBackupCode),
      backupCodesRemaining: (user.twoFactorBackupCodes || []).length,
      message: '2FA verification successful'
    });
  } catch (err) {
    console.error('2FA login verification error:', err);
    res.status(500).json({ error: 'Failed to verify 2FA' });
  }
};

/**
 * Get 2FA status
 */
exports.get2FAStatus = async (req, res) => {
  try {
    const user = await User.findById(req.userId);

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    const lockedUntil = user.twoFactorLockedUntil ? new Date(user.twoFactorLockedUntil).getTime() : 0;
    res.json({
      twoFactorEnabled: user.twoFactorEnabled,
      twoFactorVerified: user.twoFactorVerified,
      backupCodesRemaining: (user.twoFactorBackupCodes || []).length,
      failedAttempts: user.twoFactorFailedAttempts || 0,
      lockedUntil: lockedUntil > Date.now() ? user.twoFactorLockedUntil : null,
      // The client shows the offer only when this is true, so the rule lives in
      // one place instead of in every screen that could show it.
      promptDismissedAt: user.twoFactorPromptDismissedAt || null,
      shouldPrompt: !user.twoFactorEnabled && !user.twoFactorPromptDismissedAt
    });
  } catch (err) {
    console.error('Get 2FA status error:', err);
    res.status(500).json({ error: 'Failed to get 2FA status' });
  }
};

/**
 * The user said "not now" to the offer. Remembered on the account, so it
 * follows them to another device and they are asked once, not every login.
 */
exports.dismissPrompt = async (req, res) => {
  try {
    const user = await User.findById(req.userId);
    if (!user) return res.status(404).json({ error: 'User not found' });

    if (!user.twoFactorPromptDismissedAt) {
      user.twoFactorPromptDismissedAt = new Date();
      await user.save();
    }

    res.json({ dismissed: true, promptDismissedAt: user.twoFactorPromptDismissedAt, shouldPrompt: false });
  } catch (err) {
    console.error('2FA prompt dismiss error:', err);
    res.status(500).json({ error: 'Could not save that' });
  }
};

/**
 * Regenerate backup codes.
 *
 * Same proof as disabling: password plus a current code, because the person
 * holding the session is not necessarily the person holding the phone.
 */
exports.regenerateBackupCodes = async (req, res) => {
  try {
    const { password, token, useBackupCode } = req.body || {};

    const user = await User.findById(req.userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (!user.twoFactorEnabled) {
      return res.status(400).json({ error: '2FA is not enabled' });
    }

    const check = await verifyAccountPassword(user, password);
    if (!check.ok) {
      return res.status(check.status || 400).json({ error: check.error });
    }

    const codeCheck = verifyExistingCode(user, token, useBackupCode);
    if (!codeCheck.ok) {
      return res.status(codeCheck.status || 400).json({
        error: codeCheck.error,
        code: 'TWO_FACTOR_CODE_REQUIRED'
      });
    }

    const newBackupCodes = generateBackupCodes();
    user.twoFactorBackupCodes = newBackupCodes.map((code) => encryptData(code));
    await user.save();

    res.json({
      backupCodes: newBackupCodes,
      message: 'Backup codes regenerated successfully'
    });
  } catch (err) {
    console.error('Regenerate backup codes error:', err);
    res.status(500).json({ error: 'Failed to regenerate backup codes' });
  }
};
