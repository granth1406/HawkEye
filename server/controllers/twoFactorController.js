// server/controllers/twoFactorController.js
const User = require('../models/User');
const bcrypt = require('bcryptjs');
const {
  generateTwoFactorSecret,
  verifyTOTPToken,
  encryptData,
  decryptData,
  safeDecrypt,
  generateBackupCodes,
  verifyAndConsumeBackupCode
} = require('../utils/twoFactorAuth');

// A half-finished setup should not stay valid forever.
const PENDING_SETUP_TTL_MS = 15 * 60 * 1000;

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
 * Initialize 2FA setup - generates secret and QR code and stores the pending secret.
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

    // Generate new 2FA secret and backup codes
    const { secret, qrCode, backupCodes } = await generateTwoFactorSecret(user.email);

    // Keep the secret server-side: the next step has to verify the code against
    // the same secret the QR code was built from.
    user.twoFactorPendingSecret = encryptData(secret);
    user.twoFactorPendingBackupCodes = backupCodes.map((code) => encryptData(code));
    user.twoFactorPendingCreatedAt = new Date();
    await user.save();

    res.json({
      qrCode,
      backupCodes,
      message: 'Scan the QR code with your authenticator app, then verify the code to enable 2FA'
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
    const { token, backupCodes } = req.body || {};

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

    const storedBackupCodes = (user.twoFactorPendingBackupCodes || [])
      .map((code) => safeDecrypt(code))
      .filter(Boolean);
    const codesToStore =
      storedBackupCodes.length > 0
        ? user.twoFactorPendingBackupCodes
        : Array.isArray(backupCodes)
        ? backupCodes.map((code) => encryptData(code))
        : [];

    user.twoFactorSecret = user.twoFactorPendingSecret;
    user.twoFactorBackupCodes = codesToStore;
    user.twoFactorEnabled = true;
    user.twoFactorVerified = true;
    user.twoFactorPendingSecret = null;
    user.twoFactorPendingBackupCodes = [];
    user.twoFactorPendingCreatedAt = null;

    await user.save();

    res.json({
      message: '2FA enabled successfully',
      backupCodes: storedBackupCodes
    });
  } catch (err) {
    console.error('2FA verification error:', err);
    res.status(500).json({ error: 'Failed to verify 2FA' });
  }
};

/**
 * Disable 2FA
 */
exports.disable2FA = async (req, res) => {
  try {
    const { password } = req.body || {};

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

    user.twoFactorEnabled = false;
    user.twoFactorSecret = null;
    user.twoFactorBackupCodes = [];
    user.twoFactorVerified = false;
    user.twoFactorPendingSecret = null;
    user.twoFactorPendingBackupCodes = [];
    user.twoFactorPendingCreatedAt = null;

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

    const user = await User.findById(userId);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (!user.twoFactorEnabled) {
      return res.status(400).json({ error: '2FA is not enabled for this user' });
    }

    let isValid = false;

    if (useBackupCode) {
      // Backup codes are consumed on use, so the array has to be written back.
      const decryptedBackupCodes = (user.twoFactorBackupCodes || [])
        .map((code) => safeDecrypt(code))
        .filter(Boolean);
      isValid = verifyAndConsumeBackupCode(decryptedBackupCodes, String(token).trim().toUpperCase());

      if (isValid) {
        user.twoFactorBackupCodes = decryptedBackupCodes.map((code) => encryptData(code));
        await user.save();
      }
    } else {
      const decryptedSecret = safeDecrypt(user.twoFactorSecret);
      if (!decryptedSecret) {
        return res.status(500).json({ error: 'Stored 2FA secret cannot be read. Check ENCRYPTION_KEY on the server.' });
      }
      isValid = verifyTOTPToken(decryptedSecret, String(token).trim());
    }

    if (!isValid) {
      return res.status(401).json({ error: 'Invalid verification code' });
    }

    const jwt = require('jsonwebtoken');
    const authToken = jwt.sign(
      { id: user._id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      token: authToken,
      user: { id: user._id, name: user.name, email: user.email },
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

    res.json({
      twoFactorEnabled: user.twoFactorEnabled,
      twoFactorVerified: user.twoFactorVerified,
      backupCodesRemaining: (user.twoFactorBackupCodes || []).length
    });
  } catch (err) {
    console.error('Get 2FA status error:', err);
    res.status(500).json({ error: 'Failed to get 2FA status' });
  }
};

/**
 * Regenerate backup codes
 */
exports.regenerateBackupCodes = async (req, res) => {
  try {
    const { password } = req.body || {};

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
