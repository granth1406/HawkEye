const mongoose = require('mongoose');

const UserSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, unique: true, required: true },
  passwordHash: { type: String, default: null },
  googleId: { type: String, default: null },
  authProvider: { type: String, enum: ['local', 'google'], default: 'local' },

  // 2FA Fields
  twoFactorEnabled: { type: Boolean, default: false },
  twoFactorSecret: { type: String, default: null }, // encrypted TOTP secret
  twoFactorBackupCodes: [{ type: String }], // encrypted backup codes
  twoFactorVerified: { type: Boolean, default: false }, // has user verified 2FA setup

  // 2FA setup in progress (created by /api/2fa/initiate, promoted by /api/2fa/verify)
  twoFactorPendingSecret: { type: String, default: null },
  twoFactorPendingBackupCodes: [{ type: String }],
  twoFactorPendingCreatedAt: { type: Date, default: null },

  // Failed attempts at the 2FA login challenge, so a stolen password cannot be
  // walked through the six-digit space. Reset on a successful verification.
  // Set when the user dismisses the "enable 2FA" prompt. Once set, the prompt
  // never appears again on its own: a security nudge that keeps coming back
  // trains people to click it away.
  twoFactorPromptDismissedAt: { type: Date, default: null },

  twoFactorFailedAttempts: { type: Number, default: 0 },
  twoFactorLockedUntil: { type: Date, default: null },

  // Email verification. The code itself is never stored, only its bcrypt hash.
  // Accounts created before verification existed have no emailVerified field at
  // all, which is what the startup grandfathering pass looks for.
  emailVerified: { type: Boolean, default: false },
  otpHash: { type: String, default: null },
  otpExpiresAt: { type: Date, default: null },
  otpAttempts: { type: Number, default: 0 },
  otpLastSentAt: { type: Date, default: null },

  createdAt: { type: Date, default: Date.now }
});

module.exports = mongoose.model('User', UserSchema);
