// models/UserApiKey.js
//
// One row per (account, provider): a third-party API key this account has set
// for itself, encrypted at rest with the same helper the 2FA secrets use.
//
// It is a separate collection rather than fields on User on purpose. The User
// document is serialised in a few places (sign-in, 2FA status), and a key that
// lives next to it is one `res.json(user)` away from being sent to a browser.
// Here, nothing reads a key unless it asked for one by name.
//
// Nothing derived from the value is stored: no tail, no length, no hash. The
// page can say a key is set, never what it is.
const mongoose = require('mongoose');

const UserApiKeySchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  provider: { type: String, required: true },
  // AES-256-GCM ciphertext from utils/twoFactorAuth.encryptData.
  encryptedKey: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now },
});

// One key per provider per account: a save replaces the previous one instead of
// stacking rows whose order would decide which key a scan used.
UserApiKeySchema.index({ userId: 1, provider: 1 }, { unique: true });

module.exports = mongoose.model('UserApiKey', UserApiKeySchema);
