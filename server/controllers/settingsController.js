// controllers/settingsController.js
//
// The settings page's data: who the account is, what its keys are set to (never
// what they are), and how much of today's allowance it has spent.
//
// The one rule this file exists to keep: a key value goes in and never comes
// back out. No response below contains a key, a tail of one, its length or a
// hash of it. Tests assert that on the wire, not just here.
const User = require('../models/User');
const userKeys = require('../utils/userKeys');
const { todayQuota } = require('../utils/quota');

// A provider key is a short opaque token. These bounds exist so a paste of a
// whole file, or a key with a newline from a copied .env line, is rejected
// instead of stored and then silently rejected by the provider.
const MIN_KEY_LENGTH = 8;
const MAX_KEY_LENGTH = 200;

function validateKey(raw) {
  const value = String(raw == null ? '' : raw).trim();
  if (!value) return { error: 'Paste the key you want to save.', code: 'KEY_REQUIRED' };
  if (value.length < MIN_KEY_LENGTH) {
    return { error: `That is too short to be a key. A key is at least ${MIN_KEY_LENGTH} characters.`, code: 'KEY_TOO_SHORT' };
  }
  if (value.length > MAX_KEY_LENGTH) {
    return { error: `That is too long to be a key. A key is at most ${MAX_KEY_LENGTH} characters.`, code: 'KEY_TOO_LONG' };
  }
  if (/\s/.test(value)) {
    return { error: 'A key cannot contain spaces or line breaks. Check for a stray space or a copied line break.', code: 'KEY_HAS_SPACE' };
  }
  if (/[^\x21-\x7e]/.test(value)) {
    return { error: 'A key is printable ASCII. That value contains other characters.', code: 'KEY_NOT_ASCII' };
  }
  return { value };
}

/** What the page may know about the account. No hash, no keys, no 2FA secret. */
function accountView(user) {
  return {
    name: user.name,
    email: user.email,
    signIn: user.authProvider === 'google' ? 'google' : 'password',
    hasPassword: Boolean(user.passwordHash),
    emailVerified: Boolean(user.emailVerified),
    memberSince: user.createdAt || null,
    twoFactorEnabled: Boolean(user.twoFactorEnabled),
  };
}

/** GET /api/settings — account, key states and today's allowance in one call. */
exports.getSettings = async (req, res) => {
  try {
    const userId = req.user?.id || req.userId;
    const user = await User.findById(userId)
      .select('name email authProvider emailVerified createdAt twoFactorEnabled passwordHash')
      .lean();
    if (!user) return res.status(404).json({ error: 'Account not found', code: 'ACCOUNT_NOT_FOUND' });

    res.json({
      account: accountView(user),
      keys: await userKeys.statuses(userId),
      quota: await todayQuota(userId),
    });
  } catch (err) {
    console.error('[SETTINGS] Could not read settings:', err.message);
    res.status(500).json({ error: 'Could not read your settings.' });
  }
};

/** GET /api/settings/keys — just the key states. */
exports.listKeys = async (req, res) => {
  try {
    const userId = req.user?.id || req.userId;
    res.json({ keys: await userKeys.statuses(userId) });
  } catch (err) {
    console.error('[SETTINGS] Could not read keys:', err.message);
    res.status(500).json({ error: 'Could not read your keys.' });
  }
};

/**
 * The providers a request may name. Anything else is refused by name, including
 * the server-owned settings: Mongo, the JWT secret, the encryption key and
 * ClamAV have no entry in userKeys, so they cannot be set from here at all.
 */
function providerOr404(req, res) {
  const provider = String(req.params.provider || '');
  if (!userKeys.isProvider(provider)) {
    res.status(404).json({
      error: `${provider || 'That'} is not a key you can change here. Editable: ${userKeys.PROVIDER_IDS.join(', ')}.`,
      code: 'PROVIDER_NOT_EDITABLE',
      editable: userKeys.PROVIDER_IDS,
    });
    return null;
  }
  return provider;
}

/** PUT /api/settings/keys/:provider — save this account's key. */
exports.putKey = async (req, res) => {
  const provider = providerOr404(req, res);
  if (!provider) return undefined;

  const checked = validateKey(req.body && req.body.key);
  if (checked.error) return res.status(400).json({ error: checked.error, code: checked.code });

  try {
    const userId = req.user?.id || req.userId;
    const row = await userKeys.setKey(userId, provider, checked.value);
    // The value is not echoed, not even trimmed: what comes back is the state.
    return res.json({ key: row, message: `${row.label} key saved. It is used from your next scan.` });
  } catch (err) {
    console.error('[SETTINGS] Could not save a key:', err.message);
    return res.status(500).json({ error: 'Could not save that key.' });
  }
};

/** DELETE /api/settings/keys/:provider — drop this account's key, fall back to
 *  the server's. Not an error when there is nothing to clear: the result the
 *  caller wants (server value in use) is the state it gets back. */
exports.deleteKey = async (req, res) => {
  const provider = providerOr404(req, res);
  if (!provider) return undefined;

  try {
    const userId = req.user?.id || req.userId;
    const row = await userKeys.clearKey(userId, provider);
    return res.json({
      key: row,
      message:
        row.source === 'server'
          ? `Your ${row.label} key is gone. The server's key is used again.`
          : `Your ${row.label} key is gone. No key is set for it now.`,
    });
  } catch (err) {
    console.error('[SETTINGS] Could not clear a key:', err.message);
    return res.status(500).json({ error: 'Could not clear that key.' });
  }
};
