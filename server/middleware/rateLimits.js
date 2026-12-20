// Strict limiters for the endpoints that check a secret: login, registration and
// the two-factor challenge. The global limiter in index.js is deliberately loose
// (120 requests a minute for the whole API), which is far too generous for
// anything that can be guessed.
//
// Each endpoint gets its own counter, so a burst of failed logins cannot lock
// someone out of the 2FA challenge, and vice versa.
const rateLimit = require('express-rate-limit');

const WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const MAX_ATTEMPTS = 10;

/**
 * A 429 the client can actually act on: what happened, how long to wait, and a
 * code it can branch on. The default express-rate-limit body is a single
 * sentence with no machine-readable retry time.
 */
const build = (subject) =>
  rateLimit({
    windowMs: WINDOW_MS,
    max: MAX_ATTEMPTS,
    standardHeaders: true,
    legacyHeaders: false,
    // Successful requests do not count against the budget: a person signing in
    // normally should never be locked out, only someone guessing.
    skipSuccessfulRequests: true,
    handler: (req, res) => {
      const header = Number(res.getHeader('Retry-After'));
      const retryAfterSeconds = Number.isFinite(header) && header > 0 ? header : Math.ceil(WINDOW_MS / 1000);
      const minutes = Math.max(1, Math.ceil(retryAfterSeconds / 60));
      res.status(429).json({
        error: `${subject} Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`,
        code: 'RATE_LIMITED',
        retryAfterSeconds,
      });
    },
  });

const loginLimiter = build('Too many sign-in attempts from this address.');
const registerLimiter = build('Too many sign-up attempts from this address.');
const twoFactorLimiter = build('Too many two-factor code attempts from this address.');
// Code checking and code requesting are guessing surfaces of their own.
const verifyEmailLimiter = build('Too many verification code attempts from this address.');
const resendOtpLimiter = build('Too many code requests from this address.');
// Settings writes (a key saved or cleared, a password changed) carry a session
// already, so this is only here to stop a loop. It is deliberately looser than
// the limiters above: five keys with a few edits each is normal use, and locking
// someone out of their own settings page for tidying up would be a bug.
const settingsLimiter = rateLimit({
  windowMs: WINDOW_MS,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    const header = Number(res.getHeader('Retry-After'));
    const retryAfterSeconds = Number.isFinite(header) && header > 0 ? header : Math.ceil(WINDOW_MS / 1000);
    const minutes = Math.max(1, Math.ceil(retryAfterSeconds / 60));
    res.status(429).json({
      error: `Too many settings changes in a row. Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`,
      code: 'RATE_LIMITED',
      retryAfterSeconds,
    });
  },
});

module.exports = {
  loginLimiter,
  registerLimiter,
  twoFactorLimiter,
  verifyEmailLimiter,
  resendOtpLimiter,
  settingsLimiter,
  WINDOW_MS,
  MAX_ATTEMPTS,
};
