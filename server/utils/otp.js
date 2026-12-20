// Email verification one-time codes.

//
// A six-digit code is only a million possibilities, so a fast hash (sha256) is
// reversible offline in seconds if the database ever leaks. bcrypt is already a
// dependency here for passwords, and at cost 10 a full sweep of the code space
// takes days per account, which makes a leaked hash useless in practice.
const crypto = require('crypto');
const bcrypt = require('bcryptjs');

const CODE_LENGTH = 6;
const TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_ATTEMPTS = 5;
const RESEND_COOLDOWN_MS = 60 * 1000;

/** A fresh six-digit code, zero-padded so "000123" stays six characters. */
function generateOtp() {
  return String(crypto.randomInt(0, 10 ** CODE_LENGTH)).padStart(CODE_LENGTH, '0');
}

const hashOtp = (code) => bcrypt.hash(String(code), 10);

const compareOtp = (code, hash) => {
  if (!hash) return Promise.resolve(false);
  return bcrypt.compare(String(code), hash);
};

const isExpired = (expiresAt) => !expiresAt || new Date(expiresAt).getTime() <= Date.now();

/** Seconds left before another code may be sent, 0 when the cooldown is over. */
function cooldownRemaining(lastSentAt) {
  if (!lastSentAt) return 0;
  const elapsed = Date.now() - new Date(lastSentAt).getTime();
  return Math.max(0, Math.ceil((RESEND_COOLDOWN_MS - elapsed) / 1000));
}

module.exports = {
  generateOtp,
  hashOtp,
  compareOtp,
  isExpired,
  cooldownRemaining,
  CODE_LENGTH,
  TTL_MS,
  MAX_ATTEMPTS,
  RESEND_COOLDOWN_MS,
};
