// controllers/authController.js
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');
const User = require('../models/User');
const normalizeEmail = require('../utils/normalizeEmail');
const { validatePassword } = require('../utils/passwordPolicy');
const { sendVerificationCode } = require('../utils/mailer');
const otp = require('../utils/otp');
const { setSessionCookie, clearSessionCookie } = require('../utils/cookies');

const client = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

// A duplicate email is a conflict, not a server error, so it gets its own
// response and the frontend can say something useful.
const EMAIL_TAKEN = {
  error: 'An account with this email already exists. Sign in instead.',
  code: 'EMAIL_TAKEN',
};

const signToken = (user) =>
  jwt.sign({ id: user._id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '7d' });

const publicUser = (user) => ({ id: user._id, name: user.name, email: user.email });

/**
 * Hand out a session: the JWT goes into an httpOnly cookie and never into the
 * response body, so no script on the page can read it, keep it or forward it.
 * The body carries the user only.
 */
const startSession = (res, user, extra = {}) => {
  setSessionCookie(res, signToken(user));
  return res.json({ ...extra, user: publicUser(user) });
};

/**
 * Create a code, store its hash, and try to send it.
 * Returns { sent, error } - a mail failure never fails the request itself.
 */
async function issueVerificationCode(user) {
  const code = otp.generateOtp();
  user.otpHash = await otp.hashOtp(code);
  user.otpExpiresAt = new Date(Date.now() + otp.TTL_MS);
  user.otpAttempts = 0;
  user.otpLastSentAt = new Date();
  await user.save();

  try {
    await sendVerificationCode({ to: user.email, code, name: user.name });
    return { sent: true };
  } catch (err) {
    console.error('[HawkEye] Could not send the verification code:', err.message);
    return { sent: false, error: err.message };
  }
}

const clearVerificationCode = (user) => {
  user.otpHash = null;
  user.otpExpiresAt = null;
  user.otpAttempts = 0;
};

exports.register = async (req, res) => {
  try {
    const { name, password } = req.body || {};
    const email = normalizeEmail(req.body && req.body.email);

    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Name, email and password are required.' });
    }

    const passwordError = validatePassword(password);
    if (passwordError) {
      return res.status(400).json({ error: passwordError, code: 'WEAK_PASSWORD' });
    }

    // Emails are stored lowercase, so this comparison is case-insensitive by
    // construction: Granth@Example.com and granth@example.com are one account.
    const existing = await User.findOne({ email });
    if (existing) return res.status(409).json(EMAIL_TAKEN);

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({
      name,
      email,
      passwordHash,
      authProvider: 'local',
      emailVerified: false,
    });

    const delivery = await issueVerificationCode(user);

    res.json({
      message: delivery.sent
        ? 'Account created. Check your email for the verification code.'
        : 'Account created, but the verification email could not be sent. Use resend.',
      id: user._id,
      email: user.email,
      verificationPending: true,
      emailSent: delivery.sent,
      codeLength: otp.CODE_LENGTH,
      expiresInSeconds: Math.round(otp.TTL_MS / 1000),
    });
  } catch (err) {
    // Two requests racing for the same address: the unique index is the real
    // guard, so turn its duplicate-key error into the same answer.
    if (err && err.code === 11000) {
      return res.status(409).json(EMAIL_TAKEN);
    }
    console.error(err);
    res.status(500).json({ error: 'Registration failed' });
  }
};

exports.login = async (req, res) => {
  try {
    const email = normalizeEmail(req.body && req.body.email);
    const password = (req.body && req.body.password) || '';

    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ error: 'Invalid credentials' });

    if (!user.passwordHash) {
      return res.status(400).json({ error: 'This account uses Google login. Please use Google Sign-In.' });
    }

    const passwordOk = await bcrypt.compare(password, user.passwordHash);

    // An unverified account gets the same answer whether or not the password was
    // right, so this endpoint cannot be used to confirm a password. The only
    // difference is that a correct password sends a fresh code to the address
    // on file, which only its owner can read.
    if (!user.emailVerified) {
      if (passwordOk && otp.cooldownRemaining(user.otpLastSentAt) === 0) {
        await issueVerificationCode(user);
      }
      return res.status(403).json({
        error: 'Verify your email address before signing in. We sent you a code.',
        code: 'EMAIL_NOT_VERIFIED',
        email: user.email,
      });
    }

    if (!passwordOk) return res.status(400).json({ error: 'Invalid credentials' });

    // Check if 2FA is enabled
    if (user.twoFactorEnabled) {
      return res.json({
        requiresTwoFactor: true,
        userId: user._id,
        message: 'Please enter your 2FA code'
      });
    }

    return startSession(res, user);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Login failed' });
  }
};

/**
 * POST /api/auth/verify-email  { email, code }
 * Single use: a correct code marks the account verified and clears the code.
 */
exports.verifyEmail = async (req, res) => {
  try {
    const email = normalizeEmail(req.body && req.body.email);
    const code = String((req.body && req.body.code) || '').trim();

    if (!email || !code) {
      return res.status(400).json({ error: 'Email and code are required.', code: 'OTP_REQUIRED' });
    }

    const user = await User.findOne({ email });

    // Unknown address: the same answer as a wrong code, so this cannot be used
    // to find out which addresses have accounts.
    if (!user) {
      return res.status(400).json({ error: 'That code is not valid. Request a new one.', code: 'OTP_INVALID' });
    }

    // Already verified. This branch used to mint a session token here, which
    // turned the endpoint into a way to sign in as anyone whose address you
    // knew, with no code and no second factor. It now answers with a fact and
    // nothing else: to get a session, sign in through /login, which enforces
    // the password and the 2FA challenge.
    if (user.emailVerified) {
      return res.status(409).json({
        verified: true,
        alreadyVerified: true,
        code: 'EMAIL_ALREADY_VERIFIED',
        message: 'This email is already verified. Sign in instead.',
      });
    }

    if (!user.otpHash) {
      return res.status(400).json({
        error: 'No code is pending for this account. Request a new one.',
        code: 'OTP_MISSING',
      });
    }

    if (otp.isExpired(user.otpExpiresAt)) {
      clearVerificationCode(user);
      await user.save();
      return res.status(400).json({
        error: 'That code has expired. Request a new one.',
        code: 'OTP_EXPIRED',
      });
    }

    if (Number(user.otpAttempts || 0) >= otp.MAX_ATTEMPTS) {
      clearVerificationCode(user);
      await user.save();
      return res.status(429).json({
        error: 'Too many incorrect codes. Request a new one.',
        code: 'OTP_LOCKED',
      });
    }

    const matches = await otp.compareOtp(code, user.otpHash);
    if (!matches) {
      user.otpAttempts = Number(user.otpAttempts || 0) + 1;
      const remaining = Math.max(0, otp.MAX_ATTEMPTS - user.otpAttempts);
      if (remaining === 0) {
        clearVerificationCode(user);
        await user.save();
        return res.status(429).json({
          error: 'Too many incorrect codes. Request a new one.',
          code: 'OTP_LOCKED',
          attemptsRemaining: 0,
        });
      }
      await user.save();
      return res.status(400).json({
        error: `That code is not valid. ${remaining} attempt${remaining === 1 ? '' : 's'} left.`,
        code: 'OTP_INVALID',
        attemptsRemaining: remaining,
      });
    }

    user.emailVerified = true;
    clearVerificationCode(user);
    await user.save();

    // A first-time verification is the one place this endpoint may start a
    // session: the code was correct, so it is the account owner.
    setSessionCookie(res, signToken(user));
    res.json({
      verified: true,
      message: 'Email verified. You are signed in.',
      user: publicUser(user),
    });
  } catch (err) {
    console.error('Verify email error:', err);
    res.status(500).json({ error: 'Could not verify the code.' });
  }
};

/**
 * POST /api/auth/resend-otp  { email }
 * One code per 60 seconds, enforced on the server.
 */
exports.resendOtp = async (req, res) => {
  try {
    const email = normalizeEmail(req.body && req.body.email);
    if (!email) {
      return res.status(400).json({ error: 'Email is required.', code: 'OTP_REQUIRED' });
    }

    const user = await User.findOne({ email });

    // Unknown or already-verified addresses get the same answer, so this cannot
    // be used to enumerate accounts.
    if (!user || user.emailVerified) {
      return res.json({
        message: 'If that account needs verification, a new code has been sent.',
        retryAfterSeconds: Math.round(otp.RESEND_COOLDOWN_MS / 1000),
      });
    }

    const wait = otp.cooldownRemaining(user.otpLastSentAt);
    if (wait > 0) {
      return res.status(429).json({
        error: `Wait ${wait} seconds before requesting another code.`,
        code: 'OTP_COOLDOWN',
        retryAfterSeconds: wait,
      });
    }

    const delivery = await issueVerificationCode(user);
    res.json({
      message: delivery.sent ? 'A new code has been sent.' : 'A new code was created but could not be emailed. Try again shortly.',
      emailSent: delivery.sent,
      retryAfterSeconds: Math.round(otp.RESEND_COOLDOWN_MS / 1000),
    });
  } catch (err) {
    console.error('Resend OTP error:', err);
    res.status(500).json({ error: 'Could not send a new code.' });
  }
};

// Google OAuth endpoint
exports.googleAuth = async (req, res) => {
  try {
    const { googleToken } = req.body || {};

    if (!googleToken) {
      return res.status(400).json({ error: 'Google token is required' });
    }

    // Verify the token with Google
    const ticket = await client.verifyIdToken({
      idToken: googleToken,
      audience: process.env.GOOGLE_CLIENT_ID
    });

    const payload = ticket.getPayload();
    const { sub: googleId, name } = payload;
    const email = normalizeEmail(payload.email);

    // Check if user exists
    let user = await User.findOne({ email });

    if (!user) {
      // Create new user if not exists. Google has already verified the address,
      // so no OTP is needed.
      user = await User.create({
        name: name || email,
        email,
        googleId,
        authProvider: 'google',
        passwordHash: null, // No password for OAuth users
        emailVerified: true,
      });
    } else if (user.googleId && user.googleId === googleId) {
      // Same Google account as before: normal sign-in.
    } else if (user.googleId) {
      // The address belongs to a different Google account.
      return res.status(409).json({
        error: 'This email is already linked to a different sign-in method.',
        code: 'EMAIL_TAKEN',
      });
    } else {
      // The address already has a password account. Linking Google to it here
      // would let whoever holds the Google account take over the password
      // account, so refuse and send them through the password instead.
      return res.status(409).json({
        error: 'This email already has a password account. Sign in with your password, then link Google from your account settings.',
        code: 'ACCOUNT_EXISTS',
      });
    }

    return startSession(res, user);
  } catch (err) {
    console.error('Google auth error:', err);
    res.status(401).json({ error: 'Google authentication failed' });
  }
};

/**
 * POST /api/auth/logout
 * Clears the session cookie. Without this the only way out was deleting a
 * localStorage entry, which does nothing to a cookie the browser holds.
 */
exports.logout = (req, res) => {
  clearSessionCookie(res);
  res.json({ signedOut: true });
};

/**
 * Change the password of the signed-in account.
 *
 * The current password is required even though the caller already holds a
 * session: a borrowed laptop should not be enough to lock the owner out of
 * their own account.
 *
 * Sessions already issued are not revoked here - the JWT is stateless and lives
 * 7 days - and the page says so rather than implying otherwise.
 */
exports.changePassword = async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    const user = await User.findById(req.userId);
    if (!user) return res.status(404).json({ error: 'Account not found', code: 'ACCOUNT_NOT_FOUND' });

    if (!user.passwordHash) {
      return res.status(400).json({
        error: 'This account signs in with Google, so there is no password here to change.',
        code: 'NO_PASSWORD',
      });
    }
    if (!currentPassword) {
      return res.status(400).json({ error: 'Enter your current password.', code: 'CURRENT_REQUIRED' });
    }

    const ok = await bcrypt.compare(String(currentPassword), user.passwordHash);
    if (!ok) {
      return res.status(401).json({ error: 'That is not your current password.', code: 'CURRENT_INCORRECT' });
    }

    const passwordError = validatePassword(newPassword);
    if (passwordError) return res.status(400).json({ error: passwordError, code: 'WEAK_PASSWORD' });
    if (String(currentPassword) === String(newPassword)) {
      return res.status(400).json({ error: 'The new password is the same as the current one.', code: 'PASSWORD_UNCHANGED' });
    }

    user.passwordHash = await bcrypt.hash(String(newPassword), 10);
    await user.save();
    return res.json({ message: 'Password changed.' });
  } catch (err) {
    console.error('[AUTH] Could not change the password:', err.message);
    return res.status(500).json({ error: 'Could not change the password.' });
  }
};
