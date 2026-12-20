// server/middleware/auth.js
const jwt = require('jsonwebtoken');
const { readToken } = require('../utils/cookies');
const { isAllowedOrigin } = require('../utils/origins');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Verifies the session, taken from the httpOnly cookie first and from an
 * `Authorization: Bearer <jwt>` header second (for API clients and curl).
 *
 * A cookie-authenticated request that changes state must come from an origin
 * this server knows. Without that check, a cookie is exactly the thing CSRF
 * wants: a browser attaches it to a request another site started. SameSite=Lax
 * already stops that in modern browsers; this is the belt to that pair of
 * braces, and it also covers SameSite=None deployments.
 *
 * Exposes the decoded payload as both `req.user` and `req.userId` so every
 * controller can rely on one shape.
 */
const verifyToken = (req, res, next) => {
  try {
    const header = req.headers.authorization || req.headers['authorization'];
    const bearer = header ? (header.startsWith('Bearer ') ? header.slice(7) : header) : null;
    const fromCookie = readToken(req);
    const token = fromCookie || bearer;

    if (!token) {
      return res.status(401).json({ error: 'No token provided' });
    }

    if (fromCookie && !bearer && !SAFE_METHODS.has(req.method)) {
      const origin = req.headers.origin || req.headers.referer || '';
      if (!isAllowedOrigin(origin)) {
        return res.status(403).json({ error: 'This origin is not allowed to change this account.', code: 'ORIGIN_REJECTED' });
      }
    }

    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    req.user = decoded;
    req.userId = decoded.id || decoded._id;
    req.authSource = fromCookie ? 'cookie' : 'bearer';
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
};

module.exports = { verifyToken };
