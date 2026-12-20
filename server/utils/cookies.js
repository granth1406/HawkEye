// server/utils/cookies.js
//
// The session JWT is delivered in an httpOnly cookie so that no script on the
// page can read it. There is no cookie-parser dependency: one header, one split,
// and the same parsing rules every server uses.

const COOKIE_NAME = process.env.SESSION_COOKIE_NAME || 'hawkeye_session';

// 7 days, matching the token's own expiry in authController.
const MAX_AGE_SECONDS = 7 * 24 * 60 * 60;

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const at = part.indexOf('=');
    if (at < 0) continue;
    const key = part.slice(0, at).trim();
    if (!key) continue;
    let value = part.slice(at + 1).trim();
    if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
    try {
      out[key] = decodeURIComponent(value);
    } catch (e) {
      out[key] = value;
    }
  }
  return out;
}

const readToken = (req) => parseCookies(req.headers.cookie)[COOKIE_NAME] || null;

/**
 * SameSite is Lax by default, which is what makes the cookie safe against
 * cross-site POSTs without a separate CSRF token: a browser will not attach it
 * to a request another site started. A deployment whose frontend is on a
 * different site from the API has to opt into SameSite=None, and that only
 * works over HTTPS, so Secure is forced with it.
 */
function sameSite() {
  const value = String(process.env.COOKIE_SAMESITE || 'lax').toLowerCase();
  return ['lax', 'strict', 'none'].includes(value) ? value : 'lax';
}

function cookieAttributes() {
  const site = sameSite();
  const secure = site === 'none' || process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true';
  return [
    'Path=/',
    'HttpOnly',
    `SameSite=${site.charAt(0).toUpperCase()}${site.slice(1)}`,
    secure ? 'Secure' : null,
  ].filter(Boolean);
}

function setSessionCookie(res, token) {
  res.setHeader('Set-Cookie', [
    [`${COOKIE_NAME}=${encodeURIComponent(token)}`, `Max-Age=${MAX_AGE_SECONDS}`, ...cookieAttributes()].join('; '),
  ]);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', [[`${COOKIE_NAME}=`, 'Max-Age=0', ...cookieAttributes()].join('; ')]);
}

module.exports = { COOKIE_NAME, MAX_AGE_SECONDS, parseCookies, readToken, setSessionCookie, clearSessionCookie, sameSite };
