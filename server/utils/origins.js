// server/utils/origins.js
//
// One list of allowed browser origins, read in one place. index.js uses it for
// CORS, the auth middleware uses it to reject a cross-site request that arrived
// with the session cookie, and the CSP uses it for connect-src.

const LOCAL_ORIGIN = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i;

function allowedOrigins() {
  return String(process.env.CORS_ORIGIN || '')
    .split(',')
    .map((origin) => origin.trim().replace(/\/+$/, ''))
    .filter(Boolean);
}

const isProduction = () => process.env.NODE_ENV === 'production';

/** Development, with CORS_ORIGIN unset: any localhost port is fine. */
function isAllowedOrigin(origin) {
  if (!origin) return true;
  const list = allowedOrigins();
  const normalized = String(origin).replace(/\/+$/, '');
  if (list.length > 0) return list.includes(normalized);
  if (isProduction()) return false;
  return LOCAL_ORIGIN.test(normalized);
}

module.exports = { allowedOrigins, isAllowedOrigin, isProduction, LOCAL_ORIGIN };
