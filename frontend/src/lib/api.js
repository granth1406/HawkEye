// Central API configuration.
//
// In development the Vite dev server proxies /api to the backend
// (see vite.config.js), so the default works with `npm run dev`.
// For a deployed backend set VITE_API_URL, e.g. VITE_API_URL=https://api.example.com/api
export const API_BASE = (import.meta.env.VITE_API_URL || '/api').replace(/\/+$/, '')

// Google OAuth client id used by Google Sign-In. Must match GOOGLE_CLIENT_ID on the server.
export const GOOGLE_CLIENT_ID =
  import.meta.env.VITE_GOOGLE_CLIENT_ID ||
  '644527663270-d4erqlnrqu1ajcgith07dorpupo2ilq4.apps.googleusercontent.com'

// The session is an httpOnly cookie the server sets on sign-in. JavaScript can
// neither read it nor copy it, so a script injected into the page has nothing
// to steal - which is the whole reason it is not in localStorage any more.
// The only thing kept in localStorage is the display name, and that is not a
// credential: without the cookie it gets you nowhere.
const USER_KEY = 'hawkeye_user'

export const getSessionUser = () => {
  try {
    return localStorage.getItem(USER_KEY)
  } catch (e) {
    return null
  }
}

export const hasSession = () => Boolean(getSessionUser())

export const rememberUser = (user) => {
  try {
    if (user) localStorage.setItem(USER_KEY, user)
    else localStorage.removeItem(USER_KEY)
  } catch (e) {
    /* private mode: the session still works, the name just is not remembered */
  }
}

export const clearSession = () => {
  try {
    localStorage.removeItem(USER_KEY)
  } catch (e) {
    /* nothing to clear */
  }
}

/** Options for any request that needs the session: the browser sends the cookie. */
export const withSession = (options = {}) => ({ credentials: 'include', ...options })

/** Sign out for real: the server has to clear the cookie, not the page. */
export const endSession = async () => {
  clearSession()
  try {
    await fetch(`${API_BASE}/auth/logout`, withSession({ method: 'POST' }))
  } catch (e) {
    /* offline: the cookie expires on its own */
  }
}
