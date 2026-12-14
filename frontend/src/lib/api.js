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
