# HawkEye frontend

React 18 + Vite + Tailwind. This tree carries the **Operator** theme (dark console:
near-black surfaces, one mint accent, mono labels, verdict pills) across the console
and the public marketing pages, plus a mock API layer so the whole app can run with no
backend at all.

## Requirements

Node 18 or newer. No other tooling.

```bash
npm install
```

## Run it with mocks (no backend, no database, no keys)

```bash
npm run dev:mock      # http://localhost:3000
```

Every `/api/*` request is answered inside the browser by `src/lib/mockApi.js`. The app
opens signed in, so the console is the first thing you see. Log out from the avatar menu
(top right) to get the auth dialog.

Build a static version the same way:

```bash
npm run build:mock    # -> dist/
```

That build uses hash URLs (`#/dashboard`) and relative asset paths, so it works on any
static host with no rewrite rules, and it also opens by double-clicking
`dist/index.html`.

## Run it against the real backend

```bash
npm run dev                                  # proxies /api to http://localhost:5000
API_PROXY_TARGET=http://localhost:8080 npm run dev
VITE_API_URL=https://api.example.com/api npm run dev
```

Nothing about the mock is active here: `VITE_MOCK_API` is unset, so `src/lib/mockApi.js`
installs nothing and the app talks to the API exactly as before.

```bash
npm run build         # production build against the real API
npm run preview       # serve that build locally
```

## Environment

Copy `.env.example` to `.env` (or `.env.local`) for the real-API settings, or use
`.env.mock` for the mock build. The defaults are enough for local development.

| Variable | Used by | Meaning |
| --- | --- | --- |
| `API_PROXY_TARGET` | dev server | Where `/api` is proxied. Default `http://localhost:5000`. |
| `VITE_API_URL` | app | Absolute API base, e.g. `https://api.example.com/api`. Default `/api`. |
| `VITE_GOOGLE_CLIENT_ID` | app | Google Sign-In client id. |
| `VITE_MOCK_API` | app | `true` serves every API call from the in-browser mock. |
| `VITE_HASH_ROUTER` | app | `true` switches to hash URLs. |
| `VITE_BASE` | build | Vite `base`. `./` for a host without rewrite rules. |

## What the mock does

Verdicts are decided by simple pattern matches so every UI state is reachable. Nothing
is scanned.

| Endpoint | Mock behaviour |
| --- | --- |
| `GET /api/auth/stats` | Fixed counters, a 10-entry history, weekly chart data |
| `POST /api/url/scan` | URL containing `verify.xyz`, `phish`, `bit.ly`, `free-`, `login-`, `secure-` or `.top` → **malicious**; anything else → **clean** |
| `POST /api/scan/file` | `.exe/.scr/.bat/.dll/.apk` → **malicious**; `.pdf/.docm/.xlsm/.zip/.rar` → **suspicious**; anything else → **clean**. Engine list is canned |
| `POST /api/password/check` | Password starting with `password`, `123456`, `qwerty`, `letmein`, `admin`, `iloveyou`, `welcome` → **breached (1204)**; anything else → **not breached** |
| `POST /api/auth/check-email-breach` | Email starting with `clean` or `safe` → not breached; anything else → 3 breaches |
| `POST /api/auth/login` | Any email and password signs in. Password `2fa` shows the two-factor step |
| `GET /api/2fa/status`, `POST /api/2fa/initiate\|verify\|disable` | Toggles an in-memory flag. The QR is a placeholder drawing, not a scannable code |
| `POST /api/auth/register`, `POST /api/auth/google` | Succeed immediately |

Scans you run are appended to the recent-activity list and the history table, so the
screen reacts the way the real one does.

## Routes

| Path | Screen |
| --- | --- |
| `/` | Marketing home |
| `/features`, `/pricing`, `/about`, `/blog`, `/blog/:id` | Marketing pages (their own navbar) |
| `/dashboard` | Console overview: scan console, verdict panel, activity, charts, history, two-factor |
| `/url-scanner`, `/file-scanner`, `/password-checker` | Scanner pages inside the console shell. `?tab=email` opens Breach Check on the email form |
| `/url-scan-analysis`, `/file-scan-analysis`, `/password-scan-analysis` | Report pages inside the console shell |
| anything else | The 404 page (`src/pages/NotFound.jsx`) |

The catch-all route is new: before it, an unknown URL rendered a blank page.

## Notes

- The theme is one layer: `tailwind.config.js` holds the palette as tokens (the old
  colour names are remapped onto them, which is why untouched screens come out dark too)
  and `src/index.css` holds the same values as CSS variables plus the shared component
  classes (`.panel`, `.pill`, `.btn-accent`, `.table-console`, `.stat-tile`, ...).
- `src/components/AppShell.jsx` is the console shell: rail, top bar, breadcrumb, ⌘K
  filter. `src/components/console/` holds the scan bar and the verdict panel.
- The mock layer is preview-only. If you never set `VITE_MOCK_API`, `src/lib/mockApi.js`
  is imported but does nothing.
- `index.html` asks for `/vite.svg` as the favicon and that file is not in the tree, so
  the browser logs one 404 for it. Add `public/vite.svg` or point the link at your own
  icon.
