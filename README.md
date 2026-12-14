# HawkEye

A security scanner web app: check files for malware, check URLs for phishing and
malware, check whether a password has appeared in a data breach, and check
whether an email address shows up in known breaches. Accounts, scan history and
two-factor authentication are included.

Stack: React 18 + Vite + Tailwind (frontend), Node.js + Express 5 + MongoDB
(backend), with VirusTotal, Google Safe Browsing and HaveIBeenPwned as the
external intelligence sources.

## Features

| Feature | What it does | Needs |
| --- | --- | --- |
| File scanner | Hashes the upload, looks the hash up on VirusTotal, uploads the file if the hash is unknown, then polls the analysis and shows per-engine detections | `VT_API_KEY` |
| URL scanner | Google Safe Browsing lookup + VirusTotal URL analysis, combined into one verdict | `GOOGLE_API_KEY`, `VT_API_KEY` |
| Password checker | k-anonymity lookup against Pwned Passwords (only a 5-character SHA-1 prefix leaves the server), plus strength and severity | none |
| Email breach checker | HaveIBeenPwned breached-account lookup, saved to scan history | `HIBP_API_KEY` (paid) |
| Accounts | Email/password (bcrypt) or Google Sign-In, JWT sessions (7 days) | `JWT_SECRET` |
| Two-factor auth | TOTP setup with QR code, 10 single-use backup codes, login challenge, disable/regenerate | `ENCRYPTION_KEY` |
| Dashboard | Per-user totals, weekly activity chart, results split, recent scan history | MongoDB |

## Layout

```
server/            Express API
  controllers/     auth, file scan, url scan, password, email, 2FA
  routes/          route definitions + auth middleware wiring
  models/          Mongoose models (User, ScanReport)
  utils/           VirusTotal client, hashing, TOTP + encryption helpers
  scripts/         smoke test, bulk re-scan of uploads
frontend/          Vite + React app
  src/components/  auth form, dashboard, scanners, 2FA screens
  src/pages/       marketing pages and analysis pages
  src/lib/api.js   single place that decides the API base URL
```

## Requirements

- Node.js 18+ (tested on 22)
- MongoDB 6+ locally, or a MongoDB Atlas connection string
- API keys for the external scanners you want to enable (the app runs without
  them and tells you which key a disabled feature needs)

## Setup

### 1. Backend

```bash
cd server
cp .env.example .env        # then edit .env
npm install
npm run dev                 # nodemon, or: npm start
```

`.env` values:

| Variable | Required | Purpose |
| --- | --- | --- |
| `MONGO_URI` | yes | MongoDB connection string |
| `JWT_SECRET` | yes | signs login tokens; any long random string |
| `ENCRYPTION_KEY` | strongly recommended | encrypts TOTP secrets and backup codes at rest; changing it invalidates existing 2FA setups |
| `PORT` | no | API port, default `5000` |
| `VT_API_KEY` | no | VirusTotal file + URL scanning |
| `GOOGLE_API_KEY` | no | Google Safe Browsing (URL scanner) |
| `GOOGLE_CLIENT_ID` | no | verifies Google Sign-In ID tokens (must match the frontend client id) |
| `HIBP_API_KEY` | no | HaveIBeenPwned breached-account API (paid) |
| `CORS_ORIGIN` | no | comma separated allowed origins; empty allows all (dev default) |
| `SERVE_FRONTEND` | no | `true` serves `frontend/dist` from the API for a single-port deploy |

Run MongoDB locally if you do not have Atlas:

```bash
mongod --dbpath ./data --port 27017
```

### 2. Frontend

```bash
cd frontend
npm install
npm run dev                 # http://localhost:3000
```

The dev server proxies `/api` to `http://localhost:5000`, so no frontend env is
needed. To point at another backend set `VITE_API_URL` (see
`frontend/.env.example`), or change the proxy target with `API_PROXY_TARGET`.

### 3. Production build (optional, single port)

```bash
cd frontend && npm run build
cd ../server && SERVE_FRONTEND=true npm start   # serves API + built UI on :5000
```

## API

All scan routes need `Authorization: Bearer <jwt>` from `/api/auth/login`.

| Method | Path | Body / form | Result |
| --- | --- | --- | --- |
| GET | `/api/health` | | server + DB status |
| POST | `/api/auth/register` | `{name, email, password}` | created user id |
| POST | `/api/auth/login` | `{email, password}` | `{token, user}` or `{requiresTwoFactor, userId}` |
| POST | `/api/auth/google` | `{googleToken}` | `{token, user}` |
| GET | `/api/auth/stats` | | totals, history, weekly chart data |
| POST | `/api/auth/check-email-breach` | `{email}` | breach list for the address |
| GET | `/api/auth/email-history` | | recent email checks |
| POST | `/api/scan/file` | multipart `file` (max 32 MB) | `{id, verdict, hash, result}` |
| POST | `/api/url/scan` | `{url}` | `{id, verdict, safeBrowsing, virusTotal}` |
| POST | `/api/password/check` | `{password}` | `{breached, breachCount, severity, recommendations}` |
| POST | `/api/password/check-multiple` | `{passwords: []}` (max 50) | per-password results |
| GET | `/api/password/breach-details` | | info stub (needs HIBP premium) |
| POST | `/api/2fa/initiate` | | `{qrCode, backupCodes}` |
| POST | `/api/2fa/verify` | `{token}` | enables 2FA, returns backup codes |
| POST | `/api/2fa/verify-login` | `{userId, token, useBackupCode}` | `{token, user}` |
| GET | `/api/2fa/status` | | `{twoFactorEnabled, backupCodesRemaining}` |
| POST | `/api/2fa/regenerate-codes` | `{password}` | new backup codes |
| POST | `/api/2fa/disable` | `{password}` | disables 2FA |

Missing keys return `503` with the name of the variable to set, rather than a
generic 500.

## Tests

The smoke test starts the API against a throwaway database with the external
APIs replaced by a local stub, then exercises every route end to end (auth,
all four scanners, stats, and the full 2FA lifecycle):

```bash
cd server
MONGO_URI=mongodb://127.0.0.1:27017/hawkeye_smoke npm run smoke
```

## Known limits

- Google Sign-In only works on origins registered for the OAuth client id in
  Google Cloud Console. `http://localhost:3000` must be added there, otherwise
  the Google button is rejected by Google and email/password login is the way in.
- The email breach checker needs a paid HaveIBeenPwned key; the free tier does
  not cover the breached-account endpoint.
- VirusTotal's free tier is rate limited (4 requests/minute). A file scan can
  take a few seconds while the analysis finishes.
- Uploads are deleted after each scan; `server/uploads` only holds in-flight files.
- Scan verdicts are a signal, not a guarantee: a clean result means "no engine
  flagged it", not "this file is safe".
