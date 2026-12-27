# HawkEye

<p align="center">
  <img alt="React" src="https://img.shields.io/badge/React-18-20232A?style=flat-square&logo=react&logoColor=61DAFB">
  <img alt="Vite" src="https://img.shields.io/badge/Vite-5-646CFF?style=flat-square&logo=vite&logoColor=white">
  <img alt="Node.js" src="https://img.shields.io/badge/Node.js-18+-339933?style=flat-square&logo=nodedotjs&logoColor=white">
  <img alt="Express" src="https://img.shields.io/badge/Express-5-000000?style=flat-square&logo=express&logoColor=white">
  <img alt="MongoDB" src="https://img.shields.io/badge/MongoDB-Mongoose-47A248?style=flat-square&logo=mongodb&logoColor=white">
  <img alt="Licence MIT" src="https://img.shields.io/badge/licence-MIT-3DA639?style=flat-square">
</p>


A security scanner web app: check files for malware, check URLs for phishing and
malware, and check whether a password has appeared in a data breach. Accounts,
scan history and two-factor authentication are included.

There is no email-breach lookup. HaveIBeenPwned's account API is a paid endpoint
and the code for it is gone, not broken: no route, no controller, no UI. The
password checker uses the free k-anonymity range API and does not need a key.

Stack: React 18 + Vite + Tailwind (frontend), Node.js + Express 5 + MongoDB
(backend), with VirusTotal and Google Safe Browsing as the
external intelligence sources.

## Features

| Feature | What it does | Needs |
| --- | --- | --- |
| File scanner | Runs the local heuristic analysis, hashes the upload, looks the hash up on VirusTotal, uploads the file if the hash is unknown, then polls the analysis and shows per-engine detections | `VT_API_KEY` (optional) |
| URL scanner | Local URL heuristics + Google Safe Browsing + VirusTotal URL analysis, combined into one verdict | `GOOGLE_API_KEY`, `VT_API_KEY` (optional) |
| YARA | Runs every rule in `YARA_RULES_DIR` over the uploaded bytes and reports each match with rule name, severity, author and offset. A high-severity rule raises the verdict | none (starter ruleset included) |
| ClamAV | Signature scan through a local clamd, over TCP or a unix socket. Reported by signature name, next to VirusTotal rather than folded into it | a running clamd |
| Domain age | RDAP lookup on the registrable domain, cached 30 days. A domain under a month old carries real weight in the URL score | none |
| Document detail | PDF JavaScript, auto-actions, embedded files, launch actions and object streams; Office OLE2 vs OOXML, VBA source and auto-exec entry points | none |
| Threat feeds | URLhaus, MalwareBazaar, OpenPhish and AbuseIPDB as a FEEDS tab in the console: one lookup across every feed that handles the value, a row per feed | free keys (only for AbuseIPDB) |
| Local heuristics | Parses the file or URL itself - PE headers, Office macros, archives, entropy, strings, lookalike hosts - and scores it with a reason for every signal. No network, so it answers with no key, a rate limit, or an outage. Never calls anything clean | none |
| Password checker | k-anonymity lookup against Pwned Passwords (only a 5-character SHA-1 prefix leaves the server), plus strength and severity | none |
| Accounts | Email/password (bcrypt) or Google Sign-In, JWT sessions (7 days) in an httpOnly cookie | `JWT_SECRET` |
| Two-factor auth | TOTP setup with QR code, 10 single-use backup codes, login challenge, disable/regenerate | `ENCRYPTION_KEY` |
| Dashboard | Per-user totals, weekly activity chart, results split, recent scan history | MongoDB |
| Settings | Account details, change password, 2FA, today's allowance, and per-account API keys that override the server's `.env` values. A saved key is never shown back | MongoDB |

## Layout

```
server/            Express API
  controllers/     auth, file scan, url scan, password, email, 2FA
  routes/          route definitions + auth middleware wiring
  models/          Mongoose models (User, ScanReport)
  utils/           VirusTotal client, hashing, TOTP + encryption helpers
  scripts/         smoke test, bulk re-scan of uploads
frontend/          Vite + React app
  src/components/  auth form, dashboard, 2FA screens, AppShell (console shell)
  src/components/console/  ScanBar (the four scan tabs) and VerdictPanel (the result)
  src/pages/       marketing pages, email verification, 404
  src/lib/api.js   single place that decides the API base URL
  src/lib/mockApi.js  in-browser mock API, used only when VITE_MOCK_API=true
```

Scanning lives in one place: the console on the overview, with a tab per target
(URL, FILE, PASSWORD, EMAIL) and the verdict panel beside it. There are no
separate scanner pages - the tool cards and the rail scroll the console into view
and select the tab, so every scan starts and finishes on the same screen.

The UI is the dark "Operator" console theme: the palette lives as tokens in
`frontend/tailwind.config.js` and as CSS variables plus shared component classes
(`.panel`, `.pill`, `.btn-accent`, `.table-console`) in `frontend/src/index.css`.
Console screens render inside `AppShell` (rail, top bar, breadcrumb); the public
marketing pages keep their own navbar. An unknown URL renders the 404 page.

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
| `ENCRYPTION_KEY` | yes | at least 32 characters; encrypts TOTP secrets and backup codes at rest. The server refuses to start without it. Changing it makes existing 2FA setups unreadable, so users have to re-enrol |
| `PORT` | no | API port, default `5000` |
| `VT_API_KEY` | no | VirusTotal file + URL scanning |
| `GOOGLE_API_KEY` | no | Google Safe Browsing (URL scanner) |
| `GOOGLE_CLIENT_ID` | no | verifies Google Sign-In ID tokens (must match the frontend client id) |
| `BREVO_API_KEY` | yes, unless using Resend | Brevo v3 API key; setting it alone selects Brevo |
| `MAIL_FROM` | yes | from address, must be a verified sender at the provider |
| `EMAIL_DRIVER` | no | `brevo` (default when `BREVO_API_KEY` is set) or `resend` |
| `RESEND_API_KEY` | with `EMAIL_DRIVER=resend` | Resend API key |
| `CORS_ORIGIN` | in production | comma separated origins allowed to call the API. Empty in development allows any `localhost` port; in production the server refuses to start without it |
| `SERVE_FRONTEND` | no | `true` serves `frontend/dist` from the API for a single-port deploy |

Generate the two secrets in one go:

```bash
node -e "console.log('JWT_SECRET=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('ENCRYPTION_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
```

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

### Run the frontend with no backend at all

For a UI walkthrough when MongoDB or the API keys are not set up:

```bash
cd frontend
npm install
npm run dev:mock            # http://localhost:3000, every /api call answered in the browser
```

`npm run build:mock` produces the same thing as a static build in `frontend/dist`,
with hash URLs and relative asset paths, so it runs on any static host (Netlify
Drop, GitHub Pages) or straight off disk. The mock layer is `frontend/src/lib/mockApi.js`
and is inert unless `VITE_MOCK_API=true`, which only `.env.mock` sets, so the normal
`npm run dev` and `npm run build` are unchanged. Verdicts are pattern matches, not
scans: a URL containing `verify.xyz`, `phish`, `bit.ly`, `free-`, `login-`, `secure-`
or `.top` comes back malicious; `.exe/.apk/.dll` files malicious and `.pdf/.docm/.zip`
suspicious; passwords starting `password`, `123456`, `qwerty`, `letmein`, `admin` come
back breached. The preview starts signed out at the landing, like the real app: sign
up with any address and the code `123456`, or sign in with any address and password.
The password `2fa` shows the two-factor step.

## Frontend routes

| Route | Screen |
| --- | --- |
| `/` | Landing: the name, one line, one Launch button. Nothing else |
| `/login` | The only auth screen: Login and Signup tabs, Google Sign-In, email verification on signup |
| `/dashboard` | The console. Signed out, it redirects to `/login`; logout returns to `/` |
| `/threat-news` | Threat News: live threat entries and security headlines, one list |
| `/settings` | Account, API keys, password, two-factor, scan allowance, preferences |
| `/verify-email` | The six-digit code screen signup lands on |
| anything else | Not found, with links to the landing and the console |

| Frontend script | What it does |
| --- | --- |
| `npm run dev` | Dev server against the real API (proxy to `:5000`) |
| `npm run dev:mock` | Dev server with the in-browser mock API |
| `npm run build` | Production build for the real API |
| `npm run build:mock` | Static build with the mock API, hash URLs, relative paths |
| `npm run preview` | Serve the last build locally |

### 3. Production build (optional, single port)

```bash
cd frontend && npm run build
cd ../server && SERVE_FRONTEND=true npm start   # serves API + built UI on :5000
```

## API

All routes except register / login / verify / resend / google need a session.
Signing in sets an **httpOnly cookie** (`hawkeye_session`) and returns the user
only - the JWT is never in a response body, so no script on the page can read it.
A client that cannot hold cookies can still send `Authorization: Bearer <jwt>`,
but the API never hands the token out.

```bash
# curl, with a cookie jar instead of a token variable
curl -c jar.txt -H 'Content-Type: application/json' \
     -d '{"email":"you@example.com","password":"..."}' \
     http://localhost:5000/api/auth/login
curl -b jar.txt http://localhost:5000/api/auth/stats
```

| Method | Path | Body / form | Result |
| --- | --- | --- | --- |
| GET | `/api/health` | | server + DB status |
| POST | `/api/auth/register` | `{name, email, password}` | created user id |
| POST | `/api/auth/login` | `{email, password}` | sets the session cookie and returns `{user}`, or `{requiresTwoFactor, userId}`, or `EMAIL_NOT_VERIFIED` (403) |
| POST | `/api/auth/logout` | | clears the session cookie |
| POST | `/api/auth/verify-email` | `{email, code}` | `{verified, user}` and the session cookie on a first verification; `EMAIL_ALREADY_VERIFIED` (409) with no session if the address was verified already, so this endpoint can never sign anyone in |
| POST | `/api/auth/resend-otp` | `{email}` | sends a new code; `OTP_COOLDOWN` with `retryAfterSeconds` inside the 60 s window |
| POST | `/api/auth/google` | `{googleToken}` | sets the session cookie and returns `{user}` |
| GET | `/api/auth/stats?tz=` | | totals, `scansToday`, today's `quota`, the recent history rows and seven-day chart data. `tz` is an IANA zone (the browser sends its own); the chart buckets by that calendar day and falls back to UTC. Verdicts that could not be checked are counted in `unknownScans`, not in `cleanScans` |
| GET | `/api/scans?limit=&offset=&type=&verdict=&q=&sort=&dir=` | | one page of this account's reports as table rows: `id, type, typeLabel, target, verdict, threats, enginesHit, enginesTotal, durationMs, createdAt`. `sort` is one of `createdAt, type, target, verdict, durationMs` |
| GET | `/api/scans/:id` | | the whole report for one scan, with `result` and `details`. `404` for an id that is not this account's |
| POST | `/api/scan/file` | multipart `file` (max 32 MB) | `{id, verdict, hash, result, heuristics, engines: {yara, clamav}, document, virusTotal, warnings}`. `202` with `{id, status:'analysing', heuristics}` when VirusTotal has to analyse a new file |
| GET | `/api/scan/file/:id` | | `202` while analysing (with `attempts`), `200` with the verdict once it finishes |
| POST | `/api/url/scan` | `{url}` | `{id, verdict, safeBrowsing, virusTotal, heuristics, domain, warnings}` |
| GET | `/api/feeds/status` | | every feed, whether it is configured, when it was last used |
| GET | `/api/feeds/lookup?q=` | hash, URL, IP or domain | `{kind, results: [{id, ok, found, detail}], hits}` |
| GET | `/api/news` | | `{items, sources, counts}` for Threat News, threats and headlines mixed newest first |
| POST | `/api/password/check` | `{password}` | `{breached, breachCount, severity, recommendations}` |
| POST | `/api/password/check-multiple` | `{passwords: []}` (max 50) | per-password results |
| POST | `/api/2fa/initiate` | | `{qrCode, backupCodes}` |
| POST | `/api/2fa/verify` | `{token}` | enables 2FA, returns backup codes |
| POST | `/api/2fa/verify-login` | `{userId, token, useBackupCode}` | `{token, user}` |
| GET | `/api/2fa/status` | | `{twoFactorEnabled, backupCodesRemaining}` |
| POST | `/api/2fa/regenerate-codes` | `{password}` | new backup codes |
| POST | `/api/2fa/disable` | `{password}` | disables 2FA |

A scan never fails just because an engine is missing: the local analysis answers,
and the response names the engine it could not use in `virusTotal` and
`warnings`. Only the upload itself (bad file, too large, not signed in) returns an
error status.

## Security model

- **The session is an httpOnly cookie.** Signing in sets `hawkeye_session` with
  `HttpOnly; SameSite=Lax; Path=/` (and `Secure` in production). No JWT appears in
  any response body, so there is nothing in `localStorage` for an injected script
  to steal. The frontend keeps only the display name there.
- **CSRF.** `SameSite=Lax` is what stops another site's page from making a request
  with the cookie attached. A cookie-authenticated request that changes state must
  also carry an `Origin` this server knows (`server/middleware/auth.js`), which
  covers a deployment that has to use `SameSite=None`.
- **CSP.** `helmet` used to run with `contentSecurityPolicy: false`. It now sends a
  real policy: scripts from this origin plus `accounts.google.com` (the Sign-In
  client), `connect-src` limited to this origin and the configured frontend
  origins, `object-src 'none'`, `frame-ancestors 'none'`. `style-src` allows inline
  styles because React and recharts set them; that is the one relaxation, and it is
  the usual one for a React app.
- **Uploads are not public.** `server/uploads` is a scratch directory. It was
  mounted with `express.static`, which meant a scan that crashed before its own
  cleanup left the uploaded file downloadable by anyone who could guess the name.
  Nothing is served from it now, it is created `0700`, and leftovers are swept.
- **Per-user quota.** See the note under Known limits.

## Per-account API keys

The `.env` keys are the server's defaults. A signed-in account can set its own
VirusTotal, Google Safe Browsing, Have I Been Pwned, Abuse.ch (URLhaus +
MalwareBazaar) and AbuseIPDB keys on `/settings`, and its scans then use those
instead. MongoDB, `JWT_SECRET`, `ENCRYPTION_KEY` and the ClamAV settings are
server-owned: they have no entry in the settings surface, so no page or endpoint
can change them.

- Keys live in their own collection (`UserApiKey`), encrypted at rest with the
  same `ENCRYPTION_KEY` and helper the 2FA secrets use.
- **A saved key is never sent back.** The page shows `your key` / `server key` /
  `no key`, and the only way to change one is to paste a new one. No endpoint
  returns a value, a tail, a length or the ciphertext; `server/test/settings.test.js`
  asserts that on the wire.
- The engines read the key per request (`utils/userKeys.currentKey`), with the
  account's keys held in an `AsyncLocalStorage` for the length of the request. An
  account with no keys of its own behaves exactly as before.
- Clearing a key falls back to the server value.
- Shared caches (the MalwareBazaar blocklist, the Threat News feed cache) are
  built once for the whole server and keep using the server key.

## Accounts and sign-in rules

- Email addresses are trimmed and stored lowercase, and every lookup uses the same
  normalised value, so `Granth@Example.com` and `granth@example.com` are one account.
  The server lowercases any existing mixed-case addresses on startup.
- Registering an address that already has an account returns `409` with
  `{ "code": "EMAIL_TAKEN" }`, whatever the case. The unique index is the real guard:
  a race that slips past the pre-check still comes back as the same 409.
- Passwords need at least 8 characters, and the handful of passwords that top every
  breach list (`12345678`, `password`, `qwerty123`, ...) are refused with
  `{ "code": "WEAK_PASSWORD" }`. See `server/utils/passwordPolicy.js`.
- Google Sign-In never attaches to an existing password account. If the address
  already has one, the API answers `409` with `{ "code": "ACCOUNT_EXISTS" }` and the
  user signs in with their password instead. An account created through Google has
  no password, so password login on that address answers "This account uses Google
  login".
- Signup is verified by a six-digit code emailed to the address. New accounts start
  unverified and cannot sign in until the code is entered; existing accounts are
  marked verified once, on the first boot after this change, so nobody is locked out.

### Email verification

A new account starts unverified. Registration creates a six-digit code, stores only
its bcrypt hash, and sends it through the driver in `server/utils/mailer.js`:

```bash
# Brevo (the documented path)
EMAIL_DRIVER=brevo
BREVO_API_KEY=xkeysib-...
MAIL_FROM=HawkEye <no-reply@yourdomain.com>

# Resend instead
EMAIL_DRIVER=resend
RESEND_API_KEY=re_...
MAIL_FROM=HawkEye <no-reply@yourdomain.com>
```

There is no console or debug driver: a code is a secret, so it is never printed to
the server log, returned in an API response or written to a file. If no provider is
configured, or a named driver is missing its key, the server refuses to start and
names the variable to set, exactly like `ENCRYPTION_KEY`. `MAIL_FROM` must be a
sender address verified at the provider, or Brevo rejects the send.

The code expires in 10 minutes, allows 5 attempts, works once, and a new one can be
requested every 60 seconds. A wrong code, an expired code and a spent attempt budget
come back as `OTP_INVALID`, `OTP_EXPIRED` and `OTP_LOCKED`. Signing in before
verifying returns `403` with `EMAIL_NOT_VERIFIED`, the same answer whether or not the
password was right, so it cannot be used to test passwords.

Accounts that existed before verification was added are marked verified on the first
boot (`index.js`, `grandfatherExistingAccounts`), and the log says how many. The check
is `emailVerified` missing from the document, which is true only for pre-verification
accounts, so it never touches a new signup.

Rate limits: login, registration and the 2FA challenge each allow 10 attempts per
15 minutes per IP, and five wrong 2FA codes lock that account's challenge for 15
minutes. Code verification and code resends have their own limiters.

## Tests

```bash
cd server
npm install
npm test
```

`npm test` runs vitest. It needs no MongoDB and no API keys: each suite starts the
API against an in-memory MongoDB (`mongodb-memory-server`, which downloads a
`mongod` binary on first run) with the third-party services answered by a local
stub. Six files, nineteen tests:

| File | What it holds |
| --- | --- |
| `test/auth.test.js` | the session cookie, no token in any body, logout, and the regression guard for the `verify-email` bypass |
| `test/quota.test.js` | the per-user daily and hourly allowances, and that one account's spend is not another's |
| `test/uploads.test.js` | `/uploads` is not served, even when a file is sitting there |
| `test/feeds.test.js` | a feed lookup is not a scan, and one account's lookup is invisible to another |
| `test/heuristics.test.js` | the whole `scripts/heuristic-tests.js` fixture suite, as one assertion |
| `test/smoke.test.js` | the whole end-to-end smoke suite below, as one assertion |

The smoke test on its own starts the API against a throwaway database with the
external APIs replaced by a local stub, then exercises every route end to end
(auth, all four scanners, stats, and the full 2FA lifecycle). It is 58 checks and
it is what `test/smoke.test.js` runs:

```bash
cd server
MONGO_URI=mongodb://127.0.0.1:27017/hawkeye_smoke npm run smoke
```

## Local heuristics

`server/utils/heuristics/` reads the bytes and scores them, with no network call.
Every signal carries a weight and a sentence explaining it, and the weights and
thresholds live in one file (`config.js`). The verdict bands are 40 for
suspicious and 80 for malicious, and a low score is reported as `unknown`, never
as clean.

The panel shows the local score separately from the engine split, and says so
when the two disagree - the case worth looking at. See
`server/utils/heuristics/README.md` for every rule, its weight and its
false-positive risk.

```bash
cd server
node scripts/heuristic-tests.js     # 45 checks, a fixture that fires each rule and one that must not
```

## Threat News

`/threat-news` (rail: Overview, Threat News, Scan History) is one list, newest
first, mixing two kinds of item:

- **live threat entries** from feeds HawkEye already keeps: OpenPhish URLs from
  its on-disk cache, plus URLhaus and MalwareBazaar when their keys are set;
- **headlines** from a fixed allowlist of RSS feeds in
  `server/utils/news/rss.js` — The Hacker News, BleepingComputer, Krebs on
  Security and SANS ISC. These URLs are server-side constants; nothing in the
  request can change them, so the page cannot be pointed anywhere else.

RSS is cached on disk for 10 minutes (`NEWS_CACHE_MS`), the previous copy is
kept when a refresh fails, and each fetch has its own timeout
(`NEWS_TIMEOUT_MS`), so a slow publisher never blocks the page. The strip at the
top reports every source as live, cached with its age, not configured, or
unavailable. Rows expand in place, one at a time, with `aria-expanded` and
keyboard control.

**Simple / Expert.** Simple is a fixed mapping from threat type and tags to plain
words (`server/utils/news/plain.js`) plus a "what to do" line — the same facts
rewritten, not a generated summary, and the page says so. Expert shows the raw
value, host, type, tags, feed and timestamps.

```bash
NEWS_CACHE_MS=600000
NEWS_TIMEOUT_MS=8000
NEWS_ITEMS_PER_FEED=20
```

## URL redirect chains

A URL scan follows the link before it judges it. `server/utils/safeFetch.js`
does the fetching, and it is the security-critical part: a scanner that follows
redirects is a server-side request forgery engine unless every hop is checked.

- http and https only, ports 80 and 443 only, no credentials in the URL
- the hostname is resolved first and every address must be public: private,
  loopback, link-local, CGNAT and cloud-metadata ranges are refused
- the request is pinned to the address that was checked, so a DNS answer cannot
  change between the check and the connection
- redirects are followed by hand, so a 302 into `127.0.0.1` or
  `169.254.169.254` is a recorded refusal, never a request
- 10 hops, 8 seconds per hop, headers only - the body is never read or stored

The verdict shows the chain hop by hop with each status, runs the URL heuristics
on both the submitted link and the final URL, and names the hop when one is
blocked. `SAFE_FETCH_TIMEOUT_MS` tunes the per-hop timeout.

## Archive scanning

When an upload is a zip, its contents are opened and each entry goes through the
same pipeline: heuristics, YARA, ClamAV. Caps in `server/utils/zipScan.js`:
100 entries, 50 MB total uncompressed, 25 MB per entry, 3 levels of nesting,
40 files fully analysed. Absolute paths and any entry that would escape the
extraction root are refused, as are entries that expand past the per-entry cap
(the zip-bomb shape). Refusals are listed on the verdict; they never fail the
scan. Anything malicious inside makes the archive malicious.

```bash
ZIP_MAX_ENTRIES=100
ZIP_MAX_TOTAL_BYTES=52428800
ZIP_MAX_ENTRY_BYTES=26214400
ZIP_MAX_DEPTH=3
ZIP_MAX_ANALYSED=40
```

## Hash first, then VirusTotal

Every file is hashed before anything is uploaded. The sha256 is looked up on
VirusTotal first: a known hash comes back instantly and costs no quota, and only
an unknown hash is uploaded. A repeat scan of the same bytes is answered from
the stored report.

Alongside it, `server/utils/malwareBazaar.js` keeps MalwareBazaar's recent
hashes, refreshed hourly and cached on disk (`MB_REFRESH_MS`, `MB_RECENT_LIMIT`).
No API key is needed, so a listed file is flagged with nothing configured at all.
A failed refresh keeps the previous list; an empty list is a miss, never "clean".

## Local engines: YARA, ClamAV, domain age

Three engines run locally, next to VirusTotal and the heuristics. Each is
optional, and none of them can fail a scan: unconfigured it reports that,
unreachable it reports that, and the verdict is built from whatever did answer.

**YARA** loads every `.yar` / `.yara` file in `YARA_RULES_DIR` (default
`server/rules/yara`, five starter rules included) at startup and re-reads the
directory every 60 seconds, so dropping a file in is enough. Every match is
reported with its rule name, severity, author and byte offset. A
`severity = "high"` rule raises the verdict to malicious; a medium or low match
can raise a clean verdict to suspicious, never higher. Rules are never used to
call anything clean. The parser understands a documented subset of the language
(meta, text/hex/regex strings with modifiers, `any/all/N of them`, `$id`,
`and`/`or`/`not`, `filesize`) - see `server/rules/yara/README.md`, which also
says where to get a maintained ruleset and how to point at it.

```bash
YARA_RULES_DIR=/opt/yara-rules     # or leave empty for the starter set
```

**ClamAV** speaks the clamd protocol over TCP or a unix socket. A signature
match is reported by name and is decisive; a daemon that is not running is
reported as unreachable and the scan carries on.

```bash
CLAMAV_HOST=127.0.0.1
CLAMAV_PORT=3310
# or: CLAMAV_SOCKET=/var/run/clamav/clamd.ctl
```

**Domain age** asks the registry over RDAP - free, no key - and caches the
answer per domain for 30 days. A domain registered in the last 30 days carries
real weight in the URL score (35 points under a week, 25 under a month) and the
verdict shows "registered N days ago". A slow or unreachable registry never
blocks the URL scan; the verdict says the age is missing.

```bash
RDAP_BASE=https://rdap.org/domain  # the bootstrap redirector
RDAP_CACHE_DAYS=30
RDAP_TIMEOUT_MS=5000
```

### PDF and Office detail

PDFs are read for JavaScript, auto-actions (`/OpenAction`, `/AA`), launch
actions, embedded files, object streams and XFA forms. Office files are told
apart as OLE2 or OOXML, the VBA project is decompressed, its source excerpted
and its auto-exec entry points listed (`AutoOpen`, `Document_Open`,
`Workbook_Open`). These are not booleans on the verdict: they move the local
score the way any other signal does, and the panel shows what the document does
line by line, with the macro source underneath.

## Threat feeds

Four free feeds, each failing soft. The console's **FEEDS** tab has one box to
look up a hash, URL, IP or domain across every feed that handles that kind, and
shows a row per feed with its detail. Keys live in `server/.env` only; there is
no separate feeds page. The value decides which feeds are asked: a hash goes to
MalwareBazaar, a URL to URLhaus and OpenPhish, an IP to AbuseIPDB, a domain to
URLhaus. A host with a path and no scheme (`example.com/login`) is treated as a
URL with `https://` added; a bare word with no dot is refused with a message
rather than guessed at.

OpenPhish replaced PhishTank, which stopped accepting new members. It needs no
key and no signup: `https://openphish.com/feed.txt` is a plain list of live
phishing URLs. It is cached on disk and refreshed every 12 hours
(`OPENPHISH_REFRESH_MS`, default 43200000); a failed refresh keeps the previous
list, and an empty feed says so instead of implying a quiet day. A submitted URL
matches when the exact URL is on the list or when its hostname is, and the result
says which of the two it was, with the feed's timestamp.

```bash
URLHAUS_API_KEY=          # optional, raises the rate limit
MALWAREBAZAAR_API_KEY=    # optional, raises the rate limit
OPENPHISH_REFRESH_MS=43200000  # OpenPhish needs no key
ABUSEIPDB_API_KEY=        # free key
FEED_TIMEOUT_MS=8000
```

Feeds are looked up from that page, not during a scan: a scan verdict carries the
engines, YARA, ClamAV, domain age and the heuristics, and the feed lookup is a
deliberate action on the page. A feed that is not configured is simply not asked;
one that is unreachable or rate limited says so on the page.

## Known limits

- Google Sign-In only works on origins registered for the OAuth client id in
  Google Cloud Console. `http://localhost:3000` must be added there, otherwise
  the Google button is rejected by Google and email/password login is the way in.
- VirusTotal's free tier is rate limited (4 requests/minute). A file scan can
  take a few seconds while the analysis finishes.
- Uploads are deleted after each scan; `server/uploads` only holds in-flight files
  and is never served over HTTP. Anything a crash left behind is swept at startup
  and hourly once it is older than `UPLOAD_TTL_MINUTES`.
- One account has a daily and an hourly allowance (`SCAN_DAILY_LIMIT`,
  `SCAN_HOURLY_LIMIT`, `UPLOAD_DAILY_LIMIT`, `UPLOAD_DAILY_BYTES`), so a single
  account cannot spend the shared VirusTotal key or fill the disk. The allowance
  is per user, never per IP, and resets at midnight UTC.
- Scan verdicts are a signal, not a guarantee: a clean result means "no engine
  flagged it", not "this file is safe".
- The YARA engine is a subset of the language, not libyara: rules that use
  modules (`pe.`, `math.`, `hash.`) or `for` loops are skipped, not executed.
- ClamAV needs a running clamd. The Docker image (`clamav/clamav`) is the
  quickest way to have one; without it the engine reports "not configured".
- AbuseIPDB needs its own free key. URLhaus and MalwareBazaar work without one
  but are rate limited harder; OpenPhish needs nothing at all.
