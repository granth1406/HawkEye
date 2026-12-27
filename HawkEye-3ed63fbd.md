# HawkEye

<p align="center">
  <img alt="React" src="https://img.shields.io/badge/React-18-20232A?style=flat-square&logo=react&logoColor=61DAFB">
  <img alt="Vite" src="https://img.shields.io/badge/Vite-5-646CFF?style=flat-square&logo=vite&logoColor=white">
  <img alt="Node.js" src="https://img.shields.io/badge/Node.js-18+-339933?style=flat-square&logo=nodedotjs&logoColor=white">
  <img alt="Express" src="https://img.shields.io/badge/Express-5-000000?style=flat-square&logo=express&logoColor=white">
  <img alt="MongoDB" src="https://img.shields.io/badge/MongoDB-Mongoose-47A248?style=flat-square&logo=mongodb&logoColor=white">
  <img alt="Licence MIT" src="https://img.shields.io/badge/licence-MIT-3DA639?style=flat-square">
</p>

A security scanner for files, links and passwords, with accounts, scan history and two-factor login.

## Why

The scanners people actually use are single-purpose sites: one for a file hash, another for a URL, another for a password. Each wants an account, none remembers what you scanned last week, and none tells you *why* it called something bad. HawkEye puts the checks behind one login and, more importantly, shows the reasoning: every signal carries a weight and a sentence explaining it.

The other reason is that most of the interesting checks are free. RDAP costs nothing, OpenPhish costs nothing, the Pwned Passwords range API costs nothing, and a local ruleset costs nothing. A scanner that needs no API key at all is still useful on the day the keys run out.

## What it does

One console, four tabs, one verdict panel beside them.

| Tab | What it answers |
| --- | --- |
| URL | Is this link malicious or phishing? |
| FILE | Is this file malicious? |
| PASSWORD | Has this password appeared in a breach, and how bad is it? |
| FEEDS | Is this hash, URL, IP or domain listed anywhere right now? |

### File scanning

Every upload is hashed before anything leaves the server. The SHA-256 goes to VirusTotal first: a known hash answers instantly and costs no quota, and only an unknown hash is uploaded. Then the local engines run over the bytes, and the result is one verdict with each engine reported separately rather than folded into a single number.

- **Local heuristics** parse the file itself: PE headers, Office macros, archive contents, entropy, strings, lookalike hosts. No network call, so it answers with no key, under a rate limit, or during an outage. A low score is reported as `unknown`, never as clean.
- **YARA** runs every rule in `server/rules/yara` and reports each match with rule name, severity, author and byte offset. A high-severity match can raise a verdict to malicious; no rule can ever lower one.
- **ClamAV** speaks the clamd protocol over TCP or a unix socket and reports a signature by name.
- **Document detail** reads PDFs for JavaScript, auto-actions, launch actions and embedded files, and tells OLE2 from OOXML, decompressing the VBA project and listing its auto-exec entry points.
- **Archives** are opened and each entry goes through the same pipeline, with caps on entry count, total size, nesting depth and absolute paths so a zip bomb is refused rather than expanded.

### URL scanning

The link is followed before it is judged, and the hop-by-hop chain is shown with each status. Following a redirect is what turns a scanner into a server-side request forgery engine, so every hop is checked first: http and https only, ports 80 and 443 only, the hostname resolved and every address required to be public, and the connection pinned to the address that was checked so a DNS answer cannot change underneath it.

On top of that: **Google Safe Browsing** (`threatMatches:find`, which is decisive on its own), **VirusTotal** URL analysis with polling, **RDAP** domain age (a domain registered in the last 30 days carries real weight, cached 30 days), and the URL heuristics.

### Password and feeds

Passwords are checked against Pwned Passwords using k-anonymity, so only a five-character SHA-1 prefix leaves the server, plus a strength and severity read.

The FEEDS tab looks a hash, URL, IP or domain up across **URLhaus**, **MalwareBazaar**, **OpenPhish** and **AbuseIPDB**, one row per feed, asking only the feeds that handle that kind of value. OpenPhish replaced PhishTank, needs no key and no signup, and is cached on disk and refreshed every 12 hours.

### Accounts and console

Email and password with bcrypt, or Google Sign-In. Email verification by a six-digit code before a new account can sign in, TOTP two-factor with a QR code and ten single-use backup codes, a dashboard with per-user totals and a weekly chart, scan history with filters, and a per-scan report page.

## Stack

- **Frontend:** React 18, Vite 5, Tailwind, Recharts, React Router
- **Backend:** Node.js, Express 5, Mongoose
- **Database:** MongoDB
- **Tests:** Vitest, with an in-memory MongoDB and stubbed third-party services

## Layout

```
server/
  controllers/     auth, file scan, url scan, password, feeds, news, settings, 2FA
  routes/          route definitions and auth wiring
  models/          User, ScanReport, UserApiKey, DomainRecord, FeedLookup, UsageCounter
  utils/
    engines/       yara, clamav, rdap, openPhish, threatFeeds, deepParse
    heuristics/    fileHeuristics, urlHeuristics, combine, config
    virusTotal.js  hash lookup, upload, analysis polling
    malwareBazaar.js
    safeFetch.js   SSRF-safe redirect following
    zipScan.js
    twoFactorAuth.js, passwordPolicy.js, quota.js, userKeys.js, mailer.js
  rules/yara/      starter ruleset
  scripts/         smoke test, heuristic fixtures, bulk re-scan
  test/            vitest suites
frontend/
  src/pages/       landing, login, overview, scan console, history, detail, settings, threat news
  src/components/  auth, dashboard, 2FA screens, console panels
  src/lib/         api client, mock API
```

## Running it

**Server**

```bash
cd server
cp .env.example .env
npm install
npm run dev
```

Required in `.env`: `MONGO_URI`, `JWT_SECRET`, `ENCRYPTION_KEY` (32+ characters; encrypts TOTP secrets and stored API keys, so changing it makes existing 2FA setups unreadable), and a mail provider (`BREVO_API_KEY` with `MAIL_FROM`, or `RESEND_API_KEY` with `EMAIL_DRIVER=resend`). The server refuses to start without the ones it needs and names the missing variable.

Everything else is optional and each engine reports itself as unconfigured rather than failing a scan:

| Variable | Turns on |
| --- | --- |
| `VT_API_KEY` | VirusTotal file and URL analysis |
| `GOOGLE_API_KEY` | Google Safe Browsing |
| `GOOGLE_CLIENT_ID` | Google Sign-In |
| `URLHAUS_API_KEY`, `MALWAREBAZAAR_API_KEY` | higher rate limits on those feeds |
| `ABUSEIPDB_API_KEY` | AbuseIPDB lookups |
| `CLAMAV_HOST` / `CLAMAV_PORT` or `CLAMAV_SOCKET` | ClamAV |
| `YARA_RULES_DIR` | a maintained ruleset instead of the starter one |

**Frontend**

```bash
cd frontend
npm install
npm run dev      # http://localhost:3000, proxies /api to :5000
```

`npm run dev:mock` runs the same UI with every API call answered in the browser, for a walkthrough without MongoDB or any keys.

**Tests**

```bash
cd server && npm test        # vitest: 8 suites, in-memory MongoDB, stubbed engines
npm run smoke                # end-to-end over every route against a throwaway database
node scripts/heuristic-tests.js
```

## Security model

- **The session is an httpOnly cookie** (`hawkeye_session`), not a token in `localStorage`. No endpoint returns the JWT, so an injected script has nothing to read.
- **CSRF:** `SameSite=Lax`, plus an `Origin` check on state-changing cookie-authenticated requests for deployments that need `SameSite=None`.
- **CSP** is a real policy through helmet: scripts from this origin and `accounts.google.com`, `object-src 'none'`, `frame-ancestors 'none'`.
- **Uploads are never served.** `server/uploads` is a `0700` scratch directory, and leftovers are swept.
- **Per-account API keys** are stored encrypted, in their own collection, and are never returned by any endpoint: the settings page shows `your key` / `server key` / `no key`, and changing one means pasting a new one.
- **Per-user quota** on scans and upload bytes, counted per account and reset at midnight UTC, so one account cannot spend the shared VirusTotal key.
- **Email codes are secrets.** Only a bcrypt hash is stored; the code is never logged, returned in a response or written to a file.

## Known limits

- A clean verdict means "no engine flagged it", not "this file is safe".
- VirusTotal's free tier is rate limited to about four requests a minute, so a file whose hash is unknown can take a few seconds while the analysis finishes.
- The YARA engine is a documented subset of the language, not libyara: rules using modules (`pe.`, `math.`, `hash.`) or `for` loops are skipped rather than executed.
- ClamAV needs a running clamd; the `clamav/clamav` image is the quickest way to have one.
- Google Sign-In only works on origins registered for that client id in Google Cloud Console.
- There is no email-breach lookup. The Have I Been Pwned account API is paid, and the code for it is gone rather than broken: no route, no controller, no UI.

## Licence

MIT
