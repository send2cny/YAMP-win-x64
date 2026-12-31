# Secure CRUD (PHP reference app)

The "done right" counterpart to the vulnerable demo. One small user-management app that demonstrates
**eight** security controls at once, each in a place you can point at in class. PHP is the taught
language; the same design ports to Python/Node/Java.

## Run it

```powershell
python stack.py start          # Apache + MariaDB up
python stack.py shell          # a shell with php + mysql on PATH
php -S localhost:8088 -t workspace\php\secure-app\public
```
Open <http://localhost:8088/> (Apache already uses 8080) and keep that window open. First load bootstraps the database, creates three least-privilege
MariaDB accounts, and seeds three logins (password `Passw0rd!2345` for all three — change them):

| Login | Role | Can |
|---|---|---|
| `admin1` | admin | create accounts, change roles — but **cannot read PII or the audit log** |
| `user1` | user | see/update only their own record |
| `auditor1` | auditor | read the audit log and decrypt PII for review — but **cannot change anything** |

> For Apache instead of `php -S`, point a vhost's document root at the `public\` folder (never at the
> app root — only `public\` should be web-reachable).

## What each file demonstrates

| # | Control | Where | How it helps |
|---|---|---|---|
| 1 | **MVC** | `public/index.php` (controller/front), `models/`, `views/` | SQL lives only in the model; HTML only in views (auto-escaped); the controller just orchestrates. One place to audit each concern. |
| 2 | **ORM / repository** | `models/UserRepository.php` | All DB access in one class, every value bound by a prepared statement → no SQL injection; it also picks the least-privilege connection per operation. |
| 3 | **RBAC + 3 accounts + AAA** | `src/Rbac.php`, `src/Database.php`, `sql/schema.sql`, `models/AuditLog.php` | admin / user / auditor split enforced in the **app** *and* in the **database** (column-level grants; append-only audit). Session = Authentication, Rbac = Authorization, audit = Accounting. |
| 4 | **Password hash + salt** | `src/Password.php` | Argon2id (bcrypt fallback), random per-password salt inside the hash, tunable cost, re-hash on policy change. |
| 5 | **Regex, front + back** | `src/Validator.php`, `public/validate.js` | One canonical rule set; the browser fetches it from `/rules` for instant feedback, the server re-checks and is the only authority. |
| 6 | **Middleware (get/set)** | `src/Http.php` | A pipeline where each layer *gets* from the request and *sets* on the response: security headers, CSRF, auth gate — cross-cutting security in one place. |
| 7 | **DB encryption (sym + asym, incl. P-256)** | `src/Crypto.php` | `email` encrypted with AES-256-GCM (symmetric); `nric` with P-256 ECIES (asymmetric) so only the private-key holder (auditor) can read it. Both are quantum-vulnerable → the bridge to the PQC lab. |
| 8 | **Service hardening** | `../../hardening/` | Disable telnet/FTP, harden SSH/SCP, turn off unwanted services — the server around the app. |

## Auth flows & operations

Beyond the eight controls, the app includes the account lifecycle and operational tooling:

- **Registration + email verification** (`/register`, `/verify`) — new accounts start unverified and can't log in until the emailed link is clicked; responses don't reveal whether a username exists.
- **Login lockout** — 5 failures locks the account for 30 min with doubling backoff (`src/Throttle.php`).
- **MFA / TOTP** (`/mfa/setup`, `/mfa`) — enrol with an authenticator app; the secret is stored encrypted; login then demands a 6-digit code (`src/Totp.php`, RFC 6238).
- **Password reset** (`/forgot`, `/reset`) — single-use, 1-hour, hashed token emailed as a link.
- **Email** — in the kit, messages are written to `data/secure-app-outbox/` as `.eml` files you can open; set `smtpHost` in settings for real delivery.

Command-line operations (`php cli.php <cmd>`):

| Command | Does |
|---|---|
| `setup` | create DB, 3 accounts, keys, seed (idempotent) — see `SETUP-AND-VERIFY.md` |
| `assess` | verify every control is present and enforced (audit an install) |
| `backup` / `restore <file>` / `backups` | encrypted, tamper-evident backup & restore — see `BCP-DR.md` |

The app also exposes a **REST API** (`controllers/ApiController.php`) at `/api/*` — bearer-token auth,
the same RBAC and least-privilege DB accounts, MFA- and lockout-aware, rate-limited. See its header for
the endpoints. And an admin **MOTD** login banner (`/motd`, `src/Settings.php`).

See also: `SETUP-AND-VERIFY.md` (default setup + upgrading an existing system), `BCP-DR.md` (backup/DR
runbook), `CONTROLS.md` (compliance mapping), `compliance-gap-checklist.md` (tickable),
`XSS-EXAMPLES.md` (XSS lab), `FROM-NOTHING.md` (step-by-step build), and `decks/` (slide-deck specs).

## Verified

Tested against a real MariaDB: AES-256-GCM (with tamper detection), P-256 ECIES and RSA-OAEP round-trip;
all regex cases; Argon2id salting; **TOTP against the RFC 6238 vectors**; the privilege separation
(admin denied PII + audit log, auditor can read PII but can't mutate the immutable audit log, user
denied the audit log); registration→verify (single-use token); lockout after 5 failures; MFA secret
encrypted-at-rest round-trip + challenge; password reset; and **encrypted backup → restore** with a
flipped-byte restore correctly **refused**. `php cli.php assess` reports all enforced controls PASS.
