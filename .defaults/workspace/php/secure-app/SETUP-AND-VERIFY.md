# Secure App — Default Setup, and Verifying / Upgrading an Existing System

## Part 1 — Default setup (a fresh install)

```powershell
python stack.py start                 # Apache + MariaDB up
python stack.py shell                 # shell with php + mysql on PATH
cd workspace\php\secure-app
php cli.php setup                      # one command does everything below
```

`cli.php setup` is idempotent and does the whole default setup:

1. **Database & schema** — creates `app_demo` and the tables (`app_account`, `audit_log`,
   `login_throttle`, `app_token`).
2. **Three least-privilege accounts** — `app_user`, `app_admin`, `app_auditor`, with the column-level
   grants from `sql/schema.sql`. Passwords are generated once and stored in `data/secrets.json`.
3. **Crypto keys** — generates the AES and P-256/RSA keys under `data/secure-app-keys/` (mode 0600).
4. **Seed logins** — `admin1` / `user1` / `auditor1`, password `Passw0rd!2345` (**change these**).

Then serve it:
```powershell
php -S localhost:8080 -t workspace\php\secure-app\public
```
or point an Apache vhost's document root at `public\` (never at the app root).

**Confirm it's healthy:**
```powershell
php cli.php assess        # every enforced control should report PASS
```

## Part 2 — Is this already in an existing system? How to check, and upgrade

### Step 1 — assess what's there
Run the checker against the live database:
```powershell
php cli.php assess
```
It connects as each role and reports **PASS / FAIL / INFO** for: the tables and columns, the behavioural
boundaries (admin denied PII, auditor can't mutate the log, user can't read the log), and the crypto
keys — plus `INFO` lines for the platform-level gaps (TLS, KMS, SIEM, backups, SCA). `FAIL` lines are
your upgrade to-do list; the printed `INFO` lines map to the compliance-gap checklist.

### Step 2 — upgrade the schema (safe on a populated database)
```powershell
python stack.py mysql < workspace\php\secure-app\sql\upgrade.sql
```
`upgrade.sql` adds the new columns (`mfa_secret`, `email_verified`) and tables (`login_throttle`,
`app_token`) and re-issues the grants. New tables use `IF NOT EXISTS`; a "Duplicate column" error on a
column that already exists is harmless — skip that line. Existing accounts default to
`email_verified = 1` so no one is locked out by the upgrade.

### Step 3 — re-assess
```powershell
php cli.php assess        # expect all PASS now; address remaining INFO at the platform
```

### Upgrading an app that pre-dates this design
If the system uses a single DB account, plaintext columns, or ad-hoc SQL, treat it as a migration:
1. Introduce the **repository** (move all SQL into one class with prepared statements).
2. Split the single DB login into the **three least-privilege accounts** and apply the grants.
3. Add the **audit log** and route every write through the auditor connection.
4. Encrypt sensitive columns (`Crypto`) and re-encrypt existing rows during a maintenance window.
5. Turn on **MFA**, **lockout**, **verification** and **reset** (already wired here).
6. Run `assess` before and after; keep the before/after output as evidence.
