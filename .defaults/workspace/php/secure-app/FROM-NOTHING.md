# Security From Nothing — building the Secure App one control at a time

A step-by-step path from an insecure app to the full Secure CRUD. Each step names **the attack it
closes**, the **change**, and **before → after**, and points at the file in `secure-app/` where it now
lives. Teach it in order: every step is motivated by the hole the previous version still has. Run the
**vulnerable-demo** as "Step 0" and the **secure-app** as the finished state.

> The through-line: **treat input as data, give nothing more power than its job, and make every action
> provable.** Each step below is one application of that idea.

## Step 0 — the naive app (everything wrong)
A single file: concatenates SQL, echoes input, stores plaintext passwords, one all-powerful DB login,
no sessions. *It "works" — and is exploitable in five different ways.* This is the vulnerable-demo.

## Step 1 — separate concerns (MVC)
*Problem:* with SQL, HTML and logic mixed, you can't find or fix anything safely.
*Change:* split into **Model / View / Controller** (front controller `public/index.php`, `models/`,
`views/`). *After:* each kind of bug has one home — injection in the model, XSS in the views.

## Step 2 — kill SQL injection (parameterised queries / repository)
*Attack:* `?q=' OR '1'='1` dumps the table. *Change:* move all SQL into `UserRepository` and **bind
every value** with prepared statements. *Before:* `"... WHERE name='$q'"` → injectable. *After:*
`prepare("... WHERE name = ?")->execute([$q])` → input can never be code.

## Step 3 — kill XSS (escape on output)
*Attack:* a saved name `<script>…</script>` runs for every viewer. *Change:* every view prints through
`e()` (`htmlspecialchars`). *After:* the payload shows as text; see `XSS-EXAMPLES.md`.

## Step 4 — identity (authentication + sessions)
*Problem:* anyone can do anything. *Change:* a login that verifies a user, and a **hardened session**
(`Session`: HttpOnly + SameSite cookie, ID regenerated on login, idle/absolute timeouts). *After:*
actions require a logged-in identity; session fixation and theft are much harder.

## Step 5 — store passwords safely (hash + salt)
*Attack:* a DB leak hands over every password. *Change:* `Password::hash()` — **Argon2id**, random
per-password salt, tunable cost. *After:* a leak yields only slow, salted hashes; equal passwords differ.

## Step 6 — least privilege at the data layer (3 DB accounts)
*Problem:* one DB login means one bug reads everything. *Change:* three accounts — `app_user`,
`app_admin`, `app_auditor` — with **column-level grants** (`sql/schema.sql`): admin can't read PII;
only the auditor can; the audit table allows no UPDATE/DELETE to anyone. *After:* even a bypass of the
app can't exceed the role's database rights.

## Step 7 — authorization (RBAC) + accounting (audit log)
*Change:* `Rbac::can()` gates every action; every security-relevant action is appended to the
**append-only audit log** via the auditor connection. *After:* full **AAA** — who (login), may they
(RBAC), and a provable record (audit) that a rogue admin cannot erase.

## Step 8 — validate input (regex, front + back)
*Change:* `Validator` holds anchored, allow-list patterns; `validate.js` fetches the **same** rules for
UX; the server re-checks and is authoritative. *After:* malformed input is rejected before it's trusted.

## Step 9 — cross-cutting protections (middleware)
*Attack:* CSRF, clickjacking, MIME sniffing. *Change:* a middleware pipeline (`Http.php`) that **sets**
CSP/HSTS/X-Frame-Options/nosniff and **validates** a CSRF token on every POST, and gates auth. *After:*
these protections apply everywhere by construction, not per-handler.

## Step 10 — protect data at rest (encryption, sym + asym)
*Attack:* a stolen DB dump is a PII spill. *Change:* `Crypto` encrypts `email` with **AES-256-GCM** and
`nric` with **P-256 ECIES** (only the auditor's private key decrypts). *After:* a dump is ciphertext.
*(Bridge: P-256/RSA are quantum-vulnerable → the PQC lab migrates them to ML-KEM/ML-DSA.)*

## Step 11 — strengthen login (MFA + lockout)
*Attack:* stolen password; brute force. *Change:* **TOTP MFA** (`Totp`, with recovery codes) and
**lockout + backoff** (`Throttle`). *After:* a password alone is not enough, and guessing is throttled.

## Step 12 — account lifecycle (registration, verification, reset)
*Change:* self-registration starts **unverified**; email verification; single-use, expiring, hashed
**password-reset** tokens; a **breached-password** check at registration/reset; rate-limiting on both.
*After:* accounts are created and recovered safely, without user-enumeration or weak passwords.

## Step 13 — an API with the same guarantees
*Change:* a stateless **REST API** (`ApiController`) using **bearer tokens** (hashed, expiring) that
enforces the *same* RBAC and least-privilege DB accounts, honours MFA, and is rate-limited. *After:*
automation gets no more power than the UI.

## Step 14 — recoverability (encrypted backup + BCP/DR)
*Attack:* ransomware / data loss; and backups themselves leaking PII. *Change:* `Backup` makes
**encrypted, tamper-evident** backups and restores them; a BCP/DR runbook sets RPO/RTO and a restore
drill. *After:* you can come back from a disaster, and the backups aren't a second breach.

## Step 15 — harden the host (least functionality)
*Attack:* telnet/FTP leak credentials; unused services are attack surface. *Change:* the hardening lab
disables telnet/FTP, hardens SSH/SCP, and turns off unneeded services. *After:* the box exposes only
what it needs, encrypted.

## Step 16 — prove it, and keep proving it
*Change:* `php cli.php assess` verifies every enforced control on any install; the
`compliance-gap-checklist.md` tracks the operations/governance layer (TLS, KMS, SIEM, patching, IR).
*After:* security is demonstrable and repeatable — not a one-time effort.

---

### Teaching arc (the story)
Start as the attacker against Step 0 and win five ways. Then play defender: each step takes one win
away, and the class watches the same attack stop working. By Step 16 the attacker is out of moves that
the app, the database, the host and the process haven't each independently closed — **defence in depth
by construction**.
