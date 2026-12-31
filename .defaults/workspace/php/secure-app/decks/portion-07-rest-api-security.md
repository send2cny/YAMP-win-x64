# Portion 7 — REST API Security (2 decks × 15 slides)

Storytelling sparkline + MerlionPay. Deck 7A = designing the API; Deck 7B = API threats & defences
(aligned to the OWASP API Security Top 10). Pairs with `controllers/ApiController.php`. Each slide:
**Prompt** + **Narrative**.

---

# Deck 7A — "Designing an API that's secure by default"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "The API: a second front door, often unguarded." Cover: a building with a grand front door and a plain side door labelled /api.
- **Narrative:** MerlionPay hardened its web login beautifully — and then exposed an API that bypassed all of it. The API is a second front door. Let's design it so it's the *same* door.

### Slide 2 — Why an API at all (Setup)
- **Prompt:** Headline "Partners and scripts, not browsers." Mobile app + partner server calling /api.
- **Narrative:** A mobile app, a partner's server, a batch job — none of them use a browser or cookies. They need a clean, stateless way to authenticate and act. That's the REST API.

### Slide 3 — The golden rule (Setup)
- **Prompt:** Headline "The API must do no more than the UI." Two doors, one guard standing in both.
- **Narrative:** One principle governs everything here: the API may never do more than the web app allows. Same identities, same roles, same database limits. Otherwise you've built a backdoor and called it a feature.

### Slide 4 — Stateless auth: tokens, not cookies (Tension→Resolution)
- **Prompt:** Headline "Login once, get a bearer token." Flow: POST /api/login → {token}.
- **Narrative:** No sessions, no CSRF. The client logs in once and gets a bearer token to send on every request in the Authorization header. Simple, stateless, and cache-friendly.

### Slide 5 — Store tokens like passwords (Resolution)
- **Prompt:** Headline "Only the hash is stored. Tokens expire." Token row: hash + expiry, raw shown once.
- **Narrative:** We show the raw token once and store only its SHA-256, with an expiry. A leaked token table is useless, and a stale token stops working on its own.

### Slide 6 — The endpoints (Resolution)
- **Prompt:** Headline "A small, honest surface." List: /login, /logout, /me, /accounts, /role, /audit, /pii.
- **Narrative:** Keep the surface small and predictable: authenticate, who-am-I, list and create accounts, change roles, read the audit log, review PII. Each maps to a capability we already control.

### Slide 7 — RBAC on every call (Turn)
- **Prompt:** Headline "Check the role before you act — every time." Rbac::can() gate on each endpoint.
- **Narrative:** The turn that makes it safe: every endpoint checks the caller's role before doing anything. An admin token calling the audit endpoint is refused — exactly as in the UI.

### Slide 8 — Least privilege underneath (Resolution)
- **Prompt:** Headline "Same three DB accounts." The API routing through user/admin/auditor connections.
- **Narrative:** And beneath the API sit the same three least-privilege database accounts. So even an API bug can't read PII through the admin path — the database still refuses.

### Slide 9 — MFA and lockout still apply (Resolution)
- **Prompt:** Headline "The API honours the second factor." /api/login returning "mfa_required".
- **Narrative:** API login respects everything the web login does: it's lockout-aware, and if the account has MFA, it demands a code (TOTP or a recovery code) before issuing a token. No shortcut for scripts.

### Slide 10 — Rate-limited (Resolution)
- **Prompt:** Headline "Ten login attempts per IP per window." A throttle on /api/login.
- **Narrative:** Automated clients mean automated abuse, so the login endpoint is rate-limited too. Credential-stuffing a token out of the API is as slow as the web form.

### Slide 11 — Proper status codes (Resolution)
- **Prompt:** Headline "401, 403, 422, 429 — say what happened, safely." Table of codes.
- **Narrative:** Good APIs speak in status codes: 401 no/!valid token, 403 wrong role, 422 bad input, 429 rate-limited. Precise for the client, without leaking which username exists.

### Slide 12 — JSON in, JSON out (Resolution)
- **Prompt:** Headline "Structured, escaped, nosniff." A clean JSON response with Content-Type + X-Content-Type-Options.
- **Narrative:** Everything is JSON, with the right content type and nosniff header so a browser never treats a response as HTML. Structured data, no accidental script execution.

### Slide 13 — Audited like everything else (Resolution)
- **Prompt:** Headline "api.login.ok, api.pii.read… all logged." Audit rows from API actions.
- **Narrative:** API actions write to the same immutable audit log — including reads of PII. Whether a human or a script did it, there's one trail.

### Slide 14 — Tested over HTTP (Call-to-action)
- **Prompt:** Headline "Not claimed — demonstrated." Terminal: login→token, /me 200, admin /audit 403, no-token 401.
- **Narrative:** We ran it: login returns a 64-character token, `/me` works, an admin token is correctly 403'd from the audit log, and a missing token gets 401. The guarantees are proven, not promised.

### Slide 15 — Next: the attacks (Call-to-action / segue)
- **Prompt:** Headline "Next: the OWASP API Top 10, and how we meet them." Preview badges.
- **Narrative:** Designing it well is half the job; knowing how APIs specifically get attacked is the other half. Next deck: the OWASP API Top 10, mapped to what we built.

---

# Deck 7B — "API threats & defences (the OWASP API Top 10)"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "APIs break differently." Cover: a web page vs an API endpoint, different cracks.
- **Narrative:** APIs have their own Top 10, because they fail in their own ways — mostly around authorization and exposing too much. Let's walk the big ones against MerlionPay's API.

### Slide 2 — #1 Broken Object-Level Authorization (Tension)
- **Prompt:** Headline "`/accounts/123` — but 123 isn't yours." A user fetching another user's record by changing an ID.
- **Narrative:** The number-one API bug: the caller swaps an ID and reads someone else's object. The server authenticated them but forgot to check they *own* that object. Devastating and common.

### Slide 3 — Our defence: check ownership/role (Resolution)
- **Prompt:** Headline "Every object access is authorized." RBAC + the DB account refusing cross-user PII.
- **Narrative:** We gate every access by role, and the least-privilege DB account won't surrender PII to the admin path at all. A user can't pull another user's private data by guessing an ID.

### Slide 4 — #2 Broken Authentication (Tension)
- **Prompt:** Headline "Weak tokens, no expiry, no lockout." A forever-valid token.
- **Narrative:** Second: weak authentication — guessable tokens, tokens that never expire, no brute-force protection on login. Any of these and the token *is* the breach.

### Slide 5 — Our defence (Resolution)
- **Prompt:** Headline "High-entropy, hashed, expiring tokens + login lockout." Token lifecycle.
- **Narrative:** Our tokens are 256-bit random, stored hashed, and expire; login is lockout- and rate-limited and MFA-aware. The token is strong, short-lived, and hard to obtain.

### Slide 6 — #3 Broken Object Property-Level Authorization (Tension)
- **Prompt:** Headline "Returning fields the caller shouldn't see." A response leaking pw_hash or PII.
- **Narrative:** Third: over-returning. The endpoint sends back fields the caller has no right to — a password hash, a private column — just because they were in the row.

### Slide 7 — Our defence (Resolution)
- **Prompt:** Headline "List endpoints return non-PII columns only." /accounts returning id/username/role, no secrets.
- **Narrative:** Our list endpoint selects only non-sensitive columns — and the admin DB account literally can't read the others. PII leaves only through the audited, auditor-only path.

### Slide 8 — #4 Unrestricted Resource Consumption (Tension)
- **Prompt:** Headline "No limits = a bill, or an outage." A client hammering the API.
- **Narrative:** Fourth: no rate or size limits, so a client can rack up cost or take you down. APIs make this easy because there's no human pausing between clicks.

### Slide 9 — Our defence (Resolution)
- **Prompt:** Headline "Rate-limited endpoints; small, bounded responses." Throttle + capped result sizes.
- **Narrative:** We rate-limit the sensitive endpoints and bound response sizes (the audit endpoint returns a capped recent window). It's a start; production adds global quotas and payload-size limits.

### Slide 10 — #5 Broken Function-Level Authorization (Tension)
- **Prompt:** Headline "A user calls an admin endpoint." POST /accounts from a plain user token.
- **Narrative:** Fifth: a low-privilege caller reaches a high-privilege function because the endpoint didn't check the role. Create-account, change-role — gold for an attacker.

### Slide 11 — Our defence (Resolution)
- **Prompt:** Headline "Every privileged endpoint calls Rbac::can first." 403 for the wrong role.
- **Narrative:** Each privileged endpoint checks the capability before acting and returns 403 otherwise. We tested it: an auditor can read the audit log; an admin cannot — function-level authorization, enforced.

### Slide 12 — Transport & secrets (Resolution)
- **Prompt:** Headline "TLS always; tokens never in URLs or logs." Bearer in header, HTTPS lock.
- **Narrative:** Two platform musts: serve the API only over TLS, and keep tokens in the Authorization header — never in a URL or a log file, where they'd be captured. (This is a deploy-time control.)

### Slide 13 — Inventory & versioning (Resolution)
- **Prompt:** Headline "Know every endpoint you expose." An API inventory / spec.
- **Narrative:** The quiet API killer is the forgotten endpoint — an old version still live and unguarded. Keep an inventory, deprecate deliberately, and the attack surface stays known.

### Slide 14 — The scorecard (Call-to-action)
- **Prompt:** Headline "MerlionPay's API vs the API Top 10." Checklist mapping each risk to a defence (platform gaps flagged).
- **Narrative:** Against the API Top 10, MerlionPay's API answers the authorization and authentication items in code, and flags the transport and quota items as platform work. Honest and mapped.

### Slide 15 — Same discipline, new shape (Call-to-action)
- **Prompt:** Headline "An API is your app with its clothes off." Closing: the same controls, exposed cleanly.
- **Narrative:** An API strips away the browser and shows your real authorization model. Build it with the same least-privilege, RBAC and auditing as the UI and it's a strength, not a backdoor. Next: resilience — backups, DR, and proving it all.
