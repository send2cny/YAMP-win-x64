# Portion 2 — Secure Coding: the 8 Controls (2 decks × 15 slides)

Storytelling sparkline + MerlionPay. Deck 2A covers controls 1–4 (MVC, ORM, RBAC/AAA, passwords); Deck
2B covers 5–8 (regex, middleware, encryption, hardening). Pairs with the Secure CRUD app and
`CONTROLS.md`. Each slide: **Prompt** + **Narrative**.

---

# Deck 2A — "Controls 1–4: structure, data, roles, secrets"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "Eight controls that would have saved MerlionPay — part 1." Toolbox cover image.
- **Narrative:** Last time MerlionPay got breached five ways. Now the fixes — eight controls, in one small app. Here are the first four.

### Slide 2 — One app, eight ideas (Setup)
- **Prompt:** Headline "A tiny user-management app teaches all eight." Screenshot-style of the Secure CRUD dashboard.
- **Narrative:** We'll learn on one honest little app: login, create user, change role, review data, audit trail. Small enough to read; complete enough to be real.

### Slide 3 — Control 1: MVC (Tension→Resolution)
- **Prompt:** Headline "A place for everything." MVC diagram: Controller → Model → View.
- **Narrative:** Control one is structure. Model owns the data, views own the HTML, the controller just coordinates. When SQL and HTML aren't tangled, each class of bug has exactly one home to guard.

### Slide 4 — Why MVC is a security control (Resolution)
- **Prompt:** Headline "You can only guard what you can find." Before: one tangled file; after: clean layers.
- **Narrative:** This isn't just tidiness. Injection can only hide in the model; XSS only in the views. Reviewers know where to look, and fixes don't leak side-effects. Order is a defence.

### Slide 5 — Control 2: ORM / repository (Tension)
- **Prompt:** Headline "`' OR '1'='1` — remember this?" The old injection dumping a table.
- **Narrative:** Remember the injection that dumped MerlionPay's table? Control two kills it for good.

### Slide 6 — Parameterised queries (Resolution)
- **Prompt:** Headline "Input is data, never code." Before: `"…='$q'"`; after: `prepare("…=?")->execute([$q])`.
- **Narrative:** Every query goes through a repository using prepared statements. The value is bound separately from the SQL, so user input can never *become* SQL. Injection isn't filtered — it's impossible.

### Slide 7 — Control 3: RBAC + least privilege (Turn)
- **Prompt:** Headline "No account should be able to do everything." Three roles: user, admin, auditor.
- **Narrative:** Control three is the big one: separation of duties. Three roles — user, admin, auditor — and crucially, the admin **cannot read customers' private data**.

### Slide 8 — Enforced twice (Resolution)
- **Prompt:** Headline "In the code AND in the database." Diagram: Rbac::can() above, column-level GRANTs below.
- **Narrative:** We enforce it in the app with role checks, and again in the database with column-level grants — the admin's DB login literally can't SELECT the PII column. Bypass the app and the database still says no.

### Slide 9 — The immutable audit log (Resolution)
- **Prompt:** Headline "A record a rogue admin can't erase." Append-only table; no UPDATE/DELETE granted to anyone.
- **Narrative:** Every action is appended to an audit log through a separate auditor account, and *no one* is granted UPDATE or DELETE on it. The trail is permanent — even to the most powerful insider.

### Slide 10 — That's AAA (Resolution)
- **Prompt:** Headline "Authentication. Authorization. Accounting." Three-column mapping to login / RBAC / audit.
- **Narrative:** Put together, that's proper AAA: authenticate who you are, authorize what you may do, and account for what you did. MerlionPay's "who did what?" shrug is gone.

### Slide 11 — Control 4: password hashing (Tension)
- **Prompt:** Headline "Their passwords were in the clear." The old plaintext column.
- **Narrative:** Control four: MerlionPay stored passwords as typed. One leak, every account everywhere compromised. Never again.

### Slide 12 — Argon2id + salt (Resolution)
- **Prompt:** Headline "Slow, salted, unique." Show two identical passwords producing different hashes.
- **Narrative:** We hash with Argon2id — memory-hard and slow — and a random salt baked into each hash, so identical passwords look different and rainbow tables are useless. A leak now yields nothing usable.

### Slide 13 — Verify, in seconds (Resolution)
- **Prompt:** Headline "Tested against the real thing." Terminal: AES/P-256 roundtrip + Argon2id salt test all "OK".
- **Narrative:** And it's not hand-waving — the app's crypto and password routines are tested: two hashes of the same password differ, verification works, tampering is caught. Proof, not promises.

### Slide 14 — Four down (Call-to-action)
- **Prompt:** Headline "Structure, data, roles, secrets — handled." Checklist of controls 1–4 ticked.
- **Narrative:** Four controls in, and MerlionPay's two worst wins — injection and plaintext passwords — plus the over-privileged god account are already dead.

### Slide 15 — Next four (Call-to-action / segue)
- **Prompt:** Headline "Next: input, cross-cutting defence, encryption, the host." Preview icons for controls 5–8.
- **Narrative:** Next deck: validating input, applying protections everywhere at once, encrypting data at rest, and hardening the machine itself. Four more, same discipline.

---

# Deck 2B — "Controls 5–8: input, middleware, encryption, host"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "Eight controls — part 2." Same toolbox cover, now half the tools glowing.
- **Narrative:** Four controls done. Here are the last four — the ones that catch what the first four miss.

### Slide 2 — Control 5: validate input (Setup→Tension)
- **Prompt:** Headline "The browser can be bypassed." Show curl sending input straight past the JS checks.
- **Narrative:** Front-end validation is a nicety, not a defence — anyone can skip the browser with a single curl command. Control five fixes where validation *actually* has to live.

### Slide 3 — Same rules, both sides (Resolution)
- **Prompt:** Headline "One rule set. UX in the browser, truth on the server." Diagram: /rules JSON feeding both.
- **Narrative:** We keep one canonical set of regex rules on the server, and the browser fetches the *same* rules for instant feedback. The server always re-checks and is the only authority. Allow-list, not deny-list.

### Slide 4 — Control 6: middleware (Tension)
- **Prompt:** Headline "Protections you forget are protections you don't have." Scattered, inconsistent header code.
- **Narrative:** Copy security headers and CSRF checks into every handler and you'll forget them in the one that matters. Control six centralises them.

### Slide 5 — The pipeline: get and set (Resolution)
- **Prompt:** Headline "Each layer reads the request, sets the defence." Pipeline: SecurityHeaders → CSRF → Auth → controller.
- **Narrative:** A middleware pipeline runs before every request: one layer sets CSP and anti-clickjacking headers, one validates the CSRF token, one enforces login. Add a protection once; it covers the whole app.

### Slide 6 — What the headers stop (Resolution)
- **Prompt:** Headline "CSP, HSTS, X-Frame-Options, nosniff." Four small 'attack blocked' vignettes.
- **Narrative:** CSP blocks injected scripts, HSTS forces HTTPS, X-Frame-Options stops clickjacking, nosniff stops MIME tricks. Defence-in-depth, set from one place.

### Slide 7 — Control 7: encryption at rest (Turn)
- **Prompt:** Headline "What if they steal the whole database?" A dumped DB file.
- **Narrative:** Suppose an attacker walks off with a full database dump. Controls so far don't help once the data's in their hands — unless the sensitive fields were already encrypted. That's control seven.

### Slide 8 — Symmetric vs asymmetric (Resolution)
- **Prompt:** Headline "Two kinds, two jobs." AES-256-GCM (one key) vs P-256 ECIES (public encrypts, private decrypts).
- **Narrative:** We encrypt email with AES-256-GCM — fast, one key. And the NRIC with P-256 so only the auditor's private key can read it. Even the database admin, holding the dump, sees ciphertext.

### Slide 9 — The quantum bridge (Resolution)
- **Prompt:** Headline "P-256 and RSA are the 'before' picture." Arrow from P-256 → ML-KEM.
- **Narrative:** Note the teaching hook: P-256 and RSA are exactly what Portion 1 said is quantum-vulnerable. This field is the 'before' that the post-quantum module migrates to ML-KEM.

### Slide 10 — Control 8: harden the host (Tension)
- **Prompt:** Headline "A perfect app on a leaky box." Server exposing telnet and FTP.
- **Narrative:** Your app can be flawless while the server it runs on leaks credentials over telnet and FTP. Control eight is least functionality for the machine.

### Slide 11 — See it, then kill it (Resolution)
- **Prompt:** Headline "Watch telnet hand over the password." Wireshark 'Follow TCP Stream' showing plaintext login.
- **Narrative:** In the lab you capture a telnet login and read the password in plain text. Then you disable telnet and FTP, harden SSH, and move file transfer to SCP. The lesson lands because you saw it.

### Slide 12 — Turn off what you don't use (Resolution)
- **Prompt:** Headline "Every listening service is attack surface." Before/after port scan shrinking to 22 and 8080.
- **Narrative:** Then you switch off every service the box doesn't need and re-scan to prove the surface shrank. Expose only what's required, encrypt what remains.

### Slide 13 — The through-line (Resolution)
- **Prompt:** Headline "Least privilege + least functionality." Two principles joined.
- **Narrative:** Two ideas carry all eight controls: least privilege (no account or query does more than its job) and least functionality (expose only what's needed). Everything else is detail.

### Slide 14 — Mapped to OWASP (Call-to-action)
- **Prompt:** Headline "Every control answers a Top-10 risk." Grid: 8 controls → A01/A02/A03/A05/A09.
- **Narrative:** Each control maps to a named OWASP risk — so when an auditor asks "how do you handle injection, access control, crypto?", you point at code, not a policy PDF.

### Slide 15 — Prove it (Call-to-action)
- **Prompt:** Headline "`php cli.php assess` → all green." Terminal of PASS lines.
- **Narrative:** And you can prove all eight are actually enforced with one command. Next we'll see which laws and standards these same controls satisfy — the compliance portion.
