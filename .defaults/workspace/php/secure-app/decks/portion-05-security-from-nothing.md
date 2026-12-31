# Portion 5 — Security From Nothing (2 decks × 15 slides)

Storytelling: the sparkline (Setup → Tension → Turn → Resolution → Call-to-action) with a recurring
protagonist, **MerlionPay**, a fast-moving Singapore fintech. Deck 5A is the fall; Deck 5B is the climb.
Each slide has a **Prompt** (to generate the slide) and a **Narrative** (the speaker's script).

---

# Deck 5A — "The Breach"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "The Breach: how MerlionPay lost 50,000 records in one weekend." Dark, tense cover image of a city skyline at night.
- **Narrative:** Let me tell you about MerlionPay. Great product, great team — and a security story that ends badly. By the end you'll see every mistake, and then we'll rebuild it so none of them work.

### Slide 2 — Meet MerlionPay (Setup)
- **Prompt:** Headline "Move fast. Ship the wallet." Logo mock, three stats: 50k users, 6 engineers, 1 weekend to launch.
- **Narrative:** MerlionPay is six engineers who shipped a payments wallet in a weekend. It worked. Customers loved it. Nobody asked how it was built.

### Slide 3 — The app they shipped (Setup→Tension)
- **Prompt:** Headline "One file. It worked." Show a snippet: SQL built by string concatenation, password stored as-is, input echoed to the page.
- **Narrative:** Here's the code. SQL glued together from user input. Passwords saved as typed. Whatever you send, echoed back. It passed every demo — because demos aren't attackers.

### Slide 4 — Attacker win #1: SQL injection (Tension)
- **Prompt:** Headline "`' OR '1'='1` — and the whole table is mine." Show the login box and a dumped user table.
- **Narrative:** Our attacker types a quote and a logic trick into the search box. The app glues it into the query, and the database hands back every row. One line of input, the whole customer table.

### Slide 5 — Attacker win #2: stored XSS (Tension)
- **Prompt:** Headline "A display name that runs code." Show a profile name containing `<script>…</script>` and an admin's browser silently sending a cookie away.
- **Narrative:** They register with a name that's actually a script. When an admin opens the user list, the script runs *in the admin's browser* and quietly ships their session cookie to the attacker. Now the attacker is the admin.

### Slide 6 — Attacker win #3: plaintext passwords (Tension)
- **Prompt:** Headline "Every password, in the clear." Show a DB column of readable passwords; a caption: "reused on their bank, their email…"
- **Narrative:** The password column is just… the passwords. And people reuse passwords. One leak here is a leak everywhere else those customers log in.

### Slide 7 — Attacker win #4: one all-powerful DB login (Tension)
- **Prompt:** Headline "One key to everything." Diagram: the app connects as a single root-like DB user that can read, change and delete anything.
- **Narrative:** The app talks to the database as one god account. So the moment the attacker is "inside the app," they can read every secret and — crucially — delete the evidence.

### Slide 8 — Attacker win #5: no audit trail (Tension)
- **Prompt:** Headline "Who did what? Nobody knows." Empty log file; a shrug.
- **Narrative:** There's no record of actions. After the attack, MerlionPay can't say what was taken or when. You can't respond to what you can't see.

### Slide 9 — Monday morning (Turn)
- **Prompt:** Headline "Our data is for sale." A forum listing: "50k SG fintech records." Clock reads Monday 9:02am.
- **Narrative:** Monday. A security researcher pings them: your data is on a forum. This is the turn — the moment the ordinary world ends and the clock starts.

### Slide 10 — The PDPA clock (Resolution: consequences)
- **Prompt:** Headline "72 hours… actually 3 calendar days." Countdown graphic; "notify the PDPC — Protection Obligation, s24."
- **Narrative:** Under the PDPA, a notifiable breach means telling the regulator within three calendar days, and the affected people too. The clock isn't a suggestion — it's the law they just broke by failing s24's "reasonable security."

### Slide 11 — The regulators line up (Resolution: consequences)
- **Prompt:** Headline "PDPA. Computer Misuse Act. MAS." Three logos/labels with one line each.
- **Narrative:** The PDPC investigates the data. The Computer Misuse Act covers the intrusion itself. And because they're a fintech, MAS's technology-risk and cyber-hygiene rules apply too. Three doors, one breach.

### Slide 12 — The real cost (Resolution: consequences)
- **Prompt:** Headline "The fine is the cheap part." Show: lost customers, frozen partnerships, a front-page headline.
- **Narrative:** The fine stings, but the trust is what's gone. Partners pause. Press piles on. For a payments company, trust *is* the product.

### Slide 13 — The autopsy (Resolution: insight)
- **Prompt:** Headline "Every hole was a known, named, preventable pattern." List the five wins mapped to OWASP A01/A02/A03/A09.
- **Narrative:** Here's the gut-punch: not one of these was novel. Injection, XSS, bad password storage, over-privilege, no logging — all in the OWASP Top 10, all with standard fixes. This was preventable.

### Slide 14 — It didn't need to happen (Call-to-action)
- **Prompt:** Headline "None of this needed to happen." Calm, hopeful image; the five wins with a checkbox each, unchecked.
- **Narrative:** Every one of those five wins has a countermeasure a junior dev can apply. The difference between MerlionPay and a safe company isn't genius — it's discipline.

### Slide 15 — Next: we rebuild it (Call-to-action / segue)
- **Prompt:** Headline "Next: watch each attack stop working." Split image: 'before' in red, 'after' in green. "Deck 5B — The Build."
- **Narrative:** So let's rebuild MerlionPay's app from nothing — and after each change, we'll run the exact same attack and watch it fail. That's the next deck.

---

# Deck 5B — "The Build"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "The Build: secure by construction, one control at a time." Bright, hopeful counterpart to 5A's cover.
- **Narrative:** Same app, same team, second chance. We'll add controls in order, and each one takes an attacker's win off the table.

### Slide 2 — The principle (Setup)
- **Prompt:** Headline "Three ideas carry everything." Big text: "Treat input as data. Give nothing more power than its job. Make every action provable."
- **Narrative:** Before any code: three ideas. Input is data, never commands. Every account and query gets the least power it needs. And everything important leaves a record. Hold those and the rest follows.

### Slide 3 — Separate concerns (MVC)
- **Prompt:** Headline "A place for everything." Simple MVC diagram: Controller → Model → View.
- **Narrative:** First we split the monolith into model, view and controller. Now SQL lives in one place, HTML in another. We can fix a whole class of bug in one spot instead of hunting it everywhere.

### Slide 4 — Kill SQL injection (win #1 closed)
- **Prompt:** Headline "Input can't be code anymore." Before: `"…='$q'"`. After: `prepare("…=?")->execute([$q])`. Red attack arrow bouncing off.
- **Narrative:** Every query becomes a prepared statement with bound values. We run the old `' OR '1'='1` — and it's just… a search for that literal text. Win #1, gone.

### Slide 5 — Kill XSS (win #2 closed)
- **Prompt:** Headline "The script becomes plain text." Show `<script>` rendered as visible text; a CSP header banner.
- **Narrative:** Every output is escaped, and a Content-Security-Policy blocks inline scripts as backup. The malicious display name now shows up as harmless text. The admin's session stays the admin's. Win #2, gone.

### Slide 6 — Hash + salt passwords (win #3 closed)
- **Prompt:** Headline "A leak is no longer a disaster." Show Argon2id hash strings; two identical passwords with different hashes.
- **Narrative:** Passwords become salted Argon2id hashes — slow to crack, unique per user. Even if the table leaks, there's nothing usable in it. Win #3, gone.

### Slide 7 — Least privilege: three DB accounts (win #4 closed)
- **Prompt:** Headline "No more god account." Diagram: user / admin / auditor DB logins, admin crossed-out from PII.
- **Narrative:** We split the one all-powerful login into three least-privilege accounts. The admin account literally cannot read customers' PII, and *no* account can delete the audit log. Win #4, gone — even if the app is bypassed.

### Slide 8 — AAA: authorize + account (win #5 closed)
- **Prompt:** Headline "Who, may they, and a record that can't be erased." Show RBAC check + an append-only audit table.
- **Narrative:** Role checks gate every action, and every action is appended to an immutable log through the auditor account. Now we know who did what — and a rogue admin can't rewrite history. Win #5, gone.

### Slide 9 — Strengthen the front door (MFA + lockout)
- **Prompt:** Headline "A stolen password isn't enough." Show a TOTP code, recovery codes, and a 'locked out' banner after failed tries.
- **Narrative:** We add TOTP multi-factor — with recovery codes so a lost phone isn't a lockout — and we throttle guessing. A leaked password now hits a second wall and a cool-off.

### Slide 10 — Safe account lifecycle
- **Prompt:** Headline "Join and recover without new holes." Flow: register → verify email → reset via one-time link; 'weak password rejected'; 'rate limited'.
- **Narrative:** Registration verifies the email first; resets use single-use, expiring links; weak or breached passwords are refused; and both are rate-limited. Growth doesn't reopen the door.

### Slide 11 — Encrypt at rest (and a look ahead)
- **Prompt:** Headline "A stolen dump is just ciphertext." Show AES-256-GCM for email, P-256 for NRIC; a small 'quantum-vulnerable → ML-KEM next' note.
- **Narrative:** Sensitive fields are encrypted before they hit the database — symmetric for most, and P-256 so only the auditor can read the most sensitive. Footnote: P-256 is quantum-vulnerable, which is exactly what the post-quantum module migrates next.

### Slide 12 — Recoverability (backup + DR)
- **Prompt:** Headline "Come back from a bad day — safely." Show an encrypted backup file and a 'restore refused: tampered' message.
- **Narrative:** Backups are encrypted and tamper-evident, and we rehearse the restore. Ransomware or a dropped table is a bad afternoon, not the end — and the backup isn't a second copy of the breach.

### Slide 13 — Harden the host + match the API
- **Prompt:** Headline "Close the side doors." Telnet/FTP crossed out, SSH hardened; an API panel showing 'same RBAC, bearer token'.
- **Narrative:** We turn off telnet and FTP, harden SSH, and the REST API enforces the exact same roles and least privilege as the UI. No forgotten side entrance.

### Slide 14 — Prove it (assess + checklist)
- **Prompt:** Headline "Green, and provable." Screenshot-style list of `cli.php assess` all-PASS; the compliance-gap checklist beside it.
- **Narrative:** One command checks that every control is actually enforced — admin still can't read PII, the log is still immutable. And the gap checklist shows what's left at the platform level. Security you can demonstrate, not assert.

### Slide 15 — The new normal (Call-to-action)
- **Prompt:** Headline "Secure by construction." The five attacks from Deck 5A, all checkboxes now ticked green; tagline "Defence in depth, by default."
- **Narrative:** Same five attacks — all dead, each stopped by more than one layer. That's defence in depth, built in from the start. Go and do this on day one of your next project, not after the breach.
