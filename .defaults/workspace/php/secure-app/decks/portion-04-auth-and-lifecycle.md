# Portion 4 — Auth & Account Lifecycle (2 decks × 15 slides)

Storytelling sparkline + MerlionPay. Deck 4A = identity (login, MFA, recovery, lockout); Deck 4B =
lifecycle (registration, verification, reset, API tokens). Pairs with the Secure CRUD app's auth code.
Each slide: **Prompt** + **Narrative**.

---

# Deck 4A — "Identity: proving who you are"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "The front door: getting login right." Cover: a well-guarded doorway.
- **Narrative:** Most breaches walk in through the front door — login. MerlionPay's door had no lock worth the name. Let's build one that holds.

### Slide 2 — What login must actually do (Setup)
- **Prompt:** Headline "Four jobs, not one." List: verify, resist guessing, require a second factor, remember safely.
- **Narrative:** Login isn't just "check the password." It must verify safely, resist brute force, demand a second factor, and hold the session securely. Skip any one and the door's open.

### Slide 3 — Verify without leaking (Tension→Resolution)
- **Prompt:** Headline "One generic error. Always." Show "Invalid credentials." for both wrong-user and wrong-password.
- **Narrative:** First, verify against the salted hash — and give the *same* generic error whether the username or the password was wrong. Tell an attacker which part was right and you've helped them enumerate accounts.

### Slide 4 — The brute-force problem (Tension)
- **Prompt:** Headline "A bot tries a million passwords." Rapid-fire login attempts graphic.
- **Narrative:** A correct error message still isn't enough if a bot can try forever. MerlionPay had no limit — so a weak password was just a matter of time.

### Slide 5 — Lockout + backoff (Resolution)
- **Prompt:** Headline "Five tries, then a cool-off that doubles." Throttle diagram with escalating lock.
- **Narrative:** We count failures per account; after five, the account locks for thirty minutes, doubling on repeat bursts. Guessing goes from seconds to centuries, and it aligns with PCI's lockout requirement.

### Slide 6 — Passwords aren't enough (Turn)
- **Prompt:** Headline "A stolen password shouldn't be game over." Phished password hitting a second wall.
- **Narrative:** But passwords get phished and reused. The turn: a second factor, so a stolen password alone can't log in. MAS mandates it; we build it.

### Slide 7 — TOTP, how it works (Resolution)
- **Prompt:** Headline "A shared secret + the clock = a 6-digit code." TOTP diagram, authenticator app.
- **Narrative:** Time-based one-time passwords: server and your phone app share a secret and both compute the same six digits every thirty seconds. We implemented it to the RFC — and tested it against the standard's own vectors.

### Slide 8 — Enrolment (Resolution)
- **Prompt:** Headline "Prove you can generate a code before we trust it." Setup screen: secret + 'enter a code to confirm'.
- **Narrative:** At setup we show the secret, then require a correct code before saving it — so a mis-scanned secret can't lock you out. The stored secret is itself encrypted at rest.

### Slide 9 — The lockout trap (Tension)
- **Prompt:** Headline "What if you lose your phone?" A cracked phone, a locked account.
- **Narrative:** MFA has a failure mode everyone hits eventually: a lost or wiped phone. Without a plan, that's a support ticket and a locked-out customer.

### Slide 10 — Recovery codes (Resolution)
- **Prompt:** Headline "Ten one-time keys, shown once." A list of recovery codes with a 'save these now' warning.
- **Narrative:** So at enrolment we also issue ten one-time recovery codes, shown once and stored only as hashes. Lose the phone, use a code. Each works a single time; you can regenerate the set anytime.

### Slide 11 — Hold the session safely (Resolution)
- **Prompt:** Headline "The cookie an attacker can't read or reuse." HttpOnly + SameSite + regenerate-on-login.
- **Narrative:** After login, the session cookie is HttpOnly (script can't read it), SameSite (not sent cross-site), and the session ID is regenerated — defeating fixation. Idle and absolute timeouts close forgotten sessions.

### Slide 12 — The full login flow (Resolution)
- **Prompt:** Headline "Lockout → password → verified? → MFA → in." Flowchart of the real sequence.
- **Narrative:** Here's the whole door in order: check lockout, verify the password, confirm the email's verified, demand the second factor, then start a hardened session. Every step tested end-to-end.

### Slide 13 — Everything audited (Resolution)
- **Prompt:** Headline "Every attempt leaves a trace." Audit rows: login.ok, login.fail, login.locked, mfa.fail.
- **Narrative:** Success, failure, lockout, MFA failure — all written to the immutable audit log. When something's off, you can see the pattern, not guess.

### Slide 14 — MerlionPay's new door (Call-to-action)
- **Prompt:** Headline "Phished password → still locked out." The earlier attack now failing at the MFA wall.
- **Narrative:** Replay the attack: the stolen password now hits MFA and a lockout. The front door holds. That's the standard your login should meet.

### Slide 15 — Next: the lifecycle (Call-to-action / segue)
- **Prompt:** Headline "Next: joining, recovering, and machines logging in." Preview: register/verify/reset/API.
- **Narrative:** A locked door is useless if people can't safely get a key in the first place — or get a new one when they lose it. Next deck: the account lifecycle, and how machines authenticate.

---

# Deck 4B — "Lifecycle: joining, recovering, and APIs"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "Growth without new holes." Cover: a turnstile admitting people safely.
- **Narrative:** Every new account and every password reset is a chance to reopen the door you just locked. Let's grow MerlionPay safely.

### Slide 2 — Registration, done wrong (Setup→Tension)
- **Prompt:** Headline "Sign-up is an attacker's favourite endpoint." Bots mass-creating accounts.
- **Narrative:** Open registration is where bots flood in, weak passwords sneak in, and attackers probe which usernames exist. MerlionPay's form did none of the checks.

### Slide 3 — Verify the email first (Resolution)
- **Prompt:** Headline "Unverified accounts can't log in." Flow: register → email link → verified.
- **Narrative:** New accounts start unverified and simply can't sign in until they click an emailed link. That proves the address and blocks drive-by account creation.

### Slide 4 — Don't leak who exists (Resolution)
- **Prompt:** Headline "Same answer, whether or not the name was taken." Identical 'check your email' responses.
- **Narrative:** And the response is identical whether the username was free or taken — no user enumeration. A small detail that closes a real reconnaissance hole.

### Slide 5 — Reject weak passwords (Resolution)
- **Prompt:** Headline "'password123'? No." A breached-password check blocking a common choice.
- **Narrative:** At registration we check the chosen password against a breached/common list — offline-first, with an optional privacy-preserving lookup. The worst passwords never get created.

### Slide 6 — Rate-limit the entrance (Resolution)
- **Prompt:** Headline "Five sign-ups per IP per hour." A throttle on the registration endpoint.
- **Narrative:** We also rate-limit registration and reset by IP, so automation can't hammer them. Tested: five through, the sixth blocked.

### Slide 7 — The reset dilemma (Turn)
- **Prompt:** Headline "Password reset is a login bypass if you get it wrong." A reset link as a skeleton key.
- **Narrative:** Password reset is the most dangerous feature you'll build — done badly, it's a way *around* the login you just hardened. So it needs the same care.

### Slide 8 — Tokens: single-use, expiring, hashed (Resolution)
- **Prompt:** Headline "A key that works once, for an hour." Reset link with a one-time hashed token.
- **Narrative:** The reset link carries a random token; we store only its hash, it expires in an hour, and it works exactly once. A leaked database yields no usable links.

### Slide 9 — Same password rules on reset (Resolution)
- **Prompt:** Headline "Reset can't be a backdoor to a weak password." Breach check on the new password too.
- **Narrative:** The new password goes through the same policy and breach check as registration. You can't use reset to slip a weak password past the rules.

### Slide 10 — Now the machines (Turn)
- **Prompt:** Headline "Scripts need to log in too — safely." A server calling the API.
- **Narrative:** Humans aren't the only clients. Partners and scripts call MerlionPay's API, and they need to authenticate without cookies or a browser. Enter bearer tokens.

### Slide 11 — API tokens (Resolution)
- **Prompt:** Headline "Login once, get a token; present it as Bearer." Token issue + Authorization header.
- **Narrative:** The API's login returns a token — stored hashed, with an expiry — that the client sends on every request. Lose the database and the tokens in it are useless hashes.

### Slide 12 — Same rules for the API (Resolution)
- **Prompt:** Headline "The API is MFA-aware, lockout-aware, rate-limited, RBAC-enforced." Shield over /api.
- **Narrative:** Crucially, the API enforces the *same* everything: it honours MFA, respects lockout, is rate-limited, and applies the identical roles and least-privilege DB accounts. Automation gets no shortcut.

### Slide 13 — Proven over HTTP (Resolution)
- **Prompt:** Headline "Tested: 403 for the wrong role, 401 without a token, mfa_required without a code." Terminal of API responses.
- **Narrative:** We tested it live: an admin token is correctly refused the audit log, a missing token gets 401, and an MFA user must supply a code. The API's guarantees aren't claimed — they're demonstrated.

### Slide 14 — The lifecycle, whole (Call-to-action)
- **Prompt:** Headline "Join → verify → sign in (MFA) → recover → automate — all safe." End-to-end lifecycle diagram.
- **Narrative:** Put it together and MerlionPay can grow: people join safely, sign in with a second factor, recover without a lockout, and integrate partners — every step closed to abuse.

### Slide 15 — The one still-open gap (Call-to-action)
- **Prompt:** Headline "Next: resilience — because things still break." Segue to BCP/DR; a backup icon.
- **Narrative:** Identity is solved. But even a perfectly locked system fails, loses data, or gets hit by ransomware. That's resilience — the BCP/DR portion. First, though, a close look at one attack: XSS.
