# Portion 6 — XSS Deep-Dive (2 decks × 15 slides)

Storytelling sparkline + MerlionPay. Deck 6A = the three kinds of XSS; Deck 6B = the defences. Pairs
with `XSS-EXAMPLES.md` and the vulnerable-demo vs secure-app. Each slide: **Prompt** + **Narrative**.
Ethics reminder throughout: only ever test the kit on your own machine.

---

# Deck 6A — "Three ways a page turns against you"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "XSS: when your website runs the attacker's code." Cover: a web page with a puppet string.
- **Narrative:** Cross-site scripting is how MerlionPay's attacker became an admin without ever knowing an admin's password. The site ran the attacker's script for them. Let's see all three ways.

### Slide 2 — The one-sentence cause (Setup)
- **Prompt:** Headline "The browser can't tell your data from the page's code." Data blending into code.
- **Narrative:** Every XSS has the same root cause: user input reaches the page without being marked as data, so the browser executes it as code. Remember that sentence; the fixes all follow from it.

### Slide 3 — Meet the sinks (Setup)
- **Prompt:** Headline "Where input lands matters." Three contexts: HTML body, attribute, JavaScript.
- **Narrative:** Input can land in different places — the HTML body, an attribute, inside JavaScript. Each needs escaping for *that* context. Same idea, different encoding.

### Slide 4 — Reflected XSS (Tension)
- **Prompt:** Headline "Type 1: bounced straight back." URL with `?q=<script>…</script>` echoed into the page.
- **Narrative:** Reflected XSS: the payload rides in the request and the page echoes it right back. Phish someone with that link and the script runs in *their* session. One unescaped echo is all it takes.

### Slide 5 — See it in the demo (Tension)
- **Prompt:** Headline "Our vulnerable-demo does exactly this." Show the demo URL firing an alert.
- **Narrative:** In the kit's vulnerable-demo, a search term with a `<script>` tag pops an alert — proof the browser ran attacker input. Harmless alert today; cookie theft tomorrow.

### Slide 6 — Stored XSS (Tension)
- **Prompt:** Headline "Type 2: saved, and served to everyone." A display name containing a script, stored in the DB.
- **Narrative:** Stored XSS is the dangerous one. The payload is saved — a profile name, a comment — and runs for every later viewer. This is how the attacker hit an *admin* who simply opened the user list.

### Slide 7 — Why stored XSS is the scary one (Tension)
- **Prompt:** Headline "One payload, every visitor, highest privilege." Blast-radius diagram.
- **Narrative:** Reflected needs a victim to click a crafted link. Stored just waits. And it often detonates in the browser of whoever has the most access — the admin reviewing content. Maximum blast radius.

### Slide 8 — DOM-based XSS (Turn)
- **Prompt:** Headline "Type 3: the server never sees it." JS reading `location.hash` into `innerHTML`.
- **Narrative:** The third kind never touches the server. Client-side JavaScript takes something attacker-controlled — the URL fragment — and writes it into the page with a dangerous sink like `innerHTML`. Server-side escaping alone won't catch it.

### Slide 9 — The dangerous sinks (Turn)
- **Prompt:** Headline "innerHTML, document.write, eval — markup sinks." Warning icons on each.
- **Narrative:** DOM XSS lives in 'markup sinks' — `innerHTML`, `document.write`, `eval`. They parse their input as code. If user data reaches them, you've built the hole in the browser, not the server.

### Slide 10 — What an attacker does with it (Resolution: stakes)
- **Prompt:** Headline "Steal the session. Act as the victim." Cookie exfiltration to evil.example.
- **Narrative:** With any XSS, the usual prize is the session cookie — unless it's HttpOnly. Then the attacker simply *acts as* the victim inside the page: change settings, move money, create an admin.

### Slide 11 — The cookie defence preview (Resolution)
- **Prompt:** Headline "HttpOnly: script can't read the cookie." A script's `document.cookie` returning nothing useful.
- **Narrative:** First mitigation, free: mark the session cookie HttpOnly and the script can't read it. The attack gets harder immediately — a taste of the defences in the next deck.

### Slide 12 — Map to OWASP (Resolution)
- **Prompt:** Headline "XSS = A03 Injection." OWASP tile.
- **Narrative:** All three kinds sit under OWASP A03, Injection — the same family as SQL injection, and the same cure: never let data be mistaken for code.

### Slide 13 — The three, side by side (Resolution)
- **Prompt:** Headline "Reflected vs Stored vs DOM." Comparison table: where it lives, who it hits, where to fix.
- **Narrative:** Reflected lives in the response and needs a click; stored lives in the database and hits everyone; DOM lives in the browser's JS. Knowing which you're facing tells you where to put the fix.

### Slide 14 — Ethics (Call-to-action)
- **Prompt:** Headline "Only ever on your own kit." A reminder banner; Computer Misuse Act note.
- **Narrative:** One rule before you practise: test only the kit on your own machine. XSS against someone else's site is an offence under the Computer Misuse Act. Curiosity, yes; trespass, no.

### Slide 15 — Next: shut all three down (Call-to-action / segue)
- **Prompt:** Headline "Next: one habit kills all three." Teaser: escape on output + CSP + safe sinks.
- **Narrative:** Three attack types, but — good news — largely one defence. Next deck: escape on output, add a CSP, and use safe sinks, and watch every one of these stop working.

---

# Deck 6B — "Shutting XSS down"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "The cure: treat data as data." Cover: a shield over a web page.
- **Narrative:** Three kinds of XSS, one core cure with a couple of backups. Let's close them the way the secure-app does.

### Slide 2 — The golden rule (Setup)
- **Prompt:** Headline "Escape on OUTPUT, for the context." A value being encoded as it's written to HTML.
- **Narrative:** The fix isn't 'clean the input' — it's escape on *output*, for the context it lands in. Encode for HTML, for attributes, for JavaScript. Do that and the browser renders data as text, never code.

### Slide 3 — One helper, every view (Resolution)
- **Prompt:** Headline "`e()` wraps htmlspecialchars — used everywhere." Before: raw echo; after: `e($value)`.
- **Narrative:** In the secure-app, every view prints through one helper, `e()`, which HTML-escapes with quotes. Because it's used on *every* value, there's no lonely unescaped echo waiting to bite.

### Slide 4 — Reflected: fixed (Resolution)
- **Prompt:** Headline "The echoed search is now text." `<script>` rendered as visible `&lt;script&gt;`.
- **Narrative:** Run the reflected payload against the secure-app: `<script>` shows up as literal characters on the page. Nothing executes. The same input that popped an alert now just... displays.

### Slide 5 — Stored: fixed (Resolution)
- **Prompt:** Headline "The malicious name is inert for every viewer." User list showing the script as text.
- **Narrative:** Stored is the same cure applied on the way out: the saved display name is escaped when the list renders, so it's harmless for every admin who opens it. The blast radius goes to zero.

### Slide 6 — DOM: use a safe sink (Resolution)
- **Prompt:** Headline "textContent, not innerHTML." Before: `innerHTML = …`; after: `textContent = …`.
- **Narrative:** For client-side code, swap the markup sink for a text sink: `textContent` instead of `innerHTML`, `setAttribute` instead of raw concatenation. The data is inserted as inert text. The kit's `validate.js` only ever uses `textContent`.

### Slide 7 — Backup 1: HttpOnly cookies (Turn)
- **Prompt:** Headline "Even a missed escape shouldn't hand over the session." HttpOnly flag on the cookie.
- **Narrative:** Defence in depth: assume one day you'll miss an escape. HttpOnly means a script still can't read the session cookie, so the most common XSS payoff fails anyway.

### Slide 8 — Backup 2: Content-Security-Policy (Turn)
- **Prompt:** Headline "`script-src 'self'` refuses injected inline scripts." CSP header banner.
- **Narrative:** The second backup is a CSP. With `script-src 'self'`, the browser refuses to run inline or foreign scripts — so an injected `<script>` is blocked by the browser itself, even if a view forgot to escape.

### Slide 9 — Set it once, in middleware (Resolution)
- **Prompt:** Headline "The header is applied to every response." The middleware pipeline setting CSP.
- **Narrative:** We don't sprinkle the CSP by hand — the middleware sets it on every response. One place, total coverage. (Production can tighten further with per-request nonces.)

### Slide 10 — Validate too — but know its place (Resolution)
- **Prompt:** Headline "Allow-list input as belt-and-braces." Regex validation rejecting odd input.
- **Narrative:** Input validation helps — allow-list what a field may contain — but it's belt-and-braces. Escaping on output is the real fix, because the same data is safe in one context and dangerous in another.

### Slide 11 — The layered picture (Resolution)
- **Prompt:** Headline "Four layers, any one catches it." Stack: validate → escape → safe sink → CSP → HttpOnly.
- **Narrative:** Stack them: validate on the way in, escape on the way out, safe sinks in JS, a CSP in the browser, HttpOnly on the cookie. An attacker has to beat all of them, not one.

### Slide 12 — Verify the fix (Resolution)
- **Prompt:** Headline "Submit the payload — nothing happens." Secure-app showing the script as text, no alert.
- **Narrative:** Prove it: submit `<script>alert(1)</script>` through the secure-app and view it. It's text, no alert, and the CSP would block it even if escaping slipped. That's the standard.

### Slide 13 — The checklist (Resolution)
- **Prompt:** Headline "Your XSS checklist." Ticklist: escape on output, auto-escaping templates, safe JS sinks, HttpOnly+SameSite, CSP, validate.
- **Narrative:** Here's the pocket checklist. If every box is ticked on a page, XSS has nowhere to live. Put it in your code-review template.

### Slide 14 — Where MerlionPay stands now (Call-to-action)
- **Prompt:** Headline "The admin-session theft no longer works." The earlier attack failing at escape + CSP.
- **Narrative:** Replay the stored-XSS that stole an admin session: the name renders as text, the cookie's unreadable, the CSP blocks the script. The attack that made the attacker an admin is dead three times over.

### Slide 15 — The habit (Call-to-action)
- **Prompt:** Headline "Data as data, everywhere, always." Closing shield image.
- **Narrative:** XSS is one of the oldest bugs and still top-ranked — because it's easy to reintroduce. Make 'escape on output' a reflex and a CSP a default, and you keep it closed for good. Next: the REST API's own risks.
