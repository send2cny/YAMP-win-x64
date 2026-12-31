# Portion 1 — The Threat & Why (2 decks × 15 slides)

Storytelling: the sparkline (Setup → Tension → Turn → Resolution → Call-to-action) with MerlionPay.
Deck 1A makes the quantum threat visceral; Deck 1B sets the two lenses and the clock. Each slide has a
**Prompt** (to generate it) and a **Narrative** (speaker script).

---

# Deck 1A — "Harvest Now, Decrypt Later"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "Harvest Now, Decrypt Later: the attack that already started." Cover image of a vault with a slow-ticking clock.
- **Narrative:** The scariest attack on your data this decade needs no break-in today. It just needs patience. Let me show you why "encrypted" isn't the same as "safe."

### Slide 2 — MerlionPay feels safe (Setup)
- **Prompt:** Headline "Everything's encrypted. We're fine. Right?" Padlock on a browser bar; TLS handshake icon.
- **Narrative:** MerlionPay encrypts every connection with TLS — the padlock is green, auditors are happy. Today, nobody can read their traffic. The operative word is *today*.

### Slide 3 — What TLS actually relies on (Setup→Tension)
- **Prompt:** Headline "The lock's key exchange is RSA / ECDH." Simple diagram: key exchange → shared secret → encrypted data.
- **Narrative:** That padlock rests on a key exchange — RSA or elliptic-curve (ECDH, often P-256). Its security is a hard maths problem for *classical* computers. Hold that thought.

### Slide 4 — The adversary records everything (Tension)
- **Prompt:** Headline "They don't break it. They keep it." Image: an attacker copying encrypted traffic into cold storage.
- **Narrative:** A patient adversary — a nation-state, say — can't read the traffic now, so they simply record and store it. Encrypted blobs are cheap to keep. They're betting on the future.

### Slide 5 — The bet: a quantum computer (Tension)
- **Prompt:** Headline "Shor's algorithm breaks RSA and ECDH." Stylised quantum computer; a snapped padlock.
- **Narrative:** When a cryptographically-relevant quantum computer arrives, Shor's algorithm cracks RSA and elliptic-curve key exchange. Every blob they hoarded becomes readable — retroactively.

### Slide 6 — Which data is doomed (Tension)
- **Prompt:** Headline "If it must stay secret for 10+ years, it's already at risk." Table: NRIC, health, financial, state secrets — all long shelf-life.
- **Narrative:** Ask: how long must this data stay secret? An NRIC, a medical record, a bank history — decades. If its secret-lifetime outlasts the arrival of quantum, harvesting today already beats you.

### Slide 7 — The turn: "secure now" ≠ "secure for the lifetime" (Turn)
- **Prompt:** Headline "Protect data for how long it must stay secret — not for today." Two timelines: data lifetime vs. quantum horizon overlapping.
- **Narrative:** Here's the shift in thinking. You don't protect data for today; you protect it for its whole secret life. If those timelines cross, you have a problem right now.

### Slide 8 — So what do we do? (Turn)
- **Prompt:** Headline "Three moves: inventory, hybrid, agility." Three icons.
- **Narrative:** Three moves. Know what crypto you use. Switch to quantum-safe algorithms — in hybrid first. And build so you can swap algorithms again without re-architecting.

### Slide 9 — Inventory your crypto (CBOM) (Resolution)
- **Prompt:** Headline "You can't migrate what you can't see." Show a CBOM (cryptographic bill of materials) listing algorithms per system.
- **Narrative:** First, a cryptographic bill of materials — a CBOM. It lists every algorithm in every system. MerlionPay discovers P-256 and RSA everywhere, including in that P-256-encrypted field in our own app.

### Slide 10 — Migrate to PQC, hybrid first (Resolution)
- **Prompt:** Headline "ML-KEM for key exchange, ML-DSA for signatures." Show hybrid X25519MLKEM768 handshake.
- **Narrative:** NIST standardised the replacements: ML-KEM for key exchange, ML-DSA for signatures. We deploy them *hybrid* — classical AND post-quantum together — so we're safe even if one has a surprise.

### Slide 11 — Crypto-agility (Resolution)
- **Prompt:** Headline "Swap algorithms like changing a tyre." Pluggable crypto module diagram.
- **Narrative:** We wrap crypto behind a boundary so the next change is a config swap, not a rebuild. Agility is the real deliverable — there will be more transitions after this one.

### Slide 12 — MerlionPay's plan (Resolution)
- **Prompt:** Headline "Discover → Contain → Wrap → Plan." Four-phase roadmap bar.
- **Narrative:** MerlionPay's roadmap: discover the crypto, contain the worst exposures, wrap systems that can't change with a PQ gateway, and plan the phased migration to the deadlines.

### Slide 13 — Proof it's not hype (Resolution)
- **Prompt:** Headline "This is shipping, not theory." Logos/notes: OpenSSL 3.5 ML-KEM, browsers adding hybrid TLS, NIST FIPS 203/204.
- **Narrative:** This is already real: OpenSSL ships ML-KEM, browsers negotiate hybrid groups, NIST has final standards. The tools are here; the gap is adoption.

### Slide 14 — The clock (Call-to-action)
- **Prompt:** Headline "The timeline isn't open-ended." Show CSA milestones (2027 plan / ~2030 CII) and the P-256 CA-trust deprecation (Mar 2027).
- **Narrative:** And there are dates. Singapore's CSA has quantum-safe milestones; browsers begin distrusting legacy P-256 CA keys in 2027. The window to move calmly is now, not after.

### Slide 15 — Start today (Call-to-action)
- **Prompt:** Headline "Harvest-now means migrate-now." Call to action: "Build your CBOM this quarter." MerlionPay logo, resolved/green.
- **Narrative:** Harvest-now-decrypt-later turns procrastination into permanent exposure. Your action this quarter: inventory your crypto. Everything in this course builds on knowing what you have.

---

# Deck 1B — "The 2027 Clock: two lenses on risk"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "Two clocks are ticking: today's attacks and tomorrow's crypto." Split cover: a hacker (now) and a quantum chip (soon).
- **Narrative:** This course looks at security through two lenses at once — the attacks hitting you today, and the crypto break coming tomorrow. You need both, because the fixes overlap.

### Slide 2 — MerlionPay's two worries (Setup)
- **Prompt:** Headline "What keeps the CISO up at night." Two columns: "This week" vs "This decade."
- **Narrative:** MerlionPay's CISO has two fears. This week: someone exploits the web app or the AI feature. This decade: someone decrypts the data they're harvesting today. Both are real; both are on the syllabus.

### Slide 3 — Lens 1: OWASP, the known attacks (Setup→Tension)
- **Prompt:** Headline "The attacks that already work." Four badges: Web Top 10, LLM Top 10, Agentic Top 10, IoT.
- **Narrative:** The first lens is OWASP — the community's ranked lists of what actually gets exploited: web, now large-language-model apps, agentic AI, and IoT. If it's on the list, it's happening in the wild.

### Slide 4 — The web classics still win (Tension)
- **Prompt:** Headline "Injection, broken access control, crypto failures, bad logging." Show A01/A02/A03/A09 tiles.
- **Narrative:** The boring classics still cause most breaches: broken access control, cryptographic failures, injection, and missing logging. MerlionPay's breach (last portion) was four of these in one weekend.

### Slide 5 — AI widened the surface (Tension)
- **Prompt:** Headline "Now your app has an LLM in it." Show prompt-injection and a confused agent taking a bad action.
- **Narrative:** Add an AI feature and you inherit new holes: prompt injection, data leakage, an over-trusting agent taking actions it shouldn't. New surface, same discipline.

### Slide 6 — Lens 2: the crypto horizon (Tension)
- **Prompt:** Headline "Everything above assumes the crypto holds." Fading padlock over the OWASP tiles.
- **Narrative:** And underneath all of it sits the crypto we just saw is on a countdown. The second lens is time: the day RSA and P-256 stop protecting anything.

### Slide 7 — The turn: fix the base and the walls (Turn)
- **Prompt:** Headline "Secure coding AND crypto-agility — not either/or." House metaphor: walls (OWASP) on foundation (crypto).
- **Narrative:** The insight: you must fix the walls (secure coding) and the foundation (crypto) together. A quantum-safe app full of injection holes is no safer than a P-256 app that's perfectly coded.

### Slide 8 — One discipline covers both (Turn)
- **Prompt:** Headline "Least privilege. Validate everything. Prove it. Stay agile." Four principles.
- **Narrative:** Good news: the same four principles carry both lenses — least privilege, validate everything, make it provable, and keep it swappable. Learn them once, apply them everywhere.

### Slide 9 — The dates that matter (Resolution)
- **Prompt:** Headline "Singapore's quantum-safe milestones." Timeline: ~2027 government plan, ~2030–31 CII, later for others.
- **Narrative:** Singapore's roadmap gives you planning dates: a government plan around 2027, critical-infrastructure deadlines toward 2030–31. Treat them as the schedule your migration must beat.

### Slide 10 — The browser deadline (Resolution)
- **Prompt:** Headline "Mar 2027: browsers start distrusting legacy P-256 CA keys." Chrome/Edge icons with a calendar.
- **Narrative:** A concrete near-term one: from 2027, browsers begin withdrawing trust from legacy elliptic-curve CA keys. If your certificate chain isn't ready, users see warnings. This is months, not decades, away.

### Slide 11 — What the course gives you (Resolution)
- **Prompt:** Headline "A kit, an app, a method." Three items: YAMP portable stack, the Secure CRUD app, the migration playbook.
- **Narrative:** You'll leave with a portable stack to practise on, a reference secure app that embodies the controls, and a repeatable method for both lenses — code and crypto.

### Slide 12 — The map of the modules (Resolution)
- **Prompt:** Headline "Where we're going." A simple roadmap of portions (secure coding, compliance, auth, XSS, API, BCP/DR, OT & PQC).
- **Narrative:** Here's our route: secure coding and its controls, the laws and standards they satisfy, authentication, specific attacks like XSS, APIs, resilience, and finally OT and the quantum migration.

### Slide 13 — Why you, why now (Resolution)
- **Prompt:** Headline "The gap is adoption, not invention." Chart: tools ready vs orgs migrated.
- **Narrative:** The defences and the standards already exist. The shortfall is people who can apply them. That's the skill this course builds — and it's in demand right now.

### Slide 14 — Your first action (Call-to-action)
- **Prompt:** Headline "Pick a system. Inventory it. Threat-model it." Worksheet icon.
- **Narrative:** Your capstone starts now: choose one real system. Over the course you'll inventory its code and crypto, fix it, and write its migration plan.

### Slide 15 — Two clocks, one habit (Call-to-action)
- **Prompt:** Headline "Build for the data's whole life." Closing image: both clocks, calm, under control.
- **Narrative:** Two clocks are ticking. The habit that beats both is the same: build for how long the data must stay safe, and make the next change easy. Let's begin.
