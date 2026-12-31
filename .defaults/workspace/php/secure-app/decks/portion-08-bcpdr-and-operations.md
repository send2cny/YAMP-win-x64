# Portion 8 — BCP/DR & Operations (2 decks × 15 slides)

Storytelling sparkline + MerlionPay. Deck 8A = backup, restore, disaster recovery; Deck 8B = assess,
compliance, and keeping it proven. Pairs with `src/Backup.php`, `BCP-DR.md`, `src/Assess.php`, `cli.php`
and `compliance-gap-checklist.md`. Each slide: **Prompt** + **Narrative**.

---

# Deck 8A — "When it breaks: backup, restore, recover"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "The 2am question: can you come back?" Cover: a server room with one red light.
- **Narrative:** Every system you'll ever run will fail, be attacked, or lose data. The only question that matters at 2am is: can you come back — quickly, and without making it worse? That's resilience.

### Slide 2 — MerlionPay's second bad day (Setup→Tension)
- **Prompt:** Headline "Ransomware encrypts the database." A locked DB with a ransom note.
- **Narrative:** Months after the breach, MerlionPay gets ransomware. The database is encrypted and a ransom demanded. The secure coding didn't stop this — resilience is a different discipline.

### Slide 3 — Two numbers decide everything (Setup)
- **Prompt:** Headline "RPO and RTO." Two dials: how much data you can lose, how fast you must return.
- **Narrative:** Before any tool, agree two numbers. RPO: how much data can you afford to lose — that sets backup frequency. RTO: how fast must you be back — that sets how ready your restore is. Write them down.

### Slide 4 — A backup is a second copy of your PII (Tension)
- **Prompt:** Headline "Plaintext backups leak too." A backup file sitting readable on a share.
- **Narrative:** Here's the trap most teams fall into: the backup itself is an unencrypted copy of all your sensitive data, sitting on a share. A backup done wrong is just a second breach waiting to happen.

### Slide 5 — Encrypted backups (Resolution)
- **Prompt:** Headline "Encrypt before it touches disk." `cli.php backup` → `.sql.enc` (AES-256-GCM).
- **Narrative:** So we encrypt. The backup command dumps the database and encrypts it with AES-256-GCM *before* writing — the file on disk is ciphertext. Steal it and you have noise.

### Slide 6 — Tamper-evident (Resolution)
- **Prompt:** Headline "A changed backup refuses to restore." Restore rejecting a flipped byte.
- **Narrative:** Because we use authenticated encryption, a corrupted or tampered backup fails its integrity check at restore time. You find out a backup is bad *before* you rely on it, not during the disaster.

### Slide 7 — Keep the key apart (Turn)
- **Prompt:** Headline "A key stored beside the backup defeats the point." Key and backup in separate vaults.
- **Narrative:** The crucial discipline: store the backup *key* somewhere separate from the backups. A key next to the ciphertext is like taping the safe combination to the safe.

### Slide 8 — Schedule it (Resolution)
- **Prompt:** Headline "Backups aren't a human habit." A scheduled task running `cli.php backup` hourly.
- **Narrative:** People forget; schedulers don't. We run the backup on a schedule matching the RPO. If your RPO is an hour, back up hourly — automatically.

### Slide 9 — 3-2-1 (Resolution)
- **Prompt:** Headline "3 copies, 2 media, 1 offsite." The 3-2-1 diagram.
- **Narrative:** The rule of thumb: three copies, on two kinds of media, one offsite. Our backups are already encrypted, so moving a copy offsite is safe — just never ship the key with it.

### Slide 10 — The part everyone skips (Tension)
- **Prompt:** Headline "An untested backup is a hope, not a plan." A backup with a question mark.
- **Narrative:** Most teams back up and never restore — until the disaster, when they discover the backups were broken for months. An untested backup isn't a backup; it's a hope.

### Slide 11 — The restore drill (Resolution)
- **Prompt:** Headline "Rehearse quarterly. Time it." Steps: restore → check record → assess → time it.
- **Narrative:** So we drill: restore the latest to a scratch database, confirm a known record, run `assess` to prove the controls survived, and *time it*. That stopwatch is your real RTO — fix the gap if it misses target.

### Slide 12 — Fail safe, and know (Resolution)
- **Prompt:** Headline "DB down? The app returns 503, not a stack trace." Health-check 503 feeding a monitor.
- **Narrative:** When the database is unreachable, the app returns a clean 503 instead of leaking a stack trace. Point your uptime monitor at it; a 503 is your signal to start the runbook.

### Slide 13 — The incident runbook (Resolution)
- **Prompt:** Headline "Detect → Contain → Assess → Recover → Notify → Review." Six-step loop.
- **Narrative:** A written runbook turns panic into procedure: detect, contain, assess the loss against your last good backup, recover and verify, notify — including the PDPA breach clock — and review. MerlionPay follows it and is back in hours, not weeks.

### Slide 14 — What code can't do (Call-to-action)
- **Prompt:** Headline "Code gets you recoverable state; infra gets you uptime." Note: replication, standby, failover.
- **Narrative:** Be honest about the boundary: our code gives you encrypted, verifiable, restorable state and a rehearsed procedure. True high availability — replication, standby, failover — is infrastructure that builds on this foundation.

### Slide 15 — Recoverability is a feature (Call-to-action / segue)
- **Prompt:** Headline "Ship the restore, not just the backup." Closing: a system coming back online, green.
- **Narrative:** Ransomware made MerlionPay's second bad day a bad *afternoon*, because they could restore. Build and rehearse recovery like a feature. Next: how we keep proving all of this stays true.

---

# Deck 8B — "Keeping it true: assess, comply, improve"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "Security isn't a launch — it's a habit." Cover: a loop, not a finish line.
- **Narrative:** The dangerous moment is right after you've secured everything — because entropy starts immediately. This deck is how MerlionPay keeps it true, month after month.

### Slide 2 — Drift is the enemy (Setup→Tension)
- **Prompt:** Headline "A grant changes, a control quietly dies." A green control fading to red over time.
- **Narrative:** Someone loosens a database grant for a quick fix; a config drifts; a dependency ages. Controls don't fail loudly — they rot quietly. You need a way to notice.

### Slide 3 — Assess, on demand (Resolution)
- **Prompt:** Headline "`php cli.php assess` — one command, the truth." Terminal of PASS/FAIL/INFO lines.
- **Narrative:** One command checks that every control is *actually enforced*, not just present — it even behaves like each role to confirm admin still can't read PII and the log is still immutable. Green means green.

### Slide 4 — Behavioural, not cosmetic (Resolution)
- **Prompt:** Headline "It tries the forbidden thing and expects to be denied." Admin SELECT PII → DENIED = PASS.
- **Narrative:** Crucially, it's behavioural: it attempts the admin's forbidden read and *passes only if the database refuses it*. That catches a loosened grant a checklist would miss.

### Slide 5 — Before and after an upgrade (Resolution)
- **Prompt:** Headline "Assess → upgrade → assess." Flow with the migration in the middle.
- **Narrative:** Inheriting an older system? Run assess, run the migration, run assess again. The before/after output is your evidence that the upgrade actually took.

### Slide 6 — The compliance-gap checklist (Turn)
- **Prompt:** Headline "The app auto-ticks; you decide the rest." The tickable checklist, block A ticked.
- **Narrative:** Assess auto-ticks the app's controls. The remaining blocks — platform and governance — are decisions you confirm with evidence. This turns 'are we secure?' into a concrete, trackable worklist.

### Slide 7 — The platform gaps (Resolution)
- **Prompt:** Headline "TLS, KMS, SIEM." Three cards you still must own.
- **Narrative:** The honest platform to-dos: enforce TLS everywhere, move keys into a managed vault with rotation, and send the audit log to a SIEM that alerts. The app can't do these for you — but it tells you they're missing.

### Slide 8 — The governance gaps (Resolution)
- **Prompt:** Headline "Policy, people, process." Cards: patching, retention/DPIA, IR plan, training, vendor risk.
- **Narrative:** And the governance: a patch programme, data-retention and DPIAs, an incident-response plan, security training, vendor risk. Mostly documents and habits — and mostly what certifications actually examine.

### Slide 9 — Patch and scan (Resolution)
- **Prompt:** Headline "Yesterday's safe dependency is today's CVE." Dependency scan + SBOM.
- **Narrative:** Code rots through its dependencies too. Keep patching (the kit updates PHP for you), scan your dependencies, and sign the SBOM the kit already produces. Supply-chain duty is now law here, not just good manners.

### Slide 10 — Monitor and respond (Resolution)
- **Prompt:** Headline "An audit log no one watches is just storage." Audit → SIEM → alert → human.
- **Narrative:** The immutable audit log is the raw material; detection is the next layer. Feed it to monitoring that alerts a human on the patterns that matter — repeated lockouts, PII reads, role changes.

### Slide 11 — Review against the standards (Resolution)
- **Prompt:** Headline "Map your controls to ISO/NIST/PCI/CCoP — and keep it current." The control→standard matrices.
- **Narrative:** Revisit the mapping periodically; standards change (the CCoP changed in 2026). When a control maps to a clause, an audit becomes a walk-through, not a scramble.

### Slide 12 — Make it repeatable (Resolution)
- **Prompt:** Headline "Assess on a schedule. Drill restores. Review quarterly." A recurring calendar.
- **Narrative:** Put it on a cadence: assess regularly (even automatically), drill a restore each quarter, review the gap checklist and the mappings. Security you don't re-check is security you've already lost.

### Slide 13 — The whole picture (Resolution)
- **Prompt:** Headline "Code + platform + process = secure by construction." The three layers stacked.
- **Narrative:** Step back: the app is secure coding, the platform adds transport/secrets/monitoring, the process adds patching/IR/training. All three, continuously verified, is what 'secure' actually means.

### Slide 14 — MerlionPay, one year on (Call-to-action)
- **Prompt:** Headline "From breached to boring — on purpose." A calm dashboard, all green, an uneventful log.
- **Narrative:** A year on, MerlionPay's security is boring: assess is green, restores are rehearsed, audits are walk-throughs. Boring is the goal. Boring is what trust feels like.

### Slide 15 — Your charge (Call-to-action)
- **Prompt:** Headline "Build it secure. Prove it. Keep proving it." Closing image tying code, crypto and process together.
- **Narrative:** That's the course, in one line: build it secure, prove it with a command, and keep proving it on a schedule — for the data's whole life, through the quantum transition and beyond. Now go do it on your capstone.
