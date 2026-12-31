# Portion 3 — Compliance & Standards (2 decks × 15 slides)

Storytelling sparkline + MerlionPay (a Singapore fintech, so MAS applies). Deck 3A = Singapore law;
Deck 3B = international standards + the gap analysis. Pairs with `secure-coding-controls.md`.
References are current as of Dec 2026 — confirm the latest before formal use. Educational, not legal
advice. Each slide: **Prompt** + **Narrative**.

---

# Deck 3A — "The Singapore rulebook"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "Who's knocking after a breach: Singapore's rulebook." Cover: Singapore skyline with five regulator 'doors'.
- **Narrative:** After MerlionPay's breach, it wasn't one regulator — it was several. Let's meet the Singapore laws your eight controls actually answer to.

### Slide 2 — The five that matter (Setup)
- **Prompt:** Headline "Five frameworks, one breach." List: PDPA, Computer Misuse Act, Cybersecurity Act, CSA CCoP, MAS.
- **Narrative:** Five names: the PDPA, the Computer Misuse Act, the Cybersecurity Act and its Code of Practice, and — because MerlionPay is a fintech — MAS. Each cares about a different angle of the same incident.

### Slide 3 — PDPA: protect the data (Tension)
- **Prompt:** Headline "PDPA s24 — 'reasonable security arrangements'." Icon of personal data under a shield.
- **Narrative:** The PDPA's Protection Obligation, section 24, requires reasonable security to protect personal data. MerlionPay's plaintext passwords and injectable queries were the textbook *failure* of s24.

### Slide 4 — PDPA: the breach clock (Tension)
- **Prompt:** Headline "Notify the PDPC within 3 calendar days." Countdown graphic.
- **Narrative:** Since February 2021, a notifiable breach must be reported to the PDPC within three calendar days, and affected people told. That clock started the morning the data appeared online.

### Slide 5 — Which controls satisfy PDPA (Resolution)
- **Prompt:** Headline "Encryption, access control, audit — that's s24." Map controls 3/4/7 → PDPA.
- **Narrative:** Our RBAC and least-privilege accounts, password hashing, and field encryption are exactly the "reasonable arrangements" s24 wants — and the audit log is what lets you answer the PDPC's questions.

### Slide 6 — Computer Misuse Act (Tension)
- **Prompt:** Headline "The intrusion itself is a crime." Gavel; sections for unauthorised access and modification.
- **Narrative:** The Computer Misuse Act covers the attacker's side: unauthorised access and unauthorised modification are offences. Your controls reduce the exposure that makes those offences possible.

### Slide 7 — Cybersecurity Act (Turn)
- **Prompt:** Headline "If you run essential services, this is you." CII diagram; CSA logo.
- **Narrative:** The Cybersecurity Act regulates Critical Information Infrastructure — the systems behind essential services. If MerlionPay became part of a national payment rail, this door opens.

### Slide 8 — It got bigger in 2024 (Turn)
- **Prompt:** Headline "Beyond CII: STCC, ESCI, FDI (in force Oct 2025)." Expanding circle diagram.
- **Narrative:** The 2024 amendment — in force from October 2025 — widened the Act beyond CII to systems of temporary concern, entities of special interest, and major digital-infrastructure providers, plus virtual and overseas systems and the supply chain.

### Slide 9 — The CCoP (Resolution)
- **Prompt:** Headline "CSA's Code of Practice = the baseline controls." Checklist of CCoP control areas.
- **Narrative:** For regulated owners, the CSA's Cybersecurity Code of Practice spells out mandatory baseline controls — access control, logging, hardening, incident response. Note it was reissued in 2026, so always cite the current edition.

### Slide 10 — MAS: the fintech layer (Resolution)
- **Prompt:** Headline "TRM + Cyber Hygiene — legally binding." MAS logo; two notices.
- **Narrative:** As a financial institution, MerlionPay also answers to MAS: the Technology Risk Management guidelines and the legally-binding Notices on TRM and Cyber Hygiene, effective May 2024.

### Slide 11 — MAS mandates MFA (Resolution)
- **Prompt:** Headline "Cyber Hygiene: admin accounts, patching, MFA." Four icons.
- **Narrative:** The Cyber Hygiene notice names specifics — secure admin accounts, patch promptly, defend the perimeter, and use multi-factor authentication. That's precisely the MFA we added to the app.

### Slide 12 — One breach, every door (Resolution)
- **Prompt:** Headline "The same incident, five lenses." Sankey: breach → PDPA / CMA / Cyb Act / CCoP / MAS.
- **Narrative:** So MerlionPay's single weekend touches all five: data (PDPA), intrusion (CMA), national resilience (Cyb Act/CCoP), and sector rules (MAS). Compliance isn't one checkbox; it's a web.

### Slide 13 — Controls → obligations (Resolution)
- **Prompt:** Headline "Point at code, not a policy PDF." Table: each of the 8 controls → the law it helps satisfy.
- **Narrative:** The payoff of building the controls first: for each obligation you can point at running, tested code. That's the difference between "we have a policy" and "we can demonstrate it."

### Slide 14 — Caveat (Call-to-action)
- **Prompt:** Headline "Editions move — verify before you cite." A 'confirm current version' stamp.
- **Narrative:** One honest warning: these laws and codes change — the CCoP changed in 2026. Use this mapping to understand, then confirm the current edition before any formal filing.

### Slide 15 — Next: the global standards (Call-to-action / segue)
- **Prompt:** Headline "Next: ISO 27001, NIST, PCI, IEC 62443, SOC 2." Logos row.
- **Narrative:** Singapore law tells you *that* you must; the international standards tell you *how*, and they're what customers and auditors ask for. That's the next deck.

---

# Deck 3B — "The global standards, and the honest gaps"

### Slide 1 — Title
- **Prompt:** Title slide. Headline "Certifications customers actually ask for." Cover: a wall of standard logos.
- **Narrative:** When MerlionPay wins an enterprise client, the client won't cite Singapore law — they'll ask for ISO 27001, or a SOC 2 report, or PCI compliance. Let's map those too.

### Slide 2 — The shortlist (Setup)
- **Prompt:** Headline "Five frameworks, different jobs." ISO 27001:2022, NIST CSF 2.0, CIS v8, IEC 62443, SOC 2, PCI DSS.
- **Narrative:** ISO 27001 is the management-system standard; NIST CSF a risk framework; CIS a prioritised control list; IEC 62443 for operational tech; SOC 2 an assurance report; PCI DSS for card data. Different lenses, overlapping controls.

### Slide 3 — ISO/IEC 27001:2022 (Tension→Resolution)
- **Prompt:** Headline "An ISMS, with 93 Annex-A controls." Four control themes: org, people, physical, tech.
- **Narrative:** ISO 27001 certifies a management system. Its Annex A lists 93 controls — and our secure-coding, access-control and cryptography work maps straight onto the technological ones like A.8.24, A.8.25, A.8.28.

### Slide 4 — NIST CSF 2.0 (Resolution)
- **Prompt:** Headline "Govern, Identify, Protect, Detect, Respond, Recover." Six-function wheel.
- **Narrative:** NIST's framework, version 2.0, organises everything into six functions. Our controls are mostly 'Protect'; the audit log is 'Detect'; the backup/DR work is 'Recover'. It's a great way to see what you're missing.

### Slide 5 — CIS Controls v8 (Resolution)
- **Prompt:** Headline "18 controls, in priority order." Highlight 3 (data), 5/6 (accounts/access), 16 (app security).
- **Narrative:** CIS gives you a ranked to-do list. Account management, access control, data protection and application-software security are where our app lives — and it tells you what to do *first*.

### Slide 6 — IEC 62443 (Resolution)
- **Prompt:** Headline "For when there's a PLC, not just a web app." Zones & conduits diagram.
- **Narrative:** When MerlionPay touches operational tech — or when you move to the OT module — IEC 62443 governs: zones and conduits, secure development lifecycle, component requirements. Same ideas, industrial dialect.

### Slide 7 — SOC 2 (Turn)
- **Prompt:** Headline "A report that says 'trust us' — with evidence." Five Trust Services Criteria.
- **Narrative:** SOC 2 isn't a certificate; it's an auditor's report against the Trust Services Criteria — Security, Availability, Confidentiality and more. This is the one enterprise buyers love to demand.

### Slide 8 — PCI DSS (Turn)
- **Prompt:** Headline "Touch a card number, meet PCI." 12 requirements; v4.0.1 badge.
- **Narrative:** The moment MerlionPay handles card data, PCI DSS applies — currently v4.0.1, with all requirements mandatory since March 2025. Encryption, access control, logging, MFA: all there.

### Slide 9 — They mostly agree (Resolution)
- **Prompt:** Headline "Build once, satisfy many." Venn of overlapping requirements converging on the 8 controls.
- **Narrative:** Here's the relief: these standards overlap enormously. Build the eight controls well and you've answered most of ISO, NIST, CIS, SOC 2 and PCI at the technical layer. You don't rebuild per standard.

### Slide 10 — The honest part: what's missing (Tension again)
- **Prompt:** Headline "The app is 'secure coding'. Certification needs more." Split: 'in the app' vs 'at the platform'.
- **Narrative:** But be honest: the app demonstrates *secure coding*. A real certification needs the operations and governance around it. Let's name the gaps so no one thinks the app alone passes an audit.

### Slide 11 — Platform gaps (Resolution)
- **Prompt:** Headline "TLS, secrets management, SIEM." Three gap cards.
- **Narrative:** At the platform: enforce TLS everywhere, move crypto keys into a managed vault with rotation, and feed the audit log into a SIEM that actually alerts. The app sets the stage; the platform finishes it.

### Slide 12 — Governance gaps (Resolution)
- **Prompt:** Headline "Policy, people, process." Cards: data retention/DPIA, patch & vuln mgmt, incident response, training, vendor risk.
- **Narrative:** And the governance: data retention and DPIAs, a patch and vulnerability programme, an incident-response plan, security training, vendor risk. These are decisions and documents, not code.

### Slide 13 — The gap checklist (Resolution)
- **Prompt:** Headline "A tickable list — auto-tick the app, decide the rest." Screenshot-style of the compliance-gap checklist.
- **Narrative:** We ship a checklist: run `assess` and the app's controls tick themselves; the platform and governance items you confirm by evidence. It turns 'are we compliant?' into a concrete worklist.

### Slide 14 — Map, don't memorise (Call-to-action)
- **Prompt:** Headline "Keep the control→standard map on your wall." The three mapping matrices thumbnail.
- **Narrative:** Don't memorise clause numbers; keep the mapping. When an auditor names a requirement, trace it to a control you've built and tested. That's a conversation you'll win.

### Slide 15 — Compliance is a floor (Call-to-action)
- **Prompt:** Headline "Pass the audit by being secure — not the reverse." Closing image: controls holding up a 'compliant' banner.
- **Narrative:** Aim to be genuinely secure and compliance follows; chase checkboxes and you get neither. Build the controls, prove them, mind the gaps. Next: authentication and the account lifecycle in depth.
