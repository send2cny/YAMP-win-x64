# Secure Coding — How Each Control Helps (YAMP Secure CRUD)

A companion to the **Secure CRUD** reference app (`workspace/php/secure-app/`). For each of the eight
controls: the risk it answers, how it helps, where it lives in the code, and the OWASP Web Top 10
(2021) item it maps to — then a full mapping to **Singapore law** and to **international standards**,
and an honest **gap analysis** of what a comprehensive programme still needs.

The app is one small user-management system (login, create account, change role, review PII, audit
trail). Students meet all eight controls in one coherent place rather than eight toy snippets. PHP is
the taught reference; the same design ports to Python/Node/Java.

---

## 1. MVC — separation of concerns

**Risk:** when SQL, HTML and request-handling are tangled together, a fix in one place quietly breaks
security in another, and there is no single place to review.

**How it helps:** the **Model** (`UserRepository`) is the only code that touches the database; the
**Views** are the only code that emits HTML (and they escape every value); the **Controller**
(`index.php` front controller + the two controllers) only orchestrates. Each class of bug has exactly
one place to live and one place to audit. *Maps to the discipline behind A03 (Injection) and A04
(Insecure Design).*

## 2. ORM / repository — parameterised data access

**Risk:** string-concatenated SQL is the classic SQL-injection hole (`"... WHERE name='$name'"`).

**How it helps:** every query in `UserRepository` is a **prepared statement** with bound parameters, so
user input is always *data*, never *code* — injection is structurally impossible, not merely filtered.
The repository also centralises which least-privilege connection each operation uses. *Maps to **A03:
Injection**.*

## 3. RBAC + three accounts + AAA — separation of duties

**Risk:** one all-powerful account (or role) means one mistake, or one rogue insider, compromises
everything — including the record of what happened.

**How it helps:** three roles with least privilege, enforced **twice**:
- In the app, `Rbac::can()` gates every action — **user** sees only their own record; **admin**
  provisions accounts and changes roles but cannot read PII or the audit log; **auditor** reviews the
  audit log and decrypts PII but cannot change anything.
- In the database, `schema.sql` grants the matching limits to three MariaDB accounts — the admin account
  is **column-denied** the PII and password columns, and the audit log allows **INSERT/SELECT but never
  UPDATE/DELETE to anyone**, so the trail is immutable even to a rogue administrator.

This is proper **AAA**: **Authentication** (login verifies the salted hash), **Authorization** (RBAC +
DB grants), **Accounting** (every action, including *reading* PII, is written to the append-only audit
log). All hung off a hardened session (regenerated ID on login, idle + absolute timeouts). *Maps to
**A01: Broken Access Control** and **A09: Security Logging & Monitoring Failures**.*

> Verified against real MariaDB: admin is denied the PII columns and the audit log; the auditor can read
> PII but cannot UPDATE/DELETE the audit log (immutable); the user cannot touch the audit log.

## 4. Password hashing + salting

**Risk:** stored plaintext — or fast unsalted hashes (MD5/SHA-1) — means a database leak hands over
every password, and identical passwords are obvious.

**How it helps:** `Password::hash()` uses **Argon2id** (memory-hard; bcrypt fallback) with a **random
per-password salt stored inside the hash**, so two users with the same password get different hashes
and rainbow tables are useless. Cost is tunable to stay slow as hardware improves, and `needsRehash()`
upgrades old hashes on next login. *Maps to **A02: Cryptographic Failures** and **A07: Identification &
Authentication Failures**.*

## 5. Regex validation — front end *and* back end

**Risk:** trusting the browser. Client-side checks are trivially bypassed with curl/Postman, so
"validated" input can still be hostile.

**How it helps:** one canonical, anchored rule set lives in `Validator` (back end) and is exported at
`/rules`; `validate.js` fetches the **same** patterns for instant feedback. The browser copy is for UX;
the server re-checks and is the **only authority**. Allow-listing beats deny-listing, and anchored,
simple patterns avoid ReDoS. *Maps to **A03: Injection** (input handling) and **A04: Insecure Design**.*

## 6. Middleware (get/set) — cross-cutting security in one place

**Risk:** security headers, CSRF checks and auth gates copy-pasted into every handler get forgotten in
exactly the handler that matters.

**How it helps:** `Http.php` runs a **pipeline** where each layer *gets* from the request and *sets* on
the response before the controller runs — **SecurityHeaders** sets CSP/HSTS/anti-clickjacking/nosniff,
**CSRF** validates the token on every POST and stops the request if it's missing, **Auth** gates every
route except `/login`. Add a protection once; it covers the whole app. *Maps to **A05: Security
Misconfiguration** and the CSRF family under **A01**.*

## 7. Database encryption — symmetric and asymmetric (incl. P-256)

**Risk:** "encrypted at rest" at the disk level doesn't protect against a leaked dump or an
over-privileged account reading PII straight out of a column.

**How it helps:** sensitive fields are encrypted **in the app** before they reach the database
(`Crypto`):
- **Symmetric — AES-256-GCM** for `email`: one key encrypts and decrypts, fast for bulk fields, and
  GCM authenticates so tampering is detected.
- **Asymmetric — P-256 ECIES** for `nric`: a *public* key encrypts, a *private* key decrypts, so the
  app can store PII that **only the auditor (the private-key holder) can read** — even the DB admin,
  with a full dump, sees only ciphertext.

Teaching bridge: **P-256 (ECDH) and RSA are both quantum-vulnerable.** This file is therefore the
"before" picture for the PQC lab, where the key exchange migrates to ML-KEM. *Maps to **A02:
Cryptographic Failures**.*

## 8. Service hardening — least functionality on the host

**Risk:** the app can be perfect while the box it runs on exposes telnet, FTP and a dozen unused
services, any of which is a way in.

**How it helps:** the hardening lab (`workspace/hardening/`) proves telnet/FTP send credentials in
plaintext (capture them in Wireshark), then disables them, replaces file transfer with **SCP/SFTP over
hardened SSH** (key-only, no root, modern crypto), and turns off every service the host doesn't need —
re-scanning to prove the attack surface shrank. *Maps to **A05: Security Misconfiguration**.*

---

# Mapping to Singapore law and to standards

> Editions current as of December 2026 — **confirm the latest before citing in assessments**, as these
> change (the CII Code of Practice, for one, was reissued in 2026). This mapping is educational, not
> legal advice.

### The frameworks at a glance

| Framework | What it is | Who it binds | Current edition |
|---|---|---|---|
| **PDPA 2012** | Personal data protection law | Every org handling personal data in SG | Amended 2020; mandatory breach notification since 1 Feb 2021 |
| **Computer Misuse Act 1993** | Criminalises unauthorised access/modification | Everyone (offence law) | Cap 50A, as amended |
| **Cybersecurity Act 2018** | National cybersecurity / CII regulation | CII owners; (2024) also STCC, ESCI, FDI providers | Amendment Act 2024, key provisions in force 31 Oct 2025 |
| **CSA CCoP for CII** | Mandatory baseline controls for CII | CII owners | CCoP for CII **2026** (issued 29 Jul 2026; supersedes CCoP 2.0 of 2022) |
| **MAS TRM + Notices** | Tech-risk & cyber rules for financial institutions | FIs in Singapore | TRM Guidelines (2021); Notices on TRM & Cyber Hygiene effective 10 May 2024 (FSMA 2022) |
| **ISO/IEC 27001:2022** | ISMS certification standard | Voluntary / contractual | 2022 (Annex A: 93 controls, 4 themes) |
| **NIST CSF 2.0** | Risk-management framework | Voluntary | 2.0 (Feb 2024): Govern, Identify, Protect, Detect, Respond, Recover |
| **CIS Controls v8** | Prioritised control set | Voluntary | v8 (18 controls) |
| **IEC 62443** | OT/ICS security series | OT asset owners & vendors | -2-1, -3-2, -3-3, -4-1, -4-2 |
| **SOC 2** | Assurance report (AICPA Trust Services Criteria) | Service organisations (contractual) | TSC 2017 (rev. 2022) |
| **PCI DSS** | Payment-card data security | Anyone handling cardholder data | v4.0.1 (all requirements mandatory since 31 Mar 2025) |

### Matrix A — Singapore law & regulation

| Control | PDPA | Computer Misuse Act | Cybersecurity Act / CCoP | MAS TRM & Cyber Hygiene |
|---|---|---|---|---|
| 1 MVC / secure design | s24 Protection; Accountability | Reduces unauthorised-access exposure (s3/s5) | CCoP system mgmt / secure-by-design | TRM: systems development life cycle |
| 2 ORM / parameterised | s24 | Prevents the SQLi that causes s5 modification | CCoP protection controls | TRM: secure coding |
| 3 RBAC + 3 accts + AAA | s24; Accountability; access control | s3/s4 unauthorised access (least privilege) | CCoP access control + logging/audit | Cyber Hygiene: admin accounts; TRM: access & privileged-access mgmt |
| 4 Password hash+salt | s24 | Protects credentials from misuse | CCoP identity/crypto | Cyber Hygiene: passwords & **MFA**; TRM auth |
| 5 Regex validation | s24 | Blocks injection → s5 modification | CCoP protection | TRM: secure coding / input validation |
| 6 Middleware (headers/CSRF) | s24 | Prevents unauthorised actions | CCoP secure configuration | TRM: secure configuration; perimeter |
| 7 DB encryption (sym/asym) | s24 (protect PII at rest) | — | CCoP cryptography | TRM: cryptography & data protection |
| 8 Service hardening | s24 | Shrinks unauthorised-access surface (s3) | CCoP hardening / config; Cyb Act incident duties | Cyber Hygiene: secure config, perimeter, patching |

### Matrix B — ISMS & risk frameworks

| Control | ISO/IEC 27001:2022 (Annex A) | NIST CSF 2.0 | CIS Controls v8 |
|---|---|---|---|
| 1 MVC / secure design | A.8.25 secure dev lifecycle; A.8.27 secure architecture | PR.PS; GOVERN | 16 Application Software Security |
| 2 ORM / parameterised | A.8.28 secure coding | PR.PS, PR.DS | 16.11 use vetted components |
| 3 RBAC + 3 accts + AAA | A.5.15/5.18 access control; A.8.2 privileged access; A.5.3 segregation of duties | PR.AA; DE.CM | 5 Account Mgmt; 6 Access Control; 8 Audit Log Mgmt |
| 4 Password hash+salt | A.5.17 authentication info; A.8.24 cryptography | PR.AA | 5.2 unique strong passwords; 6 MFA |
| 5 Regex validation | A.8.28 secure coding | PR.PS, PR.DS | 16 Application Software Security |
| 6 Middleware (headers/CSRF) | A.8.9 config mgmt; A.8.26 app security requirements | PR.PS | 4 Secure Configuration |
| 7 DB encryption (sym/asym) | A.8.24 use of cryptography | PR.DS (data-at-rest) | 3 Data Protection (3.11 encrypt sensitive data) |
| 8 Service hardening | A.8.9 config; A.8.20 network security; A.8.22 network segregation | PR.PS, PR.IR | 4 Secure Config; 12 Network Infrastructure; 13 Network Defense |

### Matrix C — Sector & assurance standards

| Control | IEC 62443 | SOC 2 (Trust Services Criteria) | PCI DSS v4.0.1 |
|---|---|---|---|
| 1 MVC / secure design | 4-1 secure product-development lifecycle | CC8.1 change mgmt; CC3 design | Req 6 (secure systems & software) |
| 2 ORM / parameterised | 4-1 SI-1; 4-2 CR3.x | CC6/CC7 | 6.2.4 injection defences |
| 3 RBAC + 3 accts + AAA | FR1 Id/Auth; FR2 Use Control; FR6 audit | CC6.1–6.3 logical access; CC7.2 | 7 need-to-know; 8 identify/authenticate; 10 log & monitor |
| 4 Password hash+salt | FR1; CR1.5 authenticator mgmt | CC6.1 | 8.3 strong crypto for auth; 8.3.2 hashing |
| 5 Regex validation | 4-2 CR3.5 input validation | CC6/CC7 | 6.2.4 input validation |
| 6 Middleware (headers/CSRF) | 4-2 component security | CC6.6/CC6.7 | 6.2; 6.4.3 payment-page scripts |
| 7 DB encryption (sym/asym) | FR4 Data Confidentiality (CR4.1) | C1.1/C1.2 Confidentiality | 3 protect stored data; 4 encrypt in transit |
| 8 Service hardening | 3-2 zones & conduits; 3-3 SR7.7 least functionality | CC6.6/CC7.1 | 1 network security controls; 2 secure configurations |

---

# What's still missing (to be fully comprehensive)

The app teaches eight controls well, but a production-grade, audit-ready programme needs more. Below is
the honest gap list, grouped, with the main driver. **Already in the kit** (so not "missing"): the
**WAF** (ModSecurity + OWASP CRS), **SBOM/CBOM/AIBOM** generation, the **PQC / hybrid-TLS lab**, the
**service-hardening lab**, and **PHP patching** via `stack.py update`.

### A. App-level additions
*Now implemented in `secure-app`* (verify with `php cli.php assess`): **MFA/TOTP**, **login lockout +
backoff**, **self-registration with email verification**, **password reset** (single-use hashed token),
and **encrypted, tamper-evident backups** with restore. Still to add at the platform layer:
- **TLS in transit, enforced** — HTTPS only, strong ciphers, HSTS preload, certificate management (the app sets the HSTS header but the demo runs over HTTP). *PCI Req 4; MAS; ISO A.8.24.*
- **Secrets & key management** — move crypto keys off local disk into a KMS/HSM; key rotation and lifecycle. *PCI 3.6/3.7; ISO A.8.24; NIST PR.DS.*
- **Tamper-evident audit log** — hash-chaining or signing / WORM storage on top of the append-only grants. *ISO A.8.15; PCI 10.5; NIST PR.PS/DE.*
- **Safe error handling** — no stack traces or sensitive detail to the user; log server-side. *OWASP; PCI 6.2.*
- **Vulnerability disclosure** — a `security.txt` and a reporting channel. *ISO A.5.5.*

### B. Data governance & privacy (PDPA-driven)
- **Data minimisation, retention & secure disposal** — collect only what's needed; delete when no longer required (PDPA s25). *PDPA Retention Limitation; ISO A.8.10.*
- **Access & correction rights, data portability** — let individuals see/correct their data (PDPA s21/s22). 
- **DPIA / privacy-by-design** before new processing. *PDPA Accountability.*
- **Breach-notification workflow** — assess + notify PDPC within **3 calendar days** for notifiable breaches, plus Cybersecurity Act / MAS incident reporting. *PDPA DBN; Cyb Act; MAS.*

### C. Operational & governance (process, not just code)
- **Patch & vulnerability management programme** — scanning + remediation SLAs (the kit patches PHP; this is the wider process). *MAS Cyber Hygiene; CIS 7; PCI 6.3.*
- **Software-composition analysis + SBOM provenance/signing** — scan dependencies, sign the SBOM the kit already emits. *Cyb Act 2024 supply-chain duties; CIS 16.4; ISO A.5.19–A.5.23.*
- **Centralised logging → SIEM, monitoring, alerting, detection** — the app writes an audit trail; detection/response is the next layer. *NIST DETECT; CCoP detection; MAS; CIS 8/13; OWASP A09.*
- **Backup, DR & ransomware resilience** (availability). *SOC 2 Availability; MAS BCM; NIST RECOVER; IEC 62443.*
- **Incident-response plan + tabletop/red-teaming**. *NIST RESPOND; CCoP (e.g. adversarial simulation); MAS.*
- **Access governance** — joiner/mover/leaver, periodic access reviews, privileged-access management. *ISO A.5.18; CIS 5/6.*
- **Secure SDLC** — threat modelling, SAST/DAST, code review, penetration testing. *IEC 62443-4-1; NIST SSDF; ISO A.8.25–A.8.29.*
- **Security-awareness training**. *ISO A.6.3; PCI 12.6; CIS 14.*
- **Third-party / vendor risk management**. *Cyb Act 2024 supply-chain; MAS outsourcing; ISO A.5.19–A.5.22.*

### D. OT-specific (ties to the OT / P-256 module — IEC 62443)
- **Zones & conduits / network segmentation**, OT DMZ, unidirectional gateways. *IEC 62443-3-2.*
- **OT asset inventory & passive monitoring**. *CCoP; IEC 62443.*
- **Safety & availability first** — OT inverts the CIA priority to **Availability → Integrity → Confidentiality**.

### E. Cryptography & post-quantum (ties to the PQC lab)
- **Crypto-agility & key lifecycle/rotation** — be able to swap algorithms without re-architecting.
- **PQC migration** — inventory with the kit's **CBOM**, then migrate key exchange to **ML-KEM** and signatures to **ML-DSA**; the app's P-256/RSA fields are the quantum-vulnerable "before" picture. *NIST PQC; MAS/CSA quantum-safe guidance.*

### The one-line takeaway for students
The eight controls are *secure coding*. Everything in this gap list is *secure operations and
governance* around the code — identity (MFA), transport (TLS), secrets (KMS), detection (SIEM),
recovery (backup/DR), process (SDLC, patching, IR) and, for OT, segmentation. A real certification
(ISO 27001, SOC 2, PCI DSS, CCoP) is passed by the whole set, not the app alone.

---

## References (editions current as of December 2026 — verify before formal use)

- PDPA 2012 (amended 2020); Protection Obligation **s24**; mandatory Data Breach Notification since **1 Feb 2021** (notify PDPC no later than **3 calendar days** for notifiable breaches).
- Computer Misuse Act 1993 (Cap 50A), as amended.
- Cybersecurity Act 2018; **Cybersecurity (Amendment) Act 2024**, key provisions in force **31 Oct 2025** (extends beyond CII to STCC, ESCI, FDI; virtual/overseas CII; supply chain).
- CSA **Cybersecurity Code of Practice for CII 2026** (issued **29 Jul 2026**, go.gov.sg/ccop-cii); supersedes **CCoP 2.0** (4 Jul 2022); a CCoP for Cloud Services is forthcoming.
- MAS **TRM Guidelines** (Jan 2021) + **Notice on Technology Risk Management (FSM-N21)** and **Notice on Cyber Hygiene (FSM-N22)**, effective **10 May 2024** under the Financial Services and Markets Act 2022.
- ISO/IEC 27001:2022; NIST CSF **2.0** (Feb 2024); CIS Controls **v8**; IEC 62443 series; SOC 2 (AICPA TSC); PCI DSS **v4.0.1** (all requirements mandatory since **31 Mar 2025**).
