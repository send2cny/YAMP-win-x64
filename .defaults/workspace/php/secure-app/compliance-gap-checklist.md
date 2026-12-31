# Secure App — Compliance-Gap Checklist

Tick what your system actually has. The first block is what the **Secure CRUD app demonstrates**
(verify with `php cli.php assess`); the rest is the **operations & governance** layer a real
certification needs. Driver standards in *italics*.

## A. In the app (verify with `cli.php assess`)
- [x] MVC separation; all SQL in the repository (prepared statements) — *A03; ISO A.8.28*
- [x] RBAC with three least-privilege DB accounts; admin cannot read PII — *A01; ISO A.5.15/8.2*
- [x] Append-only, immutable audit log (no UPDATE/DELETE granted) — *A09; PCI 10.5*
- [x] Argon2id password hashing with per-password salt — *A02; PCI 8.3.2*
- [x] Server-authoritative regex validation (front + back) — *A03*
- [x] Security headers + CSRF + auth via middleware — *A05*
- [x] Field encryption: AES-256-GCM (symmetric) + P-256 ECIES (asymmetric) — *A02; PCI 3*
- [x] **MFA (TOTP)** for accounts that enable it — *MAS Cyber Hygiene; PCI 8.4/8.5*
- [x] **Login lockout + backoff** (brute-force defence) — *PCI 8.3.4*
- [x] **Self-registration with email verification** — *PDPA Accountability*
- [x] **Password reset** via single-use, expiring, hashed token — *A07*
- [x] **Encrypted, tamper-evident backups** + restore — *SOC 2 Availability; PCI 3*
- [x] Service hardening lab (telnet/FTP off; SSH/SCP hardened) — *A05; CIS 4/12*

## B. Transport, secrets & logging (do at the platform)
- [ ] TLS everywhere: HTTPS only, strong ciphers, HSTS **preload**, cert management — *PCI 4; ISO A.8.24*
- [ ] Secrets in a **KMS/HSM**, not on disk; documented **key rotation** — *PCI 3.6/3.7*
- [ ] Centralised logging → **SIEM** with alerting on the audit events — *NIST DETECT; CIS 8/13*
- [ ] Tamper-evident audit trail beyond grants (hash-chain / WORM) — *ISO A.8.15*
- [ ] Rate-limiting / bot protection beyond login (API, reset, registration) — *OWASP*

## C. Data governance & privacy (PDPA)
- [ ] Data minimisation; **retention & secure disposal** (PDPA s25) — *PDPA*
- [ ] Access & correction rights; data portability (PDPA s21/s22) — *PDPA*
- [ ] **DPIA** / privacy-by-design before new processing — *PDPA Accountability*
- [ ] **Breach-notification workflow** (PDPC ≤ 3 calendar days; Cyb Act/MAS reporting) — *PDPA DBN*
- [ ] Consent capture + privacy notice — *PDPA Consent/Notification*

## D. Operations & SDLC
- [ ] Patch & vulnerability-management programme with SLAs — *MAS Cyber Hygiene; CIS 7*
- [ ] Dependency/SCA scanning + **signed SBOM** (kit emits SBOM; sign & scan it) — *Cyb Act supply chain; CIS 16.4*
- [ ] **Backups scheduled** + periodic **restore drill** (see BCP/DR runbook) — *SOC 2; MAS BCM*
- [ ] **Incident-response plan** + tabletop / red-team — *NIST RESPOND; CCoP*
- [ ] Access governance: joiner/mover/leaver, periodic reviews, PAM — *ISO A.5.18; CIS 5/6*
- [ ] Secure SDLC: threat modelling, SAST/DAST, code review, pen-test — *IEC 62443-4-1; NIST SSDF*
- [ ] Security-awareness training — *ISO A.6.3; PCI 12.6*
- [ ] Third-party / vendor risk management — *Cyb Act 2024; MAS outsourcing*

## E. OT & post-quantum (if applicable)
- [ ] OT: zones & conduits / network segmentation, OT DMZ — *IEC 62443-3-2*
- [ ] OT: asset inventory + passive monitoring; Availability-first — *IEC 62443*
- [ ] Crypto-agility & key-lifecycle; **PQC migration** (CBOM → ML-KEM/ML-DSA) — *NIST PQC; CSA*

> Tip: run `php cli.php assess` to auto-tick block A on any install; blocks B–E are policy/ops decisions
> you confirm by evidence, not by code alone.
