# Quantum-safe (PQC) lab

Maps to the CSA Quantum-Safe Migration Handbook's five domains and the Kickstarter Grant use cases.
Run these from **Shell** (so `openssl`, `java`, `python` are on the PATH).

| Step | File | CSA domain / grant use case |
|---|---|---|
| 0. Understand the threat | `00-threat.md` | Assess quantum risks |
| 1. Discover your crypto | `python ..\..\stack.py bom` → `bom\cbom.cdx.json` | Identify cryptographic assets / Cryptographic discovery & inventory |
| 2. Make a PQC certificate | `python make_pqc_cert.py` | Plan phased migration to PQC |
| 3. Turn on hybrid TLS | `hybrid-tls.md` | End-to-end migration (low-complexity) |
| 4. PQC in Java | `PqcDemo.java` | Plan phased migration (app layer) |
| 5. Crypto-agility | `crypto-agility.md` | Crypto-agility implementation |

Needs OpenSSL **3.5+** (ML-KEM/ML-DSA/SLH-DSA, hybrid `X25519MLKEM768`). Check with
`openssl version` and `openssl list -kem-algorithms | findstr -i mlkem`.
No public CA issues PQC certificates yet, so these labs use a **local/self-signed** ML-DSA cert.
