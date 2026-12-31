# The quantum threat, in one page

- **Harvest now, decrypt later (HNDL):** an attacker records today's TLS traffic and decrypts it
  once a cryptographically-relevant quantum computer exists. So data with a long secrecy shelf life
  is *already* at risk, even though the computer does not exist yet.
- **What breaks:** RSA and elliptic-curve (ECDH/ECDSA) key exchange and signatures. Symmetric
  crypto (AES-256) and SHA-2/3 are largely fine.
- **The fix:** NIST PQC standards — ML-KEM (FIPS 203, key exchange), ML-DSA (FIPS 204, signatures),
  SLH-DSA (FIPS 205, hash-based signatures).
- **Exercise:** list three data types your organisation holds and their required secrecy years.
  Anything ≥ (2035 − today) is HNDL-exposed now. This is the core of CSA's "assess quantum risks".
