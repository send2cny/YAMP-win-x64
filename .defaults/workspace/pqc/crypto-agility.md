# Crypto-agility exercise

Crypto-agility = switching cryptographic algorithms with minimal disruption and no redesign.

1. **Baseline:** start the server with a classical cert, capture `openssl s_client` output and a CBOM.
2. **Swap key exchange:** change only `SSLOpenSSLConfCmd Groups` from `X25519` to
   `X25519MLKEM768:X25519`. Restart. The *application code did not change* — that is agility.
3. **Swap the signature:** replace the RSA/EC cert with the ML-DSA cert. Restart.
4. **Prove it:** re-capture the handshake and CBOM; diff against the baseline.
5. **Discuss:** where in your real systems is the algorithm *not* a config switch (hard-coded,
   vendor-locked, in firmware)? Those are the expensive parts of a migration — the exact thing the
   CSA grant's OT / long-lifecycle use case is about.
