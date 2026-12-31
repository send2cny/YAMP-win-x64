# Turn on hybrid post-quantum TLS

OpenSSL 3.5 prefers the hybrid group `X25519MLKEM768` (classical X25519 **and** ML-KEM-768) in the
TLS 1.3 handshake, so the session stays safe unless *both* are broken. Pair it with the ML-DSA
certificate from `make_pqc_cert.py`.

## Apache (add a file in config\apache\, then: stack restart)
```
Listen 8443
<VirtualHost *:8443>
    ServerName localhost
    DocumentRoot "C:/amp/workspace/php"
    SSLEngine on
    SSLProtocol -all +TLSv1.3
    SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519
    SSLCertificateFile    "C:/amp/workspace/pqc/mldsa65-cert.pem"
    SSLCertificateKeyFile "C:/amp/workspace/pqc/mldsa65-key.pem"
</VirtualHost>
```
(enable mod_ssl: add `LoadModule ssl_module modules/mod_ssl.so` via config\apache\*.conf)

## Verify the handshake used PQC
```
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 </NUL
```
Look for `Negotiated TLS1.3 group: X25519MLKEM768`. Then re-run `stack bom` and compare the CBOM
before and after — that before/after pair is exactly what a CSA pilot report documents.
