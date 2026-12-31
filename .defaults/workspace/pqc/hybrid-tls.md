# Turn on hybrid post-quantum TLS

OpenSSL 3.5 prefers the hybrid group `X25519MLKEM768` (classical X25519 **and** ML-KEM-768) in the
TLS 1.3 handshake, so the session stays safe unless *both* are broken. Pair it with the ML-DSA
certificate from `make_pqc_cert.py`.

YAMP already serves HTTPS on port 8443, and OpenSSL 3.5 offers the hybrid group by default. So there
is no Apache configuration to write: give that site the new certificate. Do not add a second
`Listen 8443`, because Apache would then fail to start.

## Use the ML-DSA certificate
Run these in **Shell**, from the yamp folder. Start YAMP once first, so that `config\ssl` exists.

Keep a copy of the current certificate (do this once only):
```
copy config\ssl\server.crt config\ssl\rsa-server.crt
copy config\ssl\server.key config\ssl\rsa-server.key
```
Put the new one in its place, then restart:
```
copy /y workspace\pqc\mldsa65-cert.pem config\ssl\server.crt
copy /y workspace\pqc\mldsa65-key.pem config\ssl\server.key
python stack.py restart
```

## Verify the handshake used PQC
```
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 <NUL
```
Look for these lines:
```
Peer signature type: mldsa65
Negotiated TLS1.3 group: X25519MLKEM768
Verify return code: 18 (self-signed certificate)
```
Code 18 is expected: no public CA issues ML-DSA certificates yet. An older client still connects;
try it with `-groups x25519`.

## Record it in the CBOM
`python stack.py bom` lists the kit's algorithms; it does not read the running server. So keep two
copies of `bom\cbom.cdx.json`, record the new group and certificate in the second, and compare them
with `fc`. That before/after pair, with the `s_client` output, is what a CSA pilot report documents.

## Go back to the ordinary certificate
A browser may refuse an ML-DSA certificate. To undo the change:
```
copy /y config\ssl\rsa-server.crt config\ssl\server.crt
copy /y config\ssl\rsa-server.key config\ssl\server.key
python stack.py restart
```
