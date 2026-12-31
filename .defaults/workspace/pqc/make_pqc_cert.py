"""Generate a self-signed ML-DSA (FIPS 204) certificate with the bundled OpenSSL 3.5+.

Run in Shell:  python make_pqc_cert.py
Produces mldsa65-key.pem and mldsa65-cert.pem in this folder.
"""
import re
import subprocess
import sys

HERE = __file__.rsplit("\\", 1)[0].rsplit("/", 1)[0]


def openssl(*args, **kw):
    return subprocess.run(["openssl", *args], capture_output=True, text=True, **kw)


def main():
    ver = openssl("version").stdout.strip()
    print(ver)
    m = re.search(r"OpenSSL (\d+)\.(\d+)", ver)
    if not m or (int(m.group(1)), int(m.group(2))) < (3, 5):
        print("Needs OpenSSL 3.5+ for ML-DSA. The bundled Apache/PHP OpenSSL provides it; "
              "if this reports older, your PATH is pointing elsewhere.")
        return 1
    print("KEMs available:")
    print(openssl("list", "-kem-algorithms").stdout)
    key = HERE + "/mldsa65-key.pem"
    cert = HERE + "/mldsa65-cert.pem"
    r = openssl("req", "-x509", "-newkey", "mldsa65", "-keyout", key, "-out", cert,
                "-days", "365", "-nodes", "-subj", "/CN=localhost (ML-DSA demo)")
    if r.returncode != 0:
        print(r.stderr)
        return 1
    print("Wrote:\n  " + key + "\n  " + cert)
    print(openssl("x509", "-in", cert, "-noout", "-text").stdout[:600])
    print("Use these in hybrid-tls.md to serve HTTPS with a post-quantum signature.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
