#!/usr/bin/env python3
"""Generate CycloneDX bills of materials for the bundle and the student's project.

  python tools/bom.py            -> writes bom/sbom.cdx.json, bom/cbom.cdx.json, bom/aibom.cdx.json

SBOM  - every component in the kit (servers, tools, WAF) plus the project's Composer packages.
CBOM  - the cryptographic assets in play (TLS, OpenSSL, hashing, password hashing, the CA bundle).
AIBOM - AI models/datasets listed in config/aibom.json (a template is written if it is missing).

Pure standard library, so it runs under the bundled Python with no extra install. CycloneDX 1.6.
"""
import datetime
import glob
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import stack  # noqa: E402

SPEC = "1.6"


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def envelope(component):
    return {
        "bomFormat": "CycloneDX", "specVersion": SPEC,
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
        "metadata": {"timestamp": now(),
                     "tools": {"components": [{"type": "application", "name": "yamp bom",
                                               "version": "1.0"}]},
                     "component": component},
        "components": [],
    }


def kit_component():
    return {"type": "application", "bom-ref": "yamp",
            "name": "YAMP", "version": stack.active_version("php") or "dev"}


PURL = {
    "php": "pkg:generic/php@%s", "apache": "pkg:generic/httpd@%s", "mysql": "pkg:generic/mysql@%s",
    "phpmyadmin": "pkg:composer/phpmyadmin/phpmyadmin@%s", "cacert": "pkg:generic/ca-certificates@%s",
    "python": "pkg:generic/winpython@%s", "git": "pkg:generic/git@%s",
    "vscodium": "pkg:github/VSCodium/vscodium@%s", "modsecurity": "pkg:generic/modsecurity@%s",
    "crs": "pkg:github/coreruleset/coreruleset@%s",
}
KIND = {"cacert": "data", "vscodium": "application", "git": "application", "python": "application",
        "crs": "data"}


def installed_markers():
    out = []
    for m in glob.glob(stack.path_of("runtime/**/.installed.json"), recursive=True):
        out.append(stack.read_json(m))
    return sorted(out, key=lambda i: i["component"])


# ---------------------------------------------------------------- SBOM

def composer_packages():
    comps = []
    for lock in glob.glob(stack.path_of("www/**/composer.lock"), recursive=True):
        try:
            data = stack.read_json(lock)
        except Exception:
            continue
        for p in data.get("packages", []) + data.get("packages-dev", []):
            ref = p.get("dist", {}).get("reference") or p.get("source", {}).get("reference")
            comp = {"type": "library", "name": p["name"], "version": p.get("version", ""),
                    "purl": "pkg:composer/%s@%s" % (p["name"], p.get("version", "")),
                    "bom-ref": "composer:%s@%s" % (p["name"], p.get("version", ""))}
            if ref:
                comp["hashes"] = [{"alg": "SHA-1", "content": ref}] if len(ref) == 40 else []
            comps.append(comp)
    return comps


def php_extensions():
    comps = []
    for e in stack.settings().get("phpExtensions", []):
        comps.append({"type": "library", "name": "php-ext-%s" % e,
                      "version": stack.active_version("php") or "",
                      "bom-ref": "php-ext:%s" % e})
    return comps


def build_sbom():
    bom = envelope(kit_component())
    for i in installed_markers():
        name = i["component"]
        comp = {"type": KIND.get(name, "application"),
                "bom-ref": "comp:%s@%s" % (name, i["version"]),
                "name": name, "version": i["version"],
                "hashes": [{"alg": "SHA-256", "content": i["sha256"]}],
                "externalReferences": [{"type": "distribution", "url": i.get("url", "")}]}
        if name in PURL:
            comp["purl"] = PURL[name] % i["version"]
        bom["components"].append(comp)
    bom["components"] += php_extensions()
    bom["components"] += composer_packages()
    return bom


# ---------------------------------------------------------------- CBOM

def crypto_algorithm(ref, name, primitive, functions, note=None):
    c = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
         "cryptoProperties": {"assetType": "algorithm",
                              "algorithmProperties": {"primitive": primitive,
                                                      "cryptoFunctions": functions}}}
    if note:
        c["description"] = note
    return c


def crypto_protocol(ref, name, version):
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "protocol",
                                 "protocolProperties": {"type": "tls", "version": version}}}


def openssl_hint():
    php = stack.active_version("php")
    if not php:
        return "OpenSSL (version unknown)"
    d = stack.component_dir("php", php)
    for f in glob.glob(os.path.join(d, "libcrypto-*.dll")):
        base = os.path.basename(f)  # e.g. libcrypto-3-x64.dll -> OpenSSL 3
        major = base.split("-")[1] if "-" in base else "?"
        return "OpenSSL %s (bundled with PHP %s)" % (major, php)
    return "OpenSSL (bundled with PHP %s)" % php


def build_cbom():
    bom = envelope(kit_component())
    # The crypto library itself is a plain library component that the assets below are provided by.
    bom["components"].append({"type": "library", "bom-ref": "lib:openssl", "name": openssl_hint()})
    bom["components"] += [
        crypto_protocol("crypto:tls13", "TLS 1.3", "1.3"),
        crypto_protocol("crypto:tls12", "TLS 1.2", "1.2"),
        crypto_algorithm("crypto:rsa", "RSA-2048", "pke", ["keygen", "sign", "verify", "encrypt", "decrypt"]),
        crypto_algorithm("crypto:ecdsa", "ECDSA-P256", "signature", ["sign", "verify"]),
        crypto_algorithm("crypto:aesgcm", "AES-256-GCM", "ae", ["encrypt", "decrypt"]),
        crypto_algorithm("crypto:sha256", "SHA-256", "hash", ["digest"],
                         "Used by yamp to verify every download."),
        crypto_algorithm("crypto:bcrypt", "bcrypt", "other", ["keyderive"],
                         "PHP password_hash() default for storing user passwords."),
        crypto_algorithm("crypto:argon2id", "Argon2id", "other", ["keyderive"],
                         "Available in PHP password_hash() as PASSWORD_ARGON2ID."),
        crypto_algorithm("crypto:sha1", "SHA-1", "hash", ["digest"],
                         "Legacy; present in dependencies. Do not use for new signatures."),
    ]
    cacert = [i for i in installed_markers() if i["component"] == "cacert"]
    if cacert:
        bom["components"].append({
            "type": "cryptographic-asset", "bom-ref": "crypto:cabundle",
            "name": "CA certificate bundle (curl/Mozilla)", "version": cacert[0]["version"],
            "hashes": [{"alg": "SHA-256", "content": cacert[0]["sha256"]}],
            "cryptoProperties": {"assetType": "certificate"}})
    return bom


# ---------------------------------------------------------------- AIBOM

AIBOM_TEMPLATE = {
    "_help": "List AI you ship or call. Generated into aibom.cdx.json by: python tools/bom.py",
    "models": [{"_example": True, "name": "example-model", "version": "1.0", "provider": "vendor",
                "task": "text-generation", "source": "https://...", "license": "apache-2.0"}],
    "datasets": [{"_example": True, "name": "example-dataset", "version": "1.0",
                  "source": "https://...", "license": "cc-by-4.0"}],
}


def build_aibom():
    path = stack.path_of("config/aibom.json")
    if not os.path.exists(path):
        stack.write_json(path, AIBOM_TEMPLATE)
    manifest = stack.read_json(path)
    bom = envelope(kit_component())
    for m in manifest.get("models", []):
        if m.get("_example"):
            continue
        bom["components"].append({
            "type": "machine-learning-model", "bom-ref": "model:%s@%s" % (m["name"], m.get("version", "")),
            "name": m["name"], "version": m.get("version", ""),
            "externalReferences": ([{"type": "distribution", "url": m["source"]}] if m.get("source") else []),
            "licenses": ([{"license": {"id": m["license"]}}] if m.get("license") else []),
            "modelCard": {"modelParameters": {"task": m.get("task", "")}}})
    for d in manifest.get("datasets", []):
        if d.get("_example"):
            continue
        bom["components"].append({
            "type": "data", "bom-ref": "data:%s@%s" % (d["name"], d.get("version", "")),
            "name": d["name"], "version": d.get("version", ""),
            "externalReferences": ([{"type": "distribution", "url": d["source"]}] if d.get("source") else []),
            "licenses": ([{"license": {"id": d["license"]}}] if d.get("license") else [])})
    if not bom["components"]:
        bom["metadata"]["properties"] = [{"name": "note",
                                          "value": "No AI components declared. Edit config/aibom.json and re-run."}]
    return bom


def main():
    out = stack.path_of("bom")
    stack.new_dir(out)
    for name, builder in (("sbom", build_sbom), ("cbom", build_cbom), ("aibom", build_aibom)):
        path = os.path.join(out, "%s.cdx.json" % name)
        stack.write_json(path, builder())
        data = stack.read_json(path)
        print("%-5s %2d components  ->  %s" % (name.upper(), len(data["components"]), path))


if __name__ == "__main__":
    main()
