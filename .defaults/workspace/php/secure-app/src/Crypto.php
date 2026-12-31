<?php
// Crypto.php - encrypting sensitive data BEFORE it reaches the database (encryption at rest).
//
// Two kinds, because they solve different problems:
//
//  * SYMMETRIC (AES-256-GCM): one secret key encrypts AND decrypts. Fast, ideal for bulk fields.
//    Used here for `email_enc`. GCM is authenticated - tampering is detected on decrypt.
//
//  * ASYMMETRIC (P-256 ECIES, and RSA shown for contrast): a PUBLIC key encrypts, a PRIVATE key
//    decrypts. This lets one role write data that only another role can read - e.g. the app encrypts
//    an NRIC with the public key, but only the holder of the private key (kept off the admin box) can
//    read it back. Used here for `nric_enc`.
//
//  TEACHING TIE-IN: both P-256 (ECDH) and RSA are QUANTUM-VULNERABLE - a cryptographically relevant
//  quantum computer breaks them. That is exactly what the PQC lab migrates away from (ML-KEM / ML-DSA).
//  So this file is also the "before" picture for the quantum-safe module.
declare(strict_types=1);

final class Crypto
{
    private string $aesKey;       // 32 bytes
    private string $ecPrivPem;    // P-256 private key (PEM)
    private string $ecPubPem;     // P-256 public key  (PEM)
    private $rsaPriv;             // RSA private key resource
    private string $rsaPubPem;

    public function __construct(string $keyDir)
    {
        @mkdir($keyDir, 0700, true);
        $this->aesKey    = $this->loadOrCreateAes("$keyDir/app-aes.key");
        [$this->ecPrivPem, $this->ecPubPem]  = $this->loadOrCreateEc("$keyDir/app-ec.pem");
        [$this->rsaPriv,   $this->rsaPubPem] = $this->loadOrCreateRsa("$keyDir/app-rsa.pem");
    }

    // ---- symmetric: AES-256-GCM --------------------------------------------------------------------
    public function encSym(string $plain): string
    {
        $iv  = random_bytes(12);
        $tag = "";
        $ct  = openssl_encrypt($plain, "aes-256-gcm", $this->aesKey, OPENSSL_RAW_DATA, $iv, $tag, "", 16);
        return base64_encode($iv . $tag . $ct);          // iv(12) | tag(16) | ciphertext
    }

    public function decSym(string $blob): string
    {
        $raw = base64_decode($blob, true);
        if ($raw === false || strlen($raw) < 28) {
            return "";
        }
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $ct = substr($raw, 28);
        $pt = openssl_decrypt($ct, "aes-256-gcm", $this->aesKey, OPENSSL_RAW_DATA, $iv, $tag);
        return $pt === false ? "" : $pt;                  // false => tampered or wrong key
    }

    // ---- asymmetric: P-256 ECIES (ECDH + HKDF + AES-256-GCM) ----------------------------------------
    public function encEc(string $plain): string
    {
        $ephemeral = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"]);
        $ephPubPem = openssl_pkey_get_details($ephemeral)["key"];
        $shared    = openssl_pkey_derive($this->ecPubPem, $ephemeral);       // ECDH to the app's P-256 key (full shared secret)
        $key       = hash_hkdf("sha256", $shared, 32, "yamp-ecies-p256");   // HKDF fixes the key to 32 bytes
        $iv = random_bytes(12); $tag = "";
        $ct = openssl_encrypt($plain, "aes-256-gcm", $key, OPENSSL_RAW_DATA, $iv, $tag, "", 16);
        $eph = rtrim($ephPubPem);
        return base64_encode(pack("n", strlen($eph)) . $eph . $iv . $tag . $ct);
    }

    public function decEc(string $blob): string
    {
        $raw = base64_decode($blob, true);
        if ($raw === false || strlen($raw) < 2) {
            return "";
        }
        $len = unpack("n", substr($raw, 0, 2))[1];
        $ephPub = substr($raw, 2, $len);
        $rest = substr($raw, 2 + $len);
        $iv = substr($rest, 0, 12);
        $tag = substr($rest, 12, 16);
        $ct = substr($rest, 28);
        $priv = openssl_pkey_get_private($this->ecPrivPem);
        $shared = openssl_pkey_derive($ephPub, $priv);                       // recompute the same shared secret
        $key = hash_hkdf("sha256", $shared, 32, "yamp-ecies-p256");
        $pt = openssl_decrypt($ct, "aes-256-gcm", $key, OPENSSL_RAW_DATA, $iv, $tag);
        return $pt === false ? "" : $pt;
    }

    // ---- asymmetric: RSA-OAEP (classic; for short secrets only) -------------------------------------
    public function encRsa(string $plain): string
    {
        openssl_public_encrypt($plain, $out, $this->rsaPubPem, OPENSSL_PKCS1_OAEP_PADDING);
        return base64_encode($out);
    }

    public function decRsa(string $blob): string
    {
        $ok = openssl_private_decrypt(base64_decode($blob, true) ?: "", $out, $this->rsaPriv, OPENSSL_PKCS1_OAEP_PADDING);
        return $ok ? $out : "";
    }

    // ---- key management (demo: keys on disk with 0600; production: a KMS/HSM) ------------------------
    private function loadOrCreateAes(string $path): string
    {
        if (is_file($path)) {
            return base64_decode(trim(file_get_contents($path)), true) ?: random_bytes(32);
        }
        $k = random_bytes(32);
        file_put_contents($path, base64_encode($k));
        @chmod($path, 0600);
        return $k;
    }

    private function loadOrCreateEc(string $path): array
    {
        if (is_file($path)) {
            $pem = file_get_contents($path);
            $priv = openssl_pkey_get_private($pem);
            return [$pem, openssl_pkey_get_details($priv)["key"]];
        }
        $key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"]);
        openssl_pkey_export($key, $priv);
        file_put_contents($path, $priv);
        @chmod($path, 0600);
        return [$priv, openssl_pkey_get_details($key)["key"]];
    }

    private function loadOrCreateRsa(string $path): array
    {
        if (is_file($path)) {
            $pem = file_get_contents($path);
            $priv = openssl_pkey_get_private($pem);
            return [$priv, openssl_pkey_get_details($priv)["key"]];
        }
        $key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_RSA, "private_key_bits" => 2048]);
        openssl_pkey_export($key, $priv);
        file_put_contents($path, $priv);
        @chmod($path, 0600);
        return [openssl_pkey_get_private($priv), openssl_pkey_get_details($key)["key"]];
    }
}
