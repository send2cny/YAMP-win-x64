<?php
// Totp.php - Time-based One-Time Password (RFC 6238), the second factor for MFA.
//
// The server and the user's authenticator app (Google Authenticator, Authy, etc.) share a secret.
// Every 30 seconds each independently computes the same 6-digit code from the secret and the clock,
// so a stolen password alone is not enough to log in. Pure PHP, no library - HMAC-SHA1 over the time
// step, truncated to 6 digits exactly as RFC 6238/4226 specify.
declare(strict_types=1);

final class Totp
{
    private const STEP = 30;
    private const DIGITS = 6;

    /** A fresh random secret, Base32-encoded (what you show as text / encode in the QR). */
    public static function generateSecret(int $bytes = 20): string
    {
        return self::base32encode(random_bytes($bytes));
    }

    /** otpauth:// URI for the QR code an authenticator app scans. */
    public static function uri(string $secret, string $account, string $issuer = "YAMP Secure CRUD"): string
    {
        return sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&period=%d&digits=%d",
            rawurlencode($issuer), rawurlencode($account), $secret, rawurlencode($issuer),
            self::STEP, self::DIGITS);
    }

    /** The code for a given moment (defaults to now). */
    public static function code(string $secretB32, ?int $time = null): string
    {
        $time ??= time();
        $counter = intdiv($time, self::STEP);
        $key = self::base32decode($secretB32);
        $bin = pack("N*", 0) . pack("N*", $counter);        // 8-byte big-endian counter
        $hash = hash_hmac("sha1", $bin, $key, true);
        $offset = ord($hash[strlen($hash) - 1]) & 0x0f;     // dynamic truncation
        $part = (ord($hash[$offset]) & 0x7f) << 24
              | (ord($hash[$offset + 1]) & 0xff) << 16
              | (ord($hash[$offset + 2]) & 0xff) << 8
              | (ord($hash[$offset + 3]) & 0xff);
        return str_pad((string)($part % (10 ** self::DIGITS)), self::DIGITS, "0", STR_PAD_LEFT);
    }

    /** Accept a code within +/- $window steps to allow for clock drift. Constant-time compare. */
    public static function verify(string $secretB32, string $input, int $window = 1): bool
    {
        $input = preg_replace("/\s+/", "", $input);
        if (!preg_match('/^\d{6}$/', (string)$input)) {
            return false;
        }
        $now = time();
        for ($i = -$window; $i <= $window; $i++) {
            if (hash_equals(self::code($secretB32, $now + $i * self::STEP), $input)) {
                return true;
            }
        }
        return false;
    }

    // --- Base32 (RFC 4648) ---------------------------------------------------------------------------
    private const ALPH = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static function base32encode(string $data): string
    {
        $bits = "";
        foreach (str_split($data) as $c) {
            $bits .= str_pad(decbin(ord($c)), 8, "0", STR_PAD_LEFT);
        }
        $out = "";
        foreach (str_split($bits, 5) as $chunk) {
            $out .= self::ALPH[bindec(str_pad($chunk, 5, "0", STR_PAD_RIGHT))];
        }
        return $out;
    }

    public static function base32decode(string $b32): string
    {
        $b32 = strtoupper(preg_replace("/[^A-Z2-7]/", "", $b32));
        $bits = "";
        foreach (str_split($b32) as $c) {
            $bits .= str_pad(decbin(strpos(self::ALPH, $c)), 5, "0", STR_PAD_LEFT);
        }
        $out = "";
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr(bindec($byte));
            }
        }
        return $out;
    }
}
