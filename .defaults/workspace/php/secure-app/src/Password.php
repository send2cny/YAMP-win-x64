<?php
// Password.php - storing passwords so a database leak does not hand over the passwords.
//
// NEVER store a password, nor a plain SHA-256/MD5 of one (those are fast to brute-force and have no
// salt). Use a slow, salted, memory-hard hash. password_hash() does the right thing:
//   * it generates a RANDOM salt per password and stores it INSIDE the hash string, so two users with
//     the same password get different hashes (salt defeats rainbow tables);
//   * Argon2id (preferred) is memory-hard; bcrypt is the solid fallback;
//   * the cost is tunable, so hashing stays deliberately slow as hardware speeds up.
// password_verify() reads the salt and parameters back out of the stored hash - you store ONE string.
declare(strict_types=1);

final class Password
{
    public static function algo(): string|int
    {
        return defined("PASSWORD_ARGON2ID") ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    }

    public static function hash(string $plain): string
    {
        // Argon2id with sensible cost; bcrypt cost 12 if Argon2 is not compiled in.
        $opts = self::algo() === PASSWORD_BCRYPT
            ? ["cost" => 12]
            : ["memory_cost" => 65536, "time_cost" => 4, "threads" => 2];
        return password_hash($plain, self::algo(), $opts);
    }

    public static function verify(string $plain, string $hash): bool
    {
        return password_verify($plain, $hash);     // constant-time comparison inside
    }

    /** True if the stored hash used an older algo/cost and should be re-hashed on next login. */
    public static function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, self::algo());
    }
}
