<?php
// Tokens.php - single-use, hashed, expiring tokens for email verification and password reset.
//
// The raw token goes only into the emailed link. We store only its SHA-256, so a database leak yields
// no usable links. Tokens expire and are marked used on first consumption, so a reset link works once.
declare(strict_types=1);

final class Tokens
{
    /** Issue a token for a purpose/user; returns the RAW token to put in the link. */
    public static function issue(string $purpose, string $username, int $ttlSeconds): string
    {
        $raw = bin2hex(random_bytes(32));
        Database::as("user")->prepare(
            "INSERT INTO app_token (purpose, username, token_hash, expires_at)
             VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))"
        )->execute([$purpose, $username, hash("sha256", $raw), $ttlSeconds]);
        return $raw;
    }

    /** Consume a token: valid, unexpired, unused -> returns username and marks it used; else null. */
    public static function consume(string $purpose, string $raw): ?string
    {
        if (!preg_match('/^[0-9a-f]{64}$/', $raw)) {
            return null;
        }
        $db = Database::as("user");
        $st = $db->prepare(
            "SELECT id, username FROM app_token
             WHERE purpose = ? AND token_hash = ? AND used_at IS NULL AND expires_at > NOW() LIMIT 1");
        $st->execute([$purpose, hash("sha256", $raw)]);
        $row = $st->fetch();
        if (!$row) {
            return null;
        }
        $db->prepare("UPDATE app_token SET used_at = NOW() WHERE id = ?")->execute([$row["id"]]);
        return $row["username"];
    }
}
