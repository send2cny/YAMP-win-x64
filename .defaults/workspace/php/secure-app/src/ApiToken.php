<?php
// ApiToken.php - bearer tokens for the REST API (stored hashed, expiring).
//
// Issued after a successful API login; the RAW token is returned once and only its SHA-256 is stored,
// so a DB leak yields no usable tokens. resolve() maps a presented token back to a username and role,
// enforcing expiry and refreshing last_used.
declare(strict_types=1);

final class ApiToken
{
    public static function issue(string $username, int $ttlSeconds = 86400): string
    {
        $raw = bin2hex(random_bytes(32));
        Database::as("user")->prepare(
            "INSERT INTO api_token (username, token_hash, expires_at)
             VALUES (?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))"
        )->execute([$username, hash("sha256", $raw), $ttlSeconds]);
        return $raw;
    }

    /** Returns [username, role] for a valid token, or null. */
    public static function resolve(string $raw): ?array
    {
        if (!preg_match('/^[0-9a-f]{64}$/', $raw)) {
            return null;
        }
        $db = Database::as("user");
        $st = $db->prepare(
            "SELECT t.id, a.username, a.role
             FROM api_token t JOIN app_account a ON a.username = t.username
             WHERE t.token_hash = ? AND t.expires_at > NOW() LIMIT 1");
        $st->execute([hash("sha256", $raw)]);
        $row = $st->fetch();
        if (!$row) {
            return null;
        }
        $db->prepare("UPDATE api_token SET last_used = NOW() WHERE id = ?")->execute([$row["id"]]);
        return ["username" => $row["username"], "role" => $row["role"]];
    }

    public static function revokeAll(string $username): void
    {
        Database::as("user")->prepare("DELETE FROM api_token WHERE username = ?")->execute([$username]);
    }
}
