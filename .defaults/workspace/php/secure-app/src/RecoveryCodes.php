<?php
// RecoveryCodes.php - one-time MFA recovery codes.
//
// If a user loses their authenticator, recovery codes let them back in without an admin reset. They
// are high-entropy, shown ONCE at generation, stored only as SHA-256, and each works a single time.
declare(strict_types=1);

final class RecoveryCodes
{
    /** (Re)generate a fresh set; returns the RAW codes to display once. Invalidates any old set. */
    public static function generate(string $username, int $count = 10): array
    {
        $db = Database::as("user");
        $db->prepare("DELETE FROM app_recovery_code WHERE username = ?")->execute([$username]);
        $codes = [];
        $ins = $db->prepare("INSERT INTO app_recovery_code (username, code_hash) VALUES (?, ?)");
        for ($i = 0; $i < $count; $i++) {
            $raw = sprintf("%s-%s", bin2hex(random_bytes(3)), bin2hex(random_bytes(3))); // xxxxxx-xxxxxx
            $codes[] = $raw;
            $ins->execute([$username, hash("sha256", $raw)]);
        }
        return $codes;
    }

    /** Consume a recovery code at login; true if it was valid and unused. */
    public static function consume(string $username, string $input): bool
    {
        $input = strtolower(trim($input));
        if (!preg_match('/^[0-9a-f]{6}-[0-9a-f]{6}$/', $input)) {
            return false;
        }
        $db = Database::as("user");
        $st = $db->prepare("SELECT id FROM app_recovery_code
                            WHERE username = ? AND code_hash = ? AND used_at IS NULL LIMIT 1");
        $st->execute([$username, hash("sha256", $input)]);
        $id = $st->fetchColumn();
        if (!$id) {
            return false;
        }
        $db->prepare("UPDATE app_recovery_code SET used_at = NOW() WHERE id = ?")->execute([$id]);
        return true;
    }

    public static function remaining(string $username): int
    {
        $st = Database::as("user")->prepare(
            "SELECT COUNT(*) FROM app_recovery_code WHERE username = ? AND used_at IS NULL");
        $st->execute([$username]);
        return (int) $st->fetchColumn();
    }
}
