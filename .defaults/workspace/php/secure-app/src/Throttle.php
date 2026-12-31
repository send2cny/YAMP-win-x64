<?php
// Throttle.php - login lockout + backoff (brute-force defence).
//
// Counts consecutive failures per username and locks the account for a cool-off once a threshold is
// reached, doubling the lock each further burst. A successful login clears the counter. Aligns with
// PCI DSS 8.3.4 (lock out after a small number of attempts for a cool-off period).
declare(strict_types=1);

final class Throttle
{
    private const THRESHOLD = 5;        // failures before the first lock
    private const BASE_LOCK = 1800;     // 30 min (PCI-aligned)
    private const MAX_LOCK  = 86400;    // cap at 24 h

    /** Seconds remaining if locked, else 0. Call before checking the password. */
    public static function lockedFor(string $username): int
    {
        $st = Database::as("user")->prepare(
            "SELECT TIMESTAMPDIFF(SECOND, NOW(), locked_until) FROM login_throttle WHERE username = ?");
        $st->execute([$username]);
        $secs = (int)($st->fetchColumn() ?: 0);
        return max(0, $secs);
    }

    /** Record a failed attempt; sets/extends the lock once past the threshold (with backoff). */
    public static function fail(string $username): void
    {
        $db = Database::as("user");
        $db->prepare("INSERT INTO login_throttle (username, fails, last_fail) VALUES (?, 1, NOW())
                      ON DUPLICATE KEY UPDATE fails = fails + 1, last_fail = NOW()")->execute([$username]);
        $fails = (int)$db->query("SELECT fails FROM login_throttle WHERE username = "
                                 . $db->quote($username))->fetchColumn();
        if ($fails >= self::THRESHOLD) {
            $over = $fails - self::THRESHOLD;                       // 0,1,2... -> doubling backoff
            $lock = min(self::BASE_LOCK * (2 ** $over), self::MAX_LOCK);
            $db->prepare("UPDATE login_throttle SET locked_until = DATE_ADD(NOW(), INTERVAL ? SECOND)
                          WHERE username = ?")->execute([$lock, $username]);
        }
    }

    /** Clear the counter after a successful login. */
    public static function reset(string $username): void
    {
        Database::as("user")->prepare("DELETE FROM login_throttle WHERE username = ?")->execute([$username]);
    }
}
