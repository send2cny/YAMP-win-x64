<?php
// RateLimit.php - fixed-window rate limiter for public endpoints (registration, reset, API).
//
// Keeps automated abuse off endpoints that create accounts, send reset emails, or mint API tokens.
// Keyed by action + client IP; a simple fixed window is enough for teaching (production might use a
// sliding window or a token bucket). Fails OPEN if the store is unavailable - availability over a hard
// block on a best-effort control.
declare(strict_types=1);

final class RateLimit
{
    /** Returns true if this hit is allowed, false if the window's budget is spent. */
    public static function allow(string $action, string $ip, int $max, int $windowSeconds): bool
    {
        try {
            $db = Database::as("user");
            $key = substr("$action:$ip", 0, 160);
            $row = $db->prepare("SELECT hits, TIMESTAMPDIFF(SECOND, window_start, NOW()) AS age
                                 FROM app_rate WHERE rkey = ?");
            $row->execute([$key]);
            $cur = $row->fetch();
            if (!$cur || (int)$cur["age"] >= $windowSeconds) {          // new or expired window
                $db->prepare("INSERT INTO app_rate (rkey, hits, window_start) VALUES (?, 1, NOW())
                              ON DUPLICATE KEY UPDATE hits = 1, window_start = NOW()")->execute([$key]);
                return true;
            }
            if ((int)$cur["hits"] < $max) {
                $db->prepare("UPDATE app_rate SET hits = hits + 1 WHERE rkey = ?")->execute([$key]);
                return true;
            }
            return false;
        } catch (Throwable $e) {
            return true;    // fail open
        }
    }
}
