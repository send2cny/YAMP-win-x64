<?php
// Breach.php - reject passwords known to be weak or breached.
//
// Two layers: (1) a bundled common-password list (always works, offline); (2) optionally the Have I
// Been Pwned range API using k-ANONYMITY - we send only the first 5 hex chars of the SHA-1, never the
// password or its full hash, and check the returned suffixes locally. If the network is unavailable
// (common on a locked-down managed PC), the check silently falls back to the offline list only.
declare(strict_types=1);

final class Breach
{
    public function __construct(private string $listFile, private bool $useHibp = false) {}

    public function isWeak(string $password): bool
    {
        if ($this->inCommonList($password)) {
            return true;
        }
        if ($this->useHibp) {
            try {
                return $this->hibpCount($password) > 0;
            } catch (Throwable $e) {
                // network blocked / down -> rely on the offline list; never block registration on this
            }
        }
        return false;
    }

    private function inCommonList(string $password): bool
    {
        if (!is_file($this->listFile)) {
            return false;
        }
        $needle = strtolower(trim($password));
        foreach (file($this->listFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            if (strtolower(trim($line)) === $needle) {
                return true;
            }
        }
        return false;
    }

    /** HIBP k-anonymity: only the SHA-1 prefix leaves the machine. Returns how many breaches. */
    private function hibpCount(string $password): int
    {
        $sha1 = strtoupper(sha1($password));
        $prefix = substr($sha1, 0, 5);
        $suffix = substr($sha1, 5);
        $ctx = stream_context_create(["http" => ["timeout" => 4, "header" => "User-Agent: YAMP-SecureApp"]]);
        $body = @file_get_contents("https://api.pwnedpasswords.com/range/$prefix", false, $ctx);
        if ($body === false) {
            throw new RuntimeException("HIBP unreachable");
        }
        foreach (explode("\n", $body) as $line) {
            [$suf, $count] = array_pad(explode(":", trim($line)), 2, "0");
            if (strcasecmp($suf, $suffix) === 0) {
                return (int) $count;
            }
        }
        return 0;
    }
}
