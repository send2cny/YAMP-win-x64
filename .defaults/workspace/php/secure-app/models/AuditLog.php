<?php
// AuditLog.php - the "Accounting" in AAA: an immutable record of who did what.
//
// Every security-relevant action is appended here through the dedicated AUDITOR connection, which is
// the only account with any rights on audit_log - and even it has INSERT + SELECT, never UPDATE or
// DELETE. So the trail is append-only: a rogue administrator cannot quietly erase their tracks,
// because no account anywhere is allowed to modify or remove a row.
declare(strict_types=1);

final class AuditLog
{
    public static function write(string $actor, string $action, string $target, string $ip, string $detail = ""): void
    {
        $st = Database::as("auditor")->prepare(
            "INSERT INTO audit_log (actor, action, target, client_ip, detail) VALUES (?,?,?,?,?)");
        $st->execute([$actor, $action, $target, $ip, $detail]);
    }

    /** Auditor-only (controller checks Rbac::can('auditor','audit.read')). Most recent first. */
    public static function recent(int $limit = 100): array
    {
        $st = Database::as("auditor")->prepare(
            "SELECT at, actor, action, target, client_ip, detail FROM audit_log ORDER BY id DESC LIMIT ?");
        $st->bindValue(1, $limit, PDO::PARAM_INT);
        $st->execute();
        return $st->fetchAll();
    }
}
