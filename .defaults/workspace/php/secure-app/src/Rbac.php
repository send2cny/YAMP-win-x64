<?php
// Rbac.php - Role-Based Access Control: who may do what.
//
// Separation of duties across three roles, so no single account is all-powerful:
//   * user    - may read and update ONLY their own record.
//   * admin   - may PROVISION accounts and CHANGE roles, but may NOT read PII and may NOT see the
//               audit trail. (A busy, powerful operator who still cannot quietly read citizens' data.)
//   * auditor - independent oversight: may READ the audit trail and DECRYPT PII for review, but may
//               NOT create, modify or delete accounts. Standalone, so a rogue admin cannot also audit.
//
// The matrix below is the single place that answers "may this role do this action?". Controllers ask
// Rbac::can() before acting, and the database grants (sql/schema.sql) enforce the same split one layer
// down - belt and braces.
declare(strict_types=1);

final class Rbac
{
    private const MATRIX = [
        "user" => [
            "self.read"   => true,
            "self.update" => true,
        ],
        "admin" => [
            "account.create" => true,   // provision a new account
            "account.list"   => true,   // sees id/username/role only (DB hides PII columns too)
            "role.change"    => true,   // promote/demote
            "motd.set"       => true,   // set the login banner
            // deliberately NOT granted: pii.read, audit.read, account.delete
        ],
        "auditor" => [
            "audit.read" => true,       // read the immutable trail
            "pii.read"   => true,       // decrypt PII for a review (holds the private key)
            "account.list" => true,
        ],
    ];

    public static function can(string $role, string $action): bool
    {
        return self::MATRIX[$role][$action] ?? false;
    }

    public static function requireCan(string $role, string $action): void
    {
        if (!self::can($role, $action)) {
            http_response_code(403);
            exit("403 Forbidden - role '$role' may not '$action'.");
        }
    }
}
