<?php
// Assess.php - verify, on an EXISTING install, that each control is actually present and enforced.
//
// Behavioural checks, not just "does the column exist": it connects as each least-privilege role and
// confirms the boundaries hold (admin denied PII, auditor can't mutate the log, etc.), checks the
// schema and keys, and lists the remaining gaps from the compliance doc. Use it to audit a system
// before (and after) upgrading it to this design.
declare(strict_types=1);

final class Assess
{
    /** Returns a list of [status, label] where status is PASS | FAIL | INFO. */
    public static function run(string $keyDir): array
    {
        $r = [];
        $root = Database::as("admin");   // just to ensure bootstrap/connection works
        // schema present - check each table through a role that is actually granted to see it
        // (app_user has no rights on audit_log by design, so SHOW TABLES would hide it from that role)
        foreach (["app_account" => "user", "login_throttle" => "user", "app_token" => "user",
                  "app_recovery_code" => "user", "app_setting" => "user", "app_rate" => "user",
                  "api_token" => "user", "audit_log" => "auditor"] as $t => $role) {
            $r[] = self::probe("Table `$t` exists",
                fn() => (bool) Database::as($role)->query("SHOW TABLES LIKE '$t'")->fetchColumn());
        }
        foreach (["mfa_secret", "email_verified"] as $c) {
            $r[] = self::probe("Column app_account.$c exists",
                fn() => (bool) Database::as("user")->query("SHOW COLUMNS FROM app_account LIKE '$c'")->fetchColumn());
        }
        // behavioural: admin must NOT read PII
        $r[] = self::denied("Admin cannot read PII column (email_enc)",
            fn() => Database::as("admin")->query("SELECT email_enc FROM app_account LIMIT 1"));
        // behavioural: auditor must NOT be able to mutate the audit log
        $r[] = self::denied("Audit log is immutable to auditor (no UPDATE)",
            fn() => Database::as("auditor")->exec("UPDATE audit_log SET detail='x' WHERE id=0"));
        // behavioural: user must NOT touch the audit log
        $r[] = self::denied("User cannot read the audit log",
            fn() => Database::as("user")->query("SELECT * FROM audit_log LIMIT 1"));
        // crypto keys present
        foreach (["app-aes.key" => "symmetric (AES)", "app-ec.pem" => "asymmetric (P-256)"] as $f => $what) {
            $r[] = [is_file("$keyDir/$f") ? "PASS" : "FAIL", "Crypto key present: $what"];
        }
        // advisory: gaps the app does not (yet) cover - verify these at the ops layer
        foreach ([
            "TLS in transit enforced (HTTPS, HSTS preload) - verify at the web server",
            "Secrets in a KMS/HSM with rotation - keys here are on disk (demo)",
            "Central logging -> SIEM with alerting",
            "Backups scheduled + restore drill (see BCP/DR runbook)",
            "Dependency/SCA scanning + signed SBOM",
        ] as $gap) {
            $r[] = ["INFO", $gap];
        }
        return $r;
    }

    private static function probe(string $label, callable $fn): array
    {
        try { return [$fn() ? "PASS" : "FAIL", $label]; }
        catch (Throwable $e) { return ["FAIL", $label]; }
    }

    /** Passes when the operation is DENIED (that's the secure outcome). */
    private static function denied(string $label, callable $fn): array
    {
        try { $fn(); return ["FAIL", $label . " [was ALLOWED]"]; }
        catch (Throwable $e) { return ["PASS", $label]; }
    }
}
