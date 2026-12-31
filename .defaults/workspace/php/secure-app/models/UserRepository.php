<?php
// UserRepository.php - the MODEL / data-access layer (an ORM-style repository).
//
// WHY A REPOSITORY (ORM) HELPS SECURITY:
//   * All SQL is here and nowhere else - one place to audit, one place that touches the DB.
//   * Every value is bound with a prepared statement, so user input is DATA, never SQL -> no injection.
//   * It picks the right least-privilege CONNECTION for each operation (user/admin/auditor), so the
//     model can't accidentally use a more powerful account than the task needs.
//   * PII is encrypted here on the way IN and decrypted only for callers the app has authorised.
declare(strict_types=1);

final class UserRepository
{
    public function __construct(private Crypto $crypto) {}

    // ---- lookups ------------------------------------------------------------------------------------
    public function findForLogin(string $username): ?array
    {
        $st = Database::as("user")->prepare(
            "SELECT id, username, role, pw_hash, email_verified, mfa_secret FROM app_account WHERE username = ?");
        $st->execute([$username]);
        return $st->fetch() ?: null;
    }

    public function exists(string $username): bool
    {
        $st = Database::as("user")->prepare("SELECT 1 FROM app_account WHERE username = ?");
        $st->execute([$username]);
        return (bool) $st->fetchColumn();
    }

    /** A user reading their OWN record, plus their security status. email decrypted; NRIC not shown. */
    public function selfRecord(string $username): ?array
    {
        $st = Database::as("user")->prepare(
            "SELECT username, role, email_enc, email_verified, mfa_secret FROM app_account WHERE username = ?");
        $st->execute([$username]);
        $row = $st->fetch();
        if (!$row) {
            return null;
        }
        return [
            "username" => $row["username"],
            "role"     => $row["role"],
            "email"    => $this->crypto->decSym($row["email_enc"]),
            "verified" => (bool) $row["email_verified"],
            "mfa"      => $row["mfa_secret"] !== "",
        ];
    }

    // ---- creation -----------------------------------------------------------------------------------
    /** Admin provisioning (trusted -> verified). Admin's DB account may WRITE but not SELECT secrets. */
    public function create(string $username, string $plainPw, string $role, string $email, string $nric): void
    {
        $st = Database::as("admin")->prepare(
            "INSERT INTO app_account (username, role, pw_hash, email_enc, nric_enc, email_verified)
             VALUES (?,?,?,?,?,1)");
        $st->execute([$username, $role, Password::hash($plainPw),
                      $this->crypto->encSym($email), $this->crypto->encEc($nric)]);
    }

    /** Self-service registration -> role 'user', email UNVERIFIED until the link is clicked. */
    public function register(string $username, string $plainPw, string $email, string $nric): void
    {
        $st = Database::as("user")->prepare(
            "INSERT INTO app_account (username, role, pw_hash, email_enc, nric_enc, email_verified)
             VALUES (?, 'user', ?, ?, ?, 0)");
        $st->execute([$username, Password::hash($plainPw),
                      $this->crypto->encSym($email), $this->crypto->encEc($nric)]);
    }

    // ---- account maintenance ------------------------------------------------------------------------
    public function listAccounts(string $role): array
    {
        $conn = $role === "auditor" ? "auditor" : "admin";
        return Database::as($conn)
            ->query("SELECT id, username, role, created_at, email_verified FROM app_account ORDER BY id")
            ->fetchAll();
    }

    public function changeRole(int $id, string $role): void
    {
        Database::as("admin")->prepare("UPDATE app_account SET role = ? WHERE id = ?")->execute([$role, $id]);
    }

    public function markEmailVerified(string $username): void
    {
        Database::as("user")->prepare("UPDATE app_account SET email_verified = 1 WHERE username = ?")
            ->execute([$username]);
    }

    public function setPassword(string $username, string $plainPw): void
    {
        Database::as("user")->prepare("UPDATE app_account SET pw_hash = ? WHERE username = ?")
            ->execute([Password::hash($plainPw), $username]);
    }

    // ---- MFA (TOTP secret stored encrypted at rest) -------------------------------------------------
    public function setMfaSecret(string $username, string $secretB32): void
    {
        Database::as("user")->prepare("UPDATE app_account SET mfa_secret = ? WHERE username = ?")
            ->execute([$this->crypto->encSym($secretB32), $username]);
    }

    public function getMfaSecret(string $username): string
    {
        $st = Database::as("user")->prepare("SELECT mfa_secret FROM app_account WHERE username = ?");
        $st->execute([$username]);
        $enc = (string)($st->fetchColumn() ?: "");
        return $enc === "" ? "" : $this->crypto->decSym($enc);
    }

    public function clearMfaSecret(string $username): void
    {
        Database::as("user")->prepare("UPDATE app_account SET mfa_secret = '' WHERE username = ?")
            ->execute([$username]);
    }

    // ---- auditor-only PII review --------------------------------------------------------------------
    public function decryptPii(int $id): array
    {
        $st = Database::as("auditor")->prepare(
            "SELECT username, email_enc, nric_enc FROM app_account WHERE id = ?");
        $st->execute([$id]);
        $row = $st->fetch();
        if (!$row) {
            return [];
        }
        return [
            "username" => $row["username"],
            "email"    => $this->crypto->decSym($row["email_enc"]),
            "nric"     => $this->crypto->decEc($row["nric_enc"]),
        ];
    }
}
