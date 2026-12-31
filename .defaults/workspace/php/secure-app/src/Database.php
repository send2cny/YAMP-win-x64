<?php
// Database.php - three least-privilege connections (separation of duties).
//
// The app never connects as root for ordinary work. Each role gets its own MariaDB account (see
// sql/schema.sql), so the privileges enforced by the database match the privileges enforced by the
// app. If an attacker hijacks the "admin" code path, the admin DB account still cannot read PII or
// touch the audit log. This is defence in depth: RBAC at the app layer AND at the data layer.
declare(strict_types=1);

final class Database
{
    private static ?array $conns = null;      // 'user' | 'admin' | 'auditor' => PDO
    private static array $cfg = [];

    /** Root is used once, only to create the DB, tables and the three accounts if they are missing. */
    public static function bootstrap(): void
    {
        $root = dirname(__DIR__, 4);                 // src -> secure-app -> php -> workspace -> kit root
        $secrets = json_decode(@file_get_contents("$root/data/secrets.json") ?: "{}", true) ?: [];
        $settings = json_decode(@file_get_contents("$root/config/settings.json") ?: "{}", true) ?: [];
        self::$cfg = [
            "port"    => (int)($settings["mysqlPort"] ?? 3306),
            "root_pw" => $secrets["mysqlRootPassword"] ?? "",
            // Per-role passwords: reuse if the kit already stored them, else derive once and persist.
            "user_pw"    => $secrets["appUserPassword"]    ?? self::persist($root, "appUserPassword"),
            "admin_pw"   => $secrets["appAdminPassword"]   ?? self::persist($root, "appAdminPassword"),
            "auditor_pw" => $secrets["appAuditorPassword"] ?? self::persist($root, "appAuditorPassword"),
        ];

        $dsn = sprintf("mysql:host=127.0.0.1;port=%d;charset=utf8mb4", self::$cfg["port"]);
        $rootPdo = new PDO($dsn, "root", self::$cfg["root_pw"], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);

        $sql = file_get_contents(dirname(__DIR__) . "/sql/schema.sql");
        $sql = strtr($sql, [
            "__APP_USER_PW__"    => self::$cfg["user_pw"],
            "__APP_ADMIN_PW__"   => self::$cfg["admin_pw"],
            "__APP_AUDITOR_PW__" => self::$cfg["auditor_pw"],
        ]);
        // strip full-line SQL comments first (they may contain ';'), then split into statements
        $lines = preg_split('/\R/', $sql);
        $clean = implode("\n", array_filter($lines, fn($l) => !preg_match('/^\s*--/', $l)));
        foreach (array_filter(array_map("trim", explode(";", $clean))) as $stmt) {
            if ($stmt !== "") {
                $rootPdo->exec($stmt);
            }
        }
        // Make sure stored passwords actually match the accounts (first run after a password change).
        foreach (["user" => "app_user", "admin" => "app_admin", "auditor" => "app_auditor"] as $r => $u) {
            $rootPdo->exec(sprintf("ALTER USER '%s'@'localhost' IDENTIFIED BY %s",
                $u, $rootPdo->quote(self::$cfg[$r . "_pw"])));
        }
        $rootPdo->exec("FLUSH PRIVILEGES");
    }

    private static function persist(string $root, string $key): string
    {
        $path = "$root/data/secrets.json";
        $data = json_decode(@file_get_contents($path) ?: "{}", true) ?: [];
        if (empty($data[$key])) {
            $data[$key] = bin2hex(random_bytes(18));   // a strong random password, stored once
            @file_put_contents($path, json_encode($data, JSON_PRETTY_PRINT));
        }
        return $data[$key];
    }

    /** A connection for a given role. Opened lazily; reused for the request. */
    public static function as(string $role): PDO
    {
        if (self::$conns === null) {
            self::$conns = [];
        }
        if (!isset(self::$conns[$role])) {
            $account = ["user" => "app_user", "admin" => "app_admin", "auditor" => "app_auditor"][$role]
                ?? throw new InvalidArgumentException("Unknown DB role: $role");
            $pw = self::$cfg[$role . "_pw"] ?? "";
            $dsn = sprintf("mysql:host=127.0.0.1;port=%d;dbname=app_demo;charset=utf8mb4", self::$cfg["port"]);
            self::$conns[$role] = new PDO($dsn, $account, $pw, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,   // real server-side prepared statements
            ]);
        }
        return self::$conns[$role];
    }
}
