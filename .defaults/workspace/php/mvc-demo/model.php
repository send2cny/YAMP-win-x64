<?php
// MODEL - the data layer for the MVC sample (PHP).
//
// Uses PDO (built into PHP - no Composer, nothing to install) over the kit's MariaDB. Prepared
// statements bind every value, so there is no SQL injection. This class is the only code that
// touches the database. Its own table (app_users), separate from the OWASP web-demo's `users`.
declare(strict_types=1);

final class Users
{
    private PDO $db;

    public function __construct()
    {
        $root = dirname(__DIR__, 3);                 // mvc-demo -> php -> workspace -> kit root
        $secrets = json_decode(@file_get_contents("$root/data/secrets.json") ?: "{}", true) ?: [];
        $settings = json_decode(@file_get_contents("$root/config/settings.json") ?: "{}", true) ?: [];
        $pw = $secrets["mysqlRootPassword"] ?? "";
        $port = (int)($settings["mysqlPort"] ?? 3306);

        // connect, create the database + table the first time, then select it (self-seeding demo)
        $this->db = new PDO("mysql:host=127.0.0.1;port=$port;charset=utf8mb4", "root", $pw, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        $this->db->exec("CREATE DATABASE IF NOT EXISTS app_demo");
        $this->db->exec("USE app_demo");
        $this->db->exec("CREATE TABLE IF NOT EXISTS app_users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(64) NOT NULL,
            email VARCHAR(120) NOT NULL DEFAULT '')");
        if ((int)$this->db->query("SELECT COUNT(*) FROM app_users")->fetchColumn() === 0) {
            $this->add("Alice Tan", "alice@example.sg");
            $this->add("Bob Lim", "bob@example.sg");
        }
    }

    public function all(): array
    {
        return $this->db->query("SELECT * FROM app_users ORDER BY id")->fetchAll();
    }

    public function add(string $name, string $email): void
    {
        $st = $this->db->prepare("INSERT INTO app_users (name, email) VALUES (?, ?)");  // bound
        $st->execute([$name, $email]);
    }

    public function delete(int $id): void
    {
        $this->db->prepare("DELETE FROM app_users WHERE id = ?")->execute([$id]);
    }
}
