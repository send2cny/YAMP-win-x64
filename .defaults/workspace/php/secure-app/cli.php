<?php
// cli.php - setup, backup, restore and assess from the command line.
//
//   php cli.php setup            create the DB, three accounts, keys and seed data (idempotent)
//   php cli.php assess           verify every control is present and enforced (audit an install)
//   php cli.php backup           write an encrypted backup under data/secure-app-backups/
//   php cli.php restore <file>   restore from an encrypted backup
//   php cli.php backups          list available backups
//
// Run inside the kit shell so mysqldump/mysql are on PATH:  python stack.py shell
declare(strict_types=1);

$APP = __DIR__;
foreach (["src/Database", "src/Crypto", "src/Validator", "src/Password", "src/Rbac", "src/Http",
          "src/Totp", "src/Throttle", "src/Tokens", "src/Mailer", "src/Backup", "src/Assess",
          "models/UserRepository", "models/AuditLog"] as $f) {
    require "$APP/$f.php";
}

$root = "$APP/../../..";                // kit root (holds data/ and config/)
$keyDir = "$root/data/secure-app-keys";
$cmd = $argv[1] ?? "help";

try {
    Database::bootstrap();
    $crypto = new Crypto($keyDir);
    $repo = new UserRepository($crypto);

    switch ($cmd) {
        case "setup":
            if ((int) Database::as("user")->query("SELECT COUNT(*) FROM app_account")->fetchColumn() === 0) {
                $repo->create("admin1",   "Passw0rd!2345", "admin",   "admin1@example.sg",   "S1234567A");
                $repo->create("user1",    "Passw0rd!2345", "user",    "user1@example.sg",    "S2345678E");
                $repo->create("auditor1", "Passw0rd!2345", "auditor", "auditor1@example.sg", "S3456789F");
                echo "Seeded admin1 / user1 / auditor1 (password Passw0rd!2345 - change these).\n";
            }
            echo "Setup complete: database, three least-privilege accounts, and crypto keys are ready.\n";
            break;

        case "assess":
            $fail = 0;
            foreach (Assess::run($keyDir) as [$status, $label]) {
                printf("[%-4s] %s\n", $status, $label);
                $fail += $status === "FAIL" ? 1 : 0;
            }
            echo $fail ? "\n$fail check(s) FAILED.\n" : "\nAll enforced controls passed.\n";
            exit($fail ? 1 : 0);

        case "backup":
            $b = new Backup($crypto, $root, "$root/data/secure-app-backups");
            echo "Backup written (encrypted): " . $b->create() . "\n";
            break;

        case "backups":
            $b = new Backup($crypto, $root, "$root/data/secure-app-backups");
            echo implode("\n", $b->list() ?: ["(none)"]) . "\n";
            break;

        case "restore":
            $file = $argv[2] ?? "";
            if ($file === "") { exit("usage: php cli.php restore <backup-file>\n"); }
            if (!is_file($file)) { $file = "$root/data/secure-app-backups/" . basename($file); }
            (new Backup($crypto, $root, "$root/data/secure-app-backups"))->restore($file);
            echo "Restored from " . basename($file) . "\n";
            break;

        default:
            echo "commands: setup | assess | backup | backups | restore <file>\n";
    }
} catch (Throwable $e) {
    fwrite(STDERR, "ERROR: " . $e->getMessage() . "\n");
    exit(1);
}
