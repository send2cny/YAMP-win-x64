<?php
// Backup.php - encrypted database backup & restore (part of BCP/DR at the code level).
//
// A backup that sits in plaintext is a second copy of all your PII waiting to leak. This dumps the
// database with mysqldump, then ENCRYPTS the dump with AES-256-GCM (via Crypto) before it touches
// disk, and can restore by decrypting and re-importing. Each backup is verifiable (GCM auth tag), so
// a corrupted or tampered backup is detected at restore time - the integrity half of recoverability.
declare(strict_types=1);

final class Backup
{
    private int $port;
    private string $rootPw;

    public function __construct(private Crypto $crypto, private string $rootDir, private string $backupDir)
    {
        @mkdir($backupDir, 0700, true);
        $secrets = json_decode(@file_get_contents("$rootDir/data/secrets.json") ?: "{}", true) ?: [];
        $settings = json_decode(@file_get_contents("$rootDir/config/settings.json") ?: "{}", true) ?: [];
        $this->port = (int)($settings["mysqlPort"] ?? 3306);
        $this->rootPw = $secrets["mysqlRootPassword"] ?? "";
    }

    /** Dump -> encrypt -> write. Returns the backup file path. */
    public function create(): string
    {
        $cnf = $this->optionFile();
        $tmp = tempnam(sys_get_temp_dir(), "dump");
        try {
            $cmd = sprintf("%s --defaults-extra-file=%s --single-transaction --routines app_demo > %s",
                $this->bin("mysqldump"), escapeshellarg($cnf), escapeshellarg($tmp));
            $this->run($cmd);
            $plain = file_get_contents($tmp);
            if ($plain === false || $plain === "") {
                throw new RuntimeException("mysqldump produced no output");
            }
            $out = sprintf("%s/app_demo-%s.sql.enc", $this->backupDir, date("Ymd-His"));
            file_put_contents($out, $this->crypto->encSym($plain));   // AES-256-GCM, authenticated
            @chmod($out, 0600);
            return $out;
        } finally {
            @unlink($cnf); @unlink($tmp);
        }
    }

    /** Decrypt -> verify -> import. Throws if the backup fails its authentication tag. */
    public function restore(string $encFile): void
    {
        $blob = file_get_contents($encFile);
        if ($blob === false) {
            throw new RuntimeException("cannot read $encFile");
        }
        $sql = $this->crypto->decSym($blob);
        if ($sql === "") {
            throw new RuntimeException("backup failed integrity check (wrong key or tampered)");
        }
        $cnf = $this->optionFile();
        $tmp = tempnam(sys_get_temp_dir(), "rest");
        try {
            file_put_contents($tmp, $sql);
            $cmd = sprintf("%s --defaults-extra-file=%s app_demo < %s",
                $this->bin("mysql"), escapeshellarg($cnf), escapeshellarg($tmp));
            $this->run($cmd);
        } finally {
            @unlink($cnf); @unlink($tmp);
        }
    }

    public function list(): array
    {
        return array_map("basename", glob($this->backupDir . "/*.sql.enc") ?: []);
    }

    // credentials go in a 0600 option file, never on the command line (where `ps` would show them)
    private function optionFile(): string
    {
        $cnf = tempnam(sys_get_temp_dir(), "cnf");
        file_put_contents($cnf,
            "[client]\nhost=127.0.0.1\nport={$this->port}\nuser=root\npassword=\"{$this->rootPw}\"\n");
        @chmod($cnf, 0600);
        return $cnf;
    }

    private function bin(string $name): string
    {
        foreach (["$this->rootDir/runtime/mysql/current/bin/$name", "$this->rootDir/runtime/mysql/bin/$name"] as $p) {
            if (is_file($p) || is_file("$p.exe")) {
                return escapeshellarg($p);
            }
        }
        return $name;   // rely on PATH (e.g. inside `python stack.py shell`)
    }

    private function run(string $cmd): void
    {
        exec($cmd . " 2>&1", $out, $code);
        if ($code !== 0) {
            throw new RuntimeException("command failed ($code): " . implode("\n", $out));
        }
    }
}
