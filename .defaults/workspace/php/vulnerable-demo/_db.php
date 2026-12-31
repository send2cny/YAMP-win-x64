<?php
// ---------------------------------------------------------------------------
// Shared setup for the SQLi/XSS lab. TEACHING ONLY — localhost demo.
// Both vulnerable.php and secure.php include this, so the ONLY difference
// between the two pages is how they handle the user input. That diff is the lesson.
// Connects as root via the kit's secrets.json (a real app uses a least-privilege account).
// ---------------------------------------------------------------------------
$pdo = null; $dberr = '';
try {
    $path = __DIR__ . '/../../../data/secrets.json';
    if (!is_file($path)) throw new RuntimeException('secrets.json not found — run: python stack.py start');
    $secrets = json_decode(file_get_contents($path));
    if (!$secrets || empty($secrets->mysqlRootPassword)) throw new RuntimeException('no MariaDB password yet');
    $port = (int) (ini_get('mysqli.default_port') ?: 3306);
    $pdo = new PDO("mysql:host=127.0.0.1;port=$port;charset=utf8mb4", 'root',
                   $secrets->mysqlRootPassword,
                   [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
    $pdo->exec("CREATE DATABASE IF NOT EXISTS app_demo CHARACTER SET utf8mb4");
    $pdo->exec("USE app_demo");
    $pdo->exec("CREATE TABLE IF NOT EXISTS users (id INT PRIMARY KEY AUTO_INCREMENT, name VARCHAR(64))");
    if ((int) $pdo->query("SELECT COUNT(*) FROM users")->fetchColumn() === 0) {
        $pdo->exec("INSERT INTO users (name) VALUES ('alice'),('bob'),('carol')");
    }
} catch (Throwable $e) { $dberr = $e->getMessage(); }

// The two inputs every page reads.
$q    = $_GET['q']    ?? '';
$name = $_GET['name'] ?? '';

// The canonical attack string, so every page can offer a one-click "load the attack" link.
$ATTACK = "?q=" . rawurlencode("' OR '1'='1") . "&name=" . rawurlencode('<script>alert(1)</script>');

// Safe HTML-escape helper (used by the FRAME of every page — not by the vulnerable sinks).
function h($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }
function show_rows($rows) { return $rows ? h(implode(', ', $rows)) : '<em>no rows</em>'; }

// Shared page chrome so the three pages look like one lab.
function page_head($title, $accent) {
    $t = h($title);
    echo <<<HTML
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>$t</title>
<style>
 body{font-family:system-ui,Segoe UI,Arial;max-width:52rem;margin:1.5rem auto;padding:0 1rem;color:#1f2937;line-height:1.5}
 nav a{display:inline-block;margin-right:.75rem;padding:.3rem .7rem;border-radius:.4rem;
   background:#eef2ff;color:#3730a3;text-decoration:none;font-size:.9rem}
 nav a.here{background:$accent;color:#fff}
 h1{font-size:1.4rem;margin:.6rem 0}
 .tag{display:inline-block;padding:.15rem .5rem;border-radius:.3rem;font-size:.8rem;font-weight:700;color:#fff;background:$accent}
 .card{border:1px solid #e5e7eb;border-radius:.6rem;padding:.8rem 1rem;margin:.9rem 0;background:#fff}
 code,pre{font-family:Consolas,Menlo,monospace}
 pre{background:#0f172a;color:#e2e8f0;padding:.8rem 1rem;border-radius:.5rem;overflow:auto;font-size:.85rem}
 pre .bad{color:#fca5a5}.pre .good{color:#86efac}
 .danger{background:#fef2f2;border-color:#fecaca}.safe{background:#f0fdf4;border-color:#bbf7d0}
 .muted{color:#6b7280;font-size:.85rem}
 a.btn{display:inline-block;margin:.2rem .4rem .2rem 0;padding:.45rem .8rem;border-radius:.4rem;
   background:$accent;color:#fff;text-decoration:none;font-weight:600}
</style></head><body>
<nav><a href="index.php">Lab home</a>
<a href="vulnerable.php" class="vuln">Vulnerable page</a>
<a href="secure.php" class="sec">Secure page</a></nav>
HTML;
}
function page_foot() { echo "</body></html>"; }
