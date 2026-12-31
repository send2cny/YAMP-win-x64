<?php
// ===========================================================================
// VULNERABLE PAGE — TEACHING ONLY. Localhost. Never expose; never copy this.
// This page does the WRONG thing on purpose, so students see the attack work
// (with the WAF off). Open it in VSCodium next to secure.php to compare.
// ===========================================================================
require __DIR__ . '/_db.php';
page_head('Vulnerable page — SQLi + XSS', '#b91c1c');
?>
<h1><span class="tag">VULNERABLE</span> SQL injection + reflected XSS</h1>
<p class="muted">Inputs now: <code>q = <?= h($q) ?></code> &nbsp; <code>name = <?= h($name) ?></code></p>
<p><a class="btn" href="vulnerable.php<?= h($ATTACK) ?>">▶ Load the attack on this page</a>
   <a class="btn" href="secure.php<?= h($ATTACK) ?>" style="background:#16a34a">Compare: same attack on the secure page →</a></p>

<div class="card danger">
<h2>1 · SQL injection (OWASP A03)</h2>
<?php if ($pdo):
    // ⚠ VULNERABLE: the user's input is glued straight into the SQL text.
    // With  ?q=' OR '1'='1  the WHERE is always true, so EVERY row comes back.
    $sql  = "SELECT name FROM users WHERE name = '$q'";
    try { $rows = $pdo->query($sql)->fetchAll(PDO::FETCH_COLUMN); }
    catch (Throwable $e) { $rows = []; }
?>
  <p>SQL actually sent to the database:</p>
  <pre><?= h($sql) ?></pre>
  <p><b>Result:</b> <?= show_rows($rows) ?>
     <?= (count($rows) > 1) ? '— <b style="color:#b91c1c">injection succeeded: every user leaked</b>' : '' ?></p>
<?php else: ?>
  <p class="muted"><em>Database not reachable — <?= h($dberr) ?></em></p>
<?php endif; ?>
</div>

<div class="card danger">
<h2>2 · Reflected XSS (OWASP A03)</h2>
<?php
  // ⚠ VULNERABLE: the user's input is echoed into the page with no escaping,
  // so  ?name=<script>alert(1)</script>  actually runs in the browser.
  echo "<p>Output: $name</p>";
?>
  <p class="muted">With the XSS payload loaded, you'll see an <code>alert(1)</code> box pop (browser only).</p>
</div>

<div class="card">
<h2>Why this page is unsafe — the exact lines</h2>
<p>Open <code>workspace\php\vulnerable-demo\vulnerable.php</code> in VSCodium and find these:</p>
<pre><span class="bad">// SQL injection — input concatenated into the query string</span>
$sql = "SELECT name FROM users WHERE name = '$q'";      // ← the bug
$rows = $pdo->query($sql)->fetchAll(PDO::FETCH_COLUMN);

<span class="bad">// Reflected XSS — input echoed without escaping</span>
echo "&lt;p&gt;Output: $name&lt;/p&gt;";                        // ← the bug</pre>
<p class="muted">Now open the <a href="secure.php<?= h($ATTACK) ?>">Secure page</a> — same inputs, the two fixes applied.</p>
</div>
<?php page_foot();
