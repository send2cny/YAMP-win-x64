<?php
// ===========================================================================
// SECURE PAGE — the same two features, done right. Localhost teaching demo.
// This is vulnerable.php with the three habits applied: prepared statement,
// output escaping, and input validation. The same attack string does nothing.
// ===========================================================================
require __DIR__ . '/_db.php';
page_head('Secure page — the fixes', '#16a34a');
?>
<h1><span class="tag">SECURE</span> the same features, done right</h1>
<p class="muted">Inputs now: <code>q = <?= h($q) ?></code> &nbsp; <code>name = <?= h($name) ?></code></p>
<p><a class="btn" href="secure.php<?= h($ATTACK) ?>">▶ Load the same attack on this page</a>
   <a class="btn" href="vulnerable.php<?= h($ATTACK) ?>" style="background:#b91c1c">← Back to the vulnerable page</a></p>

<div class="card safe">
<h2>1 · SQL injection → prepared statement</h2>
<?php if ($pdo):
    // ✓ FIXED: the SQL text is fixed and sent SEPARATELY from the value.
    // $q is bound as data, never code — so  ' OR '1'='1  matches no name.
    $stmt = $pdo->prepare("SELECT name FROM users WHERE name = ?");
    $stmt->execute([$q]);
    $rows = $stmt->fetchAll(PDO::FETCH_COLUMN);
?>
  <p>SQL sent to the database (fixed text + bound value):</p>
  <pre>SELECT name FROM users WHERE name = ?   -- value bound separately: <?= h($q) ?></pre>
  <p><b>Result:</b> <?= show_rows($rows) ?> — <b style="color:#16a34a">the injection matched nothing</b></p>
<?php else: ?>
  <p class="muted"><em>Database not reachable — <?= h($dberr) ?></em></p>
<?php endif; ?>
</div>

<div class="card safe">
<h2>2 · Reflected XSS → escape on output</h2>
<?php
  // ✓ FIXED: escape for the HTML context on output, so a <script> is shown, not run.
  echo "<p>Output: " . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . "</p>";
?>
  <p class="muted">No popup — the browser displays the <code>&lt;script&gt;</code> as plain text.</p>
</div>

<div class="card safe">
<h2>3 · Input validation (defence in depth)</h2>
<?php
  // ✓ A real app also rejects input that can't be a valid name (allow-list).
  $valid = (bool) preg_match('/^[A-Za-z][A-Za-z \'\-]{0,63}$/', $name);
?>
  <p>Allow-list check on <code>name</code>: <b><?= $valid ? 'accepted' : 'rejected' ?></b>
     <span class="muted">(pattern: a letter, then letters/space/'/- only)</span></p>
</div>

<div class="card">
<h2>What changed — the exact lines</h2>
<p>Open <code>workspace\php\vulnerable-demo\secure.php</code> in VSCodium and compare with the vulnerable page:</p>
<pre><span class="good">// Fix 1 — prepared statement: value is bound, not glued in</span>
$stmt = $pdo-&gt;prepare("SELECT name FROM users WHERE name = ?");
$stmt-&gt;execute([$q]);

<span class="good">// Fix 2 — escape on output</span>
echo "&lt;p&gt;Output: " . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . "&lt;/p&gt;";

<span class="good">// Fix 3 — validate input against an allow-list</span>
preg_match('/^[A-Za-z][A-Za-z \'\-]{0,63}$/', $name);</pre>
<p class="muted">These fixes hold <b>with the WAF off</b> — that's real security, not just a shield.</p>
</div>
<?php page_foot();
