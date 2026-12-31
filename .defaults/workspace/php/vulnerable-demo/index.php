<?php
// Landing page for the SQLi/XSS lab. Links to the two pages students compare.
require __DIR__ . '/_db.php';
page_head('OWASP SQLi / XSS lab', '#3730a3');
?>
<h1>SQL injection &amp; XSS lab — vulnerable vs. secure</h1>
<p style="background:#fff7ed;border:1px solid #fed7aa;padding:.5rem .8rem;border-radius:.5rem">
  <b>Intentionally vulnerable. Teaching only. Localhost.</b> Never expose this to a network,
  and never copy the vulnerable patterns into real code.</p>

<?php if (!$pdo): ?>
<p style="color:#b91c1c"><b>Database not reachable</b> — <?= h($dberr) ?>. Start the stack, then reload.</p>
<?php endif; ?>

<p>Two pages share the same two features and the same inputs. They differ only in <i>how</i> they
   handle your input — that difference is the whole lesson.</p>
<p>
  <a class="btn" style="background:#b91c1c" href="vulnerable.php<?= h($ATTACK) ?>">Open the Vulnerable page (with the attack) ▶</a>
  <a class="btn" style="background:#16a34a" href="secure.php<?= h($ATTACK) ?>">Open the Secure page (same attack) ▶</a>
</p>
<p class="muted">Tip: open each in its own browser tab, then open both files in VSCodium side by side.</p>

<div class="card">
<h2>The attack string</h2>
<pre>?q=' OR '1'='1&amp;name=&lt;script&gt;alert(1)&lt;/script&gt;</pre>
<p><code>' OR '1'='1</code> is <b>SQL injection</b>; <code>&lt;script&gt;…</code> is <b>reflected XSS</b>.
   The browser percent-encodes these in the address bar — that's the same attack.</p>
</div>

<div class="card">
<h2>Where the WAF fits</h2>
<p>The firewall sits <b>in front of Apache</b>: Browser → <b>[WAF checks the request]</b> → Apache → PHP → MariaDB.
   It blocks the attack <i>pattern</i> before PHP runs, whether or not the code is safe.</p>
<table border="0" cellpadding="8" style="border-collapse:collapse;width:100%">
  <tr><th></th><th style="color:#b91c1c">Vulnerable page</th><th style="color:#16a34a">Secure page</th></tr>
  <tr><td><b>WAF off</b></td>
      <td style="background:#fef2f2">Attack works — all users leaked, alert pops</td>
      <td style="background:#f0fdf4">Attack neutralised by the code</td></tr>
  <tr><td><b>WAF blocking</b></td>
      <td style="background:#fff7ed">403 Forbidden — shielded, but bug still there</td>
      <td style="background:#fff7ed">403 Forbidden — blocked even though code was safe</td></tr>
</table>
<p class="muted">Lesson: WAF = a shield that buys time (defence in depth); fixing the code = the real control.
   Toggle it with <code>python stack.py waf off</code> / <code>waf block</code>, then Stop all → Start all.</p>
</div>
<?php page_foot();
