<?php
$checks = ['mysqli', 'pdo_mysql', 'openssl', 'mbstring', 'curl', 'gd', 'intl', 'zip'];
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>YAMP</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'%3E%3Cpath d='M48 56 Q48 40 64 40 L192 40 Q208 40 208 56 L208 150 Q208 198 128 230 Q48 198 48 150 Z' fill='%23312e81' stroke='%234f46e5' stroke-width='8'/%3E%3Cpath d='M104 100 L84 128 L104 156 M152 100 L172 128 L152 156 M146 92 L110 164' fill='none' stroke='white' stroke-width='13' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<style>
body { font: 16px/1.5 "Segoe UI", system-ui, sans-serif; max-width: 40rem; margin: 3rem auto; padding: 0 1rem; color: #1c2430; }
td, th { text-align: left; padding: .25rem 1.5rem .25rem 0; }
.brand { display: flex; align-items: center; gap: 12px; margin-bottom: 1rem; }
.brand .name { font-size: 22px; font-weight: 600; color: #312e81; letter-spacing: .5px; }
.brand .tag { font-size: 12px; letter-spacing: 2px; color: #4f46e5; }
</style>
</head>
<body>
<div class="brand">
  <svg width="40" height="40" viewBox="0 0 256 256" aria-hidden="true">
    <path d="M48 56 Q48 40 64 40 L192 40 Q208 40 208 56 L208 150 Q208 198 128 230 Q48 198 48 150 Z" fill="#312e81" stroke="#4f46e5" stroke-width="8"/>
    <path d="M104 100 L84 128 L104 156 M152 100 L172 128 L152 156 M146 92 L110 164" fill="none" stroke="#fff" stroke-width="13" stroke-linecap="round" stroke-linejoin="round"/>
  </svg>
  <div><div class="name">YAMP</div><div class="tag">SECURE CODING STACK</div></div>
</div>
<h1>Your server is running</h1>
<p>PHP <?= htmlspecialchars(PHP_VERSION) ?>. Replace <code>www/index.php</code> with your own site.</p>
<p><a href="/phpmyadmin/">phpMyAdmin</a> (user <code>root</code>; run <code>stack password</code> to see the password)</p>
<table>
<tr><th>Extension</th><th>Loaded</th></tr>
<?php foreach ($checks as $name): ?>
<tr><td><?= $name ?></td><td><?= extension_loaded($name) ? 'yes' : 'no' ?></td></tr>
<?php endforeach ?>
</table>
</body>
</html>
