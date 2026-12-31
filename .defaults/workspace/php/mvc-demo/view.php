<?php
// VIEW - presentation only (PHP MVC sample).
// Escapes every value with htmlspecialchars, so output is XSS-safe - the opposite of the vulnerable
// web-demo. The view never touches the database.
declare(strict_types=1);

function e(string $s): string { return htmlspecialchars($s, ENT_QUOTES, "UTF-8"); }

function render_users(array $users): string
{
    $rows = "";
    foreach ($users as $u) {
        $id = (int)$u["id"];
        $rows .= "<tr><td>$id</td><td>" . e($u["name"]) . "</td><td>" . e($u["email"]) . "</td>"
            . "<td><form method='post' action='/delete/$id'><button>delete</button></form></td></tr>";
    }
    return "<!doctype html><meta charset='utf-8'><title>Users &middot; MVC + ORM (PHP)</title>
<body style='font-family:system-ui;max-width:40rem;margin:2rem auto'>
  <h1>Users</h1>
  <p style='color:#555'>PHP &middot; front controller &middot; PDO (model) &middot; escaped template (view) &middot; MariaDB</p>
  <table border='1' cellpadding='6' style='border-collapse:collapse;width:100%'>
    <tr><th>ID</th><th>Name</th><th>Email</th><th></th></tr>$rows
  </table>
  <h2>Add a user</h2>
  <form method='post' action='/create'>
    <input name='name' placeholder='Name' required>
    <input name='email' placeholder='Email' type='email' required>
    <button>Add</button>
  </form>
</body>";
}
