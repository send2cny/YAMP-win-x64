<?php
// CONTROLLER + entry point (PHP MVC sample).
//
// A compact Model-View-Controller app on the kit's MariaDB. The controller (this front controller)
// takes the request, calls the model (model.php) for data, and hands the result to the view
// (view.php). No SQL or HTML lives here - that separation is the point of MVC.
//
// PDO_mysql is built into PHP, so there is nothing to install (python stack.py deps php confirms).
// Run with Apache (put this folder under your web root) or, for a quick try:
//   php -S localhost:8002 workspace/php/mvc-demo/index.php
// then open  http://localhost:8102/
declare(strict_types=1);
require __DIR__ . "/model.php";
require __DIR__ . "/view.php";

$path = parse_url($_SERVER["REQUEST_URI"] ?? "/", PHP_URL_PATH);
$method = $_SERVER["REQUEST_METHOD"] ?? "GET";

try {
    $users = new Users();
    if ($method === "POST" && $path === "/create") {
        $users->add($_POST["name"] ?? "", $_POST["email"] ?? "");
        header("Location: /", true, 302);
        exit;
    }
    if ($method === "POST" && preg_match("#^/delete/(\d+)$#", $path, $m)) {
        $users->delete((int)$m[1]);
        header("Location: /", true, 302);
        exit;
    }
    echo render_users($users->all());           // GET / -> list
} catch (Throwable $ex) {
    http_response_code(200);
    echo "<p>Cannot reach MariaDB: " . e($ex->getMessage()) . "</p>"
        . "<p>Start MariaDB in YAMP; PDO_mysql is already built into PHP.</p>";
}
