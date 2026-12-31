<?php
// index.php - the single FRONT CONTROLLER (MVC entry point).
//
// Every request enters here. We wire the middleware pipeline (security headers -> CSRF -> auth), then
// dispatch to a controller. No business logic or SQL lives in this file - that is the point of MVC:
// the controller orchestrates, the model (UserRepository) owns the data, the view renders the output.
//
// Run it quickly with the kit's PHP:
//     python stack.py shell
//     php -S localhost:8088 -t workspace\php\secure-app\public
// or point Apache's document root at the  public\  folder (never at the app root).
declare(strict_types=1);

$APP = dirname(__DIR__);
foreach (["src/Database", "src/Crypto", "src/Validator", "src/Password", "src/Rbac", "src/Http",
          "src/Totp", "src/Throttle", "src/Tokens", "src/Mailer", "src/RecoveryCodes", "src/Breach",
          "src/RateLimit", "src/Settings", "src/ApiToken",
          "models/UserRepository", "models/AuditLog",
          "controllers/AuthController", "controllers/UserController",
          "controllers/RegisterController", "controllers/PasswordResetController",
          "controllers/MfaController", "controllers/ApiController"] as $f) {
    require "$APP/$f.php";
}

// Let the built-in server serve real static files (app.css, validate.js) itself.
if (php_sapi_name() === "cli-server") {
    $file = __DIR__ . (parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH) ?: "");
    if (is_file($file)) {
        return false;
    }
}

// ---- tiny view helpers (escaping is mandatory - this is the XSS defence) ----------------------------
function e(mixed $s): string { return htmlspecialchars((string) $s, ENT_QUOTES, "UTF-8"); }
function render(string $tpl, array $data = []): string
{
    $APP = dirname(__DIR__);
    extract($data, EXTR_SKIP);
    ob_start(); include "$APP/views/$tpl.php"; $content = ob_get_clean();
    ob_start(); include "$APP/views/layout.php"; return ob_get_clean();
}
function appBaseUrl(): string
{
    $https = (($_SERVER["HTTPS"] ?? "") !== "") || (($_SERVER["SERVER_PORT"] ?? "") === "443");
    return ($https ? "https" : "http") . "://" . ($_SERVER["HTTP_HOST"] ?? "localhost:8088");
}

// ---- boot: database, accounts, demo seed, session ---------------------------------------------------
try {
    Database::bootstrap();
} catch (Throwable $ex) {
    http_response_code(503);
    exit("Cannot reach MariaDB - start it in YAMP. (" . e($ex->getMessage()) . ")");
}
$crypto = new Crypto("$APP/../../../data/secure-app-keys");   // keys live under the kit's data\ (0600)
$repo = new UserRepository($crypto);
$mailer = new Mailer("$APP/../../../data/secure-app-outbox"); // dev: writes .eml files you can open
$breach = new Breach("$APP/resources/common-passwords.txt", false); // HIBP off by default (managed net)

if ((int) Database::as("user")->query("SELECT COUNT(*) FROM app_account")->fetchColumn() === 0) {
    // one-time demo seed; password meets the policy. Change these in a real deployment.
    $repo->create("admin1",   "Passw0rd!2345", "admin",   "admin1@example.sg",   "S1234567A");
    $repo->create("user1",    "Passw0rd!2345", "user",    "user1@example.sg",    "S2345678E");
    $repo->create("auditor1", "Passw0rd!2345", "auditor", "auditor1@example.sg", "S3456789F");
}

Session::start();
$req = new Request();
$res = new Response();

// ---- routes -----------------------------------------------------------------------------------------
// Stateless JSON API: bearer tokens, no session/CSRF. Handle before the web pipeline.
if (str_starts_with($req->path, "/api/")) {
    (new ApiController($repo, $breach))->handle($req);
    exit;
}

$auth = new AuthController($repo);
$users = new UserController($repo);
$reg = new RegisterController($repo, $mailer, $breach);
$pwr = new PasswordResetController($repo, $mailer, $breach);
$mfa = new MfaController($repo);
$routes = [
    "GET /"            => [$users, "home"],
    "GET /login"       => [$auth, "login"],
    "POST /login"      => [$auth, "login"],
    "POST /logout"     => [$auth, "logout"],
    "GET /create"      => [$users, "create"],
    "POST /create"     => [$users, "create"],
    "POST /role"       => [$users, "changeRole"],
    "POST /pii"        => [$users, "pii"],
    "GET /register"    => [$reg, "register"],
    "POST /register"   => [$reg, "register"],
    "GET /verify"      => [$reg, "verify"],
    "GET /forgot"      => [$pwr, "forgot"],
    "POST /forgot"     => [$pwr, "forgot"],
    "GET /reset"       => [$pwr, "reset"],
    "POST /reset"      => [$pwr, "reset"],
    "GET /mfa"         => [$auth, "mfaChallenge"],   // second-factor step (pending login)
    "POST /mfa"        => [$auth, "mfaChallenge"],
    "GET /mfa/setup"   => [$mfa, "setup"],           // requires login
    "POST /mfa/setup"  => [$mfa, "setup"],
    "POST /mfa/disable" => [$mfa, "disable"],
    "POST /mfa/codes"  => [$mfa, "codes"],           // regenerate recovery codes
    "GET /motd"        => [$users, "motd"],          // admin: set login banner
    "POST /motd"       => [$users, "motd"],
];

// /rules exports the canonical regex so the front end validates with the exact same patterns.
if ($req->method === "GET" && $req->path === "/rules") {
    header("Content-Type: application/json");
    echo json_encode(Validator::rules());
    exit;
}

$controller = $routes[$req->method . " " . $req->path] ?? null;
$dispatch = $controller
    ? fn(Request $rq, Response $rs) => $controller($rq, $rs)
    : function (Request $rq, Response $rs) { $rs->setStatus(404); $rs->setBody("404 Not Found"); };

// ---- middleware pipeline: GET request -> SET protections -> controller -------------------------------
Middleware::run(
    [
        [Middleware::class, "securityHeaders"],
        [Middleware::class, "csrf"],
        Middleware::auth(["/login", "/register", "/verify", "/forgot", "/reset", "/mfa"]),
    ],
    $req, $res, $dispatch
);
$res->send();
