<?php
// Http.php - the request/response objects, secure sessions, and the MIDDLEWARE pipeline.
//
// "Middleware get/set" in practice: each middleware GETS what it needs from the Request and SETS
// protections on the Response (or the session) before the controller runs. Cross-cutting security
// lives here, once, instead of being copied into every controller:
//   * SecurityHeaders middleware  -> SETS CSP, HSTS, anti-clickjacking, nosniff.
//   * Csrf middleware             -> GETS the token from the request, validates it, SETS a fresh one.
//   * Auth middleware             -> GETS the session user, SETS a redirect if the route needs login.
// This is the "proper AAA" plumbing: Authentication (login), Authorization (Rbac in controllers),
// Accounting (every action is audited) - all hung off a hardened session.
declare(strict_types=1);

final class Request
{
    public string $method;
    public string $path;
    public string $ip;
    public function __construct()
    {
        $this->method = $_SERVER["REQUEST_METHOD"] ?? "GET";
        $this->path   = parse_url($_SERVER["REQUEST_URI"] ?? "/", PHP_URL_PATH) ?: "/";
        $this->ip     = $_SERVER["REMOTE_ADDR"] ?? "";
    }
    public function get(string $k, string $default = ""): string  { return (string)($_GET[$k]  ?? $default); }
    public function post(string $k, string $default = ""): string { return (string)($_POST[$k] ?? $default); }
}

final class Response
{
    private int $status = 200;
    private array $headers = [];
    private string $body = "";
    public function setStatus(int $s): void            { $this->status = $s; }
    public function setHeader(string $k, string $v): void { $this->headers[$k] = $v; }
    public function setBody(string $b): void            { $this->body = $b; }
    public function redirect(string $to): void          { $this->setStatus(302); $this->setHeader("Location", $to); }
    public function send(): void
    {
        http_response_code($this->status);
        foreach ($this->headers as $k => $v) {
            header("$k: $v");
        }
        echo $this->body;
    }
}

final class Session
{
    public const IDLE = 900;        // 15 min inactivity
    public const ABSOLUTE = 28800;  // 8 h hard cap

    public static function start(): void
    {
        $https = (($_SERVER["HTTPS"] ?? "") !== "") || (($_SERVER["SERVER_PORT"] ?? "") === "443");
        session_set_cookie_params([
            "lifetime" => 0, "path" => "/", "httponly" => true,
            "secure" => $https,         // MUST be true in production (serve over HTTPS)
            "samesite" => "Strict",     // blocks cross-site cookie sending (CSRF defence in depth)
        ]);
        session_start();
        $now = time();
        if (isset($_SESSION["last"]) && $now - $_SESSION["last"] > self::IDLE) { self::destroy(); session_start(); }
        if (isset($_SESSION["born"]) && $now - $_SESSION["born"] > self::ABSOLUTE) { self::destroy(); session_start(); }
        $_SESSION["last"] = $now;
        if (empty($_SESSION["csrf"])) { $_SESSION["csrf"] = bin2hex(random_bytes(32)); }
    }

    public static function login(string $username, string $role): void
    {
        session_regenerate_id(true);           // new ID on privilege change - defeats session fixation
        $_SESSION["user"] = $username;
        $_SESSION["role"] = $role;
        $_SESSION["born"] = time();
    }

    // Password verified but MFA still owed: hold the identity in a short-lived "pending" slot. The
    // user is NOT logged in until the second factor is confirmed.
    public static function beginMfa(string $username, string $role): void
    {
        $_SESSION["pending_user"] = $username;
        $_SESSION["pending_role"] = $role;
        $_SESSION["pending_at"]   = time();
    }
    public static function pendingUser(): ?string
    {
        return (isset($_SESSION["pending_at"]) && time() - $_SESSION["pending_at"] < 300)
            ? ($_SESSION["pending_user"] ?? null) : null;
    }
    public static function completeMfa(): void
    {
        $u = $_SESSION["pending_user"]; $r = $_SESSION["pending_role"];
        unset($_SESSION["pending_user"], $_SESSION["pending_role"], $_SESSION["pending_at"]);
        self::login($u, $r);
    }
    public static function cancelMfa(): void
    {
        unset($_SESSION["pending_user"], $_SESSION["pending_role"], $_SESSION["pending_at"]);
    }
    public static function logout(): void      { self::destroy(); }
    public static function user(): ?string     { return $_SESSION["user"] ?? null; }
    public static function role(): string      { return $_SESSION["role"] ?? ""; }
    public static function csrf(): string      { return $_SESSION["csrf"] ?? ""; }
    public static function csrfValid(string $t): bool { return $t !== "" && hash_equals($_SESSION["csrf"] ?? "", $t); }
    private static function destroy(): void
    {
        $_SESSION = [];
        if (ini_get("session.use_cookies")) {
            setcookie(session_name(), "", time() - 3600, "/");
        }
        session_destroy();
    }
}

final class Middleware
{
    /** Run the pipeline; each layer is fn(Request,Response,callable $next). */
    public static function run(array $layers, Request $req, Response $res, callable $controller): void
    {
        $runner = array_reduce(
            array_reverse($layers),
            fn($next, $layer) => fn($rq, $rs) => $layer($rq, $rs, $next),
            fn($rq, $rs) => $controller($rq, $rs)
        );
        $runner($req, $res);
    }

    public static function securityHeaders(Request $req, Response $res, callable $next): void
    {
        $res->setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'");
        $res->setHeader("X-Content-Type-Options", "nosniff");
        $res->setHeader("X-Frame-Options", "DENY");                 // no clickjacking
        $res->setHeader("Referrer-Policy", "no-referrer");
        $res->setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        $next($req, $res);
    }

    public static function csrf(Request $req, Response $res, callable $next): void
    {
        if ($req->method === "POST" && !Session::csrfValid($req->post("_csrf"))) {
            $res->setStatus(419);
            $res->setBody("419 - CSRF token missing or invalid.");
            return;                                                  // stop: do not reach the controller
        }
        $next($req, $res);
    }

    /** Factory: require a logged-in session for everything except the paths in $public. */
    public static function auth(array $public): callable
    {
        return function (Request $req, Response $res, callable $next) use ($public) {
            if (!in_array($req->path, $public, true) && Session::user() === null) {
                $res->redirect("/login");
                return;
            }
            $next($req, $res);
        };
    }
}
