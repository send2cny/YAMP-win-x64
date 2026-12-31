<?php
// ApiController.php - a RESTful JSON API over the same features, with the same security.
//
// Stateless: no cookies, no CSRF - instead a Bearer token (issued at /api/login, stored hashed,
// expiring). Every endpoint enforces the SAME RBAC as the web app, and the SAME least-privilege DB
// accounts underneath, so the API cannot do more than the UI. Login is rate-limited and lockout-aware,
// honours email verification, and requires the MFA code (TOTP or a recovery code) when MFA is on.
//
//   POST /api/login     {username,password,code?}  -> {token, role, expires_in}
//   POST /api/logout    (Bearer)                   -> revokes the caller's tokens
//   GET  /api/me        (Bearer)                   -> {username, role}
//   GET  /api/accounts  (Bearer: admin|auditor)    -> [ {id,username,role,...} ]
//   POST /api/accounts  (Bearer: admin)            {username,password,role,email,nric}
//   POST /api/role      (Bearer: admin)            {id, role}
//   GET  /api/audit     (Bearer: auditor)          -> recent audit entries
//   POST /api/pii       (Bearer: auditor)          {id} -> decrypted PII (and audits the read)
declare(strict_types=1);

final class ApiController
{
    public function __construct(private UserRepository $repo, private Breach $breach) {}

    public function handle(Request $req): void
    {
        $sub = substr($req->path, 4);                 // strip "/api"
        $route = $req->method . " " . $sub;

        if ($route === "POST /login")  { $this->login($req);  return; }
        // everything else needs a valid bearer token
        $who = $this->auth();
        if ($who === null) { $this->json(401, ["error" => "unauthorized"]); return; }

        switch ($route) {
            case "POST /logout":
                ApiToken::revokeAll($who["username"]);
                AuditLog::write($who["username"], "api.logout", "", $req->ip);
                $this->json(200, ["ok" => true]);
                return;
            case "GET /me":
                $this->json(200, ["username" => $who["username"], "role" => $who["role"]]);
                return;
            case "GET /accounts":
                $this->need($who, "account.list");
                $this->json(200, ["accounts" => $this->repo->listAccounts($who["role"])]);
                return;
            case "POST /accounts":
                $this->need($who, "account.create");
                $this->createAccount($req, $who);
                return;
            case "POST /role":
                $this->need($who, "role.change");
                $b = $this->body();
                $role = in_array($b["role"] ?? "", ["user", "admin", "auditor"], true) ? $b["role"] : "user";
                $this->repo->changeRole((int)($b["id"] ?? 0), $role);
                AuditLog::write($who["username"], "api.role.change", "id=" . (int)($b["id"] ?? 0), $req->ip, "-> $role");
                $this->json(200, ["ok" => true]);
                return;
            case "GET /audit":
                $this->need($who, "audit.read");
                $this->json(200, ["audit" => AuditLog::recent(100)]);
                return;
            case "POST /pii":
                $this->need($who, "pii.read");
                $id = (int)($this->body()["id"] ?? 0);
                AuditLog::write($who["username"], "api.pii.read", "id=$id", $req->ip);
                $this->json(200, ["pii" => $this->repo->decryptPii($id)]);
                return;
            default:
                $this->json(404, ["error" => "not found"]);
        }
    }

    private function login(Request $req): void
    {
        if (!RateLimit::allow("api.login", $req->ip, 10, 600)) {
            $this->json(429, ["error" => "rate limited"]); return;
        }
        $b = $this->body();
        $username = (string)($b["username"] ?? "");
        if (!Validator::ok("username", $username)) { $this->json(401, ["error" => "invalid credentials"]); return; }
        if (Throttle::lockedFor($username) > 0) { $this->json(429, ["error" => "locked out"]); return; }
        $row = $this->repo->findForLogin($username);
        if (!$row || !Password::verify((string)($b["password"] ?? ""), $row["pw_hash"])) {
            Throttle::fail($username);
            AuditLog::write($username, "api.login.fail", "", $req->ip);
            $this->json(401, ["error" => "invalid credentials"]); return;
        }
        if (!$row["email_verified"]) { $this->json(403, ["error" => "email not verified"]); return; }
        if ($row["mfa_secret"] !== "") {                          // MFA required
            $secret = $this->repo->getMfaSecret($username);
            $code = (string)($b["code"] ?? "");
            $ok = ($code !== "" && Totp::verify($secret, $code)) || RecoveryCodes::consume($username, $code);
            if (!$ok) { $this->json(401, ["error" => "mfa_required"]); return; }
        }
        Throttle::reset($username);
        $token = ApiToken::issue($username, 86400);
        AuditLog::write($username, "api.login.ok", "", $req->ip, "role=" . $row["role"]);
        $this->json(200, ["token" => $token, "role" => $row["role"], "expires_in" => 86400]);
    }

    private function createAccount(Request $req, array $who): void
    {
        $b = $this->body();
        $fields = [
            "username" => (string)($b["username"] ?? ""),
            "email"    => (string)($b["email"] ?? ""),
            "nric"     => (string)($b["nric"] ?? ""),
            "password" => (string)($b["password"] ?? ""),
        ];
        $errors = Validator::check($fields);
        if (!isset($errors["password"]) && $this->breach->isWeak($fields["password"])) {
            $errors["password"] = "weak or breached password";
        }
        if ($errors) { $this->json(422, ["errors" => $errors]); return; }
        $role = in_array($b["role"] ?? "", ["user", "admin", "auditor"], true) ? $b["role"] : "user";
        $this->repo->create($fields["username"], $fields["password"], $role, $fields["email"], $fields["nric"]);
        AuditLog::write($who["username"], "api.account.create", $fields["username"], $req->ip, "role=$role");
        $this->json(201, ["ok" => true, "username" => $fields["username"]]);
    }

    private function need(array $who, string $action): void
    {
        if (!Rbac::can($who["role"], $action)) {
            $this->json(403, ["error" => "forbidden"]);
            exit;
        }
    }

    private function auth(): ?array
    {
        $hdr = $_SERVER["HTTP_AUTHORIZATION"] ?? "";
        if ($hdr === "" && function_exists("getallheaders")) {
            foreach (getallheaders() as $k => $v) {
                if (strcasecmp($k, "Authorization") === 0) { $hdr = $v; break; }
            }
        }
        if (!preg_match('/^Bearer\s+([0-9a-f]{64})$/i', trim($hdr), $m)) {
            return null;
        }
        return ApiToken::resolve($m[1]);
    }

    private function body(): array
    {
        $raw = file_get_contents("php://input") ?: "";
        $json = json_decode($raw, true);
        return is_array($json) ? $json : $_POST;
    }

    private function json(int $status, array $data): void
    {
        http_response_code($status);
        header("Content-Type: application/json");
        header("X-Content-Type-Options: nosniff");
        echo json_encode($data);
    }
}
