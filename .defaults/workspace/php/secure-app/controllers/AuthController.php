<?php
// AuthController.php - Authentication with lockout and a second factor (MFA).
//
// Order of checks on login: (1) is the account locked out (brute-force defence)? (2) is the password
// correct? (3) is the email verified? (4) does the account have MFA? If so, hold the session in a
// "pending" state and demand a TOTP code before completing login. Every outcome is audited.
declare(strict_types=1);

final class AuthController
{
    public function __construct(private UserRepository $repo) {}

    public function login(Request $req, Response $res): void
    {
        if ($req->method === "GET") {
            $res->setBody(render("login", ["error" => ""]));
            return;
        }
        $username = $req->post("username");
        $password = $req->post("password");

        if (!Validator::ok("username", $username)) {
            $res->setBody(render("login", ["error" => "Invalid credentials."]));
            return;
        }
        if (($wait = Throttle::lockedFor($username)) > 0) {
            AuditLog::write($username, "login.locked", "", $req->ip);
            $res->setStatus(429);
            $res->setBody(render("login", ["error" => "Too many attempts. Try again in "
                . ceil($wait / 60) . " min."]));
            return;
        }
        $row = $this->repo->findForLogin($username);
        if (!$row || !Password::verify($password, $row["pw_hash"])) {
            Throttle::fail($username);
            AuditLog::write($username, "login.fail", "", $req->ip);
            $res->setStatus(401);
            $res->setBody(render("login", ["error" => "Invalid credentials."]));   // generic on purpose
            return;
        }
        if (!$row["email_verified"]) {
            AuditLog::write($username, "login.unverified", "", $req->ip);
            $res->setBody(render("login", ["error" => "Please verify your email before signing in."]));
            return;
        }
        Throttle::reset($username);

        if ($row["mfa_secret"] !== "") {                     // MFA enabled -> demand the second factor
            Session::beginMfa($row["username"], $row["role"]);
            $res->redirect("/mfa");
            return;
        }
        Session::login($row["username"], $row["role"]);
        AuditLog::write($username, "login.ok", "", $req->ip, "role=" . $row["role"]);
        $res->redirect("/");
    }

    public function mfaChallenge(Request $req, Response $res): void
    {
        $pending = Session::pendingUser();
        if ($pending === null) {
            $res->redirect("/login");
            return;
        }
        if ($req->method === "GET") {
            $res->setBody(render("mfa-challenge", ["error" => ""]));
            return;
        }
        $secret = $this->repo->getMfaSecret($pending);
        $code = $req->post("code");
        $byTotp = $secret !== "" && Totp::verify($secret, $code);
        $byRecovery = !$byTotp && RecoveryCodes::consume($pending, $code);  // fallback: one-time code
        if ($byTotp || $byRecovery) {
            Session::completeMfa();
            AuditLog::write($pending, "login.ok", "", $req->ip, $byRecovery ? "mfa-recovery" : "mfa");
            $res->redirect("/");
            return;
        }
        AuditLog::write($pending, "mfa.fail", "", $req->ip);
        $res->setStatus(401);
        $res->setBody(render("mfa-challenge", ["error" => "Incorrect code."]));
    }

    public function logout(Request $req, Response $res): void
    {
        AuditLog::write(Session::user() ?? "?", "logout", "", $req->ip);
        Session::logout();
        $res->redirect("/login");
    }
}
