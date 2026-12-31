<?php
// PasswordResetController.php - password recovery by emailed, single-use, expiring link.
//
// "Forgot" always returns the same message (no user enumeration). The reset link carries a random
// token whose SHA-256 is stored; it works once and expires in an hour. The new password is validated
// by the same policy as everywhere else, and the change is audited.
declare(strict_types=1);

final class PasswordResetController
{
    public function __construct(private UserRepository $repo, private Mailer $mailer, private Breach $breach) {}

    public function forgot(Request $req, Response $res): void
    {
        if ($req->method === "GET") {
            $res->setBody(render("reset-request", ["sent" => false]));
            return;
        }
        if (!RateLimit::allow("forgot", $req->ip, 5, 3600)) {    // throttle reset-email requests
            $res->setStatus(429);
            $res->setBody(render("reset-request", ["sent" => true]));   // same message, no enumeration
            return;
        }
        $username = $req->post("username");
        if (Validator::ok("username", $username) && $this->repo->exists($username)) {
            $me = $this->repo->selfRecord($username);
            $token = Tokens::issue("reset", $username, 3600);                 // 1 h
            $link = appBaseUrl() . "/reset?token=" . $token;
            $this->mailer->send($me["email"] ?: "unknown", "Password reset",
                "A password reset was requested. This link works once, within 1 hour:\n\n$link\n"
                . "If this wasn't you, ignore this email.\n");
            AuditLog::write($username, "password.reset.request", "", $req->ip);
        }
        $res->setBody(render("reset-request", ["sent" => true]));            // same message either way
    }

    public function reset(Request $req, Response $res): void
    {
        if ($req->method === "GET") {
            $res->setBody(render("reset-form", ["token" => $req->get("token"), "error" => ""]));
            return;
        }
        $token = $req->post("token");
        $password = $req->post("password");
        if (!Validator::ok("password", $password)) {
            $res->setStatus(422);
            $res->setBody(render("reset-form", ["token" => $token,
                "error" => Validator::rules()["password"]["message"]]));
            return;
        }
        if ($this->breach->isWeak($password)) {
            $res->setStatus(422);
            $res->setBody(render("reset-form", ["token" => $token,
                "error" => "This password is common or appears in breach lists - choose another."]));
            return;
        }
        $username = Tokens::consume("reset", $token);        // single-use + expiry enforced here
        if ($username === null) {
            $res->setStatus(400);
            $res->setBody(render("notice", ["title" => "Link invalid or expired",
                "body" => "Request a new reset link."]));
            return;
        }
        $this->repo->setPassword($username, $password);
        AuditLog::write($username, "password.reset.done", "", $req->ip);
        $res->setBody(render("notice", ["title" => "Password changed",
            "body" => "You can now sign in with your new password."]));
    }
}
