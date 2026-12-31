<?php
// RegisterController.php - self-service registration with email verification.
//
// A new account is created UNVERIFIED and cannot log in until the emailed link is clicked. To avoid
// user enumeration, the response is the same whether or not the username was already taken.
declare(strict_types=1);

final class RegisterController
{
    public function __construct(private UserRepository $repo, private Mailer $mailer, private Breach $breach) {}

    public function register(Request $req, Response $res): void
    {
        if ($req->method === "GET") {
            $res->setBody(render("register", ["errors" => [], "old" => []]));
            return;
        }
        if (!RateLimit::allow("register", $req->ip, 5, 3600)) {   // 5 sign-ups per IP per hour
            $res->setStatus(429);
            $res->setBody(render("notice", ["title" => "Too many attempts",
                "body" => "Please wait a while before trying to register again."]));
            return;
        }
        $fields = [
            "username" => $req->post("username"),
            "email"    => $req->post("email"),
            "nric"     => $req->post("nric"),
            "password" => $req->post("password"),
        ];
        $errors = Validator::check($fields);                 // authoritative server-side regex
        if (!isset($errors["password"]) && $this->breach->isWeak($fields["password"])) {
            $errors["password"] = "This password is common or appears in breach lists - choose another.";
        }
        if ($errors) {
            $res->setStatus(422);
            $res->setBody(render("register", ["errors" => $errors, "old" => $fields]));
            return;
        }
        if (!$this->repo->exists($fields["username"])) {     // only really create if free...
            $this->repo->register($fields["username"], $fields["password"], $fields["email"], $fields["nric"]);
            $token = Tokens::issue("verify", $fields["username"], 86400);     // 24 h
            $link = appBaseUrl() . "/verify?token=" . $token;
            $this->mailer->send($fields["email"], "Verify your account",
                "Welcome. Confirm your account within 24 hours:\n\n$link\n");
            AuditLog::write($fields["username"], "account.register", "", $req->ip);
        }
        // ...but always show the same message (no enumeration)
        $res->setBody(render("notice", [
            "title" => "Check your email",
            "body"  => "If that username was available, we've sent a verification link. "
                     . "In this kit the email is written to data/secure-app-outbox/.",
        ]));
    }

    public function verify(Request $req, Response $res): void
    {
        $username = Tokens::consume("verify", $req->get("token"));
        if ($username === null) {
            $res->setStatus(400);
            $res->setBody(render("notice", ["title" => "Link invalid or expired",
                "body" => "Please register again or request a new link."]));
            return;
        }
        $this->repo->markEmailVerified($username);
        AuditLog::write($username, "account.verify", "", $req->ip);
        $res->setBody(render("notice", ["title" => "Email verified",
            "body" => "Your account is verified. You can now sign in."]));
    }
}
