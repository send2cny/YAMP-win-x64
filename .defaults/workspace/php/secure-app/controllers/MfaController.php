<?php
// MfaController.php - enrol / disable MFA for the logged-in user.
//
// Setup shows a fresh TOTP secret (and the otpauth:// URI to scan). The secret is only persisted once
// the user proves they can generate a correct code from it, so a mis-scanned secret can't lock them
// out. The stored secret is encrypted at rest (UserRepository::setMfaSecret -> AES-256-GCM).
declare(strict_types=1);

final class MfaController
{
    public function __construct(private UserRepository $repo) {}

    public function setup(Request $req, Response $res): void
    {
        $user = Session::user();
        if ($req->method === "GET") {
            $secret = Totp::generateSecret();
            $_SESSION["mfa_setup_secret"] = $secret;         // tentative, confirmed below
            $res->setBody(render("mfa-setup", [
                "secret" => $secret,
                "uri"    => Totp::uri($secret, $user),
                "error"  => "",
            ]));
            return;
        }
        $secret = $_SESSION["mfa_setup_secret"] ?? "";
        if ($secret !== "" && Totp::verify($secret, $req->post("code"))) {
            $this->repo->setMfaSecret($user, $secret);
            unset($_SESSION["mfa_setup_secret"]);
            $codes = RecoveryCodes::generate($user);           // show one-time recovery codes now
            AuditLog::write($user, "mfa.enable", "", $req->ip);
            $res->setBody(render("recovery-codes", ["codes" => $codes]));
            return;
        }
        $res->setStatus(422);
        $res->setBody(render("mfa-setup", [
            "secret" => $secret, "uri" => Totp::uri($secret, $user),
            "error"  => "That code didn't match - check your authenticator and try again.",
        ]));
    }

    public function disable(Request $req, Response $res): void
    {
        $user = Session::user();
        $this->repo->clearMfaSecret($user);
        AuditLog::write($user, "mfa.disable", "", $req->ip);
        $res->redirect("/");
    }

    /** Regenerate recovery codes (invalidates the old set). */
    public function codes(Request $req, Response $res): void
    {
        $user = Session::user();
        $codes = RecoveryCodes::generate($user);
        AuditLog::write($user, "mfa.codes.regenerate", "", $req->ip);
        $res->setBody(render("recovery-codes", ["codes" => $codes]));
    }
}
