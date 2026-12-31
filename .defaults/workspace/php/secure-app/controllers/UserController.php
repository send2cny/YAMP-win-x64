<?php
// UserController.php - the CRUD controller, gated by RBAC (Authorization) and audited (Accounting).
//
// Each action asks Rbac::requireCan() BEFORE it does anything, so authorization is explicit and
// uniform. The database grants back these same limits up (admin literally cannot SELECT PII), so a
// bug here is still contained. Note that even reading PII is itself an audited event.
declare(strict_types=1);

final class UserController
{
    public function __construct(private UserRepository $repo) {}

    /** Landing page - everyone sees their own record and the actions their role allows. */
    public function home(Request $req, Response $res): void
    {
        $me = $this->repo->selfRecord(Session::user() ?? "");
        if ($me && ($me["mfa"] ?? false)) {
            $me["recovery"] = RecoveryCodes::remaining(Session::user());
        }
        $res->setBody(render("list", [
            "me" => $me,
            "role" => Session::role(),
            "accounts" => Rbac::can(Session::role(), "account.list") ? $this->repo->listAccounts(Session::role()) : [],
            "audit" => Rbac::can(Session::role(), "audit.read") ? AuditLog::recent(50) : null,
            "pii" => null,
        ]));
    }

    /** Admin: show the create form / create an account. */
    public function create(Request $req, Response $res): void
    {
        Rbac::requireCan(Session::role(), "account.create");
        if ($req->method === "GET") {
            $res->setBody(render("form", ["errors" => [], "old" => []]));
            return;
        }
        $fields = [
            "username" => $req->post("username"),
            "email"    => $req->post("email"),
            "nric"     => $req->post("nric"),
            "password" => $req->post("password"),
        ];
        $errors = Validator::check($fields);                 // authoritative server-side regex
        if ($errors) {
            $res->setStatus(422);
            $res->setBody(render("form", ["errors" => $errors, "old" => $fields]));
            return;
        }
        $role = in_array($req->post("role"), ["user", "admin", "auditor"], true) ? $req->post("role") : "user";
        $this->repo->create($fields["username"], $fields["password"], $role, $fields["email"], $fields["nric"]);
        AuditLog::write(Session::user(), "account.create", $fields["username"], $req->ip, "role=$role");
        $res->redirect("/");
    }

    /** Admin: set the MOTD login banner. */
    public function motd(Request $req, Response $res): void
    {
        Rbac::requireCan(Session::role(), "motd.set");
        if ($req->method === "GET") {
            $res->setBody(render("motd", ["motd" => Settings::get("motd")]));
            return;
        }
        Settings::set("motd", trim($req->post("motd")));
        AuditLog::write(Session::user(), "motd.set", "", $req->ip);
        $res->redirect("/");
    }

    /** Admin: change a role. */
    public function changeRole(Request $req, Response $res): void
    {
        Rbac::requireCan(Session::role(), "role.change");
        $id = (int) $req->post("id");
        $role = in_array($req->post("role"), ["user", "admin", "auditor"], true) ? $req->post("role") : "user";
        $this->repo->changeRole($id, $role);
        AuditLog::write(Session::user(), "role.change", "id=$id", $req->ip, "-> $role");
        $res->redirect("/");
    }

    /** Auditor: decrypt and view one account's PII (and log that it was viewed). */
    public function pii(Request $req, Response $res): void
    {
        Rbac::requireCan(Session::role(), "pii.read");
        $id = (int) $req->post("id");
        $pii = $this->repo->decryptPii($id);
        AuditLog::write(Session::user(), "pii.read", "id=$id", $req->ip);   // accessing PII is audited
        $res->setBody(render("list", [
            "me" => $this->repo->selfRecord(Session::user() ?? ""),
            "role" => Session::role(),
            "accounts" => $this->repo->listAccounts("auditor"),
            "audit" => AuditLog::recent(50),
            "pii" => $pii,
        ]));
    }
}
