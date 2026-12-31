# YAMP Tools Walkthrough

A hands-on tour of every tool the kit installs: **Git → GitHub**, **VSCodium**, running **PHP /
Python / Node.js / Java**, and **MariaDB**. Students work through this once (early in the course, after
Block 2 setup); instructors use the **Instructor notes** boxes to demo it and spot the usual snags.

Assumes setup is done — `python stack.py start` works and double-clicking **`YAMP.pyw`** opens the
control panel. Everything below starts from that panel. Commands shown for PowerShell at `C:\dev\yamp`;
`$py` is the Python you found during setup (or just `python` once it's on PATH in a new terminal).

---

## 0. The control panel (your hub)

Double-click **`YAMP.pyw`**. You get cards and buttons:

- **Service cards** — **Apache**, **MariaDB**, **PHP**: each has **Start / Stop / Admin / Config / Logs**. Green = running.
- **Demo cards** — **Python demo**, **Node.js demo**, **Java demo (Tomcat)**: Start/Stop a sample web app per language.
- **Buttons** — **Tools** (install/switch versions), **Accounts** (Git + API keys), **Git** (opens Git Bash), **VS Code** (opens the workspace), **Shell** (a prompt with `php`/`mysql` on PATH).

> **Instructor note:** start **Apache** and **MariaDB** first — every demo and phpMyAdmin needs MariaDB up. If a card won't go green, use its **Logs** button; a busy port (8080/3306) is the usual cause (XAMPP running, or change the port in Config).

---

## 1. Git → GitHub

**Goal:** version your lab work and push it to GitHub.

**Step A — set your identity + token (once).** Panel → **Accounts**. Fill in **Name**, **Email**,
**GitHub username**, and a **Personal Access Token (PAT)**. Save. This runs `git config --global` and
stores the token in Git's credential helper, so **both Git Bash and VSCodium** push without asking again.

- Get a PAT at GitHub → **Settings → Developer settings → Personal access tokens**. Give it **`repo`** scope (classic), or Contents: read/write (fine-grained). Treat it like a password — paste it only into the Accounts dialog, never into a file or chat.

**Step B — open Git Bash.** Panel → **Git**. You land in `C:\dev\yamp`.

**Step C — clone or start a repo.**
```bash
git clone https://github.com/<you>/<repo>.git     # existing repo
# or, for new work:
cd www/myapp && git init
```

**Step D — commit and push.**
```bash
git add -A
git commit -m "lab 1: parameterised the login query"
git push
```
The first push uses your stored token — no password prompt. **Check:** the commit shows up on GitHub.

> **Instructor note:** common failures — (1) `push` returns **403**: the PAT lacks `repo` scope, or the org needs **SSO authorisation** for the token (authorise it on the token page). (2) On a TLS-inspecting network, `git` can hit the same certificate wall as the kit; set `tlsInspection` / `YAMP_INSECURE_TLS` as in SETUP.md, or configure Git to trust the proxy CA. (3) Remind them a PAT is **not** their GitHub password.

---

## 2. VSCodium (the editor)

Panel → **VS Code** opens the workspace **`yamp.code-workspace`** — one folder per language under
`workspace\`:

- `php/`, `python/`, `node/`, `java/` — each with a **`web-demo/`** (the deliberately vulnerable app) and an **`mvc-demo/`** (the same thing done right, MVC + a data layer);
- `pqc/` — the quantum-safe lab.

**Integrated terminal:** Terminal → **New Terminal** (PowerShell). Because setup ran `stack.py path`,
`python`, `git`, `node`, `java` and `mvn` all resolve here. Run your code from this terminal using the
commands in §3.

- **PHP from a terminal** is the one exception — `php` is **not** on the global PATH. Use Panel → **Shell** (or `python stack.py shell`), which puts `php`, `mysql` and `mysqldump` on PATH for that window.

> **Instructor note:** VSCodium uses the **Open VSX** marketplace, not Microsoft's — language extensions are there (optional, for syntax help). Don't wire up build **tasks** that call a `.cmd`; AppLocker blocks those from the user folder. Run the binaries (`python`, `node`, `java`, `mvn`) directly. The workspace is pre-pointed at the kit's Java/Maven, so Java projects resolve without extra config.

---

## 3. Run each language — and connect it to MariaDB

**Before any demo:** Panel → **MariaDB Start** (green). Get the root password once with
`python stack.py password`. All four languages use the **same database, `app_demo`**. Install each
language's driver **once**:
```powershell
python stack.py deps python     # PyMySQL, SQLAlchemy, Flask
python stack.py deps node       # mysql2, Knex, Express
python stack.py deps java       # fetches MariaDB Connector/J (JDBC)
# PHP needs nothing — PDO_mysql is built in
```

| Language | Web demo (panel card, or CLI) | Opens at | Run a file yourself | Talks to MariaDB via |
|---|---|---|---|---|
| **PHP** | Apache serves it — Panel → **Apache Start** | `http://localhost:8080/code/php/vulnerable-demo/` | Panel → **Shell**, then `php app.php` | PDO_mysql → `app_demo` |
| **Python** | **Python demo**, or `python stack.py demo python start` | `http://localhost:8000/` | `python workspace\python\web-demo\app.py` | PyMySQL → `app_demo` |
| **Node.js** | **Node.js demo**, or `python stack.py demo node start` | `http://localhost:3000/` | `node workspace\node\web-demo\app.js` | mysql2 → `app_demo` |
| **Java** | **Java demo (Tomcat)**, or `python stack.py demo java start` | `http://localhost:9090/webdemo/` | Maven: `python stack.py mvn -f workspace\java\maven-demo\pom.xml package` | Connector/J (JDBC) → `app_demo` |

All four web demos show the **same Users list** and behave identically under the SQL-injection test
(`?q=' OR '1'='1&name=<script>alert(1)</script>`) — that shared behaviour is the teaching point. Stop a
demo with its card, or `python stack.py demo <lang> stop`.

> **Instructor note:** ports live in `config\settings.json` (Python 8000, Node 3000, Java/Tomcat 9090; MVC apps on 8001–8003). "Demo won't start / port in use" → something's already on that port; change it in Config and restart. Java is a **servlet on Tomcat**, not a standalone server — the card compiles and deploys it. If `deps java` can't fetch Connector/J, drop the jar into `downloads\` and re-run.

---

## 4. MariaDB — three ways in

1. **phpMyAdmin (GUI):** `http://localhost:8080/phpmyadmin/` — user **`root`**, password from `python stack.py password`. Browse **`app_demo`** → the `users` table (web demos) and `app_users` (MVC demos).
2. **MariaDB shell:** `python stack.py mysql`, then:
   ```sql
   USE app_demo; SHOW TABLES; SELECT * FROM users;
   ```
3. **From your code:** each language connects as `root` with that password to `app_demo` (web demos share `users`; MVC demos use `app_users`).

Back up everything with `python stack.py backup`.

> **Instructor note:** the root password is generated per-install and stored in `data\secrets.json` (not committed). MariaDB listens on 3306 — if XAMPP is also running, stop it or change `mysqlPort`. If a connection is refused over `127.0.0.1`, use `localhost` (the kit's user resolves to `root@localhost`).

---

## 5. End-to-end exercise (ties it all together)

1. **Accounts** → set Git identity + PAT.
2. **Git** (Bash) → `git clone` your repo into `www\`.
3. **VS Code** → open the workspace; edit the PHP web-demo to fix the SQL injection.
4. **MariaDB Start** (PHP needs no `deps`); open the PHP demo and confirm your fix in **phpMyAdmin**.
5. Repeat the run in one more language (`deps` it, start its demo).
6. **Git Bash** → `git add -A && git commit -m "fixed SQLi" && git push`.

**Done when:** your fix is live in the browser, visible in phpMyAdmin, and pushed to GitHub. ☐

---

## Quick reference

| Tool | Open it | First thing to run |
|---|---|---|
| Git | Panel → **Git** | `git clone <url>` |
| GitHub auth | Panel → **Accounts** | set username + PAT |
| VSCodium | Panel → **VS Code** | Terminal → New Terminal |
| PHP (CLI) | Panel → **Shell** | `php app.php` |
| Python | Panel → **Python demo** | `python stack.py deps python` |
| Node.js | Panel → **Node.js demo** | `python stack.py deps node` |
| Java | Panel → **Java demo (Tomcat)** | `python stack.py deps java` |
| Maven | VS Code terminal | `python stack.py mvn -v` |
| MariaDB (GUI) | `http://localhost:8080/phpmyadmin/` | login `root` |
| MariaDB (shell) | — | `python stack.py mysql` |
