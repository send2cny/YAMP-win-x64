# YAMP — folders & bundled tools

A map of what every folder is for, and what each bundled developer tool does. Hand this to students
in Day 1 so the layout isn't a mystery.

## Folders that ship in the ZIP (the kit itself)

| Folder / file | What it is |
|---|---|
| `stack.py` | The launcher — one Python script that runs and manages everything. |
| `YAMP.pyw` | Double-click to open the control panel (no console window). |
| `README.md`, `SETUP.md` | Documentation. |
| `versions.lock.json` | The exact versions **and checksums** the kit installs (PHP, Apache, MariaDB, WAF, …). |
| `.defaults/` | Shipped templates — default `settings.json`, `php.ini`, `my.ini`, the **workspace template** (copied to `workspace/` on first run), and `.defaults/app/` (the "your server is running" welcome/health page). Hidden so it stays out of the way. |
| `tools/` | **Build/helper scripts** (`build_release.py`, `bom.py`, `update_lock.py`) — *not* the dev tools. |
| `tests/` | The developer end-to-end smoke test (not needed to run the kit). |
| `runtime/winpy/` | Where you drop the portable Python (see the note file inside). The getting-Python steps, including the managed-PC PowerShell paste, are in `README.md`. |

## Folders generated on your PC (never in the ZIP)

Only **six** folders appear when you run the kit. They're split by purpose, so you always know what's
safe to delete and what to keep:

| Folder | What it holds | Keep or delete? |
|---|---|---|
| `workspace/` | **Your code**, by language (`php`, `python`, `node`, `java`, `static`, `pqc`). Each has a `web-demo/` (vulnerable OWASP lab) and `mvc-demo/` (MVC + ORM sample). Served at `/code/`. | **Keep — it's yours.** Never touched by updates. |
| `config/` | **Your settings** you may edit: `settings.json` (ports), `php.ini`, `my.ini`, `apache\*.conf`. | **Keep / back up.** Never overwritten. |
| `data/` | **Your database** (`data\mysql`), `secrets.json` (random root password), and `data\backups\` (the **Backup** button's dumps). | **Keep — never delete.** DB is backed up before a MariaDB update. |
| `runtime/` | Installed programs: `apache`, `php`, `mysql`, `winpy` (Python), `runtime\tools\` (node, java, maven, tomcat, git, vscodium, chromium, …), and `runtime\.cache\` (installer downloads, checksum-verified then discarded). | Safe to delete — reinstall from **Tools**. |
| `run/` | Everything YAMP **regenerates** each start: `httpd.conf`/nginx config, PIDs, `run\logs\` (Apache/MariaDB/demo logs), `run\web\` (the welcome site, served at `http://localhost:8080/`), `run\tmp\` (PHP sessions, temp). | Safe to delete — rebuilt automatically. |
| `docs/` | The illustrated configuration guide (opened by **Help**). | Shipped; leave alone. |

> `bom/` (generated SBOM/CBOM/AIBOM) and `dist/` (release ZIPs) appear only if you run those commands.

**What moved** (older kits scattered ~11 folders): `logs\` → `run\logs\`, `www\`/`app\` → `run\web\`
(+ `.defaults\app\`), `tmp\` → `run\tmp\`, `downloads\` → `runtime\.cache\`, `backups\` → `data\backups\`,
`defaults\` → `.defaults\`.

> Two "tools" folders, easy to confuse: repo **`tools/`** = build scripts; **`runtime/tools/`** = the
> installed developer runtimes below.

## Bundled developer tools (installed by `python stack.py tools`)

| Tool | What it's for | How you use it |
|---|---|---|
| **Python** (WinPython) | Runs YAMP itself and the Python labs. | The one you put in `runtime\winpy` is the **bundled** version (always there, can't be removed). Panel → Tools → **Python**: **Add** another version, **Versions** to switch the active one or remove an inactive one. Only one is active at a time; switching re-points PATH (open a new terminal). CLI: `tool python list \| install \| use VER \| remove VER`. |
| **Git** (PortableGit) | Version control for student code. | Panel → **Git** opens Git Bash in your folder. `git init / add / commit` to track lab work; push to GitHub if allowed. |
| **VSCodium** | The code editor (open-source build of VS Code). | Panel → **VS Code** opens the whole workspace (`yamp.code-workspace`). Write and edit all lab code here. |
| **Node.js** | Runs the Node web-demo and student JavaScript. | Panel → Node demo, or `node <file>.js` in Shell. |
| **Java** (JDK 21 **and** JDK 25) | Runs Tomcat, the Java web-demo, and the PQC Java labs. | Two versions on purpose: **JDK 25** has native PQC (JEP 496/497); **JDK 21 + BouncyCastle** is the fallback. |
| **Maven** | Java build & dependency tool. | Panel → Tools → **Maven**. Build AppLocker-safely with `python stack.py mvn <args>` (runs Maven via `java`, not `mvn.cmd`). Default Central is `repo.maven.apache.org` (works on campus). Example project: `workspace\java\maven-demo\`. VS Code's Java/Maven extensions are pointed at it automatically. |
| **Tomcat** | Java servlet/JSP server. | Panel → Tomcat (port 9090); serves apps from `workspace\java` (incl. the Java demo servlet). |
| **Syft** | Lists the packages in a folder (an SBOM). | In Shell: `syft dir:. -o cyclonedx-json=bom.json`. Install: `python stack.py tool syft install`. |
| **Grype** | Finds known vulnerabilities in an SBOM or folder. | In Shell: `grype sbom:./bom.json`. The first run downloads its database from `grype.anchore.io`, so it needs internet. Install: `python stack.py tool grype install`. |
| **Composer** | PHP packages. | In Shell: `composer <args>` in the project folder. In another terminal: `python C:\dev\yamp\stack.py composer <args>` (runs through `php`, so AppLocker does not block it). |
| **BouncyCastle** | Java crypto library for the PQC labs. | Used by the Java PQC examples on JDK 21. |
| **MariaDB JDBC** (Connector/J) | The driver so **Java** can talk to MariaDB (Java has no built-in database driver). | Installed by `python stack.py deps java`; all four languages now share one MariaDB database (`app_demo`). |

## Versions, switching, and ports

- **Panel → Tools**: a manager showing each tool with its installed **version** (grey = not
  installed), an **Install/Update** button, a **Versions** menu to switch the active version, and
  **Open** for Git/VS Code. Installing keeps older versions side by side.
- **From the command line**: `python stack.py tool <name> list` · `install` · `use <version>`.
  Installed versions live under `runtime\tools\<name>\<version>\`; the active one is in `state.json`.
- **PATH**: `python stack.py path` puts the active Python **and every installed tool** (Git, Node,
  Java…) on your user PATH and sets `JAVA_HOME`. It also runs automatically whenever you install or
  switch a tool, so a new version lands on PATH without a second command.
- **PHP** switches by branch instead: `python stack.py use 8.6`. The panel's **PHP** card Start/Stop
  controls Apache (PHP runs inside it); Config = php.ini; Logs = the PHP error log.
- **Ports** are all in `config\settings.json` (Config button opens it): `httpPort` (Apache 8080),
  `httpsPort` (Apache HTTPS 8443; set `"https": false` to turn HTTPS off),
  `mysqlPort` (3306), `tomcatPort` (9090), the web-demos `demoPythonPort` (8000) / `demoNodePort`
  (3000) / `demoJavaPort` (9090, served by Tomcat), and the MVC apps `mvcPythonPort` (8001) /
  `mvcNodePort` (3001) / `mvcPhpPort` (8002) / `mvcJavaPort` (8003). Change one, then restart that app —
  each reads its port from the setting (the PHP MVC app takes its port on the `php -S` line).
- **The Java web-demo runs on Tomcat** (a real servlet at `workspace\java\webdemo\`), not a standalone
  server. Panel → **Java demo (Tomcat)** compiles it against Tomcat's servlet-api + Connector/J and
  serves it at `http://localhost:9090/webdemo/`. The simpler standalone `web-demo\WebDemo.java` is kept
  as a reference.

## Accounts & API keys (Panel → Accounts)

One dialog, stored in the ACL-locked `data\secrets.json`:

- **Git / GitHub** — Name, Email, GitHub username and a Personal Access Token. Saving runs
  `git config --global` and sets the credential **store** helper, so pushes from **both Git Bash and
  VS Code** are authenticated. (Create a token at GitHub → Settings → Developer settings.)
- **GenAI API keys** — OpenRouter, OpenAI, Gemini, Anthropic. A key set here is read automatically by
  the GenAI labs (and exposed as the usual env var, e.g. `OPENROUTER_API_KEY`). Run the LLM lab with
  `python lab.py --real` to hit a real model via OpenRouter instead of the offline one.

Secret fields show blank and keep the saved value unless you type a new one.

## One database for every language (MariaDB)

All four languages now use **MariaDB** — there is no SQLite anywhere. Each demo reads the kit's root
password from `data/secrets.json` and the port from `config/settings.json` (exactly as the PHP demo
always did), connects to the `app_demo` database, and creates/seeds its table on first run:

- The **web-demos** (`<lang>/web-demo/`) share the `users` table — the live SQL-injection lesson.
- The **MVC samples** (`<lang>/mvc-demo/`) use their own `app_users` table.

## Libraries & versions (`python stack.py deps <lang>`)

Each language pins its libraries in its own manifest, so you control versions in one place:

| Language | Manifest | Libraries | Install |
|---|---|---|---|
| Python | `workspace/python/requirements.txt` | PyMySQL, SQLAlchemy, Flask | `deps python` (pip) |
| Node | `workspace/node/package.json` | mysql2, Knex, Express | `deps node` (npm) |
| Java | — (kit tool) | MariaDB Connector/J | `deps java` (fetches the jar) |
| PHP | — | PDO_mysql is built into PHP | `deps php` (nothing to install) |

To use a **different version** of a library, edit its line in the manifest and run `deps` again.
To keep several versions side by side in Python, make a virtual environment per project
(`python -m venv .venv`). Run `python stack.py deps` with no language to do all four at once.

## MVC + ORM samples (`<lang>/mvc-demo/`)

A compact **Model-View-Controller** "Users" app in each language, all on MariaDB, showing a clean
split and a lightweight data layer (no heavy ORM):

| Language | Controller | View | Model (data layer) |
|---|---|---|---|
| Python | Flask routes | Jinja2 template (auto-escaped) | SQLAlchemy Core |
| Node | Express routes | escaped template | Knex query builder |
| PHP | front controller | `htmlspecialchars` template | PDO |
| Java | HttpServer handlers | escaped template | JDBC repository |

Each is three files (`model` · `view` · controller/entry) and self-seeds two users. Unlike the
web-demos, the MVC views **escape every value**, so they're XSS-safe by design — the contrast is the
teaching point. Run one after `deps`, e.g. `python workspace\python\mvc-demo\app.py`.
