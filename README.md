# YAMP

**Yet Another AMP** — Apache, PHP, MariaDB and phpMyAdmin for Windows 11 in one folder, like XAMPP, but
you can patch PHP the day a security release appears. It is driven by a single
Python script, installs nothing into Windows, and needs no administrator rights.

> **Database:** the kit ships **MariaDB 11.4 LTS** (the MySQL-compatible, open-source
> server). It speaks the MySQL wire protocol, so every MySQL-labelled thing here still
> applies unchanged — the `mysql`/`mysqladmin` clients, the `root` account, port 3306,
> phpMyAdmin, and the PHP PDO / Node mysql2 / Python PyMySQL / Java Connector/J drivers.
> MariaDB was chosen so the kit passes security allow-lists that block Oracle MySQL
> builds flagged by CVE scanners.

Every program comes straight from its publisher (php.net, Apache Lounge,
MariaDB, phpMyAdmin) and is checked against the publisher's checksum. This
repository holds only `stack.py` and its helpers.

## Why Python and not a .bat or .ps1

On a managed PC, AppLocker often denies script files (`.cmd`, `.ps1`) run from a
user folder while still permitting executables and Python from it. A Python
launcher is then one permitted program starting other permitted programs: it
works within the policy, not around it. If your PC blocks the executables
themselves, nothing here can run until IT allows them, and that is the honest
answer rather than a workaround.

Check with a standard user, no admin needed:

```powershell
$p = Get-AppLockerPolicy -Effective
$p.RuleCollections | Select-Object RuleCollectionType, EnforcementMode
```

If `Exe` and `Dll` are `NotConfigured` or `AuditOnly`, this runs.

## If Python isn't working

Everything here is driven by `python stack.py`, so you need a working Python first. On a **managed
PC**, `.ps1` and `.cmd` *files* are blocked (AppLocker) and unsigned scripts are refused
(execution policy `AllSigned`) — but **running an `.exe` is allowed**, and **commands you paste into
a PowerShell window are not gated at all**. WinPython ships as a self-extracting `.exe`, so both
routes below stay inside what the policy permits. We install it to `C:\dev\yamp\runtime\winpy`.

The kit ships an empty **`runtime\winpy\`** folder as the landing spot — extract your WinPython
download into it (there's a `_PASTE-WINPYTHON-HERE.txt` with the exact steps).

### Option 1 — fully manual (no scripts at all)

1. In a browser, open **github.com/winpython/winpython/releases** and, from the newest release that has
   it, download the 64-bit **`Winpython64-<version>dot.exe`** (the `dot` build is the small one:
   Python + pip). Skip releases named `wppm`: they contain no Python.
2. Make the folder `C:\dev\yamp\runtime\winpy`.
3. Double-click the downloaded `.exe`. In its extract box, set the destination to
   `C:\dev\yamp\runtime\winpy` and extract. (If SmartScreen warns, **More info → Run anyway** — that
   is SmartScreen, not AppLocker.) You now have
   `…\runtime\winpy\WPy64-<version>\python-<version>.amd64\python.exe`.
4. Open PowerShell in `C:\dev\yamp` and register that Python to your **user** PATH — this launches
   `python.exe` (allowed) and lets Python, not a script, edit PATH. Paste these two lines (keep the
   first on one line — don't let it wrap):

   ```powershell
   $py = (gci runtime\winpy -Recurse -Filter python.exe)[0].FullName
   & $py stack.py path
   ```

5. Open a **new** terminal: `python stack.py start`. (Or skip step 5's new terminal and start now with
   `& $py stack.py start`.)

### Option 2 — one paste (download + extract + PATH in a single block)

Open PowerShell in `C:\dev\yamp` and paste this whole block. It downloads WinPython, extracts it to
`runtime\winpy`, registers it to your user PATH, and prints the next step. **Pasted** commands aren't
a script *file*, so neither AppLocker nor the execution policy stops them.

```powershell
$ErrorActionPreference = 'Stop'
$rel = Invoke-RestMethod -UseBasicParsing -Headers @{ 'User-Agent' = 'winpython-bootstrap' } `
       -Uri 'https://api.github.com/repos/winpython/winpython/releases?per_page=50'
$asset = $rel | Where-Object { -not $_.prerelease } | ForEach-Object { $_.assets } |
         Where-Object { $_.name -match '^Winpython64-[\d.]+dot\.exe$' } | Select-Object -First 1
$dest = Join-Path $PWD 'runtime\winpy'; New-Item -ItemType Directory -Force -Path $dest | Out-Null
$exe = Join-Path $dest $asset.name
Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $exe
Start-Process -Wait -FilePath $exe -ArgumentList '-y', "-o$dest"     # 7-Zip self-extractor
$py = (Get-ChildItem $dest -Recurse -Filter python.exe | Select-Object -First 1).FullName
& $py stack.py path
Write-Host "Done. Open a NEW terminal, then run:  python stack.py start"
```

`stack.py path` writes the user PATH through the registry — no admin, no truncation, system PATH
untouched. Open a new terminal afterwards so `python` is visible, then continue below.

## Start

You need Python 3.8 or newer (a system install or WinPython, anywhere on the PATH).

**From a release:** download `yamp-kit.zip`, right-click > Properties > **Unblock**,
extract it so that `C:\dev\yamp\stack.py` exists, then follow [SETUP.md](SETUP.md) from Step 2. The ZIP
contains only YAMP; setup downloads the programs from their publishers.

**From this repository:** clone it to `C:\amp` and run `python stack.py start`. The first
start downloads about 350 MB.

Both routes need the [Microsoft Visual C++ runtime](https://aka.ms/vc14/vc_redist.x64.exe), which most PCs
already have.

**Control panel:** double-click **`YAMP.pyw`**, or run `python stack.py ui`, for a
XAMPP-style window. Each module (Apache, MariaDB) shows its status, PID and port with
**Start/Stop**, **Admin** (opens the site / phpMyAdmin), **Config** (opens `php.ini`, `my.ini`,
virtual hosts, `settings.json`) and **Logs** (opens the error/access logs). Below that:
**Start all**, **Stop all**, **Netstat** (what's on each port), **Explorer** (open the folder),
**Shell** (a prompt with `php` and `mysql` on the PATH), **DB password**, **Update PHP**,
**Backup**, and **Quit**. When a port is taken, it names the program holding it and offers a
**Free port** button. **DB password** shows the MariaDB `root` password used to log into
phpMyAdmin (it is random, not blank). Double-clicking `stack.py` opens a text menu instead. Each kit opens one panel: starting
it again brings the open panel to the front.

| Address | What |
|---|---|
| http://localhost:8080/ | your files in `www\` |
| https://localhost:8443/ | the same, over HTTPS (self-signed dev cert; replace `config\ssl\server.crt`/`.key` to use your own) |
| http://localhost:8080/code/php/ | your PHP code in `workspace\php\` |
| http://localhost:8080/code/static/ | your HTML/JS in `workspace\static\` |
| http://localhost:8080/phpmyadmin/ | phpMyAdmin; user `root`, password from `python stack.py password` |
| http://localhost:9090/ | Tomcat; Java web apps from `workspace\java\` |
| `127.0.0.1:3306` | MariaDB |

Port 8080 lets it run beside other web servers. MariaDB's 3306 clashes with XAMPP's, so stop
XAMPP first or change `mysqlPort` in `config\settings.json`.

## Patch PHP

```
python stack.py update php
```

It:

1. reads the newest release of your branch from php.net and verifies its SHA-256;
2. unpacks it beside the current version;
3. tests the new PHP, its extensions and the Apache configuration while the old version keeps serving;
4. restarts Apache and asks the running server which PHP version it has;
5. returns to the old version by itself if anything fails.

`python stack.py rollback php` goes back later if one of your applications breaks.
`start` tells you when a newer PHP is out.

## Commands

Run `python stack.py` alone for a menu.

| Command | Purpose |
|---|---|
| `python stack.py ui` | control panel: status, start/stop/restart, free a busy port |
| `python stack.py start` / `stop` / `restart` / `status` | control the servers |
| `python stack.py check` | installed versions against the latest |
| `python stack.py update php` | also `apache`, `mysql`, `phpmyadmin`, `cacert`, `all` |
| `python stack.py use 8.6` | move to another PHP branch |
| `python stack.py rollback php` | return to the version before the last update |
| `python stack.py shell` | command prompt with `php` and `mysql` on the PATH |
| `python stack.py password [reset]` | show or replace the MariaDB root password |
| `python stack.py backup` / `import x.sql [db]` | dump all databases / load a dump |
| `python stack.py doctor` | look for common problems |
| `python stack.py tools` | install/refresh Python, Git, VSCodium, Node, Java, Tomcat, **Nginx** |
| `python stack.py deps python` | also `node`, `php`, `java` — install each stack's libraries into its own isolated environment |
| `python stack.py debug` | set up all debuggers (Xdebug + debugpy + VS Code launch configs); `debug off` disables Xdebug |
| `python stack.py secure` | security check: installed vs latest stable, release-line support (endoflife.date), known advisories (OSV) |
| `python stack.py waf on` \| `off` \| `block` | Web Application Firewall (ModSecurity + OWASP CRS) |
| `python stack.py bom` | write CycloneDX SBOM, CBOM and AIBOM into `bom\` |

**Testing browser (portable Chromium):** install it from **Tools → Chromium (portable)** — the kit downloads the ungoogled-chromium Windows zip from GitHub and extracts it into `runtime\tools\chromium` (no admin, no installer). A **Chromium** button then appears in the main grid to open it with a kit-local profile (`--user-data-dir`), and **Settings → "Open demo/admin links in portable Chromium"** routes the Admin-menu links through it. Chromium resolves the `*.localhost` Auto Hosts suffix natively. (The kit uses Chromium rather than Firefox because managed PCs commonly block Firefox by group policy.)

### Three stacks on one database

The control panel is organised as three independent web stacks that all share one MariaDB:

| Stack | Web server | Language(s) | Isolation |
|---|---|---|---|
| 1 | Apache | PHP | `php.ini` + per-project Composer `vendor\` |
| 2 | Tomcat | Java | Maven local repo in `workspace\java\.m2` |
| 3 | Nginx (reverse proxy + TLS) | Python, Node.js | Python venv `workspace\python\.venv`, Node `node_modules` |

Nginx fronts the Python demo at `/python/` and the Node demo at `/node/` (security headers, rate limiting, and HTTPS when the dev certificate is present). Each server's **Admin** menu opens its own stack's pages. **Debug** installs Xdebug (matched to the real PHP build and verified before it is enabled, so a mismatch can never stop Apache) and debugpy, and writes `workspace\.vscode\launch.json` with a profile for each language.

**Management consoles** (each on its server's Admin menu, localhost-only):

- **Tomcat** → *Web Application Manager* (`/manager/html`) — Tomcat's own UI to deploy, list, start/stop and undeploy WARs. Log in as `admin`; *Show Manager login…* on the same menu reveals the generated password (stored in `data\secrets.json`).
- **Apache** → *Server status* (`/server-status`, mod_status) and *Server info* (`/server-info`, mod_info).
- **Nginx** → *Status* (`/nginx_status`, stub_status).

**Settings** (bottom button) consolidates the main knobs — every service port, the listen address, and the HTTPS switch — in one dialog that writes `config\settings.json`, with quick links to each config file. (WAF stays on **Security**; CA trust on **Certificates**.) It also holds editors for:

- **Apache virtual hosts** — add/edit/remove name + port + document root; rendered into `config\apache\vhost-*.conf`.
- **Nginx reverse proxy & load balancing** — define upstream pools (round-robin / least-conn / ip-hash) and map URL paths to them or to a host:port; rendered into the generated `nginx.conf`.
- **Tomcat Manager accounts** — CRUD the users/roles allowed into `/manager/html` (stored in `config\tomcat-users.json`).

Each change applies when you restart the stack it belongs to.

**Auto Hosts** (bottom button) scans `workspace\php`, `\static`, `\java`, `\python`, `\node` and maps each project folder to a friendly host across the three stacks — PHP/static → Apache name-based vhosts, Python/Node → Nginx name-based proxies (run the app on the shown port), Java → Tomcat auto-deploy. Default suffix is `.localhost` (Chromium browsers resolve `*.localhost` to 127.0.0.1 offline, no admin); `.127.0.0.1.nip.io` is the online alternative. So `myapp\` becomes `http://myapp.localhost:8080/`; characters a host name cannot hold become `-` (`My Shop\` → `My-Shop.localhost`).

**Harden** (bottom button) is the public-exposure guard. A tunnel (OpenTunnel, ngrok, cloudflared) forwards requests as **loopback**, so "localhost-only" rules don't protect you. Turning exposed mode **ON** denies phpMyAdmin, the OWASP demos (`/code/`), `/server-status`, `/server-info` (Apache) and `/python/`, `/node/`, `/nginx_status` (Nginx) to everyone, switches **Auto Hosts off**, does **not** deploy the Tomcat Manager or the Java demo, turns **Xdebug off** (remote debug is RCE), and installs the **WAF** if needed and sets it **to blocking**. If the WAF cannot be enabled, the Activity log says so: do not expose anything until it is. Turning exposed mode off puts your earlier WAF and Xdebug settings back. Expose only one hardened app on its own port, never the shared stack, and put your own auth in front.

## Your code (the workspace)

Learners put their code in `workspace\`, one folder per language:

| Folder | Language | Runs via |
|---|---|---|
| `workspace\php` | PHP | Apache, at http://localhost:8080/code/php/ |
| `workspace\python` | Python | `python app.py` in Shell |
| `workspace\node` | Node.js | `npm install` then `npm start` in Shell |
| `workspace\java` | Java | Tomcat, at http://localhost:9090/ (drop a `.war` or an exploded app) |
| `workspace\static` | HTML/CSS/JS | Apache, at http://localhost:8080/code/static/ |

**Files → Open workspace** opens the folder; the **VS Code** button opens
`workspace\yamp.code-workspace`, a single window with all five folders and recommended
extensions (from Open VSX, which VSCodium uses). Each folder has a starter file to copy from.

## Teaching labs (security curriculum)

Seeded into `workspace\`, mapped in `curriculum-coverage-map.md` to the CSA Quantum-Safe Handbook
and the OWASP lists. Run them from **Shell**.

- **`workspace\pqc`** — quantum-safe: CBOM crypto discovery, an ML-DSA (FIPS 204) self-signed
  certificate with OpenSSL 3.5, hybrid TLS (`X25519MLKEM768`) on Apache/Tomcat, Java PQC (JDK 25
  native, or JDK 21 + BouncyCastle), and a crypto-agility swap exercise. Covers CSA new-development
  **and** migration.
- **`workspace\python\genai-lab`** — `python lab.py --list`: all ten OWASP LLM risks (LLM01–LLM10), each run
  against a vulnerable and a defended assistant, with logs to investigate. Offline, or `--real`. It also has
  `mcp\hardened_client.py` (six attacks through MCP tools) and `aivap\` (a small web check of your own site, scanning AI-written code,
  triage and hunting for the blue team, an authorised test plan for the red team).
- **`workspace\python\agentic-lab`** — `python agent.py --list`: all ten OWASP agentic risks
  (ASI01–ASI10), each run against a vulnerable and a defended agent, with logs to investigate.
  Offline and simulated.
- **`workspace\php\vulnerable-demo`** — a deliberately insecure page (localhost only) to attack and
  defend with the WAF for the OWASP Web Top 10.

## Bundled developer tools

The dev tools are the primary package: **WinPython**, **PortableGit**, **VSCodium**, **Node.js**
(LTS, from nodejs.org), **Java JDK** (Temurin) and **Apache Tomcat**, each downloaded from its
official source and verified against the published checksum (SHA-256, SHA-512 for Tomcat, SHA-1 for
the Maven-hosted BouncyCastle). It also bundles **JDK 25** (native post-quantum ML-KEM/ML-DSA)
alongside JDK 21, the **BouncyCastle** PQC provider, and Anchore's **Syft** (SBOM) and **Grype**
(vulnerability scan). The
web server (Apache/PHP/MariaDB) and Tomcat start only when you need them. The panel shows VS Code
and Git Bash buttons, Tomcat gets its own Start/Stop row, and `php`, `mysql`, `python`, `git`,
`node`, `npm`, `java` and `javac` are all on the PATH inside **Shell** (with `JAVA_HOME` set).

- `python stack.py setup` installs just the dev tools; `python stack.py start` adds the web server.
- Install or refresh the tools from a source checkout: `python stack.py tools`.
- Update them with the rest: `python stack.py update all` covers them too, or use **Tools → Update everything** in the panel.
- The default WinPython is the minimal ("dot") build to keep the download reasonable. For the
  batteries-included build, set `toolPatterns` in `config\settings.json`, e.g.
  `"toolPatterns": { "python": "^Winpython64-[0-9.]+\\.exe$" }`, then run `python stack.py tools`.
- A PC needs no installed Python: use the portable WinPython in `runtime\winpy`,
  which [SETUP.md](SETUP.md) finds for you in Step 3.

## Folders

| Folder | Contents | On update |
|---|---|---|
| `workspace` | your sites and the labs | your own files are never touched |
| `config` | your settings: `settings.json`, `php.ini`, `my.ini`, `apache\*.conf` | never touched |
| `data` | databases and passwords | copied to `data\backups` before a MariaDB update |
| `runtime` | the programs, one folder per version | replaced; the previous version is kept |
| `run` | generated files and logs | rebuilt |

You can move or copy the whole folder while the servers are stopped. Do not keep it in OneDrive.
To move to a new release ZIP, copy your `workspace`, `config`, `data` and `runtime` folders into it.
Only do that with the same or a newer MariaDB version. Copies in `data\backups` are full size and
are not deleted automatically.

## Move from XAMPP

1. In the XAMPP shell, dump each of your own databases: `mysqldump -u root mydb > C:\mydb.sql`.
   Leave out the `mysql` system database: XAMPP uses MariaDB, whose system tables differ.
2. Stop XAMPP, run `python stack.py start`, then `python stack.py import C:\mydb.sql mydb`.
3. Copy your sites from `htdocs` to `www`, and change the database password in them.

If the import stops at line 1, delete the first line of the dump (MariaDB's "sandbox mode" comment).

## GitHub Actions

`.github/workflows/stack.yml` runs every day at 03:23 Singapore time. When a publisher has a new
version, it builds the ZIP on Windows and runs `tests\smoke.py` against it. It does not publish. To publish a
release (and record its versions in `versions.lock.json`), start it by hand on `main`:
**Actions > Build and update > Run workflow**.

- If `main` has a branch protection rule, allow GitHub Actions to push to it.
- GitHub pauses schedules in public repositories after 60 days without activity.
- `python stack.py update php` does not depend on GitHub, so it works even when a build fails.

## Web Application Firewall

YAMP can run **ModSecurity 2.9 with the OWASP Core Rule Set** in front of Apache, for
teaching secure web coding against real attack rules. It is **off by default**.

```
python stack.py waf on       # install + enable in detection-only mode (logs, does not block)
python stack.py waf block    # enforce: return 403 on rule hits
python stack.py waf off      # disable
python stack.py waf status
```

In the control panel this is the **Security** menu (WAF: off / detection only / blocking).
Enabling the WAF is guarded by the same config test as everything else, so a bad rule set can
never stop the server from starting — if it fails to load, the WAF stays off and the reason is
reported. Audit output goes to `run\logs\modsec_audit.log`. Detection-only is the right mode while
you tune rules against a student app; switch to blocking once the false positives are gone.

**"No checksum published for mod_security-…zip".** Every download is verified against a publisher
checksum before it is loaded (that is the point — you never load an unverified native module). Unlike
php.net or MariaDB, Apache Lounge sometimes publishes no machine-readable checksum for a module zip, so
if the pinned version isn't used the kit stops rather than loading something it can't verify. You have two ways through, both of which still hash the file before the module loads:

- **Verify it yourself:** download the zip in a browser from the Apache Lounge modules page, put it in
  `downloads\`, copy the **SHA-256 that Apache Lounge shows** for it into
  `downloads\mod_security-<version>-win64-VS18.zip.sha256`, then run `python stack.py waf on` again.
- **Trust-on-first-use:** `python stack.py waf on --trust`. The kit downloads over HTTPS (so the host
  is authenticated by its TLS certificate), computes the SHA-256, prints and pins it, and proceeds. Use
  this when the publisher simply doesn't publish a checksum; it is the one trade-off `--trust` accepts,
  which is why it is opt-in rather than the default. The resolver also reads a SHA-256 printed on the
  download page when there is one, so often neither step is needed.

## Bills of materials (SBOM / CBOM / AIBOM)

```
python stack.py bom
```

writes three CycloneDX 1.6 documents into `bom\`:

- **`sbom.cdx.json`** - every component in the kit (servers, tools, WAF) with versions and SHA-256,
  plus your project's Composer packages and the enabled PHP extensions.
- **`cbom.cdx.json`** - the cryptographic assets in play: TLS, OpenSSL, the hashing and
  password-hashing algorithms (bcrypt, Argon2id), and the CA bundle.
- **`aibom.cdx.json`** - AI models and datasets you declare in `config\aibom.json` (a template is
  written on first run). Useful for ISO/IEC 42001-style AI inventories.

The release build writes all three for the versions it tested.

## Build and upgrade the whole bundle

**Build and test the release ZIP** (on a Windows PC, or let GitHub Actions do it):

```
python tools\build_release.py
```

This installs the dev tools, the web server and the WAF to check that every download works and matches
its checksum. It then writes the BOMs and `dist\yamp-kit.zip` with a `.sha256` and `notes.md`. The ZIP
contains only YAMP, because the programs have their own licences and come from their publishers.

**Keep it current:**

- `python stack.py update all` - patch every server component and tool you have installed to the
  latest. A server version that fails to start is rolled back automatically. Older tool versions are
  kept; remove one with `python stack.py tool <name> remove <version>`.
- `.github\workflows\stack.yml` runs daily: it refreshes `versions.lock.json`, rebuilds and tests
  on Windows when something changed. It never publishes by itself: to publish a release, start it by
  hand on `main` (**Actions → Build and update → Run workflow**).

## Security notes

To report a vulnerability, see [SECURITY.md](SECURITY.md).

- Apache and MariaDB listen on this computer only. The MariaDB root password is random, not blank.
- `config\php.ini` starts with development settings (`display_errors = On`). This is a development
  server; use a maintained Linux server for public sites.
- If your network inspects TLS, save its CA certificate as `config\extra-ca.pem` so PHP trusts it.
  Downloads already use the Windows certificate store.
- MariaDB publishes only MD5 checksums on its download page. The release build records the SHA-256
  of the file it tested, and later installs then check that.
- Apache Lounge restricts heavy automated downloading. The launcher identifies itself and fetches
  Apache only for an install, a build or an update. If it refuses, download the ZIP in a browser and
  put it in `downloads\`.
- PHP branches stop receiving fixes: 8.2 on 31 Dec 2026, 8.3 in 2027, 8.4 in 2028, 8.5 in 2029, 8.6 in 2030.
