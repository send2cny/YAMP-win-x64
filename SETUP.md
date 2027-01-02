# YAMP setup (managed PC, no admin)

YAMP's launcher is a single Python script, so you need **one working Python executable**. On a
managed PC the reliable route is a **portable Python (WinPython)** — it's an `.exe`, which AppLocker
allows even where it blocks `.cmd`/`.ps1`, and it needs no install and no administrator rights. You
drive everything from a PowerShell prompt (interactive PowerShell is allowed even when running `.ps1`
*files* is blocked).

## Step 1 — Put YAMP on a local disk
There are two downloads at <https://github.com/send2cny/YAMP-win-x64>:

- **Release ZIP** (`yamp-*.zip` under **Releases**, if there is one): about 1.2 GB. Python and all tools are
  inside, so **skip Step 2**.
- **Code → Download ZIP**: small. Setup downloads the rest.

Right-click the ZIP → **Properties → Unblock** first, then extract it so that `C:\dev\yamp\stack.py` exists
(rename the folder to `yamp` if needed). Keep it on a local disk — **not** OneDrive, **not** a
network drive.

## Step 2 — Add the portable Python (not for a release ZIP)
Download WinPython (64-bit "dot" build, `Winpython64-…dot.exe`) from the newest release that has it at
<https://github.com/winpython/winpython/releases> (skip releases named `wppm`), and extract it into
**`C:\dev\yamp\runtime\winpy`** (there's a `_PASTE-WINPYTHON-HERE.txt` in that folder with pictures-
free steps). You should end up with a `python.exe` under that folder.

## Step 3 — Finish setup
Open PowerShell in `C:\dev\yamp` and paste these **five lines**. The first finds `python.exe`; the
rest make `YAMP.pyw` double-clickable, install the bundled tools, add everything to your PATH, and
start the servers:

```powershell
$py = (gci runtime\winpy, runtime\tools\python -Recurse -Filter python.exe -ea 0)[0].FullName
& $py stack.py shortcut
& $py stack.py tools
& $py stack.py path
& $py stack.py start
```

**Paste the lines as-is — don't let the first one wrap.** Each line is a complete command, so pasting
all five at once (or one at a time) is safe. If you ever see a `>>` prompt, PowerShell thinks a line
is unfinished: press **Enter** on an empty line to cancel, then paste again. `gci` is PowerShell's
built-in alias for `Get-ChildItem`, and `[0]` takes the first `python.exe` found.

With a release ZIP the tools are already there, so `tools` finishes quickly. Otherwise the first run downloads a few hundred MB (Apache/PHP/MariaDB/phpMyAdmin, then the dev tools) straight
from the publishers and verifies each checksum, so it needs internet. For **PHP only**, you may drop
the `& $py stack.py tools` line — but Tomcat and the Node/Java demos need it.

After this, Python is on your PATH, so from a **new** terminal you can just run `python stack.py`
(no discovery line needed), or double-click **`YAMP.pyw`**.

## Step 4 — Use it
Double-click **`YAMP.pyw`** for the control panel (Start/Stop, Admin, Config, Logs for Apache, MariaDB,
Tomcat and the Python/Node/Java demos). Or from a **new** terminal (now that Python is on PATH):

| Command | Does |
|---|---|
| `python stack.py ui` | open the control panel (opens its own window, frees the terminal) |
| `python stack.py start` / `stop` / `restart` / `status` | control the servers |
| `python stack.py password` | show the MariaDB root password |
| `python stack.py deps <python\|node\|java\|php>` | install that language's libraries (MariaDB driver, ORM) |
| `python stack.py tool <name> install \| use <ver>` | install or switch a tool version (Git, Node, Java…) |
| `python stack.py update php` | patch PHP (also `apache`, `mysql`, `all`) |
| `python stack.py doctor` | check for common problems (incl. OpenSSL 3.5+ for the PQC labs) |

> **The web-demos and MVC samples use MariaDB.** Start MariaDB, then run `python stack.py deps <lang>`
> once to fetch that language's MariaDB driver (PHP needs none). All four languages share one database.

Addresses: <http://localhost:8080/> (your sites in `www\`) and <http://localhost:8080/phpmyadmin/>
(user `root`, password from `python stack.py password`).

## If downloads fail with a certificate error
A message like `CERTIFICATE_VERIFY_FAILED ... Basic Constraints of CA cert not marked critical` means
your network **inspects HTTPS** with its own CA (common on corporate/managed networks). YAMP already
relaxes Python 3.13's strict certificate rules to accept such a CA when it's trusted by Windows (the
same CA your browser uses), so most of these resolve by just re-running in a **new** terminal.

If a download still fails with a certificate error, the safe fix is to trust your network's CA: in the
panel, **Settings → Certificates → Trust a corporate / campus CA**, or save the CA certificate (PEM) as
`config\extra-ca.pem`.

Only if you cannot get that certificate, turn on inspection mode for this session and retry. Downloads
are then **not authenticated**: checksums fetched over the same connection still catch damaged files,
but not someone who alters both. Files with no publisher checksum (nginx, Composer, Xdebug) are
refused in this mode unless the connection can be verified:

```powershell
$env:YAMP_INSECURE_TLS = 1
& $py stack.py tools
& $py stack.py start
```

To make it permanent, add `"tlsInspection": true` to `config\settings.json`. If a single host is
blocked outright (not a certificate error), download that file in your browser, drop it in
`C:\dev\yamp\downloads\`, and re-run — YAMP uses a hand-placed file whose checksum matches.

## If even `python.exe` is blocked
Run the AppLocker check:

```powershell
$p = Get-AppLockerPolicy -Effective; $p.RuleCollections | Select-Object RuleCollectionType, EnforcementMode
```

If `Exe` and `Dll` are `NotConfigured` or `AuditOnly`, YAMP runs. If they are **Enforced** and deny
your work folder, no portable Python will start there until IT allows executables from that folder —
that is the honest limit, not something YAMP can work around.
