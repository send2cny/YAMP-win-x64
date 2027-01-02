#!/usr/bin/env python3
"""End-to-end test of an unpacked copy: start, serve, database, branch switch, rollback, move."""
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import urllib.request

FAILED = 0
DIR = None
PORT = None


def python():
    """WinPython in runtime\\winpy, as a learner would use it. Looked up each time: the test moves the folder."""
    found = glob.glob(os.path.join(DIR, "runtime", "winpy", "**", "python.exe"), recursive=True)
    return min(found, key=len) if found else sys.executable


def stack(*args):
    r = subprocess.run([python(), os.path.join(DIR, "stack.py")] + list(args))
    if r.returncode != 0:
        raise RuntimeError("stack %s failed" % " ".join(args))


def check(what, test):
    global FAILED
    try:
        good = test()
    except Exception as e:
        good = False
        print("  " + str(e))
    print(("PASS  " if good else "FAIL  ") + what)
    if not good:
        FAILED += 1


def page(path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request("http://127.0.0.1:%s%s" % (PORT, path))
    try:
        with opener.open(req, timeout=15) as r:
            return r.getcode(), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def add_programs(src):
    """Put the programs of the build in place, as setup would, without downloading them all again."""
    dst = os.path.join(DIR, "runtime")
    shutil.copytree(src, dst, dirs_exist_ok=True)
    extra = os.path.join(dst, "tools", "python")
    for v in os.listdir(extra):
        shutil.move(os.path.join(extra, v), os.path.join(dst, "winpy", v))
    os.rmdir(extra)


def state():
    return json.load(open(os.path.join(DIR, "runtime", "state.json")))


def main():
    global DIR, PORT, FAILED
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--programs", help="the runtime folder of the build")
    ap.add_argument("--other-branch", default="8.4")
    a = ap.parse_args()
    DIR = os.path.abspath(a.path)

    try:
        for f in ("YAMP.pyw", "SETUP.md", "NOTICE", "LICENSE", os.path.join("docs", "YAMP-Configuration-Guide.html"),
                  os.path.join(".defaults", "workspace", "python", "genai-lab", "aivap", "web_check.py")):
            check("the ZIP has " + f, lambda f=f: os.path.isfile(os.path.join(DIR, f)))
        check("the ZIP holds no programs of other publishers", lambda: not [f for _, _, files in os.walk(DIR) for f in files
              if f.lower().endswith((".exe", ".dll", ".jar", ".msi", ".zip", ".phar", ".so"))])
        if a.programs:
            add_programs(a.programs)
        check("WinPython is found in runtime\\winpy", lambda: python() != sys.executable)
        check("WinPython can show the control panel", lambda: subprocess.run(
            [python(), "-c", "import tkinter; tkinter.Tk().destroy()"], timeout=60).returncode == 0)
        if os.name == "nt":     # the line that SETUP.md gives learners
            line = [x for x in open(os.path.join(DIR, "SETUP.md"), encoding="utf-8").read().splitlines() if x.startswith("$py = ")][0]
            check("SETUP.md finds the Python", lambda: "stack.py start" in subprocess.run(
                ["powershell", "-NoProfile", "-Command", line + "; & $py stack.py help"], cwd=DIR, timeout=120,
                stdout=subprocess.PIPE, universal_newlines=True, encoding="utf-8", errors="replace").stdout)
        stack("start")
        PORT = json.load(open(os.path.join(DIR, "config", "settings.json")))["httpPort"]
        first = state()["active"]["php"]
        webroot = os.path.join(DIR, "run", "web")
        open(os.path.join(webroot, ".env"), "w").write("SECRET=1")
        open(os.path.join(webroot, "smoke.php"), "w").write(r"""<?php
mysqli_report(MYSQLI_REPORT_OFF);
$s = json_decode(file_get_contents(__DIR__ . '/../../data/secrets.json'));
$port = (int) ini_get('mysqli.default_port');
$db = new mysqli('127.0.0.1', 'root', $s->mysqlRootPassword, '', $port);
$db->query('CREATE DATABASE IF NOT EXISTS smoke');
$db->query('CREATE TABLE IF NOT EXISTS smoke.t (v VARCHAR(20))');
if (isset($_GET['add'])) $db->query("INSERT INTO smoke.t VALUES ('ok')");
$row = $db->query('SELECT COUNT(*) FROM smoke.t')->fetch_row();
$blank = @new mysqli('127.0.0.1', 'root', '', '', $port);
echo json_encode(['rows' => (int) $row[0], 'blankRejected' => $blank->connect_errno === 1045]);
""")
        check("PHP runs in Apache with the expected version",
              lambda: json.loads(page("/__stack/health")[1])["php"] == first)
        check("welcome page: every extension loaded",
              lambda: page("/")[0] == 200 and "<td>yes</td>" in page("/")[1] and "<td>no</td>" not in page("/")[1])
        check("PHP writes to MariaDB", lambda: json.loads(page("/smoke.php?add=1")[1])["rows"] == 1)
        check("MariaDB root needs its password", lambda: json.loads(page("/smoke.php")[1])["blankRejected"])
        check("phpMyAdmin login page",
              lambda: page("/phpmyadmin/index.php")[0] == 200 and "pma_username" in page("/phpmyadmin/index.php")[1])
        check("dot files are hidden", lambda: page("/.env")[0] == 404)
        check("phpMyAdmin internals are blocked", lambda: page("/phpmyadmin/vendor/autoload.php")[0] == 403)
        stack("backup")

        stack("use", a.other_branch)
        check("switched to PHP " + a.other_branch,
              lambda: json.loads(page("/__stack/health")[1])["php"].startswith(a.other_branch + "."))
        stack("rollback", "php")
        check("rolled back to PHP " + first,
              lambda: json.loads(page("/__stack/health")[1])["php"] == first)

        stack("stop")
        moved = DIR + " moved"
        shutil.move(DIR, moved)
        DIR = moved
        stack("start")
        check("works after moving the folder, data intact",
              lambda: json.loads(page("/smoke.php")[1])["rows"] == 1)
    except Exception as e:
        print("FAIL  " + str(e))
        FAILED += 1
    finally:
        try:
            stack("stop")
        except Exception as e:
            print(e)
        if FAILED:
            logs = os.path.join(DIR, "run", "logs")
            for f in sorted(os.listdir(logs)) if os.path.isdir(logs) else []:
                print("--- " + f)
                print("\n".join(open(os.path.join(logs, f), encoding="utf-8", errors="replace").read().splitlines()[-40:]))

    if FAILED:
        sys.exit(1)
    print("All checks passed.")


if __name__ == "__main__":
    main()
