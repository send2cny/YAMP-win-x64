#!/usr/bin/env python3
"""Portable Apache + MariaDB + PHP for Windows 11, driven entirely from Python.

Why Python and not a .cmd/.ps1 launcher: on a locked-down PC, AppLocker may deny
script files from a user folder while still permitting executables (and Python)
from it. This launcher is one permitted program starting other permitted programs;
it needs no administrator rights and installs nothing into Windows.

Standard library only, so it runs under any CPython 3.8+ or WinPython with no
"pip install". Run  python stack.py help  for the commands.

The few non-Windows branches exist only so the logic can be tested on Linux.
"""

import ctypes
import datetime
import glob
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
ON_WINDOWS = os.name == "nt"
# A browser-style token keeps download hosts (notably Oracle's, which 403s bare clients) from
# refusing the request; the product name is kept for honesty.
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) yamp/1.0"
COMPONENTS = ("php", "apache", "mysql", "phpmyadmin", "cacert")
# Source: https://www.php.net/supported-versions.php
PHP_SECURITY_END = {"8.2": "2026-12-31", "8.3": "2027-12-31", "8.4": "2028-12-31",
                    "8.5": "2029-12-31", "8.6": "2030-12-31"}

CYAN, GREEN, YELLOW, RED, RESET = "\033[36m", "\033[32m", "\033[33m", "\033[31m", "\033[0m"
if ON_WINDOWS:
    os.system("")  # enable ANSI colours in the Windows console


class StackError(Exception):
    """A problem worth showing the user as a plain message, not a traceback."""


if ON_WINDOWS:
    import ctypes.wintypes as _wt
    _k32 = ctypes.windll.kernel32
    # Declare return/argument types, so handles are not truncated to 32 bits on 64-bit Windows.
    _k32.OpenProcess.restype = _wt.HANDLE
    _k32.OpenProcess.argtypes = [_wt.DWORD, _wt.BOOL, _wt.DWORD]
    _k32.OpenEventW.restype = _wt.HANDLE
    _k32.OpenEventW.argtypes = [_wt.DWORD, _wt.BOOL, _wt.LPCWSTR]
    _k32.CloseHandle.argtypes = [_wt.HANDLE]
    _k32.SetEvent.argtypes = [_wt.HANDLE]
    _k32.GetExitCodeProcess.argtypes = [_wt.HANDLE, ctypes.POINTER(_wt.DWORD)]
    _k32.GetProcessTimes.argtypes = [_wt.HANDLE] + [ctypes.POINTER(_wt.FILETIME)] * 4


# ---------------------------------------------------------------- small helpers

# Folder consolidation: the kit used to scatter ~11 top-level folders. We keep only six on view
# (workspace, runtime, config, run, data, docs) and fold the rest in here, in ONE place, so every
# path_of() call lands in the new layout without touching its call sites:
#   logs\      -> run\logs\        downloads\ -> runtime\.cache\     backups\ -> data\backups\
#   www\, app\ -> run\web\         defaults\  -> .defaults\
_PATH_REMAP = (
    ("logs/", "run/logs/"), ("logs", "run/logs"),
    ("downloads/", "runtime/.cache/"), ("downloads", "runtime/.cache"),
    ("backups/", "data/backups/"), ("backups", "data/backups"),
    ("www/", "run/web/"), ("www", "run/web"),
    ("tmp/", "run/tmp/"), ("tmp", "run/tmp"),
    ("app/", ".defaults/app/"), ("app", ".defaults/app"),
    ("defaults/", ".defaults/"), ("defaults", ".defaults"),
)


def _remap(rel):
    r = rel.replace("\\", "/")
    for old, new in _PATH_REMAP:
        if r == old or r.startswith(old) and old.endswith("/"):
            return new + r[len(old):]
    return rel


def path_of(rel):
    return os.path.normpath(os.path.join(ROOT, _remap(rel)))


def slash(p):
    return p.replace("\\", "/")


def new_dir(p):
    os.makedirs(p, exist_ok=True)


_sink = None  # when set (by the UI), step/ok/note also send their plain text here


def _out(plain, color=""):
    print((color + plain + RESET) if color else plain)
    if _sink:
        try:
            _sink(plain)
        except Exception:
            pass


def step(t): _out("==> " + t, CYAN)
def ok(t): _out("    " + t, GREEN)
def note(t): _out("    " + t, YELLOW)


def write_text(path, text, private=False):
    """Write a whole file, or leave the old one untouched: the text goes to a temporary file that then
    replaces the target, so a reader (the panel polls status files) never sees a half-written one.
    private=True locks the file to the current user before any text is in it."""
    if os.path.islink(path):
        path = os.path.realpath(path)   # replace the file the link points at, not the link
    new_dir(os.path.dirname(path))
    tmp = "%s.%d-%d.tmp" % (path, os.getpid(), threading.get_ident())
    try:
        # Apache and MariaDB reject a file that begins with a byte order mark.
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            if private:
                protect_file(tmp)
            fh.write(text)
        for attempt in range(10):
            try:
                with _FILE_LOCK:
                    os.replace(tmp, path)
                return
            except PermissionError:   # Windows: another program has the target open for a moment
                time.sleep(0.05)
        with _FILE_LOCK, open(path, "w", encoding="utf-8", newline="\n") as fh:   # still open: in place
            fh.write(text)
        if private:
            protect_file(path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


# Windows cannot replace a file while it is being read. The panel reads status files that its worker
# threads write, so within this process reading and replacing take turns.
_FILE_LOCK = threading.Lock()


def read_text(path):
    with _FILE_LOCK, open(path, encoding="utf-8") as fh:
        return fh.read()


def read_json(path):
    return json.loads(read_text(path))


def write_json(path, obj, private=False):
    write_text(path, json.dumps(obj, indent=2) + "\n", private)


def file_tail(path, lines):
    """The last lines of a log. Programs log in the PC's own code page, so never insist on UTF-8."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        return "\n".join(fh.read().splitlines()[-lines:])


def compare_version(a, b):
    xs = [int(n) for n in re.findall(r"\d+", a)]
    ys = [int(n) for n in re.findall(r"\d+", b)]
    for i in range(max(len(xs), len(ys))):
        x = xs[i] if i < len(xs) else 0
        y = ys[i] if i < len(ys) else 0
        if x != y:
            return (x > y) - (x < y)
    return 0


def php_branch(version):
    return ".".join(version.split(".")[:2])


# ---------------------------------------------------------------- settings and state

def workspace():
    for d in ("runtime", "downloads", "data", "logs", "run", "tmp", "tmp/sessions",
              "tmp/phpmyadmin", "www", "backups", "config/apache", "workspace"):
        new_dir(path_of(d))
    for f in ("settings.json", "php.ini", "my.ini", "apache/vhosts.conf.example"):
        dst = path_of("config/" + f)
        if not os.path.exists(dst):
            new_dir(os.path.dirname(dst))
            shutil.copy(path_of("defaults/" + f), dst)
    www = path_of("www")
    if not os.listdir(www):
        shutil.copy(path_of("app/welcome.php"), os.path.join(www, "index.php"))
    seed_workspace()


LANGUAGE_FOLDERS = ["php", "python", "node", "java", "static", "pqc"]
# VSCodium installs from Open VSX, so only extensions published there are recommended.
CODE_EXTENSIONS = ["bmewburn.vscode-intelephense-client", "redhat.java", "vscjava.vscode-maven",
                   "redhat.vscode-xml", "dbaeumer.vscode-eslint", "charliermarsh.ruff",
                   "ms-python.python"]


def _copy_missing(src, dst):
    """Recursively copy files/dirs from src into dst that don't already exist. Never overwrites
    existing files, so a student's own work in workspace\\ is always safe; new bundled files
    (added in a later kit) appear even when the parent folder already exists."""
    os.makedirs(dst, exist_ok=True)
    for item in os.scandir(src):
        d = os.path.join(dst, item.name)
        if item.is_dir():
            _copy_missing(item.path, d)
        elif not os.path.exists(d):
            shutil.copy(item.path, d)


# Kit-owned teaching material under workspace\ — reference code students READ (not their own
# work), so it is refreshed from the kit on seed, to guarantee fixes reach existing installs too.
# Students build their OWN code in their own language folders; these two are the worked references.
MANAGED_WORKSPACE = ("php/vulnerable-demo", "php/secure-app")


def _refresh_tree(src, dst):
    """Recursively copy every file from src over dst (overwriting), preserving subfolders. Used only
    for MANAGED_WORKSPACE reference code; it never touches the student's own language folders. It does
    NOT delete files dst has but src doesn't, so generated keys/data kept elsewhere are unaffected."""
    os.makedirs(dst, exist_ok=True)
    for item in os.scandir(src):
        t = os.path.join(dst, item.name)
        if item.is_dir():
            _refresh_tree(item.path, t)
        else:
            shutil.copy(item.path, t)


def seed_workspace():
    ws = path_of("workspace")
    src = path_of("defaults/workspace")
    if os.path.isdir(src):
        _copy_missing(src, ws)   # add any new bundled files without touching student work
        # Refresh kit-owned teaching folders so changed files (not just new ones) land too.
        for rel in MANAGED_WORKSPACE:
            s = os.path.join(src, *rel.split("/"))
            d = os.path.join(ws, *rel.split("/"))
            if os.path.isdir(s):
                _refresh_tree(s, d)
    for lang in LANGUAGE_FOLDERS:
        new_dir(os.path.join(ws, lang))
    # A multi-root VS Code workspace: one window, every language, recommended extensions.
    cw = os.path.join(ws, "yamp.code-workspace")
    if not os.path.exists(cw):
        write_json(cw, {
            "folders": [{"name": lang.upper(), "path": lang} for lang in LANGUAGE_FOLDERS],
            "settings": {"files.exclude": {"**/.git": True}, "telemetry.telemetryLevel": "off"},
            "extensions": {"recommendations": CODE_EXTENSIONS},
        })


def settings():
    # Defaults underneath, the user's config on top, so a config written by an older version
    # still gets any keys added since (tomcatPort, waf, ...).
    merged = read_json(path_of("defaults/settings.json"))
    p = path_of("config/settings.json")
    if os.path.exists(p):
        merged.update(read_json(p))
    return merged


def source(name):
    custom = settings().get("sources", {}).get(name)
    if custom:
        return custom.rstrip("/")
    return {
        "php": "https://downloads.php.net/~windows/releases",
        "apache": "https://www.apachelounge.com",
        "mariadb": "https://downloads.mariadb.org",
        "mariadbarchive": "https://archive.mariadb.org",
        "phpmyadmin": "https://www.phpmyadmin.net",
        "pmafiles": "https://files.phpmyadmin.net",
        "cacert": "https://curl.se/ca",
        "github": "https://api.github.com",
        "node": "https://nodejs.org/dist",
        "tomcat": "https://dlcdn.apache.org/tomcat/tomcat-11",
        "nginx": "https://nginx.org/download",
        "maven": "https://repo1.maven.org/maven2",
    }[name]


# Maven Central is mirrored on several hostnames/domains. On a locked-down network one may be blocked
# while another resolves, so BouncyCastle / MariaDB Connector/J are fetched with automatic fallback -
# the kit tries each in order until one works. All mirror the same /maven2 layout (incl. .sha1), so
# the checksum still verifies. Override the first choice in config\settings.json -> sources.maven
# (e.g. point it at a campus Nexus).
MAVEN_EXTRA_MIRRORS = [
    "https://repo.maven.apache.org/maven2",                            # Central's other official host
    "https://maven-central-asia.storage-download.googleapis.com/maven2",  # Google mirror, Asia bucket
    "https://maven-central.storage-download.googleapis.com/maven2",       # Google mirror, default
    "https://maven.aliyun.com/repository/public",                      # Alibaba Cloud (Asia)
    "https://repo.huaweicloud.com/repository/maven",                   # Huawei Cloud (Asia)
    "https://mirrors.cloud.tencent.com/nexus/repository/maven-public", # Tencent Cloud (Asia)
]


def maven_bases():
    bases, seen = [], set()
    for b in [source("maven")] + MAVEN_EXTRA_MIRRORS:
        b = b.rstrip("/")
        if b not in seen:
            seen.add(b)
            bases.append(b)
    return bases


def maven_text(rel):
    """Fetch a Maven path (e.g. /org/mariadb/jdbc/.../maven-metadata.xml), trying each mirror in turn."""
    last = None
    for base in maven_bases():
        try:
            return web_text(base + rel, timeout=12)   # short per-host wait; many mirrors to try
        except StackError as e:
            last = e
    raise last or StackError("No Maven mirror reachable for " + rel)


def maven_urls(rel):
    return [base + rel for base in maven_bases()]


def state():
    p = path_of("runtime/state.json")
    if os.path.exists(p):
        return read_json(p)
    return {"active": {}, "previous": {}}


def active_version(name):
    return state().get("active", {}).get(name)


def set_active(name, version, previous=None):
    s = state()
    s.setdefault("active", {})[name] = version
    if previous is not None:
        s.setdefault("previous", {})[name] = previous
    write_json(path_of("runtime/state.json"), s)


def component_dir(name, version):
    return path_of("runtime/%s/%s" % (name, version))


def random_text(length):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def secrets_data():
    p = path_of("data/secrets.json")
    if os.path.exists(p):
        return read_json(p)
    s = {"mysqlRootPassword": random_text(24), "blowfish": random_text(32)}
    save_secrets(s)
    return s


def save_secrets(s):
    p = path_of("data/secrets.json")
    write_json(p, s, private=True)


def manager_password():
    """Password for Tomcat's Web Application Manager (user 'admin'); generated once, kept in secrets."""
    s = secrets_data()
    if not s.get("tomcatManagerPassword"):
        s["tomcatManagerPassword"] = random_text(20)
        save_secrets(s)
    return s["tomcatManagerPassword"]


def xml_escape(t):
    return (str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def tomcat_users():
    """The Tomcat Web Application Manager accounts (editable). Seeded on first use with the default
    'admin' account whose password lives in data\\secrets.json."""
    p = path_of("config/tomcat-users.json")
    if os.path.exists(p):
        try:
            data = read_json(p)
            if isinstance(data, list) and data:
                return data
        except Exception:
            pass
    data = [{"user": "admin", "password": manager_password(), "roles": "manager-gui,manager-script"}]
    write_json(p, data, private=True)
    return data


def save_tomcat_users(users):
    write_json(path_of("config/tomcat-users.json"), users, private=True)


def render_tomcat_users_xml():
    users = tomcat_users()
    roles = sorted({r.strip() for u in users for r in str(u.get("roles", "")).split(",") if r.strip()})
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">']
    out += ['  <role rolename="%s"/>' % xml_escape(r) for r in roles]
    for u in users:
        out.append('  <user username="%s" password="%s" roles="%s"/>'
                   % (xml_escape(u.get("user", "")), xml_escape(u.get("password", "")),
                      xml_escape(u.get("roles", ""))))
    out.append('</tomcat-users>')
    return "\n".join(out) + "\n"


# ---- Apache virtual hosts (edited via Settings; rendered into config\apache\vhost-*.conf, which the
# generated httpd.conf already includes). JSON is the source of truth so the UI can read fields back.

def apache_vhosts():
    p = path_of("config/apache-vhosts.json")
    if os.path.exists(p):
        try:
            d = read_json(p)
            if isinstance(d, list):
                return d
        except Exception:
            pass
    return []


def vhost_slug(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(name)).strip("-") or "site"


def render_apache_vhosts(vhosts):
    root, adir = slash(ROOT), path_of("config/apache")
    new_dir(adir)
    wanted = {"vhost-%s.conf" % vhost_slug(v.get("name") or v.get("serverName") or "site"): v
              for v in vhosts}
    for f in os.scandir(adir):   # drop managed vhost files no longer listed
        if f.is_file() and f.name.startswith("vhost-") and f.name.endswith(".conf") and f.name not in wanted:
            os.remove(f.path)
    for fn, v in wanted.items():
        slug = fn[len("vhost-"):-len(".conf")]
        port, docroot = int(v.get("port")), slash(v.get("docRoot", ""))
        lines = ["# Managed by YAMP - edit via Settings -> Apache virtual hosts.",
                 "Listen %d" % port, "<VirtualHost *:%d>" % port,
                 "    ServerName %s" % (v.get("serverName") or "localhost")]
        if v.get("aliases", "").strip():
            lines.append("    ServerAlias %s" % v["aliases"].strip())
        lines += ['    DocumentRoot "%s"' % docroot, '    <Directory "%s">' % docroot,
                  "        Options -Indexes +FollowSymLinks", "        AllowOverride All",
                  "        Require local", "    </Directory>",
                  '    ErrorLog "%s/run/logs/vhost-%s-error.log"' % (root, slug),
                  '    CustomLog "%s/run/logs/vhost-%s-access.log" common' % (root, slug),
                  "</VirtualHost>"]
        write_text(os.path.join(adir, fn), "\n".join(lines) + "\n")


def save_apache_vhosts(vhosts):
    write_json(path_of("config/apache-vhosts.json"), vhosts)
    render_apache_vhosts(vhosts)


# ---- Nginx reverse-proxy locations and load-balancing upstreams (edited via Settings; rendered into
# the generated nginx.conf by write_nginx_conf).

def nginx_proxies():
    p = path_of("config/nginx-proxies.json")
    if os.path.exists(p):
        try:
            d = read_json(p)
            if isinstance(d, dict):
                d.setdefault("upstreams", [])
                d.setdefault("locations", [])
                return d
        except Exception:
            pass
    return {"upstreams": [], "locations": []}


def save_nginx_proxies(d):
    write_json(path_of("config/nginx-proxies.json"), d)


# ---- Auto virtual hosts: scan workspace project subfolders and map each to a friendly host.
# Default suffix is ".localhost" - Chromium browsers resolve *.localhost to 127.0.0.1 with no hosts
# edit, no admin and no internet. ".127.0.0.1.nip.io" is the online alternative for other browsers.
# Docroot projects (PHP/static) become Apache name-based vhosts on httpPort; Python/Node projects
# become Nginx name-based servers proxying to a port; Java auto-deploys on Tomcat already.

def autohosts():
    p = path_of("config/autohosts.json")
    if os.path.exists(p):
        try:
            d = read_json(p)
            if isinstance(d, dict):
                d.setdefault("suffix", "localhost")
                d.setdefault("apache", [])
                d.setdefault("nginx", [])
                return d
        except Exception:
            pass
    return {"suffix": "localhost", "apache": [], "nginx": []}


def save_autohosts(d):
    write_json(path_of("config/autohosts.json"), d)
    render_auto_apache(d)


def auto_hosts_scan():
    """Look at the workspace and classify each project subfolder. Returns a list of
    (stack, lang, name, folder, port) - port is only meaningful for Nginx (Python/Node) projects."""
    skip = {"web-demo", "mvc-demo", "maven-demo", "webdemo", "ROOT", ".venv", "node_modules",
            "vendor", "__pycache__", ".vscode"}
    plan, port, used = [], 8200, set()

    def host_name(folder):
        # A folder may be called "My Shop"; a host name may not, and Apache refuses to start on one.
        slug = name = vhost_slug(folder)
        n = 2
        while name.lower() in used:
            name, n = "%s-%d" % (slug, n), n + 1
        used.add(name.lower())
        return name

    for lang, stack, root in (("php", "Apache", "workspace/php"),
                              ("static", "Apache", "workspace/static"),
                              ("java", "Tomcat", "workspace/java"),
                              ("python", "Nginx", "workspace/python"),
                              ("node", "Nginx", "workspace/node")):
        base = path_of(root)
        if not os.path.isdir(base):
            continue
        for d in sorted(os.scandir(base), key=lambda e: e.name):
            if not d.is_dir() or d.name in skip or d.name.startswith("."):
                continue
            p = None
            if stack == "Nginx":
                hp = os.path.join(d.path, "yamp-host.json")      # optional {"port": N}
                if os.path.exists(hp):
                    try:
                        p = int(read_json(hp).get("port"))
                    except Exception:
                        p = None
                if not p:
                    p, port = port, port + 1
            plan.append((stack, lang, d.name if stack == "Tomcat" else host_name(d.name), d.path, p))
    return plan


def auto_hosts_apply(suffix="localhost"):
    plan = auto_hosts_scan()
    apache = [{"name": n, "docRoot": folder} for (stack, lang, n, folder, p) in plan if stack == "Apache"]
    nginx = [{"name": n, "port": p} for (stack, lang, n, folder, p) in plan if stack == "Nginx"]
    save_autohosts({"suffix": suffix, "apache": apache, "nginx": nginx})
    return plan


def render_auto_apache(d):
    """Write config\\apache\\autohosts.conf: a name-based vhost per docroot project on httpPort. Also
    called at every start, so a changed port or exposed mode takes effect. While exposed there are no
    auto hosts: a visitor picks one with the Host header, which would walk around the /code/ denial."""
    s = settings()
    conf = path_of("config/apache/autohosts.conf")
    new_dir(path_of("config/apache"))
    if not d.get("apache") or exposed_mode():
        if os.path.exists(conf):
            os.remove(conf)
        return
    suffix, port, root = d.get("suffix", "localhost"), s["httpPort"], slash(ROOT)
    # Apache sends every unmatched name to the FIRST vhost on a port, so that one is the normal site.
    out = ["# Managed by YAMP - Auto virtual hosts. Edit via the Auto Hosts button.",
           "<VirtualHost *:%d>" % port,
           "    ServerName localhost",
           '    DocumentRoot "%s/run/web"' % root,
           "</VirtualHost>"]
    for v in d["apache"]:
        name, docroot = vhost_slug(v["name"]), slash(v["docRoot"])
        out += ["<VirtualHost *:%d>" % port,
                "    ServerName %s.%s" % (name, suffix),
                '    DocumentRoot "%s"' % docroot,
                '    <Directory "%s">' % docroot,
                "        Options -Indexes +FollowSymLinks", "        AllowOverride All",
                "        Require local", "    </Directory>",
                '    ErrorLog "%s/run/logs/autohost-%s-error.log"' % (root, name),
                "</VirtualHost>"]
    write_text(conf, "\n".join(out) + "\n")


def auto_hosts_urls(d=None):
    """Friendly URLs the current auto-hosts produce, for display."""
    d = d or autohosts()
    s = settings()
    suffix = d.get("suffix", "localhost")
    urls = []
    if exposed_mode():
        d = {}   # switched off while exposed
    for v in d.get("apache", []):
        urls.append(("PHP/static", v["name"], "http://%s.%s:%d/" % (v["name"], suffix, s["httpPort"])))
    for v in d.get("nginx", []):
        urls.append(("Python/Node", v["name"],
                     "http://%s.%s:%d/  (run the app on :%s)" % (v["name"], suffix,
                                                                 s.get("nginxPort", 8081), v.get("port"))))
    # Java auto-deploys on Tomcat
    jb = path_of("workspace/java")
    if os.path.isdir(jb):
        for e in sorted(os.scandir(jb), key=lambda x: x.name):
            if e.is_dir() and e.name not in ("ROOT", "webdemo", "mvc-demo", "maven-demo") \
                    and not e.name.startswith("."):
                urls.append(("Java", e.name, "http://localhost:%d/%s/" % (s["tomcatPort"], e.name)))
    return urls


# ---- Public-exposure hardening. A tunnel forwards requests as LOOPBACK, so "Require local" does NOT
# protect anything exposed - sensitive paths must be denied to EVERYONE. When exposed mode is on, the
# config writers deny phpMyAdmin, the demos, the status/info pages and the Tomcat Manager, Xdebug is
# turned off and the WAF is set to blocking.

def exposed_mode():
    return bool(settings().get("exposed"))


def assert_not_exposed(what):
    if exposed_mode():
        raise StackError("%s is not available while exposed mode (Harden) is on." % what)


def apply_exposed(on):
    """Turn public-exposure hardening on/off. ON also installs the WAF and sets it to blocking, and
    disables Xdebug (remote debug is RCE); OFF puts those back as they were. The config writers do the
    rest (deny management + demos). Restart servers to apply."""
    s = settings()
    if on:
        if not s.get("exposed"):
            _persist_setting("beforeExposed", {"waf": bool(s.get("waf")),
                                               "wafMode": s.get("wafMode", "DetectionOnly"),
                                               "xdebug": "xdebug" in s.get("phpExtensions", [])})
        _persist_setting("exposed", True)
        try:
            setup_xdebug(enable=False)
        except Exception as e:
            note("Could not update the Xdebug settings: %s" % e)
        ok("Exposed mode ON: phpMyAdmin, the demos, Auto Hosts, status/info pages and the Tomcat Manager "
           "are denied, and Xdebug is off. Restart the servers to apply.")
        try:
            waf_command("block")
        except Exception as e:
            note("WARNING: the WAF is NOT protecting this server. %s" % e)
        return
    before = s.get("beforeExposed") or {}
    _persist_setting("exposed", False)
    if before:
        _persist_setting("waf", before.get("waf", False))
        _persist_setting("wafMode", before.get("wafMode", "DetectionOnly"))
        if before.get("xdebug"):
            enable_xdebug_settings()
        _persist_setting("beforeExposed", None)
        ok("Exposed mode OFF: your earlier WAF and Xdebug settings are back. Restart the servers to apply.")
    else:   # turned on by an older kit, which kept no record
        ok("Exposed mode OFF. The WAF and Xdebug stay as they are now; change them under Security and "
           "Settings -> Debug. Restart the servers to apply.")


def protect_file(path):
    # Only the current user may read files that contain passwords.
    if not ON_WINDOWS:
        os.chmod(path, 0o600)
        return
    sid = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                         capture_output=True, text=True).stdout
    m = re.search(r"(S-1-[\d-]+)", sid)
    if not m:
        return
    r = subprocess.run([os.path.join(os.environ["SystemRoot"], "System32", "icacls.exe"),
                        os.path.normpath(path), "/inheritance:r", "/grant:r", "*%s:F" % m.group(1)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        note("Note: could not lock down %s to your account; keep this folder private." % os.path.basename(path))


# ---------------------------------------------------------------- accounts & API keys
# GenAI providers the Accounts dialog can hold a key for: label -> environment variable the labs read
API_PROVIDERS = [("openrouter", "OpenRouter", "OPENROUTER_API_KEY"),
                 ("openai", "OpenAI", "OPENAI_API_KEY"),
                 ("gemini", "Google Gemini", "GEMINI_API_KEY"),
                 ("anthropic", "Anthropic", "ANTHROPIC_API_KEY")]
API_ENV = {k: env for k, _lbl, env in API_PROVIDERS}


def git_exe():
    nd = tool_dir("git")
    if nd:
        for rel in ("cmd/git.exe", "bin/git.exe", "cmd/git", "bin/git"):
            p = os.path.join(nd, *rel.split("/"))
            if os.path.exists(p):
                return p
    return shutil.which("git")


def account_data():
    s = secrets_data()
    return {"git": s.get("git", {}), "apiKeys": s.get("apiKeys", {})}


def save_git_account(name, email, username, token):
    """Store the Git identity and (optionally) a GitHub token, and apply them with `git config
    --global` + the credential 'store' helper, so pushes from Git Bash AND VS Code are authenticated.
    A blank token keeps whatever is already stored."""
    s = secrets_data()
    g = s.get("git", {})
    g.update({"name": name, "email": email, "username": username})
    if token:
        g["token"] = token
    s["git"] = g
    save_secrets(s)
    git = git_exe()
    if not git:
        return "Saved. Install Git to apply it (python stack.py tool git install)."
    for key, val in (("user.name", name), ("user.email", email)):
        if val:
            run_native([git, "config", "--global", key, val])
    tok = token or g.get("token")
    if tok:
        run_native([git, "config", "--global", "credential.helper", "store"])
        cred = os.path.join(os.path.expanduser("~"), ".git-credentials")
        user = username or "x-access-token"
        line = "https://%s:%s@github.com" % (user, tok)
        keep = [l for l in (read_text(cred).splitlines() if os.path.exists(cred) else [])
                if l.strip() and "github.com" not in l]
        write_text(cred, "\n".join(keep + [line]) + "\n", private=True)
        return "Git identity + GitHub token configured (Git Bash and VS Code will use it)."
    return "Git identity configured."


def save_api_keys(updates):
    """Merge provider -> key into the protected secrets file. An empty value clears that key."""
    s = secrets_data()
    ak = s.get("apiKeys", {})
    for k, v in updates.items():
        v = (v or "").strip()
        if v:
            ak[k] = v
        elif k in ak:
            del ak[k]
    s["apiKeys"] = ak
    save_secrets(s)
    return "API keys saved to data\\secrets.json (readable only by your account)."


def api_key(name):
    """A provider's key: environment variable first, then the stored Accounts value. Labs call this
    so a key set in the Accounts dialog 'just works' without hard-coding it."""
    return os.environ.get(API_ENV.get(name, ""), "") or secrets_data().get("apiKeys", {}).get(name, "")


# ---------------------------------------------------------------- downloads

_SSL = ssl.create_default_context()
# Python 3.13 turns on strict RFC 5280 checks by default. Corporate SSL-inspection ("forward trust")
# CAs are routinely malformed by that standard - e.g. Basic Constraints not marked critical - so a CA
# that browsers accept makes Python fail with CERTIFICATE_VERIFY_FAILED. Drop the extra strictness but
# keep real trust: the cert must still chain to a trusted root (the inspection CA in the Windows store).
try:
    _SSL.verify_flags &= ~ssl.VERIFY_X509_STRICT
except AttributeError:
    pass
_SSL.load_default_certs(ssl.Purpose.SERVER_AUTH)  # trusts the Windows cert store too
_extra_ca = path_of("config/extra-ca.pem")
if os.path.exists(_extra_ca):
    try:
        _SSL.load_verify_locations(_extra_ca)
    except Exception:
        pass

# Last-resort opt-in for networks that inspect TLS with a CA that still won't verify even after the
# above (e.g. not present in the machine store). Turn on with  tlsInspection: true  in settings.json
# or the env var YAMP_INSECURE_TLS=1. Verification is still tried first; only a host whose certificate
# is rejected is then read unverified. That is a real loss of protection: a checksum fetched over the
# same unverified connection proves the file is complete, not who made it. Only checksums shipped in
# versions.lock.json stay independent. So a file whose publisher offers NO checksum is never fetched
# this way (see download's verified_only). Trusting the network's CA is the safe answer.
_SSL_INSECURE = ssl.create_default_context()
_SSL_INSECURE.check_hostname = False
_SSL_INSECURE.verify_mode = ssl.CERT_NONE
_warned_insecure = [False]


def _inspected_tls():
    if os.environ.get("YAMP_INSECURE_TLS"):
        return True
    try:
        return bool(settings().get("tlsInspection"))
    except Exception:
        return False


def _cert_rejected(e):
    text = str(getattr(e, "reason", e))
    return "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text


def _urlopen(req, timeout, verified_only=False):
    try:
        return urllib.request.urlopen(req, timeout=timeout, context=_SSL)
    except urllib.error.URLError as e:
        if verified_only or not _cert_rejected(e) or not _inspected_tls():
            raise
    if not _warned_insecure[0]:
        note("TLS inspection mode ON - this network's certificate is not trusted, so downloads are NOT "
             "authenticated. Checksums from the same connection only catch damaged files. Safer: "
             "Settings -> Certificates -> Trust a corporate / campus CA.")
        _warned_insecure[0] = True
    return urllib.request.urlopen(req, timeout=timeout, context=_SSL_INSECURE)


def assert_safe_url(url):
    if not (url.startswith("https://") or url.startswith("http://127.0.0.1")
            or url.startswith("http://localhost")):
        raise StackError("Refusing a download that is not HTTPS: " + url)


def _host(url):
    try:
        return urllib.parse.urlparse(url).hostname or url
    except Exception:
        return url


def _net_error(verb, url, e):
    reason = getattr(e, "reason", e)
    if _cert_rejected(e):
        hint = ("TLS certificate rejected - this network probably inspects HTTPS with its own CA. "
                "Trust that CA: Settings -> Certificates in the panel, or save it as "
                "config\\extra-ca.pem, then try again. ")
        if _inspected_tls():
            hint += ("tlsInspection does not apply to this file: its publisher offers no checksum, so "
                     "it is only fetched over a verified connection.")
        else:
            hint += ("As a last resort set  tlsInspection: true  in config\\settings.json (or run with "
                     "YAMP_INSECURE_TLS=1); downloads are then not authenticated.")
        return StackError("Cannot %s %s - %s. %s" % (verb, _host(url), reason, hint))
    return StackError("Cannot %s %s - %s. The host may be blocked on this network."
                      % (verb, _host(url), reason))


def web_text(url, timeout=30):
    assert_safe_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with _urlopen(req, timeout) as resp:
            return resp.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        raise _net_error("reach", url, e)


def http_json(url, data=None, timeout=20):
    """GET (or POST, when `data` is given) a JSON endpoint and return the parsed body. Uses the same
    TLS context as downloads, so it works behind campus TLS inspection once the CA is trusted."""
    assert_safe_url(url)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers)
    with _urlopen(req, timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def download(url, dest, timeout=300, verified_only=False):
    """Fetch a file. verified_only=True insists on a trusted certificate even in TLS inspection mode;
    use it for every file that is not then checked against a checksum."""
    assert_safe_url(url)
    new_dir(os.path.dirname(dest))   # absent in a fresh checkout, where the release build starts
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with _urlopen(req, timeout, verified_only) as resp, open(dest, "wb") as out:
            shutil.copyfileobj(resp, out)
            size, got = resp.headers.get("Content-Length"), out.tell()
    except (urllib.error.URLError, OSError) as e:
        raise _net_error("download from", url, e)
    if size and size.isdigit() and int(size) != got:
        raise StackError("The download from %s was cut off (%d of %s bytes)." % (_host(url), got, size))


def file_hash(path, algorithm):
    h = hashlib.new(algorithm)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def verified_file(pkg):
    dest = path_of("downloads/" + pkg["file"])
    algorithm, expected = "sha256", pkg.get("sha256")
    if not expected and pkg.get("sha256Url"):
        text = web_text(pkg["sha256Url"])
        m = re.search(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{64})(?![0-9A-Fa-f])", text)
        if not m:
            raise StackError("No SHA-256 found at " + pkg["sha256Url"])
        expected = m.group(1)
    if not expected and pkg.get("sha512"):
        algorithm, expected = "sha512", pkg.get("sha512")
    if not expected and (pkg.get("sha1Url") or pkg.get("sha1Urls")):
        # Maven Central publishes a .sha1 for every artifact; try each mirror until one answers
        urls = pkg.get("sha1Urls") or [pkg["sha1Url"]]
        text, last = None, None
        for u in urls:
            try:
                text = web_text(u)
                break
            except StackError as e:
                last = e
        if text is None:
            if not pkg.get("trust"):   # with trust set, fall through to trust-on-first-use below
                raise last or StackError("Could not fetch the SHA-1 checksum.")
        else:
            m = re.search(r"([0-9A-Fa-f]{40})", text)
            if not m:
                raise StackError("No SHA-1 found at " + urls[0])
            algorithm, expected = "sha1", m.group(1)
    if not expected:
        algorithm, expected = "md5", pkg.get("md5")
    if not expected:
        if pkg.get("trust"):
            return trust_on_first_use(pkg, dest)
        raise StackError("No checksum is known for %s; refusing to install it." % pkg["file"])
    expected = expected.lower()

    # A file placed in downloads\ by hand is used if its checksum is right.
    if os.path.exists(dest):
        if file_hash(dest, algorithm) == expected:
            ok("%s verified (already downloaded)" % algorithm.upper())
            return dest
        os.remove(dest)

    part = dest + ".part"
    errors = []
    for url in pkg["urls"]:
        try:
            assert_safe_url(url)
            print("    " + url)
            download(url, part)
            actual = file_hash(part, algorithm)
            if actual != expected:
                raise StackError("%s mismatch: expected %s, got %s" % (algorithm.upper(), expected, actual))
            os.replace(part, dest)
            ok("%s verified" % algorithm.upper())
            return dest
        except Exception as e:
            errors.append("%s -> %s" % (url, e))
            if os.path.exists(part):
                os.remove(part)
    raise StackError("Could not download %s:\n  %s\nYou can download it in a browser, "
                     "put it in the downloads folder, and run the command again."
                     % (pkg["file"], "\n  ".join(errors)))


def trust_on_first_use(pkg, dest):
    """For a publisher that offers no fetchable checksum, only after the user opts in with --trust.
    HTTPS authenticates the host via its TLS certificate; we then compute and pin the SHA-256 so the
    file is fixed from here on. This is the trade-off a published checksum would otherwise cover."""
    if os.path.exists(dest):
        note("Trusting the file already in downloads\\ (SHA-256 %s)" % file_hash(dest, "sha256"))
        return dest
    part = dest + ".part"
    errors = []
    for url in pkg["urls"]:
        try:
            assert_safe_url(url)
            if not url.lower().startswith("https://"):
                raise StackError("refusing trust-on-first-use over a non-HTTPS URL")
            print("    " + url)
            download(url, part, verified_only=True)
            os.replace(part, dest)
            note("No publisher checksum available; trusting the HTTPS download and pinning "
                 "SHA-256 %s" % file_hash(dest, "sha256"))
            return dest
        except Exception as e:
            errors.append("%s -> %s" % (url, e))
            if os.path.exists(part):
                os.remove(part)
    raise StackError("Could not download %s:\n  %s" % (pkg["file"], "\n  ".join(errors)))


# ---------------------------------------------------------------- latest versions, from each publisher

def latest_php(branch, timeout=30):
    base = source("php")
    data = json.loads(web_text(base + "/releases.json", timeout))
    entry = data.get(branch)
    if not entry:
        raise StackError("PHP branch %s is not published at %s" % (branch, base))
    builds = [k for k in entry if re.match(r"^ts-v[cs]\d+-x64$", k)]
    if not builds:
        raise StackError("PHP %s has no thread-safe x64 build" % branch)
    z = entry[builds[0]]["zip"]
    return {"version": entry["version"], "file": z["path"], "sha256": z["sha256"],
            "urls": ["%s/%s" % (base, z["path"]), "%s/archives/%s" % (base, z["path"])]}


def latest_apache():
    base = source("apache")
    html = web_text(base + "/download/")
    m = re.search(r"(?i)/download/(VS\d+)/binaries/(httpd-(\d+\.\d+\.\d+-\d{6})-Win64-VS\d+\.zip)", html)
    if not m:
        raise StackError("Apache Lounge page layout was not recognised.")
    url = "%s/download/%s/binaries/%s" % (base, m.group(1), m.group(2))
    sums = web_text(url + ".txt")
    ms = re.search(r"(?i)SHA256-Checksum[^\r\n]*[\r\n]+\s*([0-9A-F]{64})\b", sums)
    if not ms:
        raise StackError("Apache Lounge checksum file was not recognised.")
    return {"version": m.group(3), "file": m.group(2), "sha256": ms.group(1).lower(), "urls": [url]}


def latest_mariadb(branch):
    # MariaDB publishes a JSON REST API (no HTML scraping, and a real SHA-256 per file).
    # /rest-api/mariadb/<series>/ returns {"release_data": {"<version>": {"files": [...]}, ...}}.
    base = source("mariadb")
    data = json.loads(web_text("%s/rest-api/mariadb/%s/" % (base, branch)))
    releases = data.get("release_data") or {}
    if not releases:
        raise StackError("MariaDB REST API returned no releases for branch %s." % branch)
    # Newest release in the series, by numeric version (e.g. 11.4.14 > 11.4.9).
    def ver_key(v):
        return tuple(int(x) for x in re.findall(r"\d+", v))
    version = max(releases, key=ver_key)
    winzip = None
    for f in (releases[version] or {}).get("files", []):
        if (f.get("os") == "Windows" and f.get("cpu") == "x86_64"
                and f.get("file_name", "").endswith("-winx64.zip")):
            winzip = f
            break
    if not winzip:
        raise StackError("No Windows x64 ZIP in the MariaDB %s release." % version)
    sha = (winzip.get("checksum") or {}).get("sha256sum", "")
    file = winzip["file_name"]
    return {"engine": "mariadb", "version": version, "file": file, "sha256": sha,
            # archive.mariadb.org is the stable mirror; the REST download URL is the fallback.
            "urls": ["%s/mariadb-%s/winx64-packages/%s" % (source("mariadbarchive"), version, file),
                     winzip.get("file_download_url")
                     or "%s/rest-api/mariadb/%s/%s" % (base, version, file)]}


def latest_phpmyadmin():
    v = json.loads(web_text(source("phpmyadmin") + "/home_page/version.json"))["version"]
    file = "phpMyAdmin-%s-all-languages.zip" % v
    url = "%s/phpMyAdmin/%s/%s" % (source("pmafiles"), v, file)
    return {"version": v, "file": file, "sha256Url": url + ".sha256", "urls": [url]}


def latest_cacert():
    base = source("cacert")
    text = web_text(base + "/cacert.pem.sha256")
    m = re.search(r"([0-9A-Fa-f]{64})", text)
    if not m:
        raise StackError("curl CA checksum was not recognised.")
    sha = m.group(1).lower()
    return {"version": sha[:12], "file": "cacert.pem", "sha256": sha, "urls": [base + "/cacert.pem"]}


def mysql_series():
    """The MariaDB release line to follow: the chosen one, but never older than what is installed.
    MariaDB cannot open data from a newer line, so an older choice could only ever stop the patches."""
    want, have = settings()["mysqlBranch"], active_version("mysql")
    have = ".".join(have.split(".")[:2]) if have else want
    return have if compare_version(have, want) > 0 else want


def latest_package(name):
    s = settings()
    if name == "php":
        return latest_php(s["phpBranch"])
    if name == "apache":
        return latest_apache()
    if name == "mysql":
        return latest_mariadb(mysql_series())
    if name == "phpmyadmin":
        return latest_phpmyadmin()
    if name == "cacert":
        return latest_cacert()
    raise StackError("Unknown component '%s'. Use one of: %s" % (name, ", ".join(COMPONENTS)))


# ---------------------------------------------------------------- bundled developer tools
# These are not servers: Python (WinPython), Git (PortableGit) and VSCodium, fetched from their
# GitHub releases and verified against each asset's published SHA-256 "digest".

TOOL_SPECS = {
    "python": {"repo": "winpython/winpython", "label": "Python",
               "pattern": r"(?i)^winpython64-[\d.]+dot\.(?:exe|7z\.exe)$", "kind": "7zexe",
               "probe": "python/python.exe", "path": ["python", "python/Scripts"], "launch": None},
    "git": {"repo": "git-for-windows/git", "label": "Git Bash",
            "pattern": r"^PortableGit-[\d.]+-64-bit\.7z\.exe$", "kind": "7zexe",
            "probe": "cmd/git.exe", "path": ["cmd", "bin", "usr/bin"], "launch": "git-bash.exe"},
    "vscodium": {"repo": "VSCodium/vscodium", "label": "VS Code",
                 "pattern": r"^VSCodium-win32-x64-[\d.]+\.zip$", "kind": "zip",
                 "probe": "VSCodium.exe", "path": ["bin"], "launch": "VSCodium.exe"},
    "node": {"label": "Node.js", "kind": "zip", "probe": "node.exe", "path": [""],
             "launch": None, "latest": lambda: latest_node()},
    "java": {"label": "Java (JDK)", "kind": "zip", "probe": "bin/java.exe", "path": ["bin"],
             "launch": None, "home": "JAVA_HOME", "latest": lambda: latest_java()},
    "tomcat": {"label": "Tomcat", "kind": "zip", "probe": "lib/catalina.jar", "path": [],
               "launch": None, "server": True, "latest": lambda: latest_tomcat()},
    "nginx": {"label": "Nginx", "kind": "zip", "probe": "nginx.exe", "path": [],
              "launch": None, "server": True, "latest": lambda: latest_nginx()},
    "java25": {"label": "Java 25 (JDK)", "kind": "zip", "probe": "bin/java.exe", "path": [],
               "launch": None,
               "latest": lambda: latest_github_asset(
                   "adoptium/temurin25-binaries", r"^OpenJDK25U-jdk_x64_windows_hotspot_.*\.zip$")},
    "bouncycastle": {"label": "BouncyCastle", "kind": "file", "probe": None, "path": [],
                     "launch": None, "latest": lambda: latest_bouncycastle()},
    "chromium": {"label": "Chromium (portable)", "kind": "zip", "probe": "chrome.exe", "path": [],
                 "launch": "chrome.exe", "latest": lambda: latest_chromium()},
    "mysqlconnector": {"label": "MariaDB JDBC", "kind": "file", "probe": None, "path": [],
                       "launch": None, "latest": lambda: latest_mariadbconnector()},
    "maven": {"label": "Maven", "kind": "zip", "probe": "bin/mvn", "path": ["bin"],
              "launch": None, "home": "MAVEN_HOME", "latest": lambda: latest_maven()},
    "syft": {"repo": "anchore/syft", "label": "Syft (SBOM)",
             "pattern": r"^syft_[\d.]+_windows_amd64\.zip$", "kind": "zip",
             "probe": "syft.exe", "path": [""], "launch": None},
    "grype": {"repo": "anchore/grype", "label": "Grype (CVE scan)",
              "pattern": r"^grype_[\d.]+_windows_amd64\.zip$", "kind": "zip",
              "probe": "grype.exe", "path": [""], "launch": None},
}


def latest_github_asset(repo, pattern):
    # The GitHub API gives each asset a sha256 "digest", so no separate checksum file is needed.
    api = "%s/repos/%s/releases" % (source("github"), repo)
    rx = re.compile(pattern)

    def find(rel):
        for a in rel.get("assets", []):
            if rx.match(a["name"]):
                pkg = {"version": rel["tag_name"].lstrip("v"), "file": a["name"],
                       "urls": [a["browser_download_url"]]}
                digest = a.get("digest") or ""
                if digest.startswith("sha256:"):
                    pkg["sha256"] = digest.split(":", 1)[1]
                return pkg
        return None

    pkg = find(json.loads(web_text(api + "/latest")))
    if pkg:
        return pkg
    # The latest release may be something else: WinPython's "wppm" releases carry no installer. Take the
    # newest stable release that has the file.
    for rel in json.loads(web_text(api + "?per_page=50")):
        if not rel.get("draft") and not rel.get("prerelease"):
            pkg = find(rel)
            if pkg:
                return pkg
    raise StackError("No asset matching %s in the recent %s releases" % (pattern, repo))


def latest_tool(name):
    spec = TOOL_SPECS[name]
    if spec.get("latest"):
        return spec["latest"]()
    custom = settings().get("toolPatterns", {}).get(name)
    return latest_github_asset(spec["repo"], custom or spec["pattern"])


def latest_node():
    base = source("node")
    data = json.loads(web_text(base + "/index.json"))
    lts = next(e for e in data if e.get("lts"))   # newest Long-Term-Support line
    ver = lts["version"]  # e.g. v22.12.0
    file = "node-%s-win-x64.zip" % ver
    sums = web_text("%s/%s/SHASUMS256.txt" % (base, ver))
    sha = next(line.split()[0] for line in sums.splitlines() if line.strip().endswith(file))
    return {"version": ver.lstrip("v"), "file": file, "sha256": sha,
            "urls": ["%s/%s/%s" % (base, ver, file)]}


def latest_java():
    return latest_github_asset("adoptium/temurin21-binaries",
                               r"^OpenJDK21U-jdk_x64_windows_hotspot_.*\.zip$")


def latest_bouncycastle():
    meta = maven_text("/org/bouncycastle/bcprov-jdk18on/maven-metadata.xml")
    m = re.search(r"<release>([^<]+)</release>", meta)
    if not m:
        raise StackError("Could not read the BouncyCastle version from Maven Central.")
    ver = m.group(1)
    file = "bcprov-jdk18on-%s.jar" % ver
    rel = "/org/bouncycastle/bcprov-jdk18on/%s/%s" % (ver, file)
    return {"version": ver, "file": file, "sha1Urls": maven_urls(rel + ".sha1"),
            "urls": maven_urls(rel), "trust": True}


def latest_mariadbconnector():
    # MariaDB Connector/J (the official MariaDB JDBC driver), from Maven Central.
    # Pin to the 3.5 series on purpose: it is MariaDB's recommended, maintained driver for
    # Java 8-25 (JDBC 4.5) and matches the Maven demo's pom.xml. Connector/J 4.x requires
    # Java 17+, is a new major line, and must NOT be picked up automatically by the kit.
    meta = maven_text("/org/mariadb/jdbc/mariadb-java-client/maven-metadata.xml")
    cand = [v for v in re.findall(r"<version>([^<]+)</version>", meta)
            if re.fullmatch(r"3\.5\.\d+", v)]
    if not cand:
        raise StackError("Could not find a MariaDB Connector/J 3.5.x release on Maven Central.")
    ver = sorted(cand, key=lambda s: [int(x) for x in s.split(".")])[-1]
    file = "mariadb-java-client-%s.jar" % ver
    rel = "/org/mariadb/jdbc/mariadb-java-client/%s/%s" % (ver, file)
    return {"version": ver, "file": file, "sha1Urls": maven_urls(rel + ".sha1"),
            "urls": maven_urls(rel), "trust": True}


def latest_maven():
    base = "https://dlcdn.apache.org/maven/maven-3"   # same host as Tomcat (reachable on your network)
    html = web_text(base + "/")
    vers = sorted({m for m in re.findall(r"(3\.\d+\.\d+)/", html)},
                  key=lambda s: [int(x) for x in s.split(".")])
    if not vers:
        raise StackError("Could not find a Maven 3 version at " + base)
    ver = vers[-1]
    file = "apache-maven-%s-bin.zip" % ver
    url = "%s/%s/binaries/%s" % (base, ver, file)
    sums = web_text(url + ".sha512")
    m = re.search(r"([0-9A-Fa-f]{128})", sums)
    if not m:
        raise StackError("No SHA-512 found for " + file)
    return {"version": ver, "file": file, "sha512": m.group(1), "urls": [url]}


def latest_tomcat():
    base = source("tomcat")
    html = web_text(base + "/")
    vers = sorted({m for m in re.findall(r"v(11\.0\.\d+)/", html)},
                  key=lambda s: [int(x) for x in s.split(".")])
    if not vers:
        raise StackError("Could not find a Tomcat 11 version at " + base)
    ver = vers[-1]
    file = "apache-tomcat-%s-windows-x64.zip" % ver
    url = "%s/v%s/bin/%s" % (base, ver, file)
    sums = web_text(url + ".sha512")
    m = re.search(r"([0-9A-Fa-f]{128})", sums)
    if not m:
        raise StackError("No SHA-512 for " + file)
    return {"version": ver, "file": file, "sha512": m.group(1).lower(), "urls": [url]}


def latest_nginx():
    # nginx for Windows, from nginx.org. The stable branch is the even minor (1.28.x, 1.26.x, ...).
    # nginx.org publishes no per-file checksum sidecar, so we trust-on-first-use over HTTPS (the kit
    # records the SHA-256 it downloads, exactly as for any trusted publisher).
    base = source("nginx")
    html = web_text(base + "/")
    vers = sorted({v for v in re.findall(r"nginx-(\d+\.\d+\.\d+)\.zip", html)
                   if int(v.split(".")[1]) % 2 == 0},
                  key=lambda s: [int(x) for x in s.split(".")])
    if not vers:
        raise StackError("Could not find a stable nginx version at " + base)
    ver = vers[-1]
    file = "nginx-%s.zip" % ver
    return {"version": ver, "file": file, "urls": ["%s/%s" % (base, file)], "trust": True}


def latest_chromium():
    """Portable Chromium for Windows x64 - the ungoogled-chromium release zip from GitHub (on the
    package allowlist). It extracts to a single folder containing chrome.exe, no admin, no installer."""
    return latest_github_asset("ungoogled-software/ungoogled-chromium-windows",
                               r"^ungoogled-chromium_.*_windows_x64\.zip$")


# ---- "Add a specific version" support: list installable versions per publisher, label each release
# line Supported / EOL via endoflife.date, and install a chosen one. Best effort - a publisher that
# has moved very old builds to an archive may not serve every listed version.

EOL_PRODUCT = {"php": "php", "node": "nodejs", "mysql": "mariadb", "tomcat": "tomcat",
               "java": "java", "java25": "java", "python": "python", "git": "git"}
GH_REPO = {"python": ("winpython/winpython", r"(?i)^winpython64-[\d.]+dot\.(?:exe|7z\.exe)$"),
           "git": ("git-for-windows/git", r"^PortableGit-[\d.]+-64-bit\.7z\.exe$"),
           "vscodium": ("VSCodium/vscodium", r"^VSCodium-win32-x64-[\d.]+\.zip$"),
           "java": ("adoptium/temurin21-binaries", r"^OpenJDK21U-jdk_x64_windows_hotspot_.*\.zip$"),
           "java25": ("adoptium/temurin25-binaries", r"^OpenJDK25U-jdk_x64_windows_hotspot_.*\.zip$"),
           "syft": (TOOL_SPECS["syft"]["repo"], TOOL_SPECS["syft"]["pattern"]),
           "grype": (TOOL_SPECS["grype"]["repo"], TOOL_SPECS["grype"]["pattern"])}


def eol_cycles(name):
    product = EOL_PRODUCT.get(name)
    if not product:
        return []
    try:
        return http_json("https://endoflife.date/api/%s.json" % product)
    except Exception:
        return []


def eol_label(cycles, version):
    """'supported' / 'eol' / '' for a version, matched to a cycle by major or major.minor."""
    nums = re.findall(r"\d+", version)
    if not nums or not cycles:
        return ""
    major, mm = nums[0], (nums[0] + "." + nums[1] if len(nums) > 1 else nums[0])
    for c in cycles:
        if str(c.get("cycle", "")) in (major, mm):
            eol = c.get("eol", False)
            is_eol = (eol is True) or (isinstance(eol, str) and eol < time.strftime("%Y-%m-%d"))
            return "eol" if is_eol else "supported"
    return ""


def _github_tags(name, limit=50):
    """Tags of releases that actually carry an installable asset for this tool - so, e.g., winpython's
    separate 'wppm' releases (which have no WinPython installer) are left out of the chooser."""
    repo, pat = GH_REPO[name]
    data = json.loads(web_text("%s/repos/%s/releases?per_page=%d" % (source("github"), repo, limit)))
    rx = re.compile(pat)
    out = []
    for rel in data:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        if any(rx.match(a.get("name", "")) for a in rel.get("assets", [])):
            out.append(rel["tag_name"])
    return out


def _github_pkg(name, tag):
    repo, pat = GH_REPO[name]
    data = json.loads(web_text("%s/repos/%s/releases/tags/%s" % (source("github"), repo, tag)))
    rx = re.compile(pat)
    for a in data.get("assets", []):
        if rx.match(a["name"]):
            pkg = {"version": tag.lstrip("v"), "file": a["name"], "urls": [a["browser_download_url"]]}
            d = a.get("digest") or ""
            pkg["sha256"] = d.split(":", 1)[1] if d.startswith("sha256:") else None
            if not pkg["sha256"]:
                del pkg["sha256"]
                pkg["trust"] = True
            return pkg
    raise StackError("No matching asset in %s release %s" % (repo, tag))


def enum_versions(name):
    """Installable version identifiers for a tool/component, newest first (capped). For PHP and MariaDB
    these are release lines (branches / series); for everything else, actual versions."""
    if name in GH_REPO:
        return _github_tags(name)
    if name == "node":
        data = json.loads(web_text(source("node") + "/index.json"))
        return [e["version"] for e in data[:40]]
    if name == "maven":
        html = web_text("https://dlcdn.apache.org/maven/maven-3/")
        return sorted({m for m in re.findall(r"(3\.\d+\.\d+)/", html)},
                      key=lambda s: [int(x) for x in s.split(".")], reverse=True)
    if name == "tomcat":
        html = web_text(source("tomcat") + "/")
        return sorted({m for m in re.findall(r"v(11\.0\.\d+)/", html)},
                      key=lambda s: [int(x) for x in s.split(".")], reverse=True)
    if name == "nginx":
        html = web_text(source("nginx") + "/")
        return sorted({v for v in re.findall(r"nginx-(\d+\.\d+\.\d+)\.zip", html)
                       if int(v.split(".")[1]) % 2 == 0},
                      key=lambda s: [int(x) for x in s.split(".")], reverse=True)
    if name == "bouncycastle":
        meta = maven_text("/org/bouncycastle/bcprov-jdk18on/maven-metadata.xml")
        return sorted(set(re.findall(r"<version>([^<]+)</version>", meta)),
                      key=lambda s: [int(x) for x in re.findall(r"\d+", s)], reverse=True)[:40]
    if name == "mysqlconnector":
        meta = maven_text("/org/mariadb/jdbc/mariadb-java-client/maven-metadata.xml")
        vs = [v for v in re.findall(r"<version>([^<]+)</version>", meta) if re.match(r"3\.\d+\.\d+$", v)]
        return sorted(set(vs), key=lambda s: [int(x) for x in s.split(".")], reverse=True)
    if name == "php":
        try:
            br = [b for b in json.loads(web_text(source("php") + "/releases.json")) if re.match(r"^\d+\.\d+$", b)]
        except Exception:
            br = []
        for c in eol_cycles("php"):
            cy = str(c.get("cycle", ""))
            if re.match(r"^\d+\.\d+$", cy) and cy not in br:
                br.append(cy)
        return sorted(set(br), key=lambda s: [int(x) for x in s.split(".")], reverse=True)
    if name == "mysql":
        series = [str(c.get("cycle", "")) for c in eol_cycles("mysql")
                  if re.match(r"^\d+\.\d+$", str(c.get("cycle", "")))]
        return sorted(set(series), key=lambda s: [int(x) for x in s.split(".")], reverse=True)
    raise StackError("No version list is available for %s." % name)


def pkg_for(name, version):
    """Build the install package for a specific tool version (one network call for its checksum)."""
    if name in GH_REPO:
        return _github_pkg(name, version)
    if name == "node":
        base, v = source("node"), (version if version.startswith("v") else "v" + version)
        file = "node-%s-win-x64.zip" % v
        sums = web_text("%s/%s/SHASUMS256.txt" % (base, v))
        sha = next(l.split()[0] for l in sums.splitlines() if l.strip().endswith(file))
        return {"version": v.lstrip("v"), "file": file, "sha256": sha, "urls": ["%s/%s/%s" % (base, v, file)]}
    if name == "maven":
        base = "https://dlcdn.apache.org/maven/maven-3"
        file = "apache-maven-%s-bin.zip" % version
        url = "%s/%s/binaries/%s" % (base, version, file)
        m = re.search(r"([0-9A-Fa-f]{128})", web_text(url + ".sha512"))
        if not m:
            raise StackError("No SHA-512 for " + file)
        return {"version": version, "file": file, "sha512": m.group(1), "urls": [url]}
    if name == "tomcat":
        base = source("tomcat")
        file = "apache-tomcat-%s-windows-x64.zip" % version
        url = "%s/v%s/bin/%s" % (base, version, file)
        m = re.search(r"([0-9A-Fa-f]{128})", web_text(url + ".sha512"))
        if not m:
            raise StackError("No SHA-512 for " + file)
        return {"version": version, "file": file, "sha512": m.group(1).lower(), "urls": [url]}
    if name == "nginx":
        file = "nginx-%s.zip" % version
        return {"version": version, "file": file, "urls": ["%s/%s" % (source("nginx"), file)], "trust": True}
    if name == "bouncycastle":
        file = "bcprov-jdk18on-%s.jar" % version
        rel = "/org/bouncycastle/bcprov-jdk18on/%s/%s" % (version, file)
        return {"version": version, "file": file, "sha1Urls": maven_urls(rel + ".sha1"),
                "urls": maven_urls(rel), "trust": True}
    if name == "mysqlconnector":
        file = "mariadb-java-client-%s.jar" % version
        rel = "/org/mariadb/jdbc/mariadb-java-client/%s/%s" % (version, file)
        return {"version": version, "file": file, "sha1Urls": maven_urls(rel + ".sha1"),
                "urls": maven_urls(rel), "trust": True}
    raise StackError("Cannot build a package for %s %s." % (name, version))


def install_specific(name, version):
    """Install a chosen version. PHP/MariaDB switch to the chosen release line (latest patch of it)."""
    if name == "php":
        use_php_branch(version)
        return
    if name == "mysql":
        have = active_version("mysql")
        if have and compare_version(version, ".".join(have.split(".")[:2])) < 0:
            raise StackError("MariaDB %s is installed, and an older line (%s) cannot open its data. "
                             "Nothing was changed. To go back to the version before the last update, "
                             "run: python stack.py rollback mysql" % (have, version))
        before = settings()["mysqlBranch"]
        _persist_setting("mysqlBranch", version)
        try:
            if have:
                update_component("mysql")
            else:
                workspace()
                pkg = latest_package("mysql")
                install_component("mysql", pkg)
                set_active("mysql", pkg["version"])
        except Exception:
            _persist_setting("mysqlBranch", before)
            raise
        return
    pkg = pkg_for(name, version)
    install_tool(name, pkg)
    set_tool_version(name, pkg["version"])
    add_self_to_path(announce=False)
    ok("%s %s installed." % (TOOL_SPECS[name]["label"], pkg["version"]))


def locked_tool(name):
    p = path_of("versions.lock.json")
    if not os.path.exists(p):
        return None
    return read_json(p).get("tools", {}).get(name)


def tool_version(name):
    return state().get("tools", {}).get(name)


def set_tool_version(name, version):
    s = state()
    s.setdefault("tools", {})[name] = version
    write_json(path_of("runtime/state.json"), s)


def tool_dir(name):
    v = tool_version(name)
    return component_dir("tools/%s" % name, v) if v else None


def install_tool(name, pkg):
    spec = TOOL_SPECS[name]
    target = component_dir("tools/%s" % name, pkg["version"])
    if os.path.exists(os.path.join(target, ".installed.json")):
        return
    step("Installing %s %s" % (spec["label"], pkg["version"]))
    file = verified_file(pkg)
    sha = file_hash(file, "sha256")
    staging = path_of("runtime/.newtool")
    if os.path.exists(staging):
        shutil.rmtree(staging, ignore_errors=True)
    new_dir(staging)
    src = staging
    if spec["kind"] == "file":  # a single file (e.g. a .jar), just placed in its own folder
        shutil.copy(file, os.path.join(staging, pkg["file"]))
    elif spec["kind"] == "zip":
        extract_zip(file, staging)
    else:  # a 7-Zip self-extracting .exe (WinPython, PortableGit): run it to unpack, Windows only
        if not ON_WINDOWS:
            raise StackError("%s unpacks only on Windows" % spec["label"])
        r = run_native([file, "-y", "-o" + staging], timeout=1200)
        if r.returncode != 0:
            raise StackError("%s did not unpack:\n%s" % (spec["label"], r.text))
    if spec.get("probe") and not os.path.exists(os.path.join(staging, *spec["probe"].split("/"))):
        inner = [d for d in os.scandir(staging)
                 if d.is_dir() and os.path.exists(os.path.join(d.path, *spec["probe"].split("/")))]
        if len(inner) != 1:
            raise StackError("%s does not contain %s" % (pkg["file"], spec["probe"]))
        src = inner[0].path
    if name == "vscodium":  # turn on VS Code portable mode: settings/extensions stay in the kit
        new_dir(os.path.join(src, "data"))
    new_dir(os.path.dirname(target))
    if os.path.exists(target):
        shutil.rmtree(target, ignore_errors=True)
    write_json(os.path.join(src, ".installed.json"), {
        "component": name, "version": pkg["version"], "file": pkg["file"],
        "url": pkg["urls"][0], "sha256": sha,
        "installedUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
    robust_replace(src, target)
    if os.path.exists(staging):
        shutil.rmtree(staging, ignore_errors=True)
    if os.path.exists(file):
        os.remove(file)
    ok("%s %s installed" % (spec["label"], pkg["version"]))


def install_tools(latest=False, with_python=False, strict=False):
    # `with_python` is only for the release build (which bundles WinPython); a user running
    # `tools` already has a working Python - it is running this script - so skip it.
    # `strict` makes the build fail on any tool; the `tools` command instead skips a failed tool
    # and installs the rest, so one unreachable publisher can't block Node/Java/Tomcat.
    failed = []
    for name in TOOL_SPECS:
        if name == "python" and not with_python:
            continue
        if tool_version(name):
            continue
        try:
            pkg = None if latest else locked_tool(name)
            if not pkg:
                pkg = latest_tool(name)
            install_tool(name, pkg)
            set_tool_version(name, pkg["version"])
        except Exception as e:   # network, checksum, extract - skip this tool, keep the rest
            if strict:
                raise
            failed.append("%s (%s)" % (TOOL_SPECS[name]["label"], e))
            note("Skipped %s: %s" % (TOOL_SPECS[name]["label"], e))
    try:
        add_self_to_path(announce=False)   # put every tool just installed onto the user PATH (+ JAVA_HOME)
    except Exception as e:
        note("Installed, but could not update PATH automatically (%s). Run: python stack.py path" % e)
    if failed:
        note("Some tools were skipped; the rest installed. Re-run `tools` later to retry: "
             + "; ".join(failed))


def installed_tool_versions(name):
    """Every version of a tool that is installed on disk (they are kept side by side)."""
    base = path_of("runtime/tools/%s" % name)
    if not os.path.isdir(base):
        return []
    return sorted(d.name for d in os.scandir(base)
                  if d.is_dir() and os.path.exists(os.path.join(d.path, ".installed.json")))


def use_tool_version(name, version):
    """Make an already-installed version the active one (multi-version switch)."""
    have = installed_tool_versions(name)
    if version not in have:
        raise StackError("%s %s is not installed. Installed: %s"
                         % (TOOL_SPECS[name]["label"], version, ", ".join(have) or "none"))
    set_tool_version(name, version)
    add_self_to_path(announce=False)   # point PATH / JAVA_HOME at the newly active version
    ok("%s is now using %s" % (TOOL_SPECS[name]["label"], version))


PYTHON_BUNDLED = "bundled"   # the WinPython you dropped in runtime\winpy that launches the kit


def bootstrap_python_dir():
    """Directory of the WinPython that is running the kit (runtime\\winpy\\...\\python)."""
    return os.path.dirname(os.path.abspath(sys.executable))


def bootstrap_python_label():
    return "%d.%d.%d (bundled)" % sys.version_info[:3]


def active_python():
    """Id of the active Python: PYTHON_BUNDLED, or an installed extra version."""
    v = state().get("tools", {}).get("python")
    return v if (v and v != PYTHON_BUNDLED and v in installed_tool_versions("python")) else PYTHON_BUNDLED


def active_python_dir():
    v = active_python()
    if v == PYTHON_BUNDLED:
        return bootstrap_python_dir()
    return os.path.join(path_of("runtime/tools/python/%s" % v), "python")


def python_menu():
    """(id, label, is_active, removable) for every Python the UI/CLI can show."""
    act = active_python()
    items = [(PYTHON_BUNDLED, bootstrap_python_label(), act == PYTHON_BUNDLED, False)]
    for v in installed_tool_versions("python"):
        items.append((v, v, act == v, act != v))   # the bundled one can never be removed
    return items


def use_python_version(version):
    """Make a Python the active one (only one runs at a time). The already-running launcher keeps its
    own interpreter; new shells and `python stack.py` calls use the newly active version via PATH."""
    if version != PYTHON_BUNDLED and version not in installed_tool_versions("python"):
        raise StackError("Python %s is not installed." % version)
    set_tool_version("python", version)
    add_self_to_path(announce=False)
    label = bootstrap_python_label() if version == PYTHON_BUNDLED else version
    ok("Active Python is now %s. Open a NEW terminal for `python` to point at it." % label)


def remove_tool_version(name, version):
    """Delete one installed version. Guards: it must exist, must not be the active one, and (for
    Python) must not be the interpreter currently running the kit."""
    if version not in installed_tool_versions(name):
        raise StackError("%s %s is not installed." % (TOOL_SPECS[name]["label"], version))
    active = active_python() if name == "python" else tool_version(name)
    if version == active:
        raise StackError("%s %s is active - switch to another version first." %
                         (TOOL_SPECS[name]["label"], version))
    target = path_of("runtime/tools/%s/%s" % (name, version))
    if name == "python" and os.path.abspath(bootstrap_python_dir()).startswith(os.path.abspath(target)):
        raise StackError("That Python is the one running the kit; it can't be removed.")
    shutil.rmtree(target, ignore_errors=True)
    add_self_to_path(announce=False)
    ok("Removed %s %s." % (TOOL_SPECS[name]["label"], version))


def install_one_tool(name, latest=True):
    """Install a tool (latest by default), keeping any older version beside it, and make it active."""
    pkg = latest_tool(name) if latest else (locked_tool(name) or latest_tool(name))
    install_tool(name, pkg)
    set_tool_version(name, pkg["version"])
    add_self_to_path(announce=False)   # put the new tool on PATH automatically
    return pkg["version"]


def tool_subcommand(name, action, version):
    if name in ("", "list"):   # overview of every tool
        print("Tools (python stack.py tool <name> install|use VERSION|remove VERSION):")
        for n, spec in TOOL_SPECS.items():
            if n == "python":
                act = active_python()
                lbl = bootstrap_python_label() if act == PYTHON_BUNDLED else act
                extra = len(installed_tool_versions("python"))
                print("  %-14s %s%s" % (spec["label"], lbl,
                                        (" (+%d installed)" % extra) if extra else ""))
                continue
            active = tool_version(n)
            have = installed_tool_versions(n)
            if not have:
                print("  %-14s not installed" % spec["label"])
            else:
                extra = (" (+%d more)" % (len(have) - 1)) if len(have) > 1 else ""
                print("  %-14s %s%s" % (spec["label"], active or have[0], extra))
        return
    if name not in TOOL_SPECS:
        raise StackError("Unknown tool '%s'. Tools: %s" % (name, ", ".join(TOOL_SPECS)))
    if action in ("list", ""):
        print("%s:" % TOOL_SPECS[name]["label"])
        if name == "python":
            for vid, label, is_active, _removable in python_menu():
                print("  %s%s" % (label, "   <- active" if is_active else ""))
            return
        active, have = tool_version(name), installed_tool_versions(name)
        if not have:
            print("  (not installed)  -  install with: python stack.py tool %s install" % name)
        for v in have:
            print("  %s%s" % (v, "   <- active" if v == active else ""))
    elif action == "use":
        if name == "python":
            use_python_version(version)
        else:
            use_tool_version(name, version)
    elif action in ("install", "update"):
        workspace()
        v = install_one_tool(name)
        ok("%s %s is installed and active." % (TOOL_SPECS[name]["label"], v))
    elif action == "remove":
        remove_tool_version(name, version)
    else:
        raise StackError("Usage: python stack.py tool <name> <list|install|use VER|remove VER>")


def tool_launch_path(name):
    d = tool_dir(name)
    if not d:
        return None
    exe_name = TOOL_SPECS[name]["launch"]
    return os.path.join(d, exe_name) if exe_name else d


def tool_path_dirs():
    dirs = []
    for name, spec in TOOL_SPECS.items():
        d = tool_dir(name)
        if d:
            dirs += [os.path.join(d, p.replace("/", os.sep)) for p in spec["path"]]
    return [p for p in dirs if os.path.isdir(p)]


# ---------------------------------------------------------------- Web Application Firewall (optional)
# ModSecurity 2.9 (Apache Lounge) + OWASP Core Rule Set (GitHub). Off by default; enabling it is
# guarded by the same config test as everything else, so a bad WAF setup can never brick the server.

def _modsecurity_sha256(fname, url, page_html):
    """Find a SHA-256 for the ModSecurity zip. Apache Lounge is inconsistent about where it
    publishes one, so try, in order: a checksum you saved by hand next to the download, a server
    sidecar, and the hash printed on the download page itself."""
    side = path_of("downloads/%s.sha256" % fname)
    if os.path.exists(side):
        m = re.search(r"([0-9A-Fa-f]{64})", read_text(side))
        if m:
            return m.group(1).lower()
    for u in (url + ".txt", url + ".sha256"):
        try:
            m = re.search(r"([0-9A-Fa-f]{64})", web_text(u))
            if m:
                return m.group(1).lower()
        except Exception:
            pass
    i = page_html.find(fname)          # the hash Apache Lounge prints near the file link
    if i != -1:
        m = re.search(r"([0-9A-Fa-f]{64})", page_html[i:i + 2000])
        if m:
            return m.group(1).lower()
    return None


def latest_modsecurity(trust=False):
    base = source("apache")
    html = web_text(base + "/download/")
    m = re.search(r"(?i)/download/(VS\d+)/modules/(mod_security-(\d+\.\d+\.\d+)-win64-VS\d+\.zip)", html)
    if not m:
        raise StackError("mod_security was not found on the Apache Lounge page.")
    vs, fname, ver = m.group(1), m.group(2), m.group(3)
    url = "%s/download/%s/modules/%s" % (base, vs, fname)
    sha = _modsecurity_sha256(fname, url, html)
    if sha:
        return {"version": ver, "file": fname, "sha256": sha, "urls": [url]}
    if trust:  # user accepted trust-on-first-use: download over HTTPS, pin the hash we compute
        return {"version": ver, "file": fname, "trust": True, "urls": [url]}
    raise StackError(
        "Apache Lounge published no machine-readable checksum for %s.\n"
        "    Option 1 - verify it yourself:\n"
        "      1) Download in a browser:  %s\n"
        "      2) Put the .zip in downloads\\\n"
        "      3) Copy the SHA-256 Apache Lounge shows into downloads\\%s.sha256\n"
        "      4) Run again: python stack.py waf on\n"
        "    Option 2 - trust the HTTPS download and let the kit pin its hash:\n"
        "      python stack.py waf on --trust\n"
        "    (Either way the file is hashed and that hash is recorded before the module loads.)"
        % (fname, url, fname))


def latest_crs(trust=False):
    # CRS ships a full and a "-minimal" zip; both carry crs-setup.conf.example and the full rules/.
    # Recent releases drop the plain full .zip, so prefer it when present and fall back to minimal.
    for pat in (r"^coreruleset-[\d.]+\.zip$", r"^coreruleset-[\d.]+-minimal\.zip$"):
        try:
            return latest_github_asset("coreruleset/coreruleset", pat)
        except StackError:
            continue
    raise StackError("No coreruleset .zip asset in the latest coreruleset/coreruleset release")


WAF_PARTS = {"modsecurity": (latest_modsecurity, "mod_security2.so"),
             "crs": (latest_crs, "crs-setup.conf.example")}


def waf_version(name):
    return state().get("waf", {}).get(name)


def set_waf_version(name, version):
    s = state()
    s.setdefault("waf", {})[name] = version
    write_json(path_of("runtime/state.json"), s)


def waf_dir(name):
    v = waf_version(name)
    return component_dir("waf/%s" % name, v) if v else None


def _find(root, filename):
    hits = glob.glob(os.path.join(root, "**", filename), recursive=True)
    return hits[0] if hits else None


def install_waf_part(name, pkg):
    probe = WAF_PARTS[name][1]
    target = component_dir("waf/%s" % name, pkg["version"])
    if os.path.exists(os.path.join(target, ".installed.json")):
        return
    step("Installing %s %s" % (name, pkg["version"]))
    file = verified_file(pkg)
    sha = file_hash(file, "sha256")
    staging = path_of("runtime/.newwaf")
    if os.path.exists(staging):
        shutil.rmtree(staging, ignore_errors=True)
    new_dir(staging)
    extract_zip(file, staging)
    if not _find(staging, probe):
        raise StackError("%s does not contain %s" % (pkg["file"], probe))
    new_dir(os.path.dirname(target))
    if os.path.exists(target):
        shutil.rmtree(target, ignore_errors=True)
    write_json(os.path.join(staging, ".installed.json"), {
        "component": name, "version": pkg["version"], "file": pkg["file"],
        "url": pkg["urls"][0], "sha256": sha,
        "installedUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
    robust_replace(staging, target)
    if os.path.exists(file):
        os.remove(file)
    ok("%s %s installed" % (name, pkg["version"]))


def install_waf(trust=False):
    for name in WAF_PARTS:
        if waf_version(name):
            continue
        pkg = (read_json(path_of("versions.lock.json")).get("waf", {}).get(name)
               if os.path.exists(path_of("versions.lock.json")) else None)
        if not pkg:
            pkg = WAF_PARTS[name][0](trust=trust)
        install_waf_part(name, pkg)
        set_waf_version(name, pkg["version"])


def waf_ready():
    return bool(waf_dir("modsecurity") and waf_dir("crs"))


def write_waf_block(out):
    # Returns the httpd.conf fragment that turns ModSecurity + CRS on, and writes the main
    # ModSecurity config into the run folder. Called only when WAF is enabled and installed.
    ms, crs = waf_dir("modsecurity"), waf_dir("crs")
    so = _find(ms, "mod_security2.so")
    unicode_map = _find(ms, "unicode.mapping")
    crs_setup = _find(crs, "crs-setup.conf.example")
    rules_dir = os.path.dirname(_find(crs, "REQUEST-911-METHOD-ENFORCEMENT.conf") or
                                (crs_setup and os.path.join(os.path.dirname(crs_setup), "rules", "x")) or "")
    if not (so and crs_setup and rules_dir):
        raise StackError("WAF files are incomplete; run: python stack.py waf on")
    mode = settings().get("wafMode", "DetectionOnly")
    root = slash(ROOT)
    conf = ["# ModSecurity main configuration (generated)",
            "SecRuleEngine %s" % mode,
            "SecRequestBodyAccess On", "SecResponseBodyAccess Off",
            "SecRequestBodyLimit 13107200", "SecRequestBodyNoFilesLimit 131072",
            'SecTmpDir "%s/run/tmp"' % root, 'SecDataDir "%s/run/tmp"' % root,
            "SecAuditEngine RelevantOnly", 'SecAuditLog "%s/run/logs/modsec_audit.log"' % root,
            "SecAuditLogParts ABIJDEFHZ", "SecAuditLogType Serial",
            "SecPcreMatchLimit 100000", "SecPcreMatchLimitRecursion 100000"]
    if unicode_map:
        conf.append('SecUnicodeMapFile "%s" 20127' % slash(unicode_map))
    write_text("%s/modsecurity.conf" % out, "\n".join(conf) + "\n")
    crs_setup_out = "%s/crs-setup.conf" % out
    if not os.path.exists(crs_setup_out):
        write_text(crs_setup_out, read_text(crs_setup))

    lines = ["", "# ---- Web Application Firewall (ModSecurity + OWASP CRS) ----"]
    for dll in sorted(glob.glob(os.path.join(ms, "**", "*.dll"), recursive=True)):
        lines.append('LoadFile "%s"' % slash(dll))
    lines += ['LoadModule security2_module "%s"' % slash(so),
              "LoadModule unique_id_module modules/mod_unique_id.so",
              "<IfModule security2_module>",
              '    Include "%s/modsecurity.conf"' % out,
              '    Include "%s"' % slash(crs_setup_out),
              '    Include "%s/*.conf"' % slash(rules_dir),
              "</IfModule>"]
    return "\n".join(lines)


def set_waf(enabled, mode=None):
    p = path_of("config/settings.json")
    s = read_json(p)
    s["waf"] = bool(enabled)
    if mode:
        s["wafMode"] = mode
    write_json(p, s)


def waf_command(action, opt=""):
    workspace()
    trust = opt in ("--trust", "trust")
    if action in ("status", ""):
        s = settings()
        on = s.get("waf") and waf_ready()
        print("WAF: %s%s" % ("on (%s)" % s.get("wafMode", "DetectionOnly") if on else "off",
                             "" if waf_ready() else "  (not installed)"))
        return
    if action == "off":
        set_waf(False)
        if running("apache"):
            r = runtime()
            write_config(r, path_of("run"))
            stop_apache()
            start_apache(r)
        ok("WAF disabled.")
        return
    mode = {"on": None, "detect": "DetectionOnly", "block": "On"}.get(action)
    if action not in ("on", "detect", "block"):
        raise StackError("Usage: python stack.py waf <on|off|detect|block|status> [--trust]")
    install_waf(trust=trust)
    before = settings()
    set_waf(True, mode)
    was_running = bool(running("apache"))
    try:
        if active_version("php"):
            r = runtime()
            write_config(r, path_of("run/waftest"))
            test_config(r, path_of("run/waftest"))
            shutil.rmtree(path_of("run/waftest"), ignore_errors=True)
            if was_running:
                write_config(r, path_of("run"))
                stop_apache()
                start_apache(r)
    except Exception as e:   # never leave the server unable to start
        set_waf(bool(before.get("waf")), before.get("wafMode", "DetectionOnly"))
        shutil.rmtree(path_of("run/waftest"), ignore_errors=True)
        if was_running and not running("apache"):
            r = runtime()
            write_config(r, path_of("run"))
            start_apache(r)
        raise StackError("The WAF change failed and the earlier WAF setting (%s) is back. Reason: %s"
                         % ("on" if before.get("waf") else "off", e))
    ok("WAF enabled (%s)." % settings().get("wafMode", "DetectionOnly"))


def locked_package(name):
    p = path_of("versions.lock.json")
    if not os.path.exists(p):
        return None
    lock, s = read_json(p), settings()
    if name == "php":
        return lock.get("php", {}).get(s["phpBranch"])
    if name == "mysql":
        return lock.get("mysql", {}).get(mysql_series())
    return lock.get(name)


# ---------------------------------------------------------------- installation

def robust_replace(src, target):
    # On Windows, antivirus often holds a just-extracted .exe/.dll open for a moment, so renaming
    # the folder fails with "Access is denied" (WinError 5). Retry briefly, then fall back to a copy.
    for attempt in range(20):
        try:
            os.replace(src, target)
            return
        except PermissionError:
            if attempt == 19:
                break
            time.sleep(0.5)
    shutil.copytree(src, target)
    shutil.rmtree(src, ignore_errors=True)


def extract_zip(file, dest):
    with zipfile.ZipFile(file) as zf:
        zf.extractall(dest)
        if not ON_WINDOWS:  # restore the Unix execute bit, which zipfile drops (needed only for testing)
            for info in zf.infolist():
                mode = info.external_attr >> 16
                if mode:
                    target = os.path.join(dest, *info.filename.split("/"))
                    if os.path.exists(target):
                        os.chmod(target, mode)


def install_component(name, pkg):
    target = component_dir(name, pkg["version"])
    if os.path.exists(os.path.join(target, ".installed.json")):
        return
    step("Installing %s %s" % (name, pkg["version"]))
    file = verified_file(pkg)
    sha = file_hash(file, "sha256")

    staging = path_of("runtime/.new")
    if os.path.exists(staging):
        shutil.rmtree(staging)
    new_dir(staging)
    src = staging
    if pkg["file"].endswith(".zip"):
        extract_zip(file, staging)
        # Apache, MariaDB and phpMyAdmin keep everything in one top folder; PHP does not.
        probe = {"php": "php.exe", "apache": "bin/httpd.exe",
                 "mysql": "bin/mysqld.exe", "phpmyadmin": "index.php"}[name]
        if not os.path.exists(os.path.join(staging, *probe.split("/"))):
            inner = [d for d in os.scandir(staging)
                     if d.is_dir() and os.path.exists(os.path.join(d.path, *probe.split("/")))]
            if len(inner) != 1:
                raise StackError("%s does not contain %s" % (pkg["file"], probe))
            src = inner[0].path
    else:
        shutil.copy(file, staging)

    if name == "mysql":  # development files that a server does not need
        for x in ("include", "docs"):
            p = os.path.join(src, x)
            if os.path.exists(p):
                shutil.rmtree(p)
        for root, _, files in os.walk(src):
            for f in files:
                if f.endswith((".pdb", ".lib")):
                    os.remove(os.path.join(root, f))
    if name == "phpmyadmin":
        p = os.path.join(src, "setup")
        if os.path.exists(p):
            shutil.rmtree(p)
    if name in ("php", "apache", "mysql"):  # runtime DLLs bundled by the release build, if any
        vc = path_of("runtime/vcredist")
        if os.path.exists(vc):
            dst = src if name == "php" else os.path.join(src, "bin")
            for dll in os.scandir(vc):
                if dll.name.lower().endswith(".dll"):
                    shutil.copy(dll.path, dst)

    new_dir(os.path.dirname(target))
    if os.path.exists(target):  # half-finished earlier attempt
        shutil.rmtree(target)
    write_json(os.path.join(src, ".installed.json"), {
        "component": name, "version": pkg["version"], "file": pkg["file"],
        "url": pkg["urls"][0], "sha256": sha,
        "installedUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
    robust_replace(src, target)
    if os.path.exists(staging):
        shutil.rmtree(staging, ignore_errors=True)
    if os.path.exists(file):
        os.remove(file)
    ok("%s %s installed" % (name, pkg["version"]))


def install_stack(latest=False):
    workspace()
    check_vc_runtime()
    for name in COMPONENTS:
        if active_version(name):
            continue
        pkg = None if latest else locked_package(name)
        if not pkg or not pkg.get("file"):   # missing or incomplete lock entry
            pkg = latest_package(name)
        install_component(name, pkg)
        set_active(name, pkg["version"])


def remove_old_versions(name):
    s = state()
    keep = {s.get("active", {}).get(name), s.get("previous", {}).get(name)}
    base = path_of("runtime/" + name)
    if not os.path.isdir(base):
        return
    for d in os.scandir(base):
        if d.is_dir() and d.name not in keep:
            shutil.rmtree(d.path)
            ok("Removed old %s %s" % (name, d.name))


# ---------------------------------------------------------------- configuration (rebuilt at every start)

def runtime(override=None):
    override = override or {}
    r = {}
    for n in COMPONENTS:
        v = override.get(n, active_version(n))
        if not v:
            raise StackError("%s is not installed. Run: python stack.py start" % n)
        r[n] = v
        r[n + "Dir"] = slash(component_dir(n, v))
    return r


def ensure_tls_cert(r):
    """Create a self-signed localhost certificate for the HTTPS vhost if one isn't already present.
    Kept in config\\ssl so a learner can drop in their own server.crt / server.key. Returns the
    (crt, key) paths, or None if openssl isn't available or the command fails (HTTPS is then skipped
    and plain HTTP still works)."""
    ssl_dir = path_of("config/ssl")
    crt, key = os.path.join(ssl_dir, "server.crt"), os.path.join(ssl_dir, "server.key")
    if os.path.exists(crt) and os.path.exists(key):
        protect_file(key)
        return crt, key
    ossl = exe(r["apacheDir"] + "/bin", "openssl")
    if not os.path.exists(ossl):
        return None
    new_dir(ssl_dir)
    cnf = os.path.join(ssl_dir, "openssl-req.cnf")
    write_text(cnf, "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
                    "[dn]\nCN=localhost\nO=YAMP Dev\n"
                    "[v3]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
                    "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\n")
    try:
        res = run_native([ossl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                          "-days", "825", "-keyout", key, "-out", crt, "-config", cnf])
    except StackError as e:
        note(str(e))
        return None
    if res.returncode != 0 or not (os.path.exists(crt) and os.path.exists(key)):
        note("Could not create the dev TLS certificate:\n%s" % res.text)
        return None
    protect_file(key)
    return crt, key


def build_ssl_block(r, s, root):
    """An HTTPS vhost appended to the generated httpd.conf, so the kit also serves https on
    httpsPort. Fully guarded: if mod_ssl or a certificate isn't available, returns '' and the
    server stays HTTP-only. The server-wide Alias/Directory rules (/, /code, /phpmyadmin) apply to
    this vhost too."""
    moddir = r["apacheDir"] + "/modules"
    if not os.path.exists(os.path.join(moddir, "mod_ssl.so")):
        note("HTTPS skipped: mod_ssl.so is not in this Apache build.")
        return ""
    cert = ensure_tls_cert(r)
    if not cert:
        note("HTTPS skipped: no TLS certificate (openssl missing or failed).")
        return ""
    crt, key = slash(cert[0]), slash(cert[1])
    hp, listen = s.get("httpsPort", 8443), s["listen"]
    lines = ["", "# ---- HTTPS (self-signed dev cert; replace config\\ssl\\server.crt/.key with your own) ----",
             "LoadModule ssl_module modules/mod_ssl.so"]
    if os.path.exists(os.path.join(moddir, "mod_socache_shmcb.so")):
        lines.append("LoadModule socache_shmcb_module modules/mod_socache_shmcb.so")
    lines += ["Listen %s:%s" % (listen, hp),
              "<IfModule ssl_module>",
              "  <IfModule socache_shmcb_module>",
              '    SSLSessionCache "shmcb:%s/run/ssl_scache(512000)"' % root,
              "    SSLSessionCacheTimeout 300",
              "  </IfModule>",
              "  <VirtualHost %s:%s>" % (listen, hp),
              "    ServerName localhost:%s" % hp,
              '    DocumentRoot "%s/run/web"' % root,
              "    SSLEngine on",
              "    SSLProtocol -all +TLSv1.2 +TLSv1.3",
              '    SSLCertificateFile "%s"' % crt,
              '    SSLCertificateKeyFile "%s"' % key,
              '    <FilesMatch "\\.php$">',
              "      SetHandler application/x-httpd-php",
              "    </FilesMatch>",
              "  </VirtualHost>",
              "</IfModule>"]
    return "\n".join(lines) + "\n"


def write_ca_bundle(r):
    """config\\ca-bundle.pem = the public CAs plus config\\extra-ca.pem. git, npm and pip treat the file
    they are given as the ONLY CAs to trust, so handing them the campus CA alone would break them on
    every other network."""
    p = path_of("config/ca-bundle.pem")
    write_text(p, read_text("%s/cacert.pem" % r["cacertDir"]).rstrip() + "\n\n"
               + read_text(path_of("config/extra-ca.pem")))
    return p


def setup_inspection_ca(src_path):
    """Trust a corporate / campus TLS-inspection CA across the whole kit. Converts the chosen
    .cer/.crt (DER or PEM) to PEM, appends it to config\\extra-ca.pem (which the kit's own downloads
    already use), then points git, npm and pip at a bundle of it and the public CAs, and imports it into every installed JDK trust
    store (so Maven, Java and Tomcat trust the re-signed HTTPS too). Each step is best-effort + logged."""
    import hashlib
    r = runtime()
    with open(src_path, "rb") as fh:
        raw = fh.read()
    if b"BEGIN CERTIFICATE" in raw:
        pem = raw.decode("latin-1")
    else:
        ossl = exe(r["apacheDir"] + "/bin", "openssl")
        if not os.path.exists(ossl):
            raise StackError("openssl not found; cannot read a DER certificate.")
        res = run_native([ossl, "x509", "-inform", "DER", "-in", src_path])
        if res.returncode != 0:
            raise StackError("That file is not a certificate:\n%s" % res.text)
        pem = res.text
    pem = pem[pem.index("-----BEGIN"):].strip() + "\n"

    extra = path_of("config/extra-ca.pem")
    new_dir(path_of("config"))
    cur = read_text(extra) if os.path.exists(extra) else ""
    if pem.strip() in cur:
        note("That CA is already in config\\extra-ca.pem.")
    else:
        write_text(extra, (cur.rstrip() + "\n\n" + pem) if cur.strip() else pem)
        ok("Added the CA to config\\extra-ca.pem.")
    ab = os.path.abspath(write_ca_bundle(r))

    g = git_exe()
    if g:
        res = run_native([g, "config", "--global", "http.sslCAInfo", slash(ab)])
        ok("git now trusts the CA.") if res.returncode == 0 else note("git: %s" % res.text)
    if tool_dir("node"):
        try:
            node, cli = node_npm()
            res = run_native([node, cli, "config", "set", "cafile", slash(ab)])
            ok("npm now trusts the CA.") if res.returncode == 0 else note("npm: %s" % res.text)
        except StackError as e:
            note("npm: %s" % e)
    res = run_native([sys.executable, "-m", "pip", "config", "set", "global.cert", ab])
    ok("pip now trusts the CA.") if res.returncode == 0 else note("pip: could not set global.cert.")

    tf = path_of("run/_ca_import.pem")
    new_dir(path_of("run"))
    write_text(tf, pem)
    alias = "yamp-ca-" + hashlib.sha1(pem.encode()).hexdigest()[:10]
    jdks = installed_tool_versions("java")
    hit = []
    for ver in jdks:
        kt = exe(path_of("runtime/tools/java/%s/bin" % ver), "keytool")
        if not os.path.exists(kt):
            continue
        res = run_native([kt, "-importcert", "-noprompt", "-trustcacerts", "-cacerts",
                          "-storepass", "changeit", "-alias", alias, "-file", tf])
        if res.returncode == 0 or "already exists" in res.text.lower():
            hit.append(ver)
        else:
            note("Java %s keytool: %s" % (ver, (res.text.splitlines() or ["failed"])[-1]))
    if hit:
        ok("Java trust store updated (JDK %s)." % ", ".join(hit))
    elif jdks:
        note("Java trust store not updated - see keytool messages above.")
    ok("Done. Open a NEW terminal so git / npm / pip / java pick up the change.")


def openssl_version(folder):
    """The OpenSSL version in a folder's libcrypto DLL as a tuple, or () if there is none."""
    for f in glob.glob("%s/libcrypto-*.dll" % glob.escape(folder)):
        with open(f, "rb") as fh:
            m = re.search(rb"OpenSSL (\d+)\.(\d+)\.(\d+)[^\x00]{0,20} \d{1,2} [A-Z][a-z]{2} \d{4}", fh.read())
        if m:
            return tuple(int(x) for x in m.groups())
    return ()


def openssl_folder(r):
    """Where Apache must load OpenSSL from. PHP and Apache each bring DLLs of the same name, and a process
    gets only one of them. Within a major version the newer one also serves programs built for the older
    one, but not the other way round: mod_ssl does not load on the older OpenSSL of PHP 8.4."""
    php, apache = r["phpDir"], r["apacheDir"] + "/bin"
    names = [{os.path.basename(f).lower() for p in ("libcrypto-*.dll", "libssl-*.dll")
              for f in glob.glob("%s/%s" % (glob.escape(d), p))} for d in (php, apache)]
    return apache if names[0] == names[1] and openssl_version(apache) > openssl_version(php) else php


def write_config(r, out_dir, want_https=None):
    s = settings()
    render_auto_apache(autohosts())
    root, out = slash(ROOT), slash(out_dir)
    new_dir(out_dir)
    php = r["phpDir"]

    ca = read_text("%s/cacert.pem" % r["cacertDir"])
    extra = path_of("config/extra-ca.pem")
    if os.path.exists(extra):
        ca = ca.rstrip() + "\n\n" + read_text(extra)
        if os.path.exists(path_of("config/ca-bundle.pem")):   # in use by git/npm/pip: keep it current
            write_ca_bundle(r)
    write_text("%s/cacert.pem" % out, ca)

    ini = [read_text("%s/php.ini-production" % php).rstrip(), "",
           "; ---- managed by yamp ----",
           'extension_dir = "%s/ext"' % php, "expose_php = Off", "allow_url_include = Off",
           'error_log = "%s/run/logs/php_errors.log"' % root, "log_errors = On",
           'session.save_path = "%s/run/tmp/sessions"' % root,
           'upload_tmp_dir = "%s/run/tmp"' % root, 'sys_temp_dir = "%s/run/tmp"' % root,
           'curl.cainfo = "%s/cacert.pem"' % out, 'openssl.cafile = "%s/cacert.pem"' % out,
           "mysqli.default_port = %s" % s["mysqlPort"]]
    for e in s["phpExtensions"]:  # no DLL means the extension is compiled in
        if e == "xdebug" and exposed_mode():
            continue
        if os.path.exists("%s/ext/php_%s.dll" % (php, e)):
            ini.append(("zend_extension = " if e in ("opcache", "xdebug") else "extension = ") + e)
    ini += ["", "; ---- config\\php.ini ----", read_text(path_of("config/php.ini"))]
    write_text("%s/php.ini" % out, "\n".join(ini))

    my = ["[client]", "port=%s" % s["mysqlPort"], "", "[mysqld]",
          'basedir="%s"' % r["mysqlDir"], 'datadir="%s/data/mysql"' % root, 'tmpdir="%s/run/tmp"' % root,
          "port=%s" % s["mysqlPort"], "bind-address=127.0.0.1", "local-infile=0",
          "secure-file-priv=NULL", "skip-log-bin",
          'log-error="%s/run/logs/mysql_error.log"' % root, 'pid-file="%s/run/mysqld-server.pid"' % root,
          "", read_text(path_of("config/my.ini"))]
    write_text("%s/my.ini" % out, "\n".join(my))

    sec = secrets_data()
    write_text("%s/client.cnf" % out,
               '[client]\nuser=root\npassword="%s"\nhost=127.0.0.1\nport=%s\nprotocol=tcp\n'
               % (sec["mysqlRootPassword"], s["mysqlPort"]), private=True)
    write_text("%s/config.inc.php" % r["phpmyadminDir"],
               "<?php\n// Rebuilt at every start.\n"
               "$cfg['blowfish_secret'] = '%s';\n"
               "$cfg['Servers'][1] = ['auth_type' => 'cookie', 'host' => '127.0.0.1', "
               "'port' => '%s', 'AllowNoPassword' => false];\n"
               "$cfg['TempDir'] = '%s/run/tmp/phpmyadmin';\n$cfg['VersionCheck'] = false;\n"
               % (sec["blowfish"], s["mysqlPort"], root), private=True)

    modules = ["alias", "auth_basic", "authn_core", "authn_file", "authz_core", "authz_host",
               "authz_user", "deflate", "dir", "env", "expires", "filter", "headers",
               "info", "log_config", "mime", "reqtimeout", "rewrite", "setenvif", "status"]
    load = []
    # Load these DLLs by full path first, so that Windows does not pick others from Apache's bin.
    ssl_dir = openssl_folder(r)
    for pattern in ("libcrypto-*.dll", "libssl-*.dll", "nghttp2.dll", "libssh2.dll",
                    "libsqlite3.dll", "icudt*.dll", "icuuc*.dll", "icuin*.dll", "icuio*.dll"):
        folder = ssl_dir if pattern.startswith(("libcrypto", "libssl")) else php
        for f in sorted(glob.glob("%s/%s" % (glob.escape(folder), pattern))):
            load.append('LoadFile "%s/%s"' % (folder, os.path.basename(f)))
    load += ["LoadModule %s_module modules/mod_%s.so" % (m, m) for m in modules]
    conf = CONF_TEMPLATE.format(
        apacheDir=r["apacheDir"], listen=s["listen"], httpPort=s["httpPort"], root=root,
        load="\n".join(load), php=php, phpMajor=r["php"].split(".")[0], out=out,
        pma=r["phpmyadminDir"], pmaEscaped=re.escape(r["phpmyadminDir"]))
    # Apache's built-in status pages (localhost only): /server-status (mod_status, live workers) and
    # /server-info (mod_info, the loaded config). These are Apache's equivalent of a server console.
    conf += ('\nExtendedStatus On\n'
             '<Location "/server-status">\n    SetHandler server-status\n    Require local\n</Location>\n'
             '<Location "/server-info">\n    SetHandler server-info\n    Require local\n</Location>\n')
    if exposed_mode():
        # A tunnel forwards as loopback, so deny the sensitive paths to EVERYONE (not just non-local).
        conf += ('\n# ---- YAMP exposed-mode hardening: lock down management + vulnerable demos\n'
                 '<LocationMatch "^/(phpmyadmin|server-status|server-info|code)">\n'
                 '    Require all denied\n</LocationMatch>\n')
    https_on = s.get("https", True) if want_https is None else want_https
    if https_on:
        conf += build_ssl_block(r, s, root)
    if settings().get("waf") and waf_ready():
        try:
            conf += "\n" + write_waf_block(out) + "\n"
        except StackError as e:
            note("WAF skipped: %s" % e)
    write_text("%s/httpd.conf" % out, conf)


CONF_TEMPLATE = """# Generated file. Put your own directives in config/apache/*.conf
ServerRoot "{apacheDir}"
Listen {listen}:{httpPort}
ServerName localhost:{httpPort}
ServerTokens Prod
ServerSignature Off
TraceEnable Off
PidFile "{root}/run/httpd-server.pid"
ErrorLog "{root}/run/logs/apache_error.log"
LogLevel warn
{load}
LoadModule php_module "{php}/php{phpMajor}apache2_4.dll"
PHPIniDir "{out}"

<IfModule mpm_winnt_module>
    ThreadsPerChild 64
    ThreadStackSize 8388608
    AcceptFilter http none
    AcceptFilter https none
</IfModule>
EnableSendfile Off
EnableMMAP Off

TypesConfig conf/mime.types
DirectoryIndex index.php index.html
LogFormat "%h %l %u %t \\"%r\\" %>s %b" common
CustomLog "{root}/run/logs/apache_access.log" common
Header always set X-Content-Type-Options "nosniff"

<FilesMatch "\\.php$">
    SetHandler application/x-httpd-php
</FilesMatch>
<Directory />
    AllowOverride None
    Require all denied
</Directory>

DocumentRoot "{root}/run/web"
<Directory "{root}/run/web">
    Options FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>

# .git, .env, .htaccess and other dot files are never served
RedirectMatch 404 "/\\.(?!well-known/)"

# The learner workspace: http://localhost/code/php/, /code/static/, ...
Alias "/code" "{root}/workspace"
<Directory "{root}/workspace">
    Options Indexes FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>

Alias "/phpmyadmin" "{pma}"
<Directory "{pma}">
    Require local
</Directory>
<DirectoryMatch "^{pmaEscaped}/(libraries|templates|vendor)/">
    Require all denied
</DirectoryMatch>

Alias "/__stack/health" "{root}/.defaults/app/health.php"
<Directory "{root}/.defaults/app">
    Require local
</Directory>

IncludeOptional "{root}/config/apache/*.conf"
"""


def set_environment(r):
    sep = os.pathsep
    global _base_path
    try:
        _base_path
    except NameError:
        _base_path = os.environ["PATH"]
    os.environ["PATH"] = sep.join([r["phpDir"], r["apacheDir"] + "/bin",
                                   r["mysqlDir"] + "/bin"] + tool_path_dirs() + [_base_path])
    sslcnf = "%s/extras/ssl/openssl.cnf" % r["phpDir"]
    if os.path.exists(sslcnf):
        os.environ["OPENSSL_CONF"] = sslcnf
    jdk = tool_dir("java")
    if jdk:
        os.environ["JAVA_HOME"] = jdk   # JDK 21: Tomcat runs on this
    jdk25 = tool_dir("java25")
    if jdk25:
        os.environ["JAVA25_HOME"] = jdk25   # JDK 25: native ML-KEM/ML-DSA for PQC labs
    bc = tool_dir("bouncycastle")
    if bc:
        import glob as _glob
        jars = _glob.glob(os.path.join(bc, "*.jar"))
        if jars:
            os.environ["BOUNCYCASTLE_JAR"] = jars[0]


# Prove that a set of versions works together before anything running is touched.
def test_config(r, config_dir):
    set_environment(r)
    php = exe(r["phpDir"], "php")
    ini = slash(os.path.join(config_dir, "php.ini"))
    out = run_native([php, "-c", ini, "-r", "echo PHP_VERSION;"])
    if out.returncode != 0 or out.text != r["php"]:
        raise StackError("PHP %s did not start cleanly:\n%s" % (r["php"], out.text))
    loaded = [x.strip().lower() for x in run_native([php, "-c", ini, "-m"]).text.splitlines()]
    # Xdebug is a developer aid that needs its own DLL per PHP build; it must never hold back a PHP patch.
    missing = [e for e in settings()["phpExtensions"] if e not in ("opcache", "xdebug") and e not in loaded]
    if missing:
        raise StackError("PHP %s is missing: %s" % (r["php"], ", ".join(missing)))
    out = run_native([exe(r["apacheDir"] + "/bin", "httpd"), "-t", "-f",
                      slash(os.path.join(config_dir, "httpd.conf"))])
    if out.returncode != 0:
        raise StackError("Apache rejected the configuration:\n%s" % out.text)


# ---------------------------------------------------------------- processes

def exe(folder, name):
    # The binaries are always named *.exe (that is what the Windows releases ship, and what
    # the Linux test shims mimic); only the process-control calls below differ by platform.
    return os.path.join(folder, name + ".exe")


class Result:
    def __init__(self, returncode, text):
        self.returncode, self.text = returncode, text


def run_native(args, timeout=120, cwd=None):
    kw = dict(capture_output=True, text=True, errors="replace", timeout=timeout,
              cwd=cwd or ROOT)
    if ON_WINDOWS:
        kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW: no console flashes for client probes
    try:
        p = subprocess.run(args, **kw)
    except subprocess.TimeoutExpired:
        raise StackError("Timed out after %ss: %s" % (timeout, args[0]))
    return Result(p.returncode, (p.stdout + p.stderr).strip())


def start_background(name, args, env=None):
    log = open(path_of("logs/%s-launch.log" % name), "ab")
    kwargs = dict(cwd=ROOT, stdin=subprocess.DEVNULL, stdout=log, stderr=log, close_fds=True)
    if env:
        kwargs["env"] = {**os.environ, **env}
    if ON_WINDOWS:
        # Run with a hidden console so no black window appears, in its own process group so it
        # outlives this launcher. CREATE_NO_WINDOW (not DETACHED_PROCESS, which lets a console app
        # like mysqld pop up its own window on Windows 11).
        kwargs["creationflags"] = 0x08000000 | 0x00000200  # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    p = subprocess.Popen(args, **kwargs)
    write_json(path_of("run/%s.json" % name), {"id": p.pid, "started": process_started(p.pid)})
    return p


def process_started(pid):
    # A creation timestamp guards a stored pid against later reuse by the OS.
    if ON_WINDOWS:
        return _win_create_time(pid) or 0
    try:
        return os.stat("/proc/%d" % pid).st_ctime
    except OSError:
        return 0


def _win_create_time(pid):
    h = _k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        c, e, kt, ut = _wt.FILETIME(), _wt.FILETIME(), _wt.FILETIME(), _wt.FILETIME()
        if not _k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(kt), ctypes.byref(ut)):
            return None
        return (c.dwHighDateTime << 32) | c.dwLowDateTime
    finally:
        _k32.CloseHandle(h)


def running(name):
    try:
        info = read_json(path_of("run/%s.json" % name))
        pid = int(info["id"])
    except (OSError, ValueError, KeyError, TypeError):   # absent, or being written right now
        return None
    if process_alive(pid) and abs((process_started(pid) or 0) - (info.get("started") or 0)) < 2:
        return pid
    forget(name)
    return None


def forget(name):
    """Drop a service's pid file. The panel and a worker thread may both get here at the same time."""
    try:
        os.remove(path_of("run/%s.json" % name))
    except OSError:
        pass


def process_alive(pid):
    if ON_WINDOWS:
        h = _k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            code = _wt.DWORD()
            _k32.GetExitCodeProcess(h, ctypes.byref(code))
            return code.value == 259  # STILL_ACTIVE
        finally:
            _k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def stop_tree(pid):
    if ON_WINDOWS:
        run_native([os.path.join(os.environ["SystemRoot"], "System32", "taskkill.exe"),
                    "/PID", str(pid), "/T", "/F"])
    else:
        import signal
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except OSError:
            pass


def wait_exit(pid, seconds):
    for _ in range(int(seconds * 10)):
        if not process_alive(pid):
            return True
        time.sleep(0.1)
    return not process_alive(pid)


def port_listening(port):
    # A connect probe answers "is a server listening here?" without a bind, so it detects a
    # live listener (XAMPP) and ignores the harmless TIME_WAIT sockets a just-stopped server
    # leaves behind (those refuse connections, unlike how a bind test would still see them).
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        s.connect(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def assert_port_free(label, port, setting, wait=0.0):
    # wait > 0 tolerates a port a just-stopped server is still releasing.
    deadline = time.time() + wait
    while port_listening(port):
        if time.time() >= deadline:
            raise StackError("%s cannot start: port %s is already in use by another program - "
                             "often XAMPP, another MySQL/MariaDB, or a second copy of YAMP already "
                             "running. Either stop that program, or change %s in the control panel "
                             "(Settings \u2192 Server settings \u2192 Ports) or in config\\settings.json, "
                             "then Stop all \u2192 Start all." % (label, port, setting))
        time.sleep(0.3)


def port_owner(port):
    try:
        return _port_owner(port)
    except Exception:
        return None  # a missing diagnostic tool must never break status polling


def _port_owner(port):
    # The process LISTENING on a port, as (pid, name), or None. Uses only Microsoft-signed
    # system tools, which run even under an AppLocker allow-list.
    if ON_WINDOWS:
        sysdir = os.path.join(os.environ["SystemRoot"], "System32")
        out = run_native([os.path.join(sysdir, "netstat.exe"), "-ano", "-p", "TCP"]).text
        pid = None
        for line in out.splitlines():
            p = line.split()
            if len(p) >= 5 and p[0] in ("TCP", "TCP6") and p[3].upper() == "LISTENING" \
                    and p[1].rsplit(":", 1)[-1] == str(port):
                pid = p[4]
                break
        if not pid:
            return None
        name = "a program"
        t = run_native([os.path.join(sysdir, "tasklist.exe"), "/FI", "PID eq %s" % pid, "/FO", "CSV", "/NH"]).text
        m = re.match(r'"([^"]+)"', t)
        if m:
            name = m.group(1)
        return int(pid), name
    out = run_native(["ss", "-ltnp"]).text
    for line in out.splitlines():
        if (":%d " % port) in line or line.rstrip().endswith(":%d" % port):
            m = re.search(r'pid=(\d+)', line)
            nm = re.search(r'\(\("([^"]+)"', line)
            if m:
                return int(m.group(1)), (nm.group(1) if nm else "a program")
    return None


def kill_process(pid):
    stop_tree(pid)
    return wait_exit(pid, 5)


def ensure_ready():
    install_stack()
    r = runtime()
    write_config(r, path_of("run"))
    return r


def start_service(name):
    r = ensure_ready()
    {"apache": start_apache, "mysql": start_mysql, "tomcat": start_tomcat,
     "nginx": start_nginx}[name](r)


def stop_service(name):
    {"apache": stop_apache, "mysql": stop_mysql, "tomcat": stop_tomcat,
     "nginx": stop_nginx}[name]()


def local_page(path):
    # Ignores any system proxy: this is always a loopback request.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request("http://127.0.0.1:%s%s" % (settings()["httpPort"], path))
    with opener.open(req, timeout=5) as resp:
        return resp.read().decode("utf-8", "replace")


def log_tail(name, lines=8):
    f = path_of("logs/" + name)
    return file_tail(f, lines) if os.path.exists(f) else "(no log)"


def start_apache(r):
    s = settings()
    if running("apache"):
        return
    assert_port_free("Apache", s["httpPort"], "httpPort", wait=8)
    https_on = s.get("https", True)
    if https_on:
        assert_port_free("Apache (HTTPS)", s.get("httpsPort", 8443), "httpsPort", wait=8)
    set_environment(r)

    def attempt():
        pid = start_background("apache", [exe(r["apacheDir"] + "/bin", "httpd"),
                                          "-f", slash(path_of("run/httpd.conf"))]).pid
        last = "no response"
        for _ in range(40):
            time.sleep(0.5)
            if not process_alive(pid):
                return False, "Apache stopped immediately.\n%s" % log_tail("apache_error.log")
            try:
                h = json.loads(local_page("/__stack/health"))
                if h["php"] == r["php"]:
                    return True, None
                last = "Apache is running PHP %s, expected %s" % (h["php"], r["php"])
                break
            except Exception as e:
                last = str(e)
        stop_apache()
        return False, "%s\n%s" % (last, log_tail("apache_error.log"))

    good, err = attempt()
    if not good and https_on:
        # HTTPS can stop Apache on a build whose mod_ssl can't load its OpenSSL DLLs. Rather than leave
        # the user with no web server, rewrite the config HTTP-only and try once more, with a note.
        note("Apache did not start with HTTPS - retrying HTTP-only (check mod_ssl / OpenSSL).\n%s" % err)
        write_config(r, path_of("run"), want_https=False)
        good, err = attempt()
        if good:
            ok("Apache %s at http://localhost:%s/  (HTTPS disabled this start - see Activity log)"
               % (r["apache"], s["httpPort"]))
            return
    if good:
        msg = "Apache %s with PHP %s at http://localhost:%s/" % (r["apache"], r["php"], s["httpPort"])
        if https_on and os.path.exists(path_of("config/ssl/server.crt")):
            msg += "  (https on :%s)" % s.get("httpsPort", 8443)
        ok(msg)
        return
    raise StackError("Apache failed to start: %s" % err)


def stop_apache():
    pid = running("apache")
    if not pid:
        return
    signalled = False
    if ON_WINDOWS:  # the same event that "httpd -k shutdown" uses; lets requests finish
        h = _k32.OpenEventW(0x0002, False, "ap%d_shutdown" % pid)  # EVENT_MODIFY_STATE
        if h:
            signalled = bool(_k32.SetEvent(h))
            _k32.CloseHandle(h)
    if not signalled:
        stop_tree(pid)
    if not wait_exit(pid, 15):
        stop_tree(pid)
        wait_exit(pid, 5)
    forget("apache")
    ok("Apache stopped")


def mysql_tool(tool, args, timeout=60):
    r = runtime()
    return run_native([exe(r["mysqlDir"] + "/bin", tool),
                       "--defaults-extra-file=%s" % slash(path_of("run/client.cnf"))] + args, timeout)


def start_mysql(r):
    s = settings()
    if running("mysql"):
        return
    assert_port_free("MariaDB", s["mysqlPort"], "mysqlPort", wait=8)
    set_environment(r)
    mysqld = exe(r["mysqlDir"] + "/bin", "mysqld")
    defaults = "--defaults-file=%s" % slash(path_of("run/my.ini"))
    if not os.path.exists(path_of("data/mysql")):
        step("Creating the database (first start only)")
        # MariaDB initialises its data directory with its own bundled bootstrapper.
        # Both candidate names below are MariaDB's OWN binary (NOT Oracle MySQL):
        # mariadb-install-db(.exe) is the current name used by MariaDB 11.4, and
        # mysql_install_db(.exe) is the legacy-named copy MariaDB keeps for backward
        # compatibility. We prefer the mariadb- name and fall back to the legacy one
        # only if a given build ships only that. (This is NOT mysqld --initialize,
        # which is an Oracle-MySQL-only command MariaDB does not implement.)
        # The datadir here must match the datadir= line written into run/my.ini above.
        # Root is created password-less; the --init-file ALTER USER below sets the
        # password on start.
        bindir = r["mysqlDir"] + "/bin"
        install_db = exe(bindir, "mariadb-install-db")
        if not os.path.exists(install_db):
            install_db = exe(bindir, "mysql_install_db")
        out = run_native([install_db, "--datadir=%s" % slash(path_of("data/mysql"))],
                         timeout=300)
        if out.returncode != 0:
            d = path_of("data/mysql")
            if os.path.exists(d):
                shutil.rmtree(d)
            raise StackError("MariaDB could not create its data folder.\n%s\n%s"
                             % (out.text, log_tail("mysql_error.log")))
    # The server applies the password itself before accepting connections. Doing this at every
    # start keeps it right after an imported dump or a restored data folder brought back an old one.
    init = path_of("run/init.sql")
    write_text(init, "ALTER USER 'root'@'localhost' IDENTIFIED BY '%s';\n"
               % secrets_data()["mysqlRootPassword"], private=True)
    args = [defaults, "--init-file=%s" % slash(init)]
    try:
        pid = start_background("mysql", [mysqld] + args).pid
        last = "no response"
        for _ in range(360):  # a version upgrade can take minutes on a large database
            time.sleep(0.5)
            if not process_alive(pid):
                raise StackError("MariaDB stopped immediately.\n%s" % log_tail("mysql_error.log"))
            out = mysql_tool("mysql", ["-N", "-B", "--connect-timeout=3", "-e", "SELECT VERSION()"])
            if out.returncode == 0:
                ok("MariaDB %s on 127.0.0.1:%s" % (r["mysql"], s["mysqlPort"]))
                return
            last = out.text
        raise StackError("MariaDB did not become ready: %s" % last)
    finally:
        if os.path.exists(init):
            os.remove(init)


def stop_mysql():
    pid = running("mysql")
    if not pid:
        return
    out = mysql_tool("mysqladmin", ["shutdown"], timeout=120)
    if out.returncode != 0 or not wait_exit(pid, 90):
        note("MariaDB did not shut down cleanly; ending the process. InnoDB will recover at the next start.")
        stop_tree(pid)
        wait_exit(pid, 10)
    forget("mysql")
    ok("MariaDB stopped")


def write_tomcat_base(base):
    # A CATALINA_BASE in the kit, so the read-only Tomcat install is never touched and the app base
    # points at the learner's workspace/java folder.
    home = tool_dir("tomcat")
    s = settings()
    for d in ("conf", "logs", "temp", "work", "webapps", "lib"):
        new_dir(os.path.join(base, d))
    # Put the MariaDB JDBC driver on Tomcat's shared (common) classloader, so it is registered once
    # at startup and is visible to every webapp (webdemo, mvc-demo). This is the reliable fix for
    # "No suitable driver found", which pure WEB-INF/lib auto-registration can hit in a container.
    libdir = os.path.join(base, "lib")
    for old in glob.glob(os.path.join(libdir, "mariadb-java-client*.jar")):
        os.remove(old)
    jd = tool_dir("mysqlconnector")
    dj = glob.glob(os.path.join(jd, "**", "mariadb-java-client*.jar"), recursive=True) if jd else []
    if dj:
        drv = pick_jdbc_jar(dj)
        shutil.copy(drv, os.path.join(libdir, os.path.basename(drv)))
    src_conf = os.path.join(home, "conf")
    for f in os.scandir(src_conf):
        if f.is_file():
            shutil.copy(f.path, os.path.join(base, "conf", f.name))
    sx = os.path.join(base, "conf", "server.xml")
    xml = read_text(sx)
    xml = re.sub(r'<Server port="\d+"', '<Server port="%d"' % s["tomcatShutdownPort"], xml, count=1)
    xml = re.sub(r'<Connector port="8080"', '<Connector port="%d"' % s["tomcatPort"], xml, count=1)
    xml = re.sub(r'appBase="webapps"', 'appBase="%s"' % slash(path_of("workspace/java")), xml, count=1)
    if exposed_mode():   # Tomcat deploys every folder in appBase by itself, so tell it to skip the demos
        xml = re.sub(r"<Host\b", '<Host deployIgnore="(webdemo|web-demo|mvc-demo|maven-demo)([.]war)?"',
                     xml, count=1)
    write_text(sx, xml)

    # Enable Tomcat's built-in Web Application Manager (/manager/html) so WARs are deployed, listed and
    # undeployed through Tomcat's own web UI. We don't copy the app into the base: a context descriptor
    # points at the manager webapp in the read-only install, and a manager-gui user is created in
    # tomcat-users.xml (password in data\secrets.json). The RemoteAddrValve keeps it localhost-only.
    write_text(os.path.join(base, "conf", "tomcat-users.xml"), render_tomcat_users_xml(), private=True)
    protect_file(path_of("config/tomcat-users.json"))   # also covers a file written by an older kit
    mgr = os.path.join(home, "webapps", "manager")
    ctxdir = os.path.join(base, "conf", "Catalina", "localhost")
    mgr_ctx = os.path.join(ctxdir, "manager.xml")
    if exposed_mode():
        # Don't deploy the Manager at all while exposed (a tunnel's loopback would bypass any valve).
        if os.path.exists(mgr_ctx):
            os.remove(mgr_ctx)
    elif os.path.isdir(mgr):
        new_dir(ctxdir)
        write_text(mgr_ctx,
                   '<Context docBase="%s" privileged="true" antiResourceLocking="false">\n'
                   '  <Valve className="org.apache.catalina.valves.RemoteAddrValve"\n'
                   '         allow="127\\.\\d+\\.\\d+\\.\\d+|::1|0:0:0:0:0:0:0:1"/>\n'
                   '</Context>\n' % slash(mgr))


ROOT_LANDING_HTML = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>YAMP \u2014 Tomcat</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  body{font-family:system-ui,Segoe UI,Arial,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#1b1f23;line-height:1.5}
  h1{font-size:1.5rem;margin:0 0 .25rem}
  p.sub{color:#596069;margin:0 0 1.5rem}
  a.demo{display:inline-block;background:#0b7285;color:#fff;text-decoration:none;padding:.6rem 1rem;border-radius:6px;font-weight:600}
  a.demo:hover{background:#095c6b}
  .others{margin-top:1.75rem;border-top:1px solid #e6e8eb;padding-top:1rem;color:#596069;font-size:.95rem}
  code{background:#f2f4f6;padding:.1rem .35rem;border-radius:4px}
</style>
<h1>YAMP \u2014 Apache Tomcat</h1>
<p class="sub">This is the Tomcat server. There is no application at the root, so this page points you to the demo.</p>
<p><a class="demo" href="/webdemo/">Open the Java OWASP demo &rarr;</a></p>
<p style="color:#596069;font-size:.95rem">The Java servlet demo (SQL injection + reflected XSS, live against MariaDB) runs at <code>/webdemo/</code>.</p>
<div class="others">
  The same lab in the other languages runs on its own server (default ports):
  <ul>
    <li>PHP \u2014 <code>http://localhost:8080/code/php/vulnerable-demo/</code></li>
    <li>Python \u2014 <code>http://localhost:8000/</code></li>
    <li>Node.js \u2014 <code>http://localhost:3000/</code></li>
  </ul>
  Start any of them from the YAMP control panel.
</div>
</html>
"""


def ensure_java_root_page():
    """Write workspace/java/ROOT/index.html so http://localhost:<tomcatPort>/ shows a friendly
    landing page (pointing at /webdemo/) instead of a bare Tomcat 404. Tomcat serves the ROOT
    directory under appBase (workspace/java) as the root context. Written only if absent, so a
    learner can edit or replace it; existing installs get it on the next Tomcat start."""
    dst = path_of("workspace/java/ROOT/index.html")
    if os.path.exists(dst):
        return
    new_dir(path_of("workspace/java/ROOT"))
    write_text(dst, ROOT_LANDING_HTML)


def start_tomcat(r):
    s = settings()
    home, jdk = tool_dir("tomcat"), tool_dir("java")
    if not home:
        raise StackError("Tomcat is not installed. Run: python stack.py tools")
    if not jdk:
        raise StackError("Tomcat needs Java. Run: python stack.py tools")
    if running("tomcat"):
        return
    assert_port_free("Tomcat", s["tomcatPort"], "tomcatPort", wait=8)
    set_environment(r)
    ensure_java_root_page()          # friendly landing page at / instead of a bare 404
    base = path_of("run/tomcat")
    write_tomcat_base(base)
    try:
        if not exposed_mode():
            deploy_java_tomcat()   # compile the /webdemo/ servlet so the Java demo is live when Tomcat starts
    except StackError as e:
        note("Java demo not deployed (%s). Tomcat will still start; run `deps java` then restart." % e)
    java = exe(jdk + "/bin", "java")
    cp = os.pathsep.join([home + "/bin/bootstrap.jar", home + "/bin/tomcat-juli.jar"])
    args = [java, "-cp", cp, "-Dcatalina.home=%s" % home, "-Dcatalina.base=%s" % base,
            "-Djava.io.tmpdir=%s/temp" % base, "-Dyamp.root=%s" % ROOT,   # lets the demo servlet find data/secrets.json
            "org.apache.catalina.startup.Bootstrap", "start"]
    pid = start_background("tomcat", args).pid
    for _ in range(60):
        time.sleep(0.5)
        if not process_alive(pid):
            raise StackError("Tomcat stopped immediately.\n%s" % log_tail("tomcat-launch.log"))
        if port_listening(s["tomcatPort"]):
            ok("Tomcat %s on http://localhost:%s/ (apps from workspace\\java)" % (r.get("tomcat", ""), s["tomcatPort"]))
            return
    stop_tomcat()
    raise StackError("Tomcat did not start listening on port %s." % s["tomcatPort"])


def stop_tomcat():
    pid = running("tomcat")
    if not pid:
        return
    home, jdk = tool_dir("tomcat"), tool_dir("java")
    if home and jdk:
        cp = os.pathsep.join([home + "/bin/bootstrap.jar", home + "/bin/tomcat-juli.jar"])
        run_native([exe(jdk + "/bin", "java"), "-cp", cp, "-Dcatalina.home=%s" % home,
                    "-Dcatalina.base=%s" % path_of("run/tomcat"),
                    "org.apache.catalina.startup.Bootstrap", "stop"], timeout=30)
    if not wait_exit(pid, 15):
        stop_tree(pid)
        wait_exit(pid, 5)
    forget("tomcat")
    ok("Tomcat stopped")


def nginx_bin():
    nd = tool_dir("nginx")
    return exe(nd, "nginx") if nd else None


def write_nginx_conf(r, want_https=None):
    """Generate run\\nginx\\conf\\nginx.conf (and a landing page). In the kit's 3-stack design nginx
    is the front for Stack 3 (Python + Node): it serves a landing page + static files, reverse-proxies
    /python/ to the Python demo and /node/ to the Node demo, adds security headers and rate limiting,
    and serves HTTPS when the dev certificate exists. No PHP runs under nginx, so there is no php-cgi."""
    s = settings()
    prefix = slash(path_of("run/nginx"))
    for d in ("conf", "logs", "html", "temp"):
        new_dir(path_of("run/nginx/%s" % d))
    nd = tool_dir("nginx")
    mime = os.path.join(nd, "conf", "mime.types") if nd else None
    if mime and os.path.exists(mime):
        shutil.copy(mime, path_of("run/nginx/conf/mime.types"))
    write_text(path_of("run/nginx/html/index.html"),
               "<!doctype html><meta charset=utf-8><title>YAMP - nginx</title>"
               "<style>body{font-family:system-ui,Segoe UI,Arial;max-width:40rem;margin:3rem auto;"
               "color:#1b1f23}a{color:#0b7285}</style><h1>Nginx &mdash; Stack 3</h1>"
               "<p>nginx is the front for the Python and Node.js demos (reverse proxy + TLS).</p>"
               "<ul><li><a href=\"/python/\">Python demo &rarr; /python/</a></li>"
               "<li><a href=\"/node/\">Node.js demo &rarr; /node/</a></li></ul>"
               "<p>Start those demos from the YAMP Control Panel so nginx has something to proxy to.</p>")
    www = slash(path_of("run/nginx/html"))
    py, no = s.get("demoPythonPort", 8000), s.get("demoNodePort", 3000)
    hp, hsp = s.get("nginxPort", 8081), s.get("nginxHttpsPort", 8444)
    listen = s.get("listen", "127.0.0.1")
    headers = ['        add_header X-Content-Type-Options "nosniff" always;',
               '        add_header X-Frame-Options "SAMEORIGIN" always;',
               '        add_header Referrer-Policy "no-referrer-when-downgrade" always;']
    hardened = exposed_mode()
    cfg = nginx_proxies()
    # nginx refuses to start on a path defined twice, so a user's own location replaces the built-in one.
    own = {loc.get("path", "").strip() for loc in cfg.get("locations", [])
           if loc.get("path", "").strip() and loc.get("target", "").strip()}
    if hardened:   # tunnel traffic is loopback, so deny the demos + status to everyone when exposed
        proxy = ['        location /python/ { deny all; }',
                 '        location /node/ { deny all; }',
                 '        location /nginx_status { deny all; }']
    else:
        builtin = {
            "/python/": ['        location /python/ { limit_req zone=yamp burst=40 nodelay;',
                         '            proxy_pass http://127.0.0.1:%d/; proxy_set_header Host $host;' % py,
                         '            proxy_set_header X-Forwarded-For $remote_addr; }'],
            "/node/": ['        location /node/ { limit_req zone=yamp burst=40 nodelay;',
                       '            proxy_pass http://127.0.0.1:%d/; proxy_set_header Host $host;' % no,
                       '            proxy_set_header X-Forwarded-For $remote_addr; }'],
            "/nginx_status": ['        location /nginx_status { stub_status; allow 127.0.0.1; allow ::1; '
                              'deny all; }']}
        proxy = [ln for path, lines in builtin.items() if path not in own for ln in lines]
    # User-defined reverse-proxy locations + load-balancing upstreams (Settings -> Nginx reverse proxy).
    denied = {"/python/", "/node/", "/nginx_status"} if hardened else set()
    up_names = {u.get("name", "").strip() for u in cfg.get("upstreams", []) if u.get("name")}
    up_lines = []
    for u in cfg.get("upstreams", []):
        nm = u.get("name", "").strip()
        servers = [sv.strip() for sv in u.get("servers", []) if sv.strip()]
        if not nm or not servers:
            continue
        up_lines.append("    upstream %s {" % nm)
        if u.get("method") == "least_conn":
            up_lines.append("        least_conn;")
        elif u.get("method") == "ip_hash":
            up_lines.append("        ip_hash;")
        up_lines += ["        server %s;" % sv for sv in servers]
        up_lines.append("    }")
    for loc in cfg.get("locations", []):
        lpath, target = loc.get("path", "").strip(), loc.get("target", "").strip()
        if not lpath or not target or lpath in denied:
            continue
        dest = ("http://%s/" % target) if target in up_names else (
            target if re.match(r"^https?://", target) else "http://%s" % target)
        proxy += ["        location %s { proxy_pass %s;" % (lpath, dest),
                  "            proxy_set_header Host $host;",
                  "            proxy_set_header X-Forwarded-For $remote_addr; }"]
    L = ["worker_processes 1;",
         'error_log "%s/logs/error.log";' % prefix,
         'pid "%s/logs/nginx.pid";' % prefix,
         "events { worker_connections 256; }",
         "http {"]
    if mime and os.path.exists(path_of("run/nginx/conf/mime.types")):
        L.append('    include "%s/conf/mime.types";' % prefix)
    L += ['    default_type application/octet-stream;',
          '    client_body_temp_path "%s/temp/body";' % prefix,
          '    proxy_temp_path "%s/temp/proxy";' % prefix,
          '    fastcgi_temp_path "%s/temp/fastcgi";' % prefix,
          '    uwsgi_temp_path "%s/temp/uwsgi";' % prefix,
          '    scgi_temp_path "%s/temp/scgi";' % prefix,
          '    access_log "%s/logs/access.log";' % prefix,
          "    sendfile off;",
          "    server_tokens off;",
          "    limit_req_zone $binary_remote_addr zone=yamp:10m rate=20r/s;"]
    L += up_lines   # load-balancing upstream {} blocks, if any
    L += ["    # ---- HTTP",
          "    server {",
          "        listen %s:%d;" % (listen, hp),
          "        server_name localhost;",
          '        root "%s";' % www,
          "        index index.html;"]
    root_loc = ([] if "/" in own else ["        location / { try_files $uri $uri/ =404; }"]) + ["    }"]
    L += headers + proxy + root_loc
    https_on = s.get("https", True) if want_https is None else want_https
    cert = ensure_tls_cert(r) if https_on else None
    if cert:
        crt, key = slash(cert[0]), slash(cert[1])
        L += ["    # ---- HTTPS",
              "    server {",
              "        listen %s:%d ssl;" % (listen, hsp),
              "        server_name localhost;",
              '        ssl_certificate "%s";' % crt,
              '        ssl_certificate_key "%s";' % key,
              "        ssl_protocols TLSv1.2 TLSv1.3;",
              '        root "%s";' % www,
              "        index index.html;",
              '        add_header Strict-Transport-Security "max-age=31536000" always;']
        L += headers + proxy + root_loc
    # Auto virtual hosts: a name-based server per Python/Node project, proxying to its port.
    ah = autohosts()
    for v in ([] if hardened else ah.get("nginx", [])):   # never reachable while exposed, as for Apache
        nm, pr = v.get("name"), v.get("port")
        if not nm or not pr:
            continue
        nm = vhost_slug(nm)
        L += ["    # ---- auto host %s" % nm,
              "    server {",
              "        listen %s:%d;" % (listen, hp),
              "        server_name %s.%s;" % (nm, ah.get("suffix", "localhost")),
              "        location / { proxy_pass http://127.0.0.1:%s/; proxy_set_header Host $host;" % pr,
              "            proxy_set_header X-Forwarded-For $remote_addr; }",
              "    }"]
    L.append("}")
    write_text(path_of("run/nginx/conf/nginx.conf"), "\n".join(L) + "\n")


def start_nginx(r=None):
    s = settings()
    if running("nginx"):
        return
    nb = nginx_bin()
    if not nb:
        raise StackError("Nginx is not installed. Install it from Tools (or: python stack.py tool nginx install).")
    r = r or runtime()
    port = s.get("nginxPort", 8081)
    assert_port_free("Nginx", port, "nginxPort", wait=8)
    want_https = s.get("https", True)
    if want_https:
        assert_port_free("Nginx (HTTPS)", s.get("nginxHttpsPort", 8444), "nginxHttpsPort", wait=8)
    prefix, conf = slash(path_of("run/nginx")) + "/", slash(path_of("run/nginx/conf/nginx.conf"))
    errlog = path_of("run/nginx/logs/error.log")

    def err_tail():
        return file_tail(errlog, 10) if os.path.exists(errlog) else "(no error log yet)"

    def attempt(https):
        write_nginx_conf(r, want_https=https)
        chk = run_native([nb, "-t", "-p", prefix, "-c", conf])
        if chk.returncode != 0:
            return "nginx -t (configuration test) failed:\n%s" % chk.text.strip()
        pid = start_background("nginx", [nb, "-p", prefix, "-c", conf]).pid
        for _ in range(40):
            time.sleep(0.5)
            if not process_alive(pid):
                return "Nginx stopped immediately.\n%s" % err_tail()
            if port_listening(port):
                return None
        stop_nginx()
        return "Nginx did not start listening on port %d.\n%s" % (port, err_tail())

    problem = attempt(want_https)
    if problem and want_https:   # HTTPS/cert is the usual culprit - retry HTTP-only so :port still works
        note("Nginx could not start with HTTPS; retrying HTTP-only.\n%s" % problem[:400])
        problem = attempt(False)
    if problem:
        raise StackError(problem)
    msg = "Nginx on http://localhost:%d/  (/python/ -> :%d, /node/ -> :%d)" % (
        port, s.get("demoPythonPort", 8000), s.get("demoNodePort", 3000))
    if want_https and running("nginx") and port_listening(s.get("nginxHttpsPort", 8444)):
        msg += "   https on :%d" % s.get("nginxHttpsPort", 8444)
    ok(msg)


def stop_nginx():
    pid = running("nginx")
    if not pid:
        return
    nb = nginx_bin()
    prefix, conf = slash(path_of("run/nginx")) + "/", slash(path_of("run/nginx/conf/nginx.conf"))
    if nb:
        run_native([nb, "-p", prefix, "-c", conf, "-s", "stop"], timeout=15)
    if not wait_exit(pid, 10):
        stop_tree(pid)
        wait_exit(pid, 5)
    forget("nginx")
    ok("Nginx stopped")


def start_stack():
    install_stack()
    r = runtime()
    run = path_of("run")
    write_config(r, run)
    test_config(r, run)
    step("Starting")
    s = settings()  # check both ports first, so a conflict never leaves half a stack running
    if not running("mysql"):
        assert_port_free("MariaDB", s["mysqlPort"], "mysqlPort")
    if not running("apache"):
        assert_port_free("Apache", s["httpPort"], "httpPort")
    start_mysql(r)
    start_apache(r)
    if tool_dir("tomcat") and tool_dir("java"):
        start_tomcat(r)
    if settings().get("checkForPhpUpdateOnStart"):
        show_php_notice()


STACK3 = ("nginx", "demo-python", "demo-node")   # started from the Stack 3 card, not by start_stack


def stop_demo(lang):
    key = "demo-" + lang
    pid = running(key)
    if not pid:
        return False
    kill_process(pid)
    forget(key)
    ok("%s demo stopped." % lang)
    return True


def restart_stack():
    again = [n for n in STACK3 if running(n)]
    stop_stack()
    start_stack()
    for n in again:
        if n == "nginx":
            start_nginx()
        else:
            demo_command(n[len("demo-"):], "start")


def stop_stack():
    step("Stopping")
    stop_nginx()
    stop_demo("python")
    stop_demo("node")
    stop_tomcat()
    stop_apache()
    stop_mysql()


# ---------------------------------------------------------------- update and rollback

def copy_folder(src, dst):
    """Copy a whole folder, or leave nothing at dst: dst only appears once the copy is complete."""
    if os.path.exists(dst):
        raise StackError("%s already exists." % dst)   # an earlier backup: never touch it
    part = dst + ".partial"
    shutil.rmtree(part, ignore_errors=True)
    try:
        shutil.copytree(src, part)
        robust_replace(part, dst)
    except Exception:
        shutil.rmtree(part, ignore_errors=True)
        shutil.rmtree(dst, ignore_errors=True)
        raise


def switch_component(name, version, restore_data=None):
    old = active_version(name)
    candidate = runtime({name: version})
    if name == "php":
        carry_xdebug(candidate)
    test = path_of("run/candidate")
    step("Testing %s %s alongside the running version" % (name, version))
    write_config(candidate, test)
    test_config(candidate, test)
    shutil.rmtree(test)

    was_apache, was_mysql = bool(running("apache")), bool(running("mysql"))
    is_db = name == "mysql"
    data_dir, copy = path_of("data/mysql"), None
    started = time.time()
    earlier = state().get("previous", {}).get(name)
    try:
        if is_db:
            stop_mysql()
            if os.path.exists(data_dir):
                target = path_of("backups/mysql-%s-%s" % (old, time.strftime("%Y%m%d-%H%M%S")))
                n, base = 2, target
                while os.path.exists(target):   # a second switch within the same second
                    target, n = "%s-%d" % (base, n), n + 1
                step("Copying the database folder")
                copy_folder(data_dir, target)
                copy = target   # only a complete copy may ever replace the live data
                if restore_data:
                    shutil.rmtree(data_dir)
                    shutil.copytree(restore_data, data_dir)
        else:
            stop_apache()
        set_active(name, version, old)
        r = runtime()
        write_config(r, path_of("run"))
        if is_db:
            start_mysql(r)
        else:
            start_apache(r)
        ok("%s %s -> %s, service interrupted for %.1f s" % (name, old, version, time.time() - started))
    except Exception as e:
        note("%s %s failed; restoring %s" % (name, version, old))
        if is_db:
            stop_mysql()
            if copy:
                try:
                    shutil.rmtree(data_dir, ignore_errors=True)
                    shutil.copytree(copy, data_dir, dirs_exist_ok=True)
                except Exception as e2:
                    set_active(name, old, earlier or old)
                    raise StackError("%s %s failed (%s), and the database folder could not be put back "
                                     "(%s). MariaDB is stopped. Your data is complete in %s; copy that "
                                     "folder to data\\mysql before you start MariaDB."
                                     % (name, version, e, e2, copy))
        else:
            stop_apache()
        set_active(name, old, earlier or old)
        r = runtime()
        write_config(r, path_of("run"))
        if is_db and was_mysql:
            start_mysql(r)
        if not is_db and was_apache:
            start_apache(r)
        raise StackError("%s %s was not activated; %s is still in use. Reason: %s" % (name, version, old, e))
    if is_db and not was_mysql:
        stop_mysql()
    if not is_db and not was_apache:
        stop_apache()


def update_component(name):
    old = active_version(name)
    if not old:
        raise StackError("Nothing is installed yet. Run: python stack.py start")
    pkg = latest_package(name)
    # A CA bundle has no order; the others must not go backwards, except PHP when its branch changed.
    same = old == pkg["version"]
    if name != "cacert" and not (name == "php" and php_branch(old) != php_branch(pkg["version"])):
        same = compare_version(pkg["version"], old) <= 0
    if same:
        ok("%s %s is the latest" % (name, old))
        return
    install_component(name, pkg)
    try:
        switch_component(name, pkg["version"])
    finally:
        remove_old_versions(name)  # also clears a version that failed


def update_tool(name):
    old = active_python() if name == "python" else tool_version(name)
    if old == PYTHON_BUNDLED:
        old = None
    pkg = latest_tool(name)
    if old and compare_version(pkg["version"], old) <= 0:
        ok("%s %s is the latest" % (TOOL_SPECS[name]["label"], old))
        return
    install_tool(name, pkg)
    set_tool_version(name, pkg["version"])
    add_self_to_path(announce=False)
    if old:   # versions are kept side by side, and a server may still be running from the old folder
        note("%s %s is kept. Remove it with: python stack.py tool %s remove %s"
             % (TOOL_SPECS[name]["label"], old, name, old))
    if running(name):
        note("Restart %s to use the new version." % TOOL_SPECS[name]["label"])


def update_all():
    """Update what is installed, never adding a tool nobody asked for. One failure does not stop the
    rest; all failures are reported together at the end."""
    names = [n for n in ("cacert", "php", "apache", "phpmyadmin", "mysql") if active_version(n)]
    names += [n for n in TOOL_SPECS
              if (active_python() != PYTHON_BUNDLED if n == "python" else tool_version(n))]
    if not names:
        raise StackError("Nothing is installed yet. Run: python stack.py start")
    update_names(names)


def update_names(names):
    failed = []
    for n in names:
        try:
            update_tool(n) if n in TOOL_SPECS else update_component(n)
        except Exception as e:
            failed.append("%s: %s" % (n, e))
    if failed:
        raise StackError("\n".join(failed))


def undo_component(name):
    if name not in COMPONENTS:
        raise StackError("Usage: python stack.py rollback <%s>" % "|".join(COMPONENTS))
    previous = state().get("previous", {}).get(name)
    current = active_version(name)
    if not previous or previous == current:
        raise StackError("There is no earlier %s version to return to." % name)
    restore = None
    if name == "mysql" and compare_version(previous, current) < 0:
        # MariaDB cannot open data a newer version has upgraded, so the copy taken before comes back.
        copies = sorted(d.path for d in os.scandir(path_of("backups"))
                        if d.is_dir() and d.name.startswith("mysql-%s-" % previous)
                        and not d.name.endswith(".partial"))   # a copy that was cut off
        if not copies:
            raise StackError("The copy of the %s database is missing from data\\backups\\." % previous)
        restore = copies[-1]
        note("The database returns to its state of %s. Newer changes are kept in data\\backups\\."
             % os.path.basename(copies[-1]))
    switch_component(name, previous, restore)
    if name == "php":
        set_php_branch(php_branch(previous))
    if name == "mysql":
        _persist_setting("mysqlBranch", ".".join(previous.split(".")[:2]))


def set_php_branch(branch):
    p = path_of("config/settings.json")
    s = read_json(p)
    if s.get("phpBranch") != branch:
        s["phpBranch"] = branch
        write_json(p, s)


def use_php_branch(branch):
    if not re.match(r"^\d+\.\d+$", branch):
        raise StackError("Usage: python stack.py use <branch>, for example: python stack.py use 8.6")
    workspace()
    before = settings()["phpBranch"]
    set_php_branch(branch)
    try:
        update_component("php")
    except Exception:
        set_php_branch(before)
        raise


# ---------------------------------------------------------------- reports

def update_report():
    rows = []
    for n in COMPONENTS:
        act = active_version(n)
        try:
            latest = latest_package(n)["version"]
        except Exception as e:
            latest = "unknown"
            note("%s: %s" % (n, e))
        if latest == "unknown":
            status = "check failed"
        elif not act:
            status = "not installed"
        elif n == "cacert":
            status = "UPDATE" if act != latest else "current"
        else:
            status = "UPDATE" if compare_version(latest, act) > 0 else "current"
        rows.append((n, act or "-", latest, status))
    return rows


def _eol_check(product, version):
    """Ask endoflife.date whether this version's release line is still supported (getting security
    fixes). Returns (latest_in_line, status) where status is 'eol', 'supported' or 'unknown'."""
    try:
        data = http_json("https://endoflife.date/api/%s.json" % product)
    except Exception:
        return (None, "unknown")
    nums = re.findall(r"\d+", version)
    if not nums:
        return (None, "unknown")
    major, majorminor = nums[0], (nums[0] + "." + nums[1] if len(nums) > 1 else nums[0])
    for cyc in data:
        c = str(cyc.get("cycle", ""))
        if c in (major, majorminor):
            eol = cyc.get("eol", False)
            is_eol = (eol is True) or (isinstance(eol, str) and eol < time.strftime("%Y-%m-%d"))
            return (cyc.get("latest"), "eol" if is_eol else "supported")
    return (None, "unknown")


# What the Tools "Security check" button scans. endoflife.date covers the runtimes' support lines;
# OSV (Maven ecosystem) carries real advisories for the bundled Java libraries.
SEC_RUNTIME_EOL = [("php", "php", "component"), ("node", "nodejs", "tool"),
                   ("mysql", "mariadb", "component"), ("tomcat", "tomcat", "tool"),
                   ("java", "java", "tool")]
SEC_OSV_MAVEN = [("bouncycastle", ["org.bouncycastle:bcprov-jdk18on", "org.bouncycastle:bcprov-jdk15on"]),
                 ("mysqlconnector", ["org.mariadb.jdbc:mariadb-java-client"])]
SEC_LATEST = [("PHP", "component", "php"), ("Python", "tool", "python"),
              ("Java JDK 21", "tool", "java"), ("Java JDK 25", "tool", "java25"),
              ("Node.js", "tool", "node"), ("MariaDB", "component", "mysql"),
              ("Git", "tool", "git"), ("VS Code", "tool", "vscodium"), ("Maven", "tool", "maven"),
              ("Tomcat", "tool", "tomcat"), ("Nginx", "tool", "nginx"),
              ("BouncyCastle", "tool", "bouncycastle"), ("MariaDB JDBC", "tool", "mysqlconnector")]


def _installed_version(kind, n):
    return active_version(n) if kind == "component" else tool_version(n)


def scan_active_packages():
    """Collect (ecosystem, name, exact-version) for the installed packages in each language's active
    environment, for an OSV vulnerability scan. Uses exact versions from lockfiles / pip freeze /
    pom.xml - OSV covers PyPI, npm, Packagist and Maven well."""
    out = []
    try:   # Python: pip freeze from the active venv -> exact versions
        vp = venv_python_in(active_env("python")) or sys.executable
        r = run_native([vp, "-m", "pip", "list", "--format=freeze"], timeout=120)
        for ln in r.text.splitlines():
            if "==" in ln:
                nm, ver = ln.split("==", 1)
                out.append(("PyPI", nm.strip(), ver.strip()))
    except Exception:
        pass
    try:   # Node: exact versions from package-lock.json
        lock = os.path.join(active_env("node"), "package-lock.json")
        if os.path.exists(lock):
            for key, info in (read_json(lock).get("packages") or {}).items():
                if key.startswith("node_modules/") and info.get("version"):
                    out.append(("npm", key.split("node_modules/")[-1], info["version"]))
    except Exception:
        pass
    try:   # PHP: exact versions from composer.lock
        lock = os.path.join(active_env("php"), "composer.lock")
        if os.path.exists(lock):
            for p in read_json(lock).get("packages", []):
                if p.get("name") and p.get("version"):
                    out.append(("Packagist", p["name"], str(p["version"]).lstrip("v")))
    except Exception:
        pass
    try:   # Java: versioned deps from pom.xml
        for dep in _pom_deps(active_env("java")):
            parts = dep.split(":")
            if len(parts) >= 3:
                out.append(("Maven", parts[0] + ":" + parts[1], parts[2]))
    except Exception:
        pass
    return out


def security_check():
    """Two-part check: (1) offline-safe - every installed tool/component against the latest stable from
    its own publisher; (2) online - release-line support from endoflife.date and known advisories from
    OSV for the bundled Java libraries. Known advisories are reported where a source has them; their
    absence is never a guarantee - the safe posture is the latest patch of a supported release."""
    step("Security check \u00b7 latest stable + known advisories")
    note("Absence of advisories is not a guarantee. The safe posture is the latest patch of a "
         "supported release line.")

    step("1) Installed vs latest stable (from each publisher)")
    for label, kind, n in SEC_LATEST:
        inst = _installed_version(kind, n)
        if not inst:
            continue
        try:
            latest = (latest_package(n) if kind == "component" else latest_tool(n))["version"]
        except Exception as e:
            note("%-13s installed %s \u2014 publisher unreachable (%s)" % (label, inst, e))
            continue
        try:
            behind = compare_version(latest, inst) > 0
        except Exception:
            behind = (latest != inst)
        _out("    %-13s installed %-24s latest %s%s"
             % (label, inst, latest, "   <-- UPDATE AVAILABLE" if behind else ""))

    step("2) Release-line support (endoflife.date)")
    for n, product, kind in SEC_RUNTIME_EOL:
        inst = _installed_version(kind, n)
        if not inst:
            continue
        latest, status = _eol_check(product, inst)
        if status == "eol":
            note("%-13s this release line is END-OF-LIFE \u2014 no more security fixes. Move to a "
                 "supported line." % n)
        elif status == "supported":
            _out("    %-13s supported release line (latest in line: %s)" % (n, latest or "?"))
        else:
            _out("    %-13s support status unknown (no endoflife.date match)" % n)

    step("3) Known advisories for bundled Java libraries (OSV)")
    for n, names in SEC_OSV_MAVEN:
        inst = tool_version(n)
        if not inst:
            continue
        ver = re.sub(r"[^0-9.].*$", "", inst)
        hits = []
        reached = False
        for pkg in names:
            try:
                res = http_json("https://api.osv.dev/v1/query",
                                {"version": ver, "package": {"ecosystem": "Maven", "name": pkg}})
                reached = True
                hits += [v.get("id", "?") for v in res.get("vulns", [])]
            except Exception:
                pass
        if not reached:
            note("%-13s OSV unreachable \u2014 skipped." % n)
        elif hits:
            note("%-13s %s has %d known advisory(ies): %s"
                 % (n, ver, len(hits), ", ".join(sorted(set(hits))[:10])))
        else:
            _out("    %-13s %s \u2014 no advisories found in OSV for this package." % (n, ver))

    step("4) Project package advisories (OSV) - the active environments")
    pkgs = scan_active_packages()
    if not pkgs:
        _out("    No installed packages / lockfiles found in the active environments to scan.")
        _out("    (Add packages via Tools -> a language -> Packages, then re-run this check.)")
    else:
        pkgs = pkgs[:500]
        try:
            res = http_json("https://api.osv.dev/v1/querybatch",
                            {"queries": [{"package": {"ecosystem": e, "name": nm}, "version": v}
                                         for e, nm, v in pkgs]})
            results = res.get("results", [])
            flagged = 0
            for (e, nm, v), rr in zip(pkgs, results):
                vulns = (rr or {}).get("vulns") or []
                if vulns:
                    flagged += 1
                    note("%-9s %s %s \u2014 %d advisory(ies): %s"
                         % (e, nm, v, len(vulns), ", ".join(x.get("id", "?") for x in vulns[:6])))
            if flagged:
                note("%d of %d scanned packages have known advisories (update them from Packages)." %
                     (flagged, len(pkgs)))
            else:
                _out("    Scanned %d packages across the active environments \u2014 none with advisories in OSV."
                     % len(pkgs))
        except Exception as ex:
            note("OSV package scan could not run: %s" % ex)
    ok("Security check complete. Update anything flagged above from the Tools window / Packages.")


def show_table(headers, rows):
    widths = [max(len(str(r[i])) for r in [headers] + rows) for i in range(len(headers))]
    line = lambda r: "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(r))
    print(line(headers))
    print(line(["-" * w for w in widths]))
    for r in rows:
        print(line(r))


def show_php_support():
    v = active_version("php")
    if not v:
        return
    b = php_branch(v)
    if b in PHP_SECURITY_END:
        end = datetime.datetime.strptime(PHP_SECURITY_END[b], "%Y-%m-%d")
        days = (end - datetime.datetime.now()).days
        if days < 0:
            note("PHP %s no longer receives security fixes. Move on with: python stack.py use <newer branch>" % b)
        elif days < 180:
            note("PHP %s receives security fixes only until %s." % (b, PHP_SECURITY_END[b]))
    elif compare_version(b, "8.2") < 0:
        note("PHP %s no longer receives security fixes." % b)


def show_php_notice():  # must never delay or break a start
    try:
        stamp = path_of("run/php-check.txt")
        if os.path.exists(stamp) and (time.time() - os.path.getmtime(stamp)) < 12 * 3600:
            latest = read_text(stamp).strip()
        else:
            latest = latest_php(settings()["phpBranch"], 5)["version"]
            write_text(stamp, latest)
        act = active_version("php")
        if compare_version(latest, act) > 0:
            note("PHP %s is available (you have %s). Run: python stack.py update php" % (latest, act))
    except Exception:
        pass
    show_php_support()


def show_status():
    for n in ("apache", "mysql"):
        pid = running(n)
        if pid:
            print(GREEN + ("%-8s running (PID %s)" % (n, pid)) + RESET)
        else:
            print("%-8s stopped" % n)
    s = state()
    rows = [(n, s.get("active", {}).get(n) or "-", s.get("previous", {}).get(n) or "-") for n in COMPONENTS]
    print()
    show_table(["Component", "Active", "Kept for rollback"], rows)


def check_vc_runtime():
    if not ON_WINDOWS:
        return True
    if os.path.exists(path_of("runtime/vcredist")):
        return True
    dll = os.path.join(os.environ["SystemRoot"], "System32", "vcruntime140.dll")
    if os.path.exists(dll):
        return True
    note("The Microsoft Visual C++ runtime may be missing. If Apache or PHP does not start,")
    note("install it from https://aka.ms/vc14/vc_redist.x64.exe")
    return False


def doctor():
    workspace()
    if check_vc_runtime():
        ok("Visual C++ runtime")
    if re.search(r"OneDrive|Dropbox|Google Drive", ROOT):
        note("This folder is synchronised to the cloud. Move it: syncing a live database can corrupt it.")
    else:
        ok("Folder location")
    if len(ROOT) > 80:
        note("The folder path is long; use something like C:\\amp to stay under the Windows path limit.")
    s = settings()
    if s["listen"] not in ("127.0.0.1", "localhost"):
        note("Apache listens on %s: other computers can reach your sites." % s["listen"])
    else:
        ok("Apache is reachable from this computer only")
    for label, key, setting in (("Apache", "httpPort", "httpPort"), ("MariaDB", "mysqlPort", "mysqlPort")):
        if not running(label.lower()):
            try:
                assert_port_free(label, s[key], setting)
                ok("Port %s is free" % s[key])
            except StackError as e:
                note(str(e))
    if active_version("php"):
        try:
            r = runtime()
            t = path_of("run/candidate")
            write_config(r, t)
            test_config(r, t)
            shutil.rmtree(t)
            ok("Configuration")
        except StackError as e:
            note(str(e))
        show_php_support()
        check_openssl()


def check_openssl():
    # The PQC labs (ML-KEM/ML-DSA, hybrid TLS) need OpenSSL 3.5+. Report what the stack has.
    try:
        r = runtime()
        set_environment(r)
        ossl = exe(r["apacheDir"] + "/bin", "openssl")
        if not os.path.exists(ossl):
            return
        txt = run_native([ossl, "version"]).text.strip()
        m = re.search(r"OpenSSL\s+(\d+)\.(\d+)", txt)
        if not m:
            note("Could not read the OpenSSL version (%s)." % txt)
        elif (int(m.group(1)), int(m.group(2))) >= (3, 5):
            ok("%s — post-quantum (ML-KEM/ML-DSA) available for the PQC labs" % txt)
        else:
            note("%s — the PQC labs need OpenSSL 3.5+; the ML-DSA cert and hybrid-TLS steps "
                 "will not work until Apache ships 3.5+." % txt)
    except Exception as e:
        note("OpenSSL check skipped: %s" % e)


# ---------------------------------------------------------------- database helpers

def assert_mysql_running():
    if not running("mysql"):
        raise StackError("MariaDB is not running. Run: python stack.py start")


def backup_database():
    assert_mysql_running()
    f = path_of("backups/all-%s.sql" % time.strftime("%Y%m%d-%H%M%S"))
    out = mysql_tool("mysqldump", ["--all-databases", "--single-transaction", "--routines",
                                   "--events", "--result-file=%s" % slash(f)], timeout=3600)
    if out.returncode != 0:
        if os.path.exists(f):
            os.remove(f)
        raise StackError("Backup failed: %s" % out.text)
    ok("Saved " + f)


def import_database(file, database=None):
    assert_mysql_running()
    if not file or not os.path.exists(file):
        raise StackError("Usage: python stack.py import <file.sql> [database]")
    full = slash(os.path.abspath(file))
    args = []
    if database:
        if not re.match(r"^[A-Za-z0-9_]+$", database):
            raise StackError("Database names may contain letters, digits and _ only.")
        out = mysql_tool("mysql", ["-e", "CREATE DATABASE IF NOT EXISTS %s" % database])
        if out.returncode != 0:
            raise StackError(out.text)
        args = ["--database=%s" % database]
    out = mysql_tool("mysql", args + ["--default-character-set=utf8mb4", "-e", "source %s" % full], timeout=3600)
    if out.returncode != 0:
        raise StackError("Import failed: %s" % out.text)
    ok("Imported " + file)


def show_password():
    print("MariaDB user: root\nPassword:   " + secrets_data()["mysqlRootPassword"])


def reset_password():
    was = bool(running("mysql"))
    if was:
        stop_mysql()
    s = secrets_data()
    s["mysqlRootPassword"] = random_text(24)
    save_secrets(s)
    r = runtime()
    write_config(r, path_of("run"))
    start_mysql(r)
    if not was:
        stop_mysql()
    show_password()


def open_path(p):
    if not os.path.exists(p):
        raise StackError("Not created yet: %s" % p)
    if ON_WINDOWS:
        os.startfile(p)  # noqa: in Windows this opens with the default app
    else:
        subprocess.Popen(["xdg-open", p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def shell_command_line():
    """Command line for YAMP Shell. `composer` is a doskey macro, not a .bat file that AppLocker may block.
    A string, not a list: cmd needs the quotes exactly as written."""
    return ('cmd.exe /k doskey composer="%s" "%s" composer $*& echo YAMP Shell: php, mysql, openssl, composer '
            'and the installed tools are ready. Type exit to leave.'
            % (os.path.join(active_python_dir(), "python.exe"), path_of("stack.py")))


def open_shell(what):
    r = runtime()
    set_environment(r)
    if what == "mysql":
        assert_mysql_running()
        subprocess.call([exe(r["mysqlDir"] + "/bin", "mysql"),
                         "--defaults-extra-file=%s" % slash(path_of("run/client.cnf"))])
        return
    os.environ["PHPRC"] = path_of("run")
    subprocess.call(shell_command_line() if ON_WINDOWS else ["/bin/bash"])


# ---------------------------------------------------------------- control panel (XAMPP-style)

def relaunch_ui_windowless():
    """If started from a console python.exe, relaunch the panel under pythonw.exe (no console) and
    detach, so the terminal is freed immediately and no black window lingers. Returns True if it
    handed off. Double-clicking YAMP.pyw already runs under pythonw, so this only helps the CLI."""
    if not ON_WINDOWS:
        return False
    exe_path = os.path.abspath(sys.executable)
    if os.path.basename(exe_path).lower() != "python.exe":
        return False   # already pythonw (or frozen) - just run in place
    pyw = os.path.join(os.path.dirname(exe_path), "pythonw.exe")
    if not os.path.exists(pyw):
        return False
    subprocess.Popen([pyw, os.path.abspath(__file__), "ui", "child"],
                     cwd=ROOT, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
                     creationflags=0x08000000 | 0x00000200)  # CREATE_NO_WINDOW | NEW_PROCESS_GROUP
    print("Control panel opened in its own window. This terminal is free.")
    return True


# Two panels on one kit would start, stop and update the same servers against each other, so a kit has
# one panel. The first holds a lock on run\panel.lock; Windows frees it when that process ends, even
# after a crash, so nothing stale is left behind. A second start asks the first to show itself, then ends.
_panel_lock = None


def claim_panel():
    """True if this process may open the panel; False if this kit's panel is already open."""
    global _panel_lock
    new_dir(path_of("run"))
    try:
        fh = open(path_of("run/panel.lock"), "a+")
    except OSError:
        return True   # cannot check: better a panel than none
    try:
        if ON_WINDOWS:
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return False
    _panel_lock = fh
    panel_asked_to_show()   # drop a request left over from an earlier panel
    return True


def release_panel():
    global _panel_lock
    if _panel_lock:
        _panel_lock.close()
        _panel_lock = None


def panel_asked_to_show():
    """True once for each request from a second start."""
    try:
        os.remove(path_of("run/panel.show"))
        return True
    except OSError:
        return False


def show_running_panel(wait=10):
    """Ask the open panel to come to the front. False if it does not answer (it may have stopped responding)."""
    if ON_WINDOWS:
        try:
            import ctypes
            ctypes.windll.user32.AllowSetForegroundWindow(-1)   # we were just clicked, so we may pass this on
        except Exception:
            pass
    flag = path_of("run/panel.show")
    write_text(flag, "")
    end = time.time() + wait
    while time.time() < end:
        if not os.path.exists(flag):
            return True
        time.sleep(0.1)
    return not panel_asked_to_show()


def run_ui():
    import queue
    import threading
    import webbrowser
    import tkinter as tk
    from tkinter import messagebox, scrolledtext, filedialog

    if not claim_panel():
        if not show_running_panel():
            hidden = tk.Tk()
            hidden.withdraw()
            messagebox.showwarning("YAMP", "The YAMP control panel is already open, but it is not answering.\n\n"
                                   "Wait a moment and try again. If that does not help, end 'pythonw.exe' in "
                                   "Task Manager, then open YAMP again.")
            hidden.destroy()
        return
    workspace()
    s = settings()
    http_port, mysql_port = s["httpPort"], s["mysqlPort"]
    https_port, https_on = s.get("httpsPort", 8443), s.get("https", True)
    # Server-oriented: the top section lists the servers you run. Tomcat is a managed server here
    # (Start/Stop, Admin -> Tomcat home, Config -> server.xml, Logs, and a WAR deploy/undeploy menu);
    # the "Java demo" card below just deploys the teaching servlet onto it.
    # Server-oriented, grouped into three stacks (each a web server + its language) that share one
    # MariaDB. Order: Apache (PHP), Tomcat (Java), Nginx (Python+Node), then the shared database.
    nginx_port = s.get("nginxPort", 8081)
    nginx_https = s.get("nginxHttpsPort", 8444)
    # Stack 3 (Nginx + Python + Node) is one combined card built after this loop, so it is not listed
    # here. MariaDB is the shared foundation; Apache is Stack 1, Tomcat is Stack 2.
    services = [("mysql", "MariaDB", mysql_port), ("apache", "Apache", http_port)]
    if tool_dir("tomcat"):
        services.append(("tomcat", "Tomcat", s["tomcatPort"]))
    STACK_LABEL = {
        "mysql": "Shared database  \u2014  MariaDB (every stack connects here)",
        "apache": "Stack 1 \u00b7 Web  \u2014  Apache + PHP  (PHP demo on the Admin menu)",
        "tomcat": "Stack 2 \u00b7 Java  \u2014  Tomcat  (Java demo on the Admin menu)",
    }

    # Apache config menu: the user-edited vhost folder, the generated httpd.conf (reference), php.ini,
    # the generated phpMyAdmin config (reference), the SSL cert folder, and settings.json.
    apache_cfg = [("Virtual hosts (config\\apache)", path_of("config/apache")),
                  ("httpd.conf (generated)", path_of("run/httpd.conf")),
                  ("php.ini", path_of("config/php.ini"))]
    try:
        apache_cfg.append(("phpMyAdmin config (generated)",
                           os.path.join(runtime()["phpmyadminDir"], "config.inc.php")))
    except Exception:
        pass
    if https_on:
        apache_cfg.append(("SSL certificate (config\\ssl)", path_of("config/ssl")))
    apache_cfg.append(("settings.json", path_of("config/settings.json")))

    config_files = {
        "apache": apache_cfg,
        "mysql": [("my.ini", path_of("config/my.ini")),
                  ("settings.json", path_of("config/settings.json"))],
        "tomcat": [("server.xml (generated)", path_of("run/tomcat/conf/server.xml")),
                   ("Apps folder (workspace\\java)", path_of("workspace/java")),
                   ("settings.json", path_of("config/settings.json"))],
        "nginx": [("nginx.conf (generated)", path_of("run/nginx/conf/nginx.conf")),
                  ("SSL certificate (config\\ssl)", path_of("config/ssl")),
                  ("settings.json", path_of("config/settings.json"))],
    }
    log_files = {
        "apache": [("Error log", path_of("logs/apache_error.log")),
                   ("Access log", path_of("logs/apache_access.log")),
                   ("PHP error log", path_of("logs/php_errors.log"))],
        "mysql": [("Error log", path_of("logs/mysql_error.log"))],
        "tomcat": [("Catalina logs", path_of("run/tomcat/logs"))],
        "nginx": [("Error log", path_of("run/nginx/logs/error.log")),
                  ("Access log", path_of("run/nginx/logs/access.log"))],
    }

    root = tk.Tk()
    root.title("YAMP Control Panel")
    try:
        _ico = path_of(".defaults/yamp.ico")           # branded window / taskbar icon
        if os.path.isfile(_ico):
            root.iconbitmap(default=_ico)   # default= => every Toplevel (Tools, Settings, Help, ...) inherits it
    except Exception:
        pass
    root.geometry("860x940")
    root.minsize(720, 700)
    BG, CARD, INK, SUB = "#f2f0fb", "#ffffff", "#241b4d", "#6b6786"
    GREEN_, RED_, AMBER = "#16a34a", "#e11d48", "#d97706"
    # youthful accent set, used for the banner, the stack hues and the tinted buttons
    ACCENT = "#6d28d9"
    STACK_HUE = {"mysql": "#2563eb", "apache": "#6d28d9",
                 "tomcat": "#ea580c", "nginx": "#0d9488"}
    DOT_OFF = "#c5bfe0"
    CHIP_W = 64   # all stack chips are this wide (in characters) so they line up to one length
    # The global action grid stays this neutral slate; the per-stack control buttons are coloured by
    # ACTION instead (every Start one colour, every Admin another, and so on - see ROLE_HUE). White text
    # works on all of these.
    ACT_SOLID, ACT_FG, ACT_HI, ACT_DIS = "#334155", "#ffffff", "#1f2937", "#cbd3dd"
    ROLE_HUE = {"toggle": "#15803d",   # Start / Stop  (green)
                "admin":  "#1d4ed8",   # Admin         (blue)
                "config": "#7c3aed",   # Config        (violet)
                "logs":   "#0e7490",   # Logs          (cyan)
                "status": "#d97706"}   # Status        (amber)
    root.configure(bg=BG)

    def darker(col, f=0.80):
        c = col.lstrip("#")
        r, g, b = (int(c[i:i + 2], 16) for i in (0, 2, 4))
        return "#%02x%02x%02x" % (int(r * f), int(g * f), int(b * f))

    class RoundBtn(tk.Canvas):
        """A rounded, solid, high-contrast button drawn on a Canvas (classic tk buttons can't round).
        Runs a command, or pops a menu when given menu_items / configure(menu=...). Honours
        configure(text=), configure(state=) and configure(command=) so refresh()/set_buttons work."""
        def __init__(self, parent, text="", command=None, menu_items=None, opener=None,
                     width=74, height=30, radius=11, anchor="center",
                     solid=ACT_SOLID, fg=ACT_FG, hi=ACT_HI, font=("Segoe UI", 10)):
            try:
                pbg = parent["bg"]
            except tk.TclError:
                pbg = CARD
            super().__init__(parent, width=width, height=height, highlightthickness=0, bd=0, bg=pbg)
            self._text, self._anchor, self._font = text, anchor, font
            self._solid, self._fg, self._hi, self._r = solid, fg, hi, radius
            self._state, self._hovered, self._command = "normal", False, command
            self._menu = None
            if menu_items is not None:
                self._menu = tk.Menu(self, tearoff=0)
                for lab, tgt in menu_items:
                    if callable(tgt):
                        self._menu.add_command(label=lab, command=tgt)
                    else:
                        self._menu.add_command(label=lab, command=lambda t=tgt: opener(t))
            self.bind("<Configure>", lambda _e: self._draw())
            self.bind("<Enter>", lambda _e: self._set_hover(True))
            self.bind("<Leave>", lambda _e: self._set_hover(False))
            self.bind("<Button-1>", self._click)
            self.bind("<Return>", self._click)
            self.bind("<space>", self._click)
            super().configure(cursor="hand2", takefocus=1)
            self._draw()

        def _rrect(self, x1, y1, x2, y2, r, fill):
            # A filled rounded rectangle built from two cross rectangles + four corner pieslices, so the
            # rounding actually renders on Windows (smoothed polygons showed as square corners).
            self.create_rectangle(x1 + r, y1, x2 - r, y2, fill=fill, outline=fill)
            self.create_rectangle(x1, y1 + r, x2, y2 - r, fill=fill, outline=fill)
            d = 2 * r
            for (ax, ay, start) in ((x1, y1, 90), (x2 - d, y1, 0),
                                    (x1, y2 - d, 180), (x2 - d, y2 - d, 270)):
                self.create_arc(ax, ay, ax + d, ay + d, start=start, extent=90,
                                style="pieslice", fill=fill, outline=fill)

        def _draw(self):
            self.delete("all")
            w = self.winfo_width()
            w = int(self["width"]) if w <= 1 else w
            h = self.winfo_height()
            h = int(self["height"]) if h <= 1 else h
            r = min(self._r, h // 2, w // 2)
            fill = ACT_DIS if self._state == "disabled" else (self._hi if self._hovered else self._solid)
            self._rrect(0, 0, w - 1, h - 1, r, fill)
            fg = "#6b7280" if self._state == "disabled" else self._fg
            if self._anchor == "w":
                self.create_text(12, h // 2, text=self._text, anchor="w", fill=fg, font=self._font)
            else:
                self.create_text(w // 2, h // 2, text=self._text, fill=fg, font=self._font)

        def _set_hover(self, on):
            if self._state != "disabled":
                self._hovered = on
                self._draw()

        def _click(self, ev):
            if self._state == "disabled":
                return
            if self._menu is not None:
                try:
                    self._menu.tk_popup(ev.x_root, ev.y_root)
                finally:
                    self._menu.grab_release()
            elif self._command:
                self._command()

        def configure(self, cnf=None, **kw):
            if cnf:
                kw.update(cnf)
            redraw = False
            if "text" in kw:
                self._text = kw.pop("text"); redraw = True
            if "state" in kw:
                self._state = kw.pop("state"); redraw = True
            if "command" in kw:
                self._command = kw.pop("command")
            if "menu" in kw:
                self._menu = kw.pop("menu")
            if kw:
                super().configure(**kw)
            if redraw:
                self._draw()
        config = configure

    def menu_button(parent, text, items, opener, width=74, hue=None):
        solid = hue if hue else ACT_SOLID
        hi = darker(hue) if hue else ACT_HI
        return RoundBtn(parent, text, menu_items=items, opener=opener, width=width,
                        solid=solid, hi=hi)

    # Shared dialog styling: a coloured title header bar, and a rounded coloured button by purpose.
    def dlg_header(win, title, hue=ACCENT):
        hb = tk.Frame(win, bg=hue)
        hb.pack(fill="x")
        tk.Label(hb, text=title, bg=hue, fg="#ffffff",
                 font=("Segoe UI Semibold", 14)).pack(anchor="w", padx=14, pady=10)
        return hb

    RBTN_KIND = {"primary": "#15803d",   # Save / Apply / Install  (green)
                 "accent":  "#1d4ed8",   # Refresh / neutral action (blue)
                 "info":    "#7c3aed",   # secondary / packages     (violet)
                 "danger":  "#b91c1c",   # Delete                   (red)
                 "warn":    "#d97706",   # expose / caution         (amber)
                 "neutral": "#334155"}   # Cancel / Close           (slate)

    def rbtn(parent, text, command=None, kind="neutral", width=None, menu_items=None, opener=None):
        hue = RBTN_KIND.get(kind, RBTN_KIND["neutral"])
        if width is None:
            width = max(70, 9 * len(text) + 12)
        return RoundBtn(parent, text, command=command, menu_items=menu_items, opener=opener,
                        width=width, solid=hue, hi=darker(hue), height=30)

    def choice_btn(parent, var, options, kind="info", width=170):
        """A rounded dropdown bound to a StringVar - a styled replacement for tk.OptionMenu."""
        b = rbtn(parent, var.get(), kind=kind, width=width)
        m = tk.Menu(b, tearoff=0)
        for opt in options:
            m.add_command(label=opt,
                          command=lambda o=opt, bb=b: (var.set(o), bb.configure(text=o)))
        b.configure(menu=m)
        return b

    busy = threading.Event()
    quitting = {"after": False}
    log_queue = queue.Queue()
    rows = {}

    activity_log_path = path_of("logs/panel-activity.log")

    def log(line):
        log_queue.put(line)

    def pump_log():
        lines = []
        while not log_queue.empty():
            lines.append(log_queue.get())
        if lines:
            logbox.insert("end", "\n".join(lines) + "\n")
            logbox.see("end")
            try:                       # also persist to logs\panel-activity.log
                new_dir(path_of("logs"))
                with open(activity_log_path, "a", encoding="utf-8") as f:
                    ts = time.strftime("%Y-%m-%d %H:%M:%S")
                    for ln in lines:
                        f.write("%s  %s\n" % (ts, ln))
            except Exception:
                pass
        root.after(150, pump_log)

    def run_bg(label, fn):
        if busy.is_set():
            return
        busy.set()
        set_buttons("disabled")
        log("==> " + label)

        def worker():
            global _sink
            _sink = log
            try:
                fn()
            except Exception as e:  # never kill the UI thread
                log("ERROR: " + str(e))
            finally:
                _sink = None
                busy.clear()
                root.after(0, finish_action)
        threading.Thread(target=worker, daemon=True).start()

    def finish_action():
        set_buttons("normal")
        if quitting["after"]:
            root.destroy()

    def do(label, func):
        return lambda: run_bg(label, func)

    # ---- per-service actions
    def toggle(n, label):
        if running(n):
            run_bg("Stopping %s" % label, lambda: stop_service(n))
        else:
            run_bg("Starting %s" % label, lambda: start_service(n))

    def toggle_demo(lang, label):
        if demo_running(lang):
            run_bg("Stopping %s" % label, lambda: demo_command(lang, "stop"))
        else:
            run_bg("Starting %s" % label, lambda: demo_command(lang, "start"))

    def open_demo(lang):   # the demo's "Admin" = open it in the browser
        if not demo_running(lang):
            log("Start the %s demo first." % lang)
            return
        open_web(demo_url(lang))

    def open_php_demo():   # the PHP demo's "Admin" = open the vulnerable PHP lab in the browser
        if not running("apache"):
            log("Start the PHP demo first.")
            return
        open_web("http://localhost:%d/code/php/vulnerable-demo/" % http_port)

    def admin(n):
        if n == "tomcat":
            if not running("tomcat"):
                log("Start Tomcat first.")
                return
            open_web("http://localhost:%d/" % s["tomcatPort"])
            return
        if not running("apache"):
            log("Start Apache first to open the web interface.")
            return
        path = "/" if n == "apache" else "/phpmyadmin/"
        open_web("http://localhost:%d%s" % (http_port, path))

    def launch_chromium(url=None):
        """Launch the kit's portable Chromium with a kit-local profile. Returns True on success."""
        nd = tool_dir("chromium")
        if not nd:
            log("Portable Chromium isn't installed yet. Install it from Tools -> Chromium (portable).")
            return False
        prof = path_of("runtime/tools/chromium-profile")   # kit-local profile = self-contained
        new_dir(prof)
        args = [exe(nd, "chrome"), "--user-data-dir=" + prof,
                "--no-first-run", "--no-default-browser-check"] + ([url] if url else [])
        try:
            subprocess.Popen(args)
            return True
        except OSError as e:
            if getattr(e, "winerror", None) == 1260:
                log("Chromium is blocked by this PC's group policy (WinError 1260). Ask IT to allow "
                    "runtime\\tools\\chromium\\chrome.exe, or untick Settings -> "
                    "'Open demo/admin links in portable Chromium'. Opening in your default browser instead.")
            else:
                log("Could not launch Chromium: %s. Opening in your default browser instead." % e)
            return False

    def open_web(u):          # route through portable Chromium when it's the chosen testing browser
        if settings().get("testChromium", True) and tool_dir("chromium"):
            if launch_chromium(u):
                return
            # Chromium blocked or failed -> fall back so the link still opens.
        webbrowser.open(u)

    def open_apache_url(u):   # Apache Admin menu entries (http / https)
        if not running("apache"):
            log("Start Apache first to open the web interface.")
            return
        open_web(u)

    def open_url(u):          # generic: open a web page (used by the per-stack Admin menus)
        open_web(u)

    def open_tomcat_url(u):   # Java demo Admin menu entries (demo / Tomcat home)
        if not running("tomcat"):
            log("Start the Java demo first.")
            return
        open_web(u)

    # ---- Tomcat WAR management (appBase is workspace\java; dropping a .war there auto-deploys it)
    WAR_PROTECTED = {"webdemo", "web-demo", "mvc-demo", "maven-demo", "ROOT"}  # the built-in demos

    def war_deploy():
        p = filedialog.askopenfilename(title="Select a .war to deploy on Tomcat",
                                       filetypes=[("Web application archive", "*.war"), ("All files", "*.*")])
        if not p:
            return
        def work():
            name = os.path.basename(p)
            shutil.copy(p, path_of("workspace/java/%s" % name))
            if running("tomcat"):
                stop_tomcat()
            start_tomcat(runtime())
            ok("Deployed %s -> http://localhost:%d/%s/" % (name, s["tomcatPort"], os.path.splitext(name)[0]))
        run_bg("Deploying %s" % os.path.basename(p), work)

    def war_list():
        base = path_of("workspace/java")
        log("---- Tomcat webapps (appBase workspace\\java) ----")
        for e in sorted(os.scandir(base), key=lambda x: x.name.lower()):
            tag = " [built-in]" if e.name in WAR_PROTECTED or e.name.replace(".war", "") in WAR_PROTECTED else ""
            if e.name.endswith(".war"):
                log("  %s   (archive)%s" % (e.name, tag))
            elif e.is_dir():
                log("  %-22s -> /%s/%s" % (e.name + "/", e.name, tag))

    def war_undeploy():
        base = path_of("workspace/java")
        items = sorted({e.name[:-4] if e.name.endswith(".war") else e.name
                        for e in os.scandir(base)
                        if (e.name.endswith(".war") or e.is_dir()) and e.name not in WAR_PROTECTED
                        and e.name.replace(".war", "") not in WAR_PROTECTED})
        if not items:
            log("No removable WebApps (the built-in demos are protected).")
            return
        win = tk.Toplevel(root)
        win.title("Undeploy a web app")
        win.configure(bg=BG)
        win.geometry("380x320")
        win.minsize(380, 320)   # compact floor so content isn't hidden
        tk.Label(win, text="Remove these apps from workspace\\java:", bg=BG, fg=INK,
                 font=("Segoe UI", 10)).pack(anchor="w", padx=12, pady=(10, 4))
        lb = tk.Listbox(win, selectmode="extended", font=("Segoe UI", 10))
        lb.pack(fill="both", expand=True, padx=12)
        for it in items:
            lb.insert("end", it)
        def do_remove():
            picks = [lb.get(i) for i in lb.curselection()]
            win.destroy()
            if not picks:
                return
            def work():
                for name in picks:
                    for pth in (os.path.join(base, name + ".war"), os.path.join(base, name)):
                        if os.path.isfile(pth):
                            os.remove(pth)
                        elif os.path.isdir(pth):
                            shutil.rmtree(pth, ignore_errors=True)
                    ok("Removed %s" % name)
                if running("tomcat"):
                    stop_tomcat()
                    start_tomcat(runtime())
            run_bg("Undeploying", work)
        bf = tk.Frame(win, bg=BG)
        bf.pack(fill="x", padx=12, pady=10)
        rbtn(bf, "Remove", width=100, kind="danger", command=do_remove).pack(side="right")
        rbtn(bf, "Cancel", width=100, kind="neutral", command=win.destroy).pack(side="right", padx=6)

    def open_file(path):
        try:
            open_path(path)
        except StackError as e:
            log(str(e))

    def open_in_editor(path):
        """Config / Logs open in VSCodium (the IDE) when it's installed - you read and edit config
        files and tail logs in the same editor as your code. Falls back to the OS default otherwise."""
        code = tool_launch_path("vscodium")
        if code and os.path.exists(code) and os.path.exists(path):
            try:
                kw = dict(cwd=ROOT, close_fds=True)
                if ON_WINDOWS:
                    kw["creationflags"] = 0x00000008  # DETACHED_PROCESS
                else:
                    kw["start_new_session"] = True
                subprocess.Popen([code, path], **kw)
                return
            except Exception as e:
                log("Could not open in VS Code (%s); using the default app." % e)
        open_file(path)

    def kill_holder(port, name, pid):
        if messagebox.askyesno("Free port %d" % port,
                               "Port %d is held by %s (PID %d).\n\nForce it to close?" % (port, name, pid)):
            run_bg("Closing %s (PID %d)" % (name, pid), lambda: (kill_process(pid), None))

    # ---- global actions
    def show_password():
        messagebox.showinfo("MariaDB root password",
                            "This is the MariaDB 'root' login, used by phpMyAdmin.\n\n"
                            "User: root\nPassword:\n\n" + secrets_data()["mysqlRootPassword"])

    def netstat():
        log("---- ports ----")
        report = list(services)
        if tool_dir("nginx"):
            report.append(("nginx", "Nginx", nginx_port))
        report += [("demo-python", "Python", s.get("demoPythonPort", 8000)),
                   ("demo-node", "Node", s.get("demoNodePort", 3000))]
        if https_on:
            report.append(("apache", "HTTPS", https_port))   # same Apache process, TLS port
            if tool_dir("nginx"):
                report.append(("nginx", "NgnxTLS", nginx_https))   # same Nginx process, TLS port
        for key, label, port in report:
            pid = running(key)
            if pid:
                log("%-7s port %d  ->  this stack (PID %d)" % (label, port, pid))
            else:
                owner = port_owner(port)
                if owner:
                    log("%-7s port %d  ->  %s (PID %d)  [not this stack]" % (label, port, owner[1], owner[0]))
                else:
                    log("%-7s port %d  ->  free" % (label, port))

    def check_updates():
        def work():
            log("---- checking versions with the publishers ----")
            for name, installed, latest, status in update_report():
                mark = "  <-- UPDATE" if status == "UPDATE" else ""
                log("%-11s %-14s latest %s%s" % (name, installed, latest, mark))
            log("Done.")
        run_bg("Checking for updates", work)

    def update_one(name):
        if name == "all":
            return run_bg("Updating everything", update_all)
        if name in TOOL_SPECS:
            return run_bg("Updating %s" % TOOL_SPECS[name]["label"], lambda: update_tool(name))
        return run_bg("Updating %s" % name, lambda: update_component(name))

    def open_shell_window():
        try:
            r = runtime()
        except StackError as e:
            log(str(e))
            return
        set_environment(r)
        os.environ["PHPRC"] = path_of("run")
        if ON_WINDOWS:
            subprocess.Popen(shell_command_line(), cwd=ROOT, creationflags=0x00000010)  # CREATE_NEW_CONSOLE
        else:
            log("(shell opens a console window on Windows)")

    def on_quit():
        if busy.is_set():
            log("Still working - quit once the current action has finished.")
            return
        if any(running(k) for k in [k for k, _, _ in services] + list(STACK3)):
            ans = messagebox.askyesnocancel(
                "Quit YAMP",
                "Servers are still running.\n\n"
                "Yes  - stop them and quit\nNo   - leave them running and quit\nCancel - stay")
            if ans is None:
                return
            if ans:
                quitting["after"] = True
                run_bg("Stopping before quit", stop_stack)
                return
        root.destroy()

    def accounts_dialog():
        data = account_data()
        g, keys = data["git"], data["apiKeys"]
        win = tk.Toplevel(root)
        win.title("Accounts & keys")
        win.configure(bg=BG)
        win.geometry("540x560")
        win.minsize(540, 560)   # compact floor so content isn't hidden
        dlg_header(win, "Accounts & API keys")
        tk.Label(win, text="Stored in data\\secrets.json, readable only by your account. "
                 "Secret fields: leave blank to keep the saved value.", bg=BG, fg=SUB,
                 font=("Segoe UI", 9), wraplength=500, justify="left").pack(anchor="w", padx=14)

        entries = {}

        def field(parent, label, key, value="", secret=False):
            row = tk.Frame(parent, bg=CARD)
            row.pack(fill="x", padx=12, pady=3)
            tk.Label(row, text=label, bg=CARD, fg=INK, width=16, anchor="w",
                     font=("Segoe UI", 10)).pack(side="left")
            e = tk.Entry(row, show="\u2022" if secret else "", font=("Segoe UI", 10))
            e.pack(side="left", fill="x", expand=True)
            if value and not secret:
                e.insert(0, value)
            if secret:
                e.insert(0, "")
            entries[key] = e

        gf = tk.LabelFrame(win, text=" Git / GitHub  (Git Bash + VS Code) ", bg=CARD, fg=INK,
                           font=("Segoe UI Semibold", 10))
        gf.pack(fill="x", padx=14, pady=(10, 6))
        field(gf, "Name", "name", g.get("name", ""))
        field(gf, "Email", "email", g.get("email", ""))
        field(gf, "GitHub username", "username", g.get("username", ""))
        field(gf, "Personal token", "token", secret=True)
        tk.Label(gf, text=("A token is " + ("saved." if g.get("token") else "not set.")
                 + " Create one at github.com -> Settings -> Developer settings -> "
                 "Personal access tokens."), bg=CARD, fg=SUB, font=("Segoe UI", 8),
                 wraplength=480, justify="left").pack(anchor="w", padx=12, pady=(0, 6))

        kf = tk.LabelFrame(win, text=" GenAI API keys ", bg=CARD, fg=INK,
                           font=("Segoe UI Semibold", 10))
        kf.pack(fill="x", padx=14, pady=6)
        for pk, plabel, penv in API_PROVIDERS:
            field(kf, plabel, "key_" + pk, secret=True)
        tk.Label(kf, text="Set a key here and the GenAI labs read it automatically "
                 "(also exposed as the usual env var, e.g. OPENROUTER_API_KEY).", bg=CARD, fg=SUB,
                 font=("Segoe UI", 8), wraplength=480, justify="left").pack(anchor="w", padx=12, pady=(0, 6))

        def save_accounts():
            git_vals = dict(name=entries["name"].get().strip(), email=entries["email"].get().strip(),
                            username=entries["username"].get().strip(),
                            token=entries["token"].get().strip())
            key_updates = {pk: entries["key_" + pk].get() for pk, _l, _e in API_PROVIDERS}

            def work():
                m1 = save_git_account(git_vals["name"], git_vals["email"],
                                      git_vals["username"], git_vals["token"])
                m2 = save_api_keys(key_updates)
                log(m1)
                log(m2)
            run_bg("Saving accounts", work)
            win.destroy()

        bar = tk.Frame(win, bg=BG)
        bar.pack(fill="x", padx=14, pady=10)
        rbtn(bar, "Save", width=100, kind="primary", command=save_accounts).pack(side="right")
        rbtn(bar, "Close", width=100, kind="neutral", command=win.destroy).pack(side="right", padx=6)

    PKG_HINT = {"php": "Composer package, e.g. monolog/monolog or monolog/monolog:^3.0",
                "python": "pip package, e.g. requests or requests==2.32.3",
                "node": "npm package, e.g. express or express@4",
                "java": "Maven coordinate groupId:artifactId:version, e.g. com.google.guava:guava:33.3.1-jre"}
    PKG_TOOL = {"php": "Composer \u2192 composer.json + vendor\\", "python": "pip \u2192 .venv",
                "java": "Maven \u2192 pom.xml", "node": "npm \u2192 package.json + node_modules"}
    PKG_MANIFEST = {"python": "requirements.txt", "node": "package.json", "php": "composer.json",
                    "java": "pom.xml"}

    def pkg_manager_dialog(lang, label, start_dir=None):
        """CRUD a project folder's dependencies, mark it the active environment, and export its manifest.
        Each folder is its own environment (its own .venv / node_modules / vendor / pom)."""
        w2 = tk.Toplevel(root)
        w2.title("%s packages & environments" % label)
        w2.configure(bg=BG)
        w2.geometry("620x560")
        w2.minsize(620, 560)   # compact floor so content isn't hidden
        dlg_header(w2, "%s packages  (%s)" % (label, PKG_TOOL[lang]))
        tk.Label(w2, text="Each project folder is its own environment. Pick a subfolder, add/remove "
                 "packages, set it active (the stack uses the active one), and export its manifest (%s)."
                 % PKG_MANIFEST[lang], bg=BG, fg=SUB, font=("Segoe UI", 8), wraplength=580,
                 justify="left").pack(anchor="w", padx=14, pady=(0, 6))
        dirfr = tk.Frame(w2, bg=BG)
        dirfr.pack(fill="x", padx=14, pady=(2, 2))
        tk.Label(dirfr, text="Project folder", bg=BG, fg=INK, width=12, anchor="w",
                 font=("Segoe UI", 10)).pack(side="left")
        e_dir = tk.Entry(dirfr, font=("Segoe UI", 10))
        e_dir.pack(side="left", fill="x", expand=True)
        e_dir.insert(0, start_dir or active_env(lang))
        rbtn(dirfr, "\u2026", width=40, kind="neutral", command=lambda: (lambda d: (e_dir.delete(0, "end"),
             e_dir.insert(0, d)) if d else None)(filedialog.askdirectory())).pack(side="left", padx=2)
        active_lbl = tk.Label(w2, text="", bg=BG, fg="#0b7285", font=("Segoe UI", 9))
        active_lbl.pack(anchor="w", padx=14)

        def refresh_active():
            active_lbl.configure(text="Active environment for %s:  %s" % (label, active_env(lang)))
        refresh_active()
        lb = tk.Listbox(w2, font=("Consolas", 10))
        lb.pack(fill="both", expand=True, padx=14, pady=6)

        def reload_list():
            lb.delete(0, "end")
            lb.insert("end", "  loading\u2026")
            d = e_dir.get().strip()

            def work():
                try:
                    items = pkg_list(lang, d)
                except Exception as e:
                    msg = "  could not list: %s" % e
                    w2.after(0, lambda m=msg: (lb.delete(0, "end"), lb.insert("end", m)))
                    return

                def fill():
                    lb.delete(0, "end")
                    for it in items:
                        lb.insert("end", it)
                    if not items:
                        lb.insert("end", "  (no packages yet)")
                w2.after(0, fill)
            threading.Thread(target=work, daemon=True).start()
        reload_list()
        addfr = tk.Frame(w2, bg=BG)
        addfr.pack(fill="x", padx=14, pady=2)
        e_spec = tk.Entry(addfr, font=("Segoe UI", 10))
        e_spec.pack(side="left", fill="x", expand=True)

        def do_add():
            spec = e_spec.get().strip()
            if spec:
                run_bg("Adding %s package %s" % (label, spec),
                       lambda: pkg_add(lang, e_dir.get().strip(), spec))
                e_spec.delete(0, "end")
                w2.after(2500, reload_list)

        def do_remove():
            sel = lb.curselection()
            if not sel:
                return
            name = lb.get(sel[0]).strip().split()[0]
            if name and not name.startswith("("):
                run_bg("Removing %s package %s" % (label, name),
                       lambda: pkg_remove(lang, e_dir.get().strip(), name))
                w2.after(2500, reload_list)

        def do_activate():
            set_active_env(lang, e_dir.get().strip())
            refresh_active()
            messagebox.showinfo("Active environment",
                                "%s now uses:\n%s\n\nRestart that stack to apply." % (label, e_dir.get().strip()))

        def do_export():
            run_bg("Exporting %s manifest" % label, lambda: export_manifest(lang, e_dir.get().strip()))
        rbtn(addfr, "Add", command=do_add, kind="primary").pack(side="left", padx=(6, 0))
        tk.Label(w2, text=PKG_HINT[lang], bg=BG, fg=SUB, font=("Segoe UI", 8)).pack(anchor="w", padx=14)
        bar1 = tk.Frame(w2, bg=BG)
        bar1.pack(fill="x", padx=14, pady=(8, 2))
        rbtn(bar1, "Remove selected", command=do_remove, kind="danger").pack(side="left")
        rbtn(bar1, "Refresh", command=reload_list, kind="accent").pack(side="left", padx=6)
        rbtn(bar1, "\u2b50 Set as active", command=do_activate, kind="primary").pack(side="left", padx=6)
        bar2 = tk.Frame(w2, bg=BG)
        bar2.pack(fill="x", padx=14, pady=(0, 10))
        rbtn(bar2, "Export / generate %s" % PKG_MANIFEST[lang], command=do_export,
             kind="info").pack(side="left")
        rbtn(bar2, "Open manifest", command=lambda: open_in_editor(
            manifest_path(lang, e_dir.get().strip())), kind="accent").pack(side="left", padx=6)
        rbtn(bar2, "Close", command=w2.destroy, kind="neutral").pack(side="right")

    def env_status_dialog(langs):
        """Per-stack Status: which package folder is active for each of the stack's languages, and its
        current dependencies. Opens the full packages manager for any of them."""
        LBL = {"php": "PHP", "python": "Python", "node": "Node.js", "java": "Java"}
        w2 = tk.Toplevel(root)
        w2.title("Environment status")
        w2.configure(bg=BG)
        w2.geometry("620x520")
        w2.minsize(620, 520)   # compact floor so content isn't hidden
        dlg_header(w2, "Active package environments")
        for lang in langs:
            card = tk.Frame(w2, bg=CARD, highlightbackground="#e2e6ea", highlightthickness=1)
            card.pack(fill="both", expand=True, padx=12, pady=5)
            head = tk.Frame(card, bg=CARD)
            head.pack(fill="x", padx=10, pady=(8, 2))
            tk.Label(head, text="%s  \u2014  active: %s" % (LBL[lang], active_env(lang)), bg=CARD, fg=INK,
                     font=("Segoe UI Semibold", 10), anchor="w").pack(side="left", fill="x", expand=True)
            rbtn(head, "Manage\u2026", kind="info", command=lambda l=lang: pkg_manager_dialog(
                l, LBL[l], active_env(l))).pack(side="right")
            box = scrolledtext.ScrolledText(card, height=6, font=("Consolas", 9), bg="#0f141a",
                                            fg="#d7dde3", relief="flat", state="disabled")
            box.pack(fill="both", expand=True, padx=10, pady=(0, 8))

            def load(lang=lang, box=box):
                def work():
                    try:
                        items = pkg_list(lang, active_env(lang))
                        text = "\n".join(items) if items else "(no packages yet)"
                    except Exception as e:
                        text = "could not list: %s" % e

                    def fill():
                        box.configure(state="normal")
                        box.delete("1.0", "end")
                        box.insert("1.0", text)
                        box.configure(state="disabled")
                    w2.after(0, fill)
                threading.Thread(target=work, daemon=True).start()
            load()
        rbtn(w2, "Close", command=w2.destroy, kind="neutral").pack(side="right", padx=14, pady=(0, 12))

    def tools_dialog():
        win = tk.Toplevel(root)
        win.title("Tools")
        win.configure(bg=BG)
        win.geometry("760x690")
        win.minsize(760, 690)   # compact floor so content isn't hidden
        dlg_header(win, "Developer tools")
        tk.Label(win, text="Grey = not installed. Install/Add opens a version chooser \u2014 pick any "
                 "offered release (each tagged Supported or EOL from endoflife.date), or Install latest. "
                 "Status = a server's (MariaDB / Tomcat / Nginx) PID with Start / Stop / Restart, and the "
                 "installed versions \u2014 Activate makes one active and runs it. The buttons below check "
                 "and apply updates for everything.",
                 bg=BG, fg=SUB, font=("Segoe UI", 9),
                 wraplength=600, justify="left").pack(anchor="w", padx=14, pady=(0, 8))

        def run_security_check():
            messagebox.showinfo("Security check",
                                "Checking latest stable versions, release-line support (endoflife.date) "
                                "and known advisories (OSV).\n\nResults appear in the Activity log of the "
                                "main YAMP window.")
            run_bg("Security check", security_check)

        def readiness_dialog():
            rw = tk.Toplevel(win)
            rw.title("Environment readiness")
            rw.configure(bg=BG)
            rw.geometry("560x600")
            rw.minsize(560, 600)   # compact floor so content isn't hidden
            dlg_header(rw, "Development environment \u2014 what's installed")
            summary = tk.Label(rw, text="", bg=BG, fg=SUB, font=("Segoe UI", 9))
            summary.pack(anchor="w", padx=14, pady=(0, 6))
            box = scrolledtext.ScrolledText(rw, font=("Consolas", 10), bg="#0f141a", fg="#d7dde3",
                                            relief="flat", state="disabled")
            box.pack(fill="both", expand=True, padx=14, pady=4)
            COMPS = [("PHP", "php"), ("Apache", "apache"), ("MariaDB", "mysql"),
                     ("phpMyAdmin", "phpmyadmin"), ("CA certificates", "cacert")]
            TOOLSET = [("Python", "python"), ("Git", "git"), ("VS Code", "vscodium"),
                       ("Node.js", "node"), ("Java JDK 21", "java"), ("Java JDK 25", "java25"),
                       ("Maven", "maven"), ("Tomcat", "tomcat"), ("Nginx", "nginx"),
                       ("BouncyCastle", "bouncycastle"), ("MariaDB JDBC", "mysqlconnector"),
                       ("Syft (SBOM)", "syft"), ("Grype (CVE scan)", "grype"),
                       ("Chromium (portable)", "chromium")]

            def status():
                rows_, have, total = [], 0, 0
                rows_.append("Core stack (servers + runtime):")
                for lbl, cid in COMPS:
                    v = active_version(cid)
                    total += 1
                    have += 1 if v else 0
                    rows_.append("  %s %-16s %s" % ("\u2714" if v else "\u2717", lbl, v or "NOT INSTALLED"))
                rows_.append("")
                rows_.append("Developer tools:")
                for lbl, tid in TOOLSET:
                    if tid == "python":
                        v = tool_version("python") or "bundled"
                    else:
                        v = tool_version(tid)
                    total += 1
                    have += 1 if v else 0
                    rows_.append("  %s %-16s %s" % ("\u2714" if v else "\u2717", lbl, v or "NOT INSTALLED"))
                rows_.append("")
                rows_.append("Extras:")
                comp = composer_phar()
                total += 1
                have += 1 if comp else 0
                rows_.append("  %s %-16s %s" % ("\u2714" if comp else "\u2717", "Composer (PHP)",
                                                "installed" if comp else "NOT INSTALLED (installs on first deps php)"))
                return rows_, have, total

            def refresh_status():
                rows_, have, total = status()
                summary.configure(text="%d of %d installed.%s" % (have, total,
                                  "  Full environment ready." if have == total else "  Missing items marked \u2717."))
                box.configure(state="normal")
                box.delete("1.0", "end")
                box.insert("1.0", "\n".join(rows_))
                box.configure(state="disabled")
            refresh_status()

            def install_missing():
                def work():
                    if any(not active_version(c) for _l, c in COMPS):
                        step("Installing missing core components")
                        install_stack()
                    for _l, tid in TOOLSET:
                        if tid == "python":
                            continue
                        if not tool_version(tid):
                            try:
                                install_one_tool(tid)
                            except Exception as e:
                                note("Skipped %s: %s" % (tid, e))
                    if not composer_phar():
                        try:
                            ensure_composer()
                        except Exception as e:
                            note("Composer: %s" % e)
                    ok("Environment install pass complete.")
                run_bg("Installing everything missing", work)
                rw.after(2500, refresh_status)
                win.after(2500, refresh_tools)
            bar = tk.Frame(rw, bg=BG)
            bar.pack(fill="x", padx=14, pady=10)
            rbtn(bar, "Install everything missing", command=install_missing, kind="primary").pack(side="left")
            rbtn(bar, "Refresh", command=refresh_status, kind="accent").pack(side="left", padx=6)
            rbtn(bar, "Close", command=rw.destroy, kind="neutral").pack(side="right")
        # Two rows of two, so the buttons never run off the right edge (robust to display scaling).
        secfr = tk.Frame(win, bg=BG)
        secfr.pack(fill="x", padx=14, pady=(0, 4))
        rbtn(secfr, "\U0001F4CB  What's installed?", command=readiness_dialog,
             kind="accent").pack(side="left")
        rbtn(secfr, "\U0001F6E1  Security check", command=run_security_check,
             kind="info").pack(side="left", padx=(6, 0))
        secfr2 = tk.Frame(win, bg=BG)
        secfr2.pack(fill="x", padx=14, pady=(0, 6))
        rbtn(secfr2, "\U0001F504  Check for updates", command=check_updates,
             kind="accent").pack(side="left")
        rbtn(secfr2, "Update everything", command=lambda: update_one("all"),
             kind="primary").pack(side="left", padx=(6, 0))

        body = tk.Frame(win, bg=BG)
        body.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        # kind: "tool" = TOOL_SPECS multi-version; "java" = JDK 21 + 25 under one name (they coexist -
        # 21 is the Tomcat/Maven runtime, 25 is for the crypto/PQC labs); "component" = PHP / MariaDB,
        # managed by update + roll back. The four languages, Git, the database and VS Code come first.
        order = [("php", "PHP", "component"), ("python", "Python", "tool"),
                 ("java", "Java (JDK)", "java"), ("node", "Node.js", "tool"),
                 ("mysql", "MariaDB", "component"), ("git", "Git", "tool"),
                 ("vscodium", "VS Code", "tool"), ("maven", "Maven", "tool"),
                 ("tomcat", "Tomcat", "tool"), ("nginx", "Nginx", "tool"),
                 ("bouncycastle", "BouncyCastle", "tool"), ("mysqlconnector", "MariaDB JDBC", "tool"),
                 ("syft", "Syft (SBOM)", "tool"), ("grype", "Grype (CVE scan)", "tool"),
                 ("chromium", "Chromium (portable)", "tool")]
        kind_of = {n: k for n, _l, k in order}
        trows = {}

        def status_text(n):
            k = kind_of[n]
            if k == "java":
                p = []
                if tool_version("java"):
                    p.append("JDK 21: " + tool_version("java"))
                if tool_version("java25"):
                    p.append("JDK 25: " + tool_version("java25"))
                return "   ".join(p) if p else "not installed"
            if k == "component":
                base = active_version(n) or "not installed"
            elif n == "python":
                base = next((lbl for _i, lbl, a, _r in python_menu() if a), "bundled")
            else:
                base = tool_version(n) or "not installed"
            if n in SERVICE and base != "not installed":
                pid = running(n)
                base += ("   \u25cf running PID %d \u00b7 :%d" % (pid, SERVICE[n])) if pid \
                    else "   \u25cb stopped"
            return base

        def is_installed(n):
            k = kind_of[n]
            if k == "java":
                return bool(tool_version("java") or tool_version("java25"))
            if k == "component":
                return bool(active_version(n))
            return n == "python" or bool(tool_version(n))

        def do_install_tool(t):
            run_bg("Installing %s" % TOOL_SPECS[t]["label"], lambda: (install_one_tool(t), None)[1])
            win.after(1500, refresh_tools)

        def do_switch(n, v):
            run_bg("Switching %s" % TOOL_SPECS[n]["label"],
                   lambda: (use_python_version(v) if n == "python" else use_tool_version(n, v)))
            win.after(900, refresh_tools)

        def do_remove(n, v):
            run_bg("Removing %s %s" % (TOOL_SPECS[n]["label"], v), lambda: remove_tool_version(n, v))
            win.after(900, refresh_tools)

        def do_update_component(n):
            run_bg("Updating %s" % n, lambda: update_component(n))
            win.after(1500, refresh_tools)

        def do_rollback_component(n):
            run_bg("Rolling back %s" % n, lambda: undo_component(n))
            win.after(1500, refresh_tools)

        # Items that run as a service (have a PID and can be started/stopped/restarted from here).
        SERVICE = {"mysql": mysql_port, "tomcat": s["tomcatPort"], "nginx": s.get("nginxPort", 8081)}

        def do_srv(n, action):
            def work():
                if action in ("stop", "restart") and running(n):
                    stop_service(n)
                if action in ("start", "restart"):
                    start_service(n)
            run_bg("%s %s" % (action.capitalize(), n), work)
            win.after(1500, refresh_tools)

        def do_switch_service(n, v):
            """Make a server version active and run it: stop, switch, start again if it was running."""
            def work():
                wasrun = bool(running(n))
                if kind_of[n] == "component":
                    undo_component(n)   # the only other version kept; also brings back data it can open
                else:
                    if wasrun:
                        stop_service(n)
                    use_tool_version(n, v)
                    if wasrun:
                        start_service(n)
            run_bg("Activating %s %s" % (n, v), work)
            win.after(1500, refresh_tools)

        def do_install(n):
            k = kind_of[n]
            do_update_component(n) if k == "component" else do_install_tool("java" if k == "java" else n)

        def version_picker(n, label):
            """Pick a specific (possibly older) version to install; each is tagged Supported / EOL."""
            w2 = tk.Toplevel(win)
            w2.title("%s \u2014 choose a version" % label)
            w2.configure(bg=BG)
            w2.geometry("470x470")
            w2.minsize(470, 470)   # compact floor so content isn't hidden
            dlg_header(w2, "Install a specific version of %s" % label)
            tk.Label(w2, text="Supported = the release line still gets security fixes (endoflife.date). "
                     "EOL = end-of-life; avoid for anything exposed. Very old builds may no longer be "
                     "served by the publisher.", bg=BG, fg=SUB, font=("Segoe UI", 8),
                     wraplength=430, justify="left").pack(anchor="w", padx=14, pady=(0, 8))
            lb = tk.Listbox(w2, font=("Consolas", 10))
            lb.pack(fill="both", expand=True, padx=14, pady=4)
            lb.insert("end", "  loading versions\u2026")
            versions = []

            def load():
                try:
                    vs, cyc = enum_versions(n), eol_cycles(n)
                except Exception as e:
                    msg = "  could not list versions: %s" % e
                    w2.after(0, lambda m=msg: (lb.delete(0, "end"), lb.insert("end", m)))
                    return

                def fill():
                    lb.delete(0, "end")
                    versions.clear()
                    tagtxt = {"supported": "  [Supported]", "eol": "  [EOL \u2014 avoid]"}
                    for v in vs:
                        lb.insert("end", "%-30s%s" % (v, tagtxt.get(eol_label(cyc, v), "")))
                        versions.append(v)
                    if not vs:
                        lb.insert("end", "  (no versions found)")
                w2.after(0, fill)
            threading.Thread(target=load, daemon=True).start()

            def install_sel():
                sel = lb.curselection()
                if not sel or sel[0] >= len(versions):
                    return
                v = versions[sel[0]]
                w2.destroy()
                run_bg("Installing %s %s" % (label, v), lambda: install_specific(n, v))
                win.after(2500, refresh_tools)
            bar2 = tk.Frame(w2, bg=BG)
            bar2.pack(fill="x", padx=14, pady=10)
            rbtn(bar2, "Install selected", command=install_sel, kind="primary").pack(side="left")
            rbtn(bar2, "Install latest instead",
                 command=lambda: (w2.destroy(), do_install(n)), kind="accent").pack(side="left", padx=6)
            rbtn(bar2, "Cancel", command=w2.destroy, kind="neutral").pack(side="right")

        def add_clicked(n, label):
            if n == "chromium":   # single portable build - no version chooser
                do_install(n)
                return
            if kind_of[n] == "java":   # the merged Java row: pick which JDK line first
                mm = tk.Menu(win, tearoff=0)
                mm.add_command(label="Choose a JDK 21 version\u2026",
                               command=lambda: version_picker("java", "Java JDK 21"))
                mm.add_command(label="Choose a JDK 25 version\u2026",
                               command=lambda: version_picker("java25", "Java JDK 25"))
                mm.tk_popup(win.winfo_pointerx(), win.winfo_pointery())
            else:
                version_picker(n, label)


        def build_vmenu(n, m):
            """Fill a row's Status menu: for a service (MariaDB/Tomcat/Nginx) its PID and start/stop/
            restart, then the installed versions (Activate = make active and run). Return True if the
            menu has anything to show."""
            m.delete(0, "end")
            k = kind_of[n]
            svc = n in SERVICE and is_installed(n)
            if svc:
                pid = running(n)
                m.add_command(state="disabled",
                              label=("Running \u00b7 PID %d \u00b7 :%d" % (pid, SERVICE[n])) if pid
                              else "Stopped \u00b7 :%d" % SERVICE[n])
                m.add_command(label="Start", state=("disabled" if pid else "normal"),
                              command=lambda nn=n: do_srv(nn, "start"))
                m.add_command(label="Stop", state=("normal" if pid else "disabled"),
                              command=lambda nn=n: do_srv(nn, "stop"))
                m.add_command(label="Restart", state=("normal" if pid else "disabled"),
                              command=lambda nn=n: do_srv(nn, "restart"))
            if k == "java":
                if svc:
                    m.add_separator()
                m.add_command(label="Install / update JDK 21  (Tomcat + Maven runtime)",
                              command=lambda: do_install_tool("java"))
                m.add_command(label="Install / update JDK 25  (crypto / PQC labs)",
                              command=lambda: do_install_tool("java25"))
                rem = [(t, v) for t in ("java", "java25") for v in installed_tool_versions(t)]
                if rem:
                    m.add_separator()
                    for t, v in rem:
                        m.add_command(label="Remove %s %s" % ("JDK 21" if t == "java" else "JDK 25", v),
                                      command=lambda tt=t, vv=v: do_remove(tt, vv))
                return True
            if k == "component":
                if svc:
                    m.add_separator()
                cur = active_version(n)
                prev = state().get("previous", {}).get(n)
                m.add_command(label="Update to the latest", command=lambda nn=n: do_update_component(nn))
                if prev and prev != cur:
                    if n in SERVICE:
                        m.add_command(label="Activate %s  (make active & run)" % prev,
                                      command=lambda nn=n, vv=prev: do_switch_service(nn, vv))
                    else:
                        m.add_command(label="Roll back to %s" % prev,
                                      command=lambda nn=n: do_rollback_component(nn))
                return True
            entries = (python_menu() if n == "python"
                       else [(v, v, v == tool_version(n), v != tool_version(n))
                             for v in installed_tool_versions(n)])
            if entries and svc:
                m.add_separator()
            for vid, label, is_active, _rm in entries:
                if is_active:
                    m.add_command(label=label + "  (active)", state="disabled")
                else:
                    cmd = ((lambda nn=n, vv=vid: do_switch_service(nn, vv)) if n in SERVICE
                           else (lambda nn=n, vv=vid: do_switch(nn, vv)))
                    m.add_command(label="Activate " + label + "  (make active & run)", command=cmd)
            rem = [e for e in entries if e[3]]
            if rem:
                m.add_separator()
                for vid, label, _a, _r in rem:
                    m.add_command(label="Remove " + label, command=lambda nn=n, vv=vid: do_remove(nn, vv))
            return bool(svc or entries)

        def refresh_tools():
            if not win.winfo_exists():
                return
            for n, _l, k in order:
                r = trows[n]
                inst = is_installed(n)
                r["dot"].configure(fg=GREEN_ if inst else "#b0b7bf")
                r["ver"].configure(text=status_text(n), fg=INK if inst else SUB)
                r["install"].configure(text=("Add" if (k == "java" or n == "python")
                                             else ("Update" if inst else "Install")))
                r["vmb"].configure(state=("normal" if build_vmenu(n, r["vmenu"]) else "disabled"))

        for n, label, k in order:
            card = tk.Frame(body, bg=CARD, highlightbackground="#e2e6ea", highlightthickness=1)
            card.pack(fill="x", pady=3)
            dot = tk.Label(card, text="\u25cf", bg=CARD, fg="#b0b7bf", font=("Segoe UI", 12))
            dot.grid(row=0, column=0, padx=(10, 6), pady=6)
            tk.Label(card, text=label, bg=CARD, fg=INK,
                     font=("Segoe UI Semibold", 11)).grid(row=0, column=1, sticky="w")
            ver = tk.Label(card, text="...", bg=CARD, fg=SUB, font=("Segoe UI", 9))
            ver.grid(row=0, column=2, sticky="w", padx=10)
            card.grid_columnconfigure(2, weight=1)
            bf = tk.Frame(card, bg=CARD)
            bf.grid(row=0, column=3, padx=8)
            b_install = RoundBtn(bf, "Install", width=78, solid=RBTN_KIND["primary"],
                                 hi=darker(RBTN_KIND["primary"]),
                                 command=lambda nn=n, lbl=label: add_clicked(nn, lbl))
            vmb = RoundBtn(bf, "Status", width=82, solid=ROLE_HUE["status"], hi=darker(ROLE_HUE["status"]))
            vmenu = tk.Menu(vmb, tearoff=0)
            vmb.configure(menu=vmenu)
            b_install.pack(side="left", padx=2)
            vmb.pack(side="left", padx=2)
            # Languages get a Packages manager (Composer / pip / Maven / npm) targeting a project folder.
            if n in ("php", "python", "node", "java"):
                RoundBtn(bf, "Packages", width=86, solid=RBTN_KIND["info"], hi=darker(RBTN_KIND["info"]),
                         command=lambda nn=n, lbl=label: pkg_manager_dialog(nn, lbl)).pack(side="left", padx=2)
            # No per-row "Open": VS Code opens from the main VS Code button and Git Bash from Terminal.
            trows[n] = dict(dot=dot, ver=ver, install=b_install, vmb=vmb, vmenu=vmenu)
        refresh_tools()

    # ---- colourful gradient header banner (violet -> pink), painted on a Canvas so the kit still
    # ships as a single script with no image files.
    banner = tk.Canvas(root, height=76, highlightthickness=0, bd=0, bg="#312e81")
    banner.pack(fill="x")

    def paint_banner(_ev=None):
        w = banner.winfo_width() or 860
        banner.delete("grad")
        c1, c2 = (0x31, 0x2e, 0x81), (0x4f, 0x46, 0xe5)   # deep indigo -> indigo (professional)
        for x in range(0, w, 2):
            t = x / float(w)
            col = "#%02x%02x%02x" % tuple(int(c1[i] + (c2[i] - c1[i]) * t) for i in range(3))
            banner.create_line(x, 0, x, 76, fill=col, tags="grad")
        banner.tag_lower("grad")
        banner.tag_raise("txt")
    banner.bind("<Configure>", paint_banner)
    banner.create_text(22, 24, anchor="w", text="YAMP Control Panel",
                       fill="#ffffff", font=("Segoe UI Semibold", 21), tags="txt")
    banner.create_text(24, 54, anchor="w",
                       text="Three stacks \u2014 Apache+PHP \u00b7 Tomcat+Java \u00b7 Nginx+Python+Node \u2014 on one MariaDB",
                       fill="#dfe1fb", font=("Segoe UI", 10), tags="txt")

    def show_manager_login():
        messagebox.showinfo(
            "Tomcat Web Application Manager",
            "Open:  http://localhost:%d/manager/html\n\nUsername:  admin\nPassword:  %s\n\n"
            "This is Tomcat's own manager - deploy, list, start/stop and undeploy WARs from there."
            % (s["tomcatPort"], manager_password()))

    tk.Label(root, text="Stacks  \u00b7  each web server + its language, all sharing one MariaDB",
             bg=BG, fg=SUB, font=("Segoe UI", 9)).pack(anchor="w", padx=16, pady=(2, 0))
    for key, label, port in services:
        hue = STACK_HUE.get(key, ACCENT)
        chip = tk.Frame(root, bg=BG)
        chip.pack(anchor="w", padx=16, pady=(8, 0))
        tk.Label(chip, text="  " + STACK_LABEL.get(key, ""), bg=hue, fg="#ffffff", width=CHIP_W,
                 anchor="w", font=("Segoe UI Semibold", 9)).pack(anchor="w")
        card = tk.Frame(root, bg=CARD, highlightbackground=hue, highlightthickness=1)
        card.pack(fill="x", padx=14, pady=(3, 6))
        tk.Frame(card, bg=hue).place(x=0, y=0, relheight=1.0, width=5)   # left accent bar
        dot = tk.Label(card, text="\u25cf", bg=CARD, fg=DOT_OFF, font=("Segoe UI", 14))
        dot.grid(row=0, column=0, rowspan=2, padx=(12, 6), pady=10)
        tk.Label(card, text=label, bg=CARD, fg=INK, font=("Segoe UI Semibold", 12)).grid(row=0, column=1, sticky="w")
        state_lbl = tk.Label(card, text="checking...", bg=CARD, fg=SUB, font=("Segoe UI", 9))
        state_lbl.grid(row=1, column=1, sticky="w")
        btns = tk.Frame(card, bg=CARD)
        btns.grid(row=0, column=2, rowspan=2, padx=10, sticky="e")
        card.grid_columnconfigure(1, weight=1)
        b_toggle = RoundBtn(btns, "Start", command=lambda k=key, l=label: toggle(k, l), width=70,
                            solid=ROLE_HUE["toggle"], hi=darker(ROLE_HUE["toggle"]))
        # Admin folds the stack's web pages into one menu: the server's own page(s) over http/https,
        # plus the demos that belong to this stack (PHP under Apache, Java under Tomcat, Python/Node
        # behind Nginx). MariaDB keeps the plain Admin button (phpMyAdmin).
        admin_items = None
        if key == "apache":
            admin_items = [("Open http://localhost:%d/" % http_port, "http://localhost:%d/" % http_port)]
            if https_on:
                admin_items.append(("Open https://localhost:%d/" % https_port,
                                    "https://localhost:%d/" % https_port))
            admin_items += [("PHP demo (/code/php/\u2026)",
                             "http://localhost:%d/code/php/vulnerable-demo/" % http_port),
                            ("phpMyAdmin", "http://localhost:%d/phpmyadmin/" % http_port),
                            ("Server status (/server-status)",
                             "http://localhost:%d/server-status" % http_port),
                            ("Server info (/server-info)",
                             "http://localhost:%d/server-info" % http_port)]
        elif key == "tomcat":
            tp = s["tomcatPort"]
            admin_items = [("Tomcat home", "http://localhost:%d/" % tp),
                           ("Java demo (/webdemo/)", "http://localhost:%d/webdemo/" % tp),
                           ("Web Application Manager (/manager/html)",
                            "http://localhost:%d/manager/html" % tp),
                           ("Show Manager login\u2026", show_manager_login)]
        elif key == "nginx":
            admin_items = [("Open http://localhost:%d/" % nginx_port, "http://localhost:%d/" % nginx_port)]
            if https_on:
                admin_items.append(("Open https://localhost:%d/" % nginx_https,
                                    "https://localhost:%d/" % nginx_https))
            admin_items += [("Python demo (/python/)", "http://localhost:%d/python/" % nginx_port),
                            ("Node.js demo (/node/)", "http://localhost:%d/node/" % nginx_port),
                            ("Status (/nginx_status)", "http://localhost:%d/nginx_status" % nginx_port)]
        if admin_items:
            b_admin = menu_button(btns, "Admin", admin_items,
                                  open_apache_url if key == "apache" else open_url,
                                  hue=ROLE_HUE["admin"])
        else:
            b_admin = RoundBtn(btns, "Admin", command=lambda k=key: admin(k), width=70,
                               solid=ROLE_HUE["admin"], hi=darker(ROLE_HUE["admin"]))
        b_config = menu_button(btns, "Config", config_files[key], open_in_editor, hue=ROLE_HUE["config"])
        b_logs = menu_button(btns, "Logs", log_files[key], open_in_editor, hue=ROLE_HUE["logs"])
        # WARs are managed through Tomcat's own Web Application Manager (Admin -> Web Application
        # Manager), not a separate button, so the card stays uniform with the others.
        card_btns = [b_toggle, b_admin, b_config, b_logs]
        # Status (Env): which package folder is active for this stack's language, and its dependencies.
        stack_langs = {"apache": ["php"], "tomcat": ["java"]}.get(key)
        if stack_langs:
            card_btns.append(RoundBtn(btns, "Status", width=70, solid=ROLE_HUE["status"],
                                      hi=darker(ROLE_HUE["status"]),
                                      command=lambda ls=stack_langs: env_status_dialog(ls)))
        else:
            spacer = tk.Frame(btns, bg=CARD, width=70, height=30)   # reserve the missing Status slot
            spacer.pack_propagate(False)                            # so every card's buttons line up
            card_btns.append(spacer)
        for b in card_btns:
            b.pack(side="left", padx=2)
        port_lbl = tk.Label(card, text="", bg=CARD, fg=AMBER, font=("Segoe UI", 9), justify="left")
        port_lbl.grid(row=2, column=1, sticky="w", padx=(0, 10), pady=(0, 8))
        port_lbl.grid_remove()                                      # only shown when a port is in use
        rows[key] = dict(dot=dot, state=state_lbl, port=port_lbl, port_num=port, label=label,
                         toggle=b_toggle, admin=b_admin, config=b_config, logs=b_logs, kill=None)

    # Stack 3 = Nginx + Python + Node as ONE card with a single Start/Stop/Admin/Config/Logs set, like
    # Stack 1 (Apache) and Stack 2 (Tomcat). Start/Stop drives the whole stack together: the Python and
    # Node demo processes, plus Nginx when it is installed. Admin/Config/Logs are menus spanning the three.
    py_port, nd_port = demo_port("python"), demo_port("node")
    # Admin always lists BOTH the demos' direct URLs (work whenever the demos run) and the Nginx
    # routes (work once Nginx is installed and running) - so no link is ever missing.
    s3_admin_items = [("Python demo \u2014 direct (http://localhost:%d/)" % py_port,
                       "http://localhost:%d/" % py_port),
                      ("Node.js demo \u2014 direct (http://localhost:%d/)" % nd_port,
                       "http://localhost:%d/" % nd_port),
                      ("\u2014 via Nginx (needs Nginx installed + running) \u2014", "http://localhost:%d/" % nginx_port),
                      ("Nginx home (http://localhost:%d/)" % nginx_port,
                       "http://localhost:%d/" % nginx_port)]
    if https_on:
        s3_admin_items.append(("Nginx home (https://localhost:%d/)" % nginx_https,
                               "https://localhost:%d/" % nginx_https))
    s3_admin_items += [("Python via Nginx (/python/)", "http://localhost:%d/python/" % nginx_port),
                       ("Node.js via Nginx (/node/)", "http://localhost:%d/node/" % nginx_port),
                       ("Nginx status (/nginx_status)", "http://localhost:%d/nginx_status" % nginx_port)]
    s3_cfg_items = [("nginx.conf (generated)", path_of("run/nginx/conf/nginx.conf")),
                    ("Python app (app.py)", path_of("workspace/python/web-demo/app.py")),
                    ("Node app (app.js)", path_of("workspace/node/web-demo/app.js")),
                    ("settings.json", path_of("config/settings.json"))]
    s3_log_items = [("Nginx error log", path_of("run/nginx/logs/error.log")),
                    ("Nginx access log", path_of("run/nginx/logs/access.log")),
                    ("Python launch log", path_of("logs/demo-python-launch.log")),
                    ("Node launch log", path_of("logs/demo-node-launch.log"))]

    def stack3_any_running():
        return bool((tool_dir("nginx") and running("nginx")) or demo_running("python")
                    or demo_running("node"))

    def toggle_stack3():
        stopping = stack3_any_running()

        def work():
            have_nginx = bool(tool_dir("nginx"))   # live: reflects an install done after the panel opened
            if stopping:
                demo_command("node", "stop")
                demo_command("python", "stop")
                if have_nginx:
                    stop_service("nginx")
            else:
                demo_command("python", "start")
                demo_command("node", "start")
                if have_nginx:
                    start_service("nginx")
                else:
                    note("Nginx isn't installed - started the Python and Node demos directly on "
                         ":%d and :%d. Install Nginx from Tools to reverse-proxy them on :%d."
                         % (py_port, nd_port, nginx_port))
        run_bg(("Stopping" if stopping else "Starting") + " Stack 3 (Nginx + Python + Node)", work)

    s3hue = STACK_HUE["nginx"]
    s3chip = tk.Frame(root, bg=BG)
    s3chip.pack(anchor="w", padx=16, pady=(8, 0))
    tk.Label(s3chip, text="  Stack 3 \u00b7 Proxy  \u2014  Nginx + Python + Node.js",
             bg=s3hue, fg="#ffffff", width=CHIP_W, anchor="w",
             font=("Segoe UI Semibold", 9)).pack(anchor="w")
    s3card = tk.Frame(root, bg=CARD, highlightbackground=s3hue, highlightthickness=1)
    s3card.pack(fill="x", padx=14, pady=(3, 6))
    tk.Frame(s3card, bg=s3hue).place(x=0, y=0, relheight=1.0, width=5)
    s3dot = tk.Label(s3card, text="\u25cf", bg=CARD, fg=DOT_OFF, font=("Segoe UI", 14))
    s3dot.grid(row=0, column=0, rowspan=2, padx=(12, 6), pady=10)
    tk.Label(s3card, text="Nginx + Python + Node", bg=CARD, fg=INK,
             font=("Segoe UI Semibold", 12)).grid(row=0, column=1, sticky="w")
    s3state = tk.Label(s3card, text="checking\u2026", bg=CARD, fg=SUB, font=("Segoe UI", 9))
    s3state.grid(row=1, column=1, sticky="w")
    s3card.grid_columnconfigure(1, weight=1)
    s3btns = tk.Frame(s3card, bg=CARD)
    s3btns.grid(row=0, column=2, rowspan=2, padx=10, sticky="e")
    s3_toggle = RoundBtn(s3btns, "Start", command=toggle_stack3, width=70,
                         solid=ROLE_HUE["toggle"], hi=darker(ROLE_HUE["toggle"]))
    s3_admin_mb = menu_button(s3btns, "Admin", s3_admin_items, open_url, hue=ROLE_HUE["admin"])
    s3_config_mb = menu_button(s3btns, "Config", s3_cfg_items, open_in_editor, hue=ROLE_HUE["config"])
    s3_logs_mb = menu_button(s3btns, "Logs", s3_log_items, open_in_editor, hue=ROLE_HUE["logs"])
    s3_env = RoundBtn(s3btns, "Status", width=70, solid=ROLE_HUE["status"], hi=darker(ROLE_HUE["status"]),
                      command=lambda: env_status_dialog(["python", "node"]))
    for b in (s3_toggle, s3_admin_mb, s3_config_mb, s3_logs_mb, s3_env):
        b.pack(side="left", padx=2)
    stack3 = dict(dot=s3dot, state=s3state, toggle=s3_toggle, admin=s3_admin_mb,
                  config=s3_config_mb, logs=s3_logs_mb, env=s3_env)

    def launch_tool(name):
        p = tool_launch_path(name)
        if not p or not os.path.exists(p):
            log("%s is not installed. Run: python stack.py tools" % TOOL_SPECS[name]["label"])
            return
        if name == "vscodium":
            sync_editor_tooling()   # point the editor's Maven/Java at the bundled tools
        args = [p, path_of("workspace/yamp.code-workspace")] if name == "vscodium" else [p]
        kw = dict(cwd=ROOT, close_fds=True)
        if ON_WINDOWS:
            kw["creationflags"] = 0x00000008  # DETACHED_PROCESS
        else:
            kw["start_new_session"] = True
        try:
            subprocess.Popen(args, **kw)
            log("Opened %s." % TOOL_SPECS[name]["label"])
        except Exception as e:
            log("ERROR: " + str(e))

    def set_waf_mode(action):
        run_bg("WAF " + action, lambda: waf_command(action))

    def generate_boms():
        def work():
            import tools.bom as bom
            bom.main()
            log("BOMs written to the bom folder.")
        run_bg("Generating SBOM / CBOM / AIBOM", work)

    tcp = s["tomcatPort"]
    HELP_TOPICS = [
        ("\U0001F680 Getting started", "Double-click YAMP.pyw for this control panel, or run "
         "'python stack.py' in a terminal for the command-line menu. First-time setup is in SETUP.md. "
         "For the full step-by-step guide with diagrams, click \"Open the illustrated configuration "
         "guide\" below. The panel has three zones: the stacks (top), the Activity log (bottom left) and the "
         "Actions buttons (bottom right). Start all starts MariaDB, Apache and Tomcat; start Stack 3 from "
         "its own card."),
        ("\U0001F5D4 One panel, and the tray", "Each kit opens one panel. If you double-click YAMP.pyw "
         "again, the open panel comes to the front. Minimising sends the panel to the system tray (near the "
         "clock): click the icon to bring it back, or right-click it for Show YAMP and Quit. To minimise to "
         "the taskbar instead, change it in Settings -> Server settings."),
        ("\U0001F5C2 The three stacks", "YAMP runs three independent web stacks that share ONE MariaDB: "
         "Stack 1 = Apache + PHP (:%d / :%d HTTPS); Stack 2 = Tomcat + Java (:%d); Stack 3 = Nginx + "
         "Python + Node.js (:%d / :%d HTTPS). Each stack is a single card with Start/Stop, Admin, Config, "
         "Logs and Status. MariaDB sits on top as the shared database (:%d)."
         % (http_port, https_port, tcp, nginx_port, nginx_https, mysql_port)),
        ("\U0001F310 Stack 1 - Apache + PHP", "Start the Apache card, then Admin opens: the site over "
         "http://localhost:%d/ and https://localhost:%d/, the PHP demo, phpMyAdmin, and Apache's Server "
         "status (/server-status) and Server info (/server-info). Your PHP lives in workspace\\php\\ and "
         "is served at /code/php/. Config has httpd.conf, php.ini and the SSL cert; Logs has the access, "
         "error and PHP logs." % (http_port, https_port)),
        ("\u2615 Stack 2 - Tomcat + Java", "Start the Tomcat card - this also compiles and deploys the "
         "Java demo at /webdemo/. Admin -> Web Application Manager opens Tomcat's own manager at "
         "http://localhost:%d/manager/html (deploy / start / stop / undeploy WARs). Admin -> Show "
         "Manager login reveals the username (admin) and password. Apps also auto-deploy from "
         "workspace\\java. Manage who can log in under Settings -> Tomcat Manager accounts." % tcp),
        ("\U0001F500 Stack 3 - Nginx + Python + Node", "One card runs all three. Start launches the "
         "Python demo (:%d), the Node demo (:%d) and, when installed, Nginx (:%d) which reverse-proxies "
         "them at /python/ and /node/. Admin also opens Nginx's status page. Install libraries once with "
         "'python stack.py deps python' / 'deps node'. Install Nginx itself from Tools if the card says "
         "it isn't installed." % (s.get("demoPythonPort", 8000), s.get("demoNodePort", 3000), nginx_port)),
        ("\U0001F527 Tools, versions and CVEs", "Each row has Install/Add and Status, and the "
         "languages also have Packages. Install/Add opens "
         "a version chooser - pick any offered release (each tagged Supported or EOL from endoflife.date) "
         "or Install latest. Status shows a server's PID with Start/Stop/Restart and the installed "
         "versions (Activate = make active and run). The Security check button lists installed vs latest "
         "stable, release-line support and known advisories (OSV) for the Java libraries and your project "
         "packages. Syft (SBOM) and Grype (vulnerability scan) run in the YAMP Shell; run 'grype db update' "
         "once first. Java keeps JDK 21 (runtime) and JDK 25 "
         "(labs) side by side."),
        ("\u2699 Settings - overview", "The Settings button consolidates configuration: Server settings "
         "(ports, HTTPS, config files); Apache virtual hosts; Nginx reverse proxy & load balancing; "
         "Tomcat Manager accounts; plus Accounts, Database password, Backup, Certificates and Debug. "
         "Each change applies when you restart the stack it belongs to."),
        ("\U0001F310 Settings - Apache virtual hosts", "Settings -> Apache virtual hosts. Add a host: "
         "Name, ServerName, a FREE port (not one the kit already uses), and a DocumentRoot (Browse). It "
         "writes config\\apache\\vhost-<name>.conf and Apache serves that folder on that port. Example: "
         "shop / shop.local / 8090 / workspace\\shop -> http://localhost:8090/."),
        ("\U0001F500 Settings - Nginx reverse proxy & LB", "Settings -> Nginx reverse proxy & load "
         "balancing. Upstreams = a pool of backend servers (round-robin / least-conn / ip-hash). "
         "Locations = a URL path -> an upstream name OR a host:port / URL. Example: upstream 'apppool' "
         "with 127.0.0.1:5001, 127.0.0.1:5002 (least_conn); location /api/ -> apppool. Restart Nginx."),
        ("\U0001F511 Settings - Tomcat Manager accounts", "Settings -> Tomcat Manager accounts. Add, "
         "edit or delete the accounts allowed into /manager/html: username, password and roles "
         "(manager-gui, manager-script, manager-status, manager-jmx). Stored in config\\tomcat-users.json; "
         "restart Tomcat to apply. Keep at least one account."),
        ("\U0001F464 Settings - Accounts and API keys", "Settings -> Accounts stores your Git name and "
         "GitHub sign-in, and the API keys that the GenAI labs read. They are kept in data\\secrets.json, "
         "readable only by your Windows account. The labs work offline without a key. Never share a key."),
        ("\U0001F41E Debuggers", "Settings -> Debug -> Set up all debuggers installs Xdebug (matched to "
         "your exact PHP build and verified before it is enabled, so a mismatch can't stop Apache) and "
         "debugpy, and writes workspace\\.vscode\\launch.json with a profile per language. In VS Code, "
         "add the PHP Debug and Python extensions, then press F5. If xdebug.org is blocked on your "
         "network, download the matching php_xdebug DLL on another PC, drop it in your YAMP folder, and "
         "run it again \u2014 it installs the DLL offline."),
        ("\U0001F512 Certificates and TLS inspection", "Settings -> Certificates. If downloads fail with "
         "SELF_SIGNED_CERT_IN_CHAIN on a managed network, use Trust a corporate / campus CA and pick the "
         ".cer your IT provided - it configures git, npm, pip and Java (Maven / Tomcat). Regenerate the "
         "HTTPS dev certificate from the same menu. A browser warning on https://localhost:%d/ is normal "
         "for a self-signed cert." % https_port),
        ("\U0001F6E1 Security - WAF and bills of materials", "The Security menu turns the ModSecurity WAF "
         "off, to detection-only, or to blocking, and generates SBOM / CBOM / AIBOM (CycloneDX). Example: "
         "with WAF blocking, requesting the PHP demo with ?q=' OR '1'='1 returns HTTP 403 and logs a deny "
         "rule in run\\logs\\modsec_audit.log. The WAF covers Apache only, not Tomcat or Nginx."),
        ("\U0001F504 Updates and backup", "Tools -> Check for updates / Update everything patches PHP, "
         "Apache, MariaDB, phpMyAdmin and every developer tool you have installed. Settings -> Back up all databases dumps "
         "every database to data\\backups. To go back one version: Tools -> Status -> Roll back, or "
         "'python stack.py rollback php'."),
        ("\U0001F4C1 Files and Terminal", "Files opens the kit folder or your workspace. Terminal opens a "
         "YAMP Shell (Command Prompt with php, mysql, openssl, composer, node, java, syft and grype ready), or "
         "Git Bash. Netstat lists every stack port and whether it is free or held. When another program "
         "holds a server's port, its card shows a Free port button."),
        ("\u2328 Ports and settings.json", "All ports live in config\\settings.json (Settings -> Server "
         "settings, or any Config menu): httpPort %d, httpsPort %d, mysqlPort %d, tomcatPort %d, "
         "nginxPort %d, nginxHttpsPort %d. Set \"https\": false to turn TLS off. Restart the servers after a change."
         % (http_port, https_port, mysql_port, tcp, nginx_port, nginx_https)),
        ("\U0001F4E6 Packages & environments", "Tools -> a language -> Packages manages dependencies for a "
         "project folder with the right tool (Composer / pip+venv / Maven / npm). Each folder is its own "
         "environment; Set as active ties it to the stack, Export generates the manifest "
         "(requirements.txt / package.json / composer.json / pom.xml). Each stack card's Status button "
         "shows the active environment and its dependencies."),
        ("\U0001F4CB What's installed (readiness)", "Tools -> What's installed? lists every core component "
         "(PHP, Apache, MariaDB, phpMyAdmin, CA) and developer tool (Python, Git, VS Code, Node, Java 21/25, "
         "Maven, Tomcat, Nginx, BouncyCastle, JDBC, Syft, Grype, Chromium, Composer) as installed or missing, with one button to "
         "Install everything missing for a full environment."),
        ("\U0001F310 Auto virtual hosts", "Auto Hosts (bottom) scans workspace\\php, \\static, \\java, "
         "\\python, \\node and maps each project to a friendly host: PHP/static -> Apache name-based vhost, "
         "Python/Node -> Nginx name-based proxy (run the app on the shown port), Java -> Tomcat auto-deploy. "
         "Suffix .localhost resolves in Chrome/Edge with no admin and no internet; .127.0.0.1.nip.io works "
         "in any browser online. It writes only config files, never the Windows hosts file. Example: a "
         "'shop' folder -> http://shop.localhost:%d/." % http_port),
        ("\U0001F512 Harden (public exposure)", "Harden (bottom) is the exposure guard for tunnels "
         "(OpenTunnel/ngrok/cloudflared). A tunnel forwards as loopback, so localhost-only rules do NOT "
         "protect you. Turning it ON denies phpMyAdmin, the demos (/code/), /server-status, /server-info "
         "(Apache) and /python/, /node/, /nginx_status (Nginx) to everyone, switches Auto Hosts off, does "
         "not deploy the Tomcat Manager or the Java demo, turns Xdebug off and sets the WAF to blocking. "
         "Turning it OFF puts your WAF and Xdebug settings back. Expose only one hardened app on its own "
         "port, with your own auth in front."),
        ("\U0001F393 Security labs", "Run these from the YAMP Shell, in your workspace folder. "
         "php\\vulnerable-demo: a web page to attack and fix. php\\secure-app: a hardened app "
         "('php cli.php setup'). pqc: quantum-safe certificates and TLS. python\\genai-lab: the OWASP LLM "
         "risks ('python lab.py --list'), MCP attacks and aivap\\web_check.py, a small web check of your "
         "own site. python\\agentic-lab: the OWASP agentic risks ('python agent.py --list'). Each folder "
         "has a README. Test only systems that you own or may test."),
        ("\U0001F5D2 Activity log", "The Activity pane is selectable: drag to select, Ctrl+C to copy, or "
         "right-click for Copy / Select all / Save activity as / Open the log file / Clear. Everything is "
         "also written with timestamps to run\\logs\\panel-activity.log."),
        ("\U0001F4DD VS Code pop-ups", "VS Code is only the editor. Dismiss its pop-ups safely: 'install "
         "uv / Python' -> Don't ask again (Python is already bundled); 'open intelephense.com' -> Cancel. "
         "The kit runs all code with its own bundled tools."),
    ]

    def show_help():
        win = tk.Toplevel(root)
        win.title("YAMP - Help")
        win.configure(bg=BG)
        win.geometry("760x540")
        win.minsize(760, 540)   # compact floor so content isn't hidden
        dlg_header(win, "YAMP help")
        top = tk.Frame(win, bg=BG)
        top.pack(fill="x", padx=12, pady=(12, 4))
        tk.Label(top, text="Search help:", bg=BG, fg=INK, font=("Segoe UI", 10)).pack(side="left")
        qvar = tk.StringVar()
        qent = tk.Entry(top, textvariable=qvar, font=("Segoe UI", 10))
        qent.pack(side="left", fill="x", expand=True, padx=6)
        body = tk.Frame(win, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=6)
        lb = tk.Listbox(body, width=30, font=("Segoe UI", 10), exportselection=False)
        lb.pack(side="left", fill="y")
        txt = scrolledtext.ScrolledText(body, wrap="word", font=("Segoe UI", 10), bg="#ffffff", relief="flat")
        txt.pack(side="left", fill="both", expand=True, padx=(8, 0))
        txt.tag_configure("h", font=("Segoe UI Semibold", 12))
        txt.tag_configure("hl", background="#fff3bf")
        shown = []

        def render(title, bodytext, query):
            txt.configure(state="normal")
            txt.delete("1.0", "end")
            txt.insert("1.0", title + "\n\n", "h")
            txt.insert("end", bodytext)
            if query:
                i = "1.0"
                while True:
                    i = txt.search(query, i, nocase=1, stopindex="end")
                    if not i:
                        break
                    j = "%s+%dc" % (i, len(query))
                    txt.tag_add("hl", i, j)
                    i = j
            txt.configure(state="disabled")

        def populate(*_):
            q = qvar.get().strip().lower()
            lb.delete(0, "end")
            shown.clear()
            for title, bodytext in HELP_TOPICS:
                if not q or q in title.lower() or q in bodytext.lower():
                    lb.insert("end", title)
                    shown.append((title, bodytext))
            if shown:
                lb.selection_set(0)
                render(shown[0][0], shown[0][1], qvar.get().strip())
            else:
                txt.configure(state="normal")
                txt.delete("1.0", "end")
                txt.insert("1.0", "No help topics match \u201c%s\u201d." % qvar.get())
                txt.configure(state="disabled")

        def on_select(_):
            sel = lb.curselection()
            if sel:
                t, b = shown[sel[0]]
                render(t, b, qvar.get().strip())

        qvar.trace_add("write", populate)
        lb.bind("<<ListboxSelect>>", on_select)
        btnbar = tk.Frame(win, bg=BG)
        btnbar.pack(fill="x", padx=12, pady=(0, 10))

        def open_doc(rel, fallback=None):
            g = path_of(rel)
            if os.path.exists(g):
                open_web("file:///" + slash(g))
            elif fallback:
                open_file(path_of(fallback))
        # Searchable HTML config guide (search bar + Contents sidebar) opens in the browser.
        rbtn(btnbar, "\U0001F4D6  Open the illustrated configuration guide",
             kind="accent",
             command=lambda: open_doc("docs/YAMP-Configuration-Guide.html",
                                      "TOOLS-WALKTHROUGH.md")).pack(side="left")
        rbtn(btnbar, "Close", kind="neutral", command=win.destroy).pack(side="right")
        populate()
        qent.focus_set()

    # One tidy grid of equally sized icon buttons (XAMPP-style). Icons are Unicode glyphs so the kit
    # stays a single script with no image files to ship.
    ICONS = {"Start all": "\u25B6", "Stop all": "\u23F9", "Netstat": "\U0001F50C",
             "Files": "\U0001F4C1", "Terminal": "\u2328",
             "Explorer": "\U0001F4C1", "Shell": "\u2328", "Security": "\U0001F6E1",
             "Certificates": "\U0001F512", "VS Code": "\U0001F4DD", "Git Bash": "\U0001F500",
             "Workspace": "\U0001F5C2", "Tools": "\U0001F527", "Accounts": "\U0001F464",
             "DB password": "\U0001F511", "Backup": "\U0001F4BE", "Updates": "\U0001F504",
             "Debug": "\U0001F41E", "Settings": "\u2699", "Auto Hosts": "\U0001F310",
             "Harden": "\U0001F512", "Chromium": "\U0001F310", "Help": "\u2753", "Quit": "\u2716"}

    def icon_text(label):
        return "%s  %s" % (ICONS.get(label, ""), label)

    def grid_button(parent, label, cmd):
        return RoundBtn(parent, icon_text(label), command=cmd, anchor="w",
                        width=140, height=32)

    def grid_security(parent):
        mb = RoundBtn(parent, icon_text("Security"), anchor="w", width=140, height=32)
        m = tk.Menu(mb, tearoff=0)
        m.add_command(label="WAF: off", command=lambda: set_waf_mode("off"))
        m.add_command(label="WAF: detection only", command=lambda: set_waf_mode("detect"))
        m.add_command(label="WAF: blocking", command=lambda: set_waf_mode("block"))
        m.add_separator()
        m.add_command(label="Generate SBOM / CBOM / AIBOM", command=generate_boms)
        mb.configure(menu=m)
        return mb

    def cert_add():
        p = filedialog.askopenfilename(
            title="Select the CA certificate your IT provided (.cer / .crt / .pem)",
            filetypes=[("Certificates", "*.cer *.crt *.pem *.der"), ("All files", "*.*")])
        if p:
            run_bg("Trusting CA %s" % os.path.basename(p), lambda: setup_inspection_ca(p))

    def cert_regen():
        def work():
            for f in ("server.crt", "server.key"):
                fp = path_of("config/ssl/" + f)
                if os.path.exists(fp):
                    os.remove(fp)
            if ensure_tls_cert(runtime()):
                ok("New HTTPS certificate created. Restart Apache to use it.")
            else:
                note("Could not create a certificate (is openssl present?).")
        run_bg("Regenerating the HTTPS certificate", work)

    def cert_where():
        messagebox.showinfo("YAMP - Certificates",
            "HTTPS dev certificate (serves https://localhost:%d/):\n"
            "   config\\ssl\\server.crt  +  server.key\n"
            "   Replace both with your own to use a real certificate.\n\n"
            "Trusted CAs for TLS inspection:\n"
            "   config\\extra-ca.pem\n\n"
            "If downloads fail with a certificate error (e.g. SELF_SIGNED_CERT_IN_CHAIN), use\n"
            "\"Trust a corporate / campus CA\" and pick the .cer your IT gave you. It points\n"
            "git, npm, pip and Java (Maven / Tomcat) at that CA." % https_port)

    def grid_certs(parent):
        mb = RoundBtn(parent, icon_text("Certificates"), anchor="w", width=140, height=32)
        m = tk.Menu(mb, tearoff=0)
        m.add_command(label="Trust a corporate / campus CA (fixes TLS-inspection errors)…", command=cert_add)
        m.add_command(label="Regenerate the HTTPS dev certificate", command=cert_regen)
        m.add_separator()
        m.add_command(label="Where certificates live…", command=cert_where)
        mb.configure(menu=m)
        return mb

    def grid_debug(parent):
        mb = RoundBtn(parent, icon_text("Debug"), anchor="w", width=140, height=32)
        m = tk.Menu(mb, tearoff=0)
        m.add_command(label="Set up all debuggers (Xdebug + debugpy + launch configs)",
                      command=lambda: run_bg("Setting up debuggers", setup_debuggers))
        m.add_separator()
        m.add_command(label="PHP: install + enable Xdebug",
                      command=lambda: run_bg("Installing Xdebug", lambda: setup_xdebug(True)))
        m.add_command(label="PHP: disable Xdebug",
                      command=lambda: run_bg("Disabling Xdebug", lambda: setup_xdebug(False)))
        m.add_command(label="Python: install debugpy",
                      command=lambda: run_bg("Installing debugpy", install_debugpy))
        m.add_command(label="Write VS Code launch configs",
                      command=lambda: run_bg("Writing launch.json", write_debug_configs))
        mb.configure(menu=m)
        return mb

    def grid_updates(parent):
        mb = RoundBtn(parent, icon_text("Updates"), anchor="w", width=140, height=32)
        m = tk.Menu(mb, tearoff=0)
        m.add_command(label="Check for updates", command=check_updates)
        m.add_separator()
        for comp, cl in (("php", "PHP"), ("apache", "Apache"), ("mysql", "MariaDB"),
                         ("phpmyadmin", "phpMyAdmin"), ("cacert", "CA certificates"),
                         ("python", "Python"), ("git", "Git"), ("vscodium", "VS Code")):
            m.add_command(label="Update " + cl, command=lambda c=comp: update_one(c))
        m.add_separator()
        m.add_command(label="Update everything", command=lambda: update_one("all"))
        mb.configure(menu=m)
        return mb

    def settings_dialog():
        """One place for the kit's main settings - the ports, listen address and HTTPS switch that the
        stack reads from config\\settings.json - plus quick links to every generated/edited config file.
        (WAF stays on the Security menu; certificates on the Certificates menu.)"""
        win = tk.Toplevel(root)
        win.title("YAMP Settings")
        win.geometry("560x600")
        win.minsize(560, 600)   # compact floor so content isn't hidden
        win.configure(bg=BG)
        dlg_header(win, "YAMP settings")
        cur = settings()
        entries = {}

        def section(title, hint=""):
            tk.Label(win, text=title, bg=BG, fg=ACCENT,
                     font=("Segoe UI Semibold", 11)).pack(anchor="w", padx=16, pady=(12, 0))
            if hint:
                tk.Label(win, text=hint, bg=BG, fg=SUB, font=("Segoe UI", 8)).pack(anchor="w", padx=16)

        def field(label, key):
            fr = tk.Frame(win, bg=BG)
            fr.pack(fill="x", padx=16, pady=2)
            tk.Label(fr, text=label, bg=BG, fg=INK, width=24, anchor="w",
                     font=("Segoe UI", 10)).pack(side="left")
            e = tk.Entry(fr, font=("Segoe UI", 10))
            e.pack(side="left", fill="x", expand=True)
            e.insert(0, str(cur.get(key, "")))
            entries[key] = e

        section("Ports", "After changing a port: Stop all \u2192 Start all, and start Stack 3 from its card.")
        for key, lbl in (("httpPort", "Apache HTTP"), ("httpsPort", "Apache HTTPS"),
                         ("mysqlPort", "MariaDB"), ("tomcatPort", "Tomcat"),
                         ("nginxPort", "Nginx HTTP"), ("nginxHttpsPort", "Nginx HTTPS"),
                         ("demoPythonPort", "Python demo"), ("demoNodePort", "Node.js demo")):
            field(lbl, key)

        section("Web / TLS")
        field("Listen address", "listen")
        https_var = tk.BooleanVar(value=bool(cur.get("https", True)))
        fr = tk.Frame(win, bg=BG)
        fr.pack(fill="x", padx=16, pady=4)
        tk.Checkbutton(fr, text="Enable HTTPS on Apache and Nginx (self-signed dev certificate)",
                       variable=https_var, bg=BG, fg=INK, activebackground=BG,
                       font=("Segoe UI", 10), anchor="w").pack(anchor="w")
        fx_var = tk.BooleanVar(value=bool(cur.get("testChromium", True)))
        fr2 = tk.Frame(win, bg=BG)
        fr2.pack(fill="x", padx=16, pady=2)
        tk.Checkbutton(fr2, text="Open demo/admin links in portable Chromium (default testing browser)",
                       variable=fx_var, bg=BG, fg=INK, activebackground=BG,
                       font=("Segoe UI", 10), anchor="w").pack(anchor="w")
        tray_var = tk.BooleanVar(value=bool(cur.get("tray", True)))
        fr3 = tk.Frame(win, bg=BG)
        fr3.pack(fill="x", padx=16, pady=2)
        tk.Checkbutton(fr3, text="Minimize to the system tray (instead of the taskbar)",
                       variable=tray_var, bg=BG, fg=INK, activebackground=BG,
                       font=("Segoe UI", 10), anchor="w").pack(anchor="w")

        def save():
            new = {}
            for key, e in entries.items():
                v = e.get().strip()
                if key.endswith("Port"):
                    if not v.isdigit() or not (1 <= int(v) <= 65535):
                        messagebox.showerror("Settings", "%s must be a port number from 1 to 65535." % key)
                        return
                    new[key] = int(v)
                else:
                    new[key] = v
            new["https"] = bool(https_var.get())
            new["testChromium"] = bool(fx_var.get())
            new["tray"] = bool(tray_var.get())
            ports = [new[k] for k in new if k.endswith("Port")]
            if len(ports) != len(set(ports)):
                messagebox.showerror("Settings", "Two services cannot share the same port.")
                return
            p = path_of("config/settings.json")
            cfg = read_json(p) if os.path.exists(p) else {}
            cfg.update(new)
            write_json(p, cfg)
            messagebox.showinfo("Settings", "Saved to config\\settings.json.\n\nRestart the servers "
                                "(Stop all \u2192 Start all) to apply port and HTTPS changes.")
            win.destroy()

        section("Config files")
        cfgfr = tk.Frame(win, bg=BG)
        cfgfr.pack(fill="x", padx=16, pady=2)
        for lbl, target in (("settings.json", path_of("config/settings.json")),
                            ("php.ini", path_of("config/php.ini")),
                            ("my.ini", path_of("config/my.ini")),
                            ("httpd.conf (gen)", path_of("run/httpd.conf")),
                            ("nginx.conf (gen)", path_of("run/nginx/conf/nginx.conf"))):
            rbtn(cfgfr, lbl, kind="accent",
                 command=lambda t=target: open_in_editor(t)).pack(side="left", padx=2)

        btns = tk.Frame(win, bg=BG)
        btns.pack(fill="x", padx=16, pady=14)
        rbtn(btns, "Save", width=120, kind="primary", command=save).pack(side="left")
        rbtn(btns, "Cancel", width=100, kind="neutral", command=win.destroy).pack(side="right")

    def _labeled_entry(parent, label, show="", width=12):
        fr = tk.Frame(parent, bg=BG)
        fr.pack(fill="x", pady=2)
        tk.Label(fr, text=label, bg=BG, fg=INK, width=width, anchor="w",
                 font=("Segoe UI", 10)).pack(side="left")
        e = tk.Entry(fr, show=show, font=("Segoe UI", 10))
        e.pack(side="left", fill="x", expand=True)
        return e

    def tomcat_accounts_dialog():
        users = [dict(u) for u in tomcat_users()]
        win = tk.Toplevel(root)
        win.title("Tomcat Manager accounts")
        win.configure(bg=BG)
        win.geometry("520x520")
        win.minsize(520, 520)   # compact floor so content isn't hidden
        dlg_header(win, "Tomcat Web Application Manager accounts")
        tk.Label(win, text="Accounts allowed to open /manager/html. Changes apply when Tomcat restarts.",
                 bg=BG, fg=SUB, font=("Segoe UI", 8)).pack(anchor="w", padx=14, pady=(0, 8))
        lb = tk.Listbox(win, height=7, font=("Consolas", 10))
        lb.pack(fill="x", padx=14)

        def reload_lb():
            lb.delete(0, "end")
            for u in users:
                lb.insert("end", "%-16s %s" % (u.get("user", ""), u.get("roles", "")))
        reload_lb()
        form = tk.Frame(win, bg=BG)
        form.pack(fill="x", padx=14, pady=8)
        e_user = _labeled_entry(form, "Username")
        e_pass = _labeled_entry(form, "Password")
        rolesfr = tk.Frame(form, bg=BG)
        rolesfr.pack(fill="x", pady=2)
        tk.Label(rolesfr, text="Roles", bg=BG, fg=INK, width=12, anchor="w",
                 font=("Segoe UI", 10)).pack(side="left")
        rolevars = {}
        for rr in ("manager-gui", "manager-script", "manager-status", "manager-jmx"):
            v = tk.BooleanVar()
            tk.Checkbutton(rolesfr, text=rr, variable=v, bg=BG, activebackground=BG,
                           font=("Segoe UI", 8)).pack(side="left")
            rolevars[rr] = v

        def load_sel(_ev=None):
            s = lb.curselection()
            if not s:
                return
            u = users[s[0]]
            e_user.delete(0, "end")
            e_user.insert(0, u.get("user", ""))
            e_pass.delete(0, "end")
            e_pass.insert(0, u.get("password", ""))
            have = {x.strip() for x in u.get("roles", "").split(",")}
            for rr, v in rolevars.items():
                v.set(rr in have)
        lb.bind("<<ListboxSelect>>", load_sel)

        def add_update():
            roles = ",".join(rr for rr, v in rolevars.items() if v.get())
            u = {"user": e_user.get().strip(), "password": e_pass.get(), "roles": roles}
            if not u["user"] or not u["password"] or not roles:
                messagebox.showerror("Accounts", "Username, password and at least one role are required.")
                return
            for i, ex in enumerate(users):
                if ex.get("user") == u["user"]:
                    users[i] = u
                    break
            else:
                users.append(u)
            reload_lb()

        def delete_sel():
            s = lb.curselection()
            if not s:
                return
            if len(users) <= 1:
                messagebox.showerror("Accounts", "Keep at least one manager account.")
                return
            del users[s[0]]
            reload_lb()

        def save_all():
            if not users:
                messagebox.showerror("Accounts", "Keep at least one manager account.")
                return
            save_tomcat_users(users)
            messagebox.showinfo("Accounts", "Saved. Restart Tomcat (Stack 2) to apply.")
            win.destroy()
        bar = tk.Frame(win, bg=BG)
        bar.pack(fill="x", padx=14, pady=10)
        rbtn(bar, "Add / Update", kind="primary", command=add_update).pack(side="left")
        rbtn(bar, "Delete selected", kind="danger", command=delete_sel).pack(side="left", padx=6)
        rbtn(bar, "Save & close", kind="primary", command=save_all).pack(side="right")
        rbtn(bar, "Cancel", kind="neutral", command=win.destroy).pack(side="right", padx=6)

    def apache_vhosts_dialog():
        vhosts = [dict(v) for v in apache_vhosts()]
        reserved = {s.get(k) for k in ("httpPort", "httpsPort", "mysqlPort", "tomcatPort",
                                       "nginxPort", "nginxHttpsPort", "demoPythonPort", "demoNodePort")}
        win = tk.Toplevel(root)
        win.title("Apache virtual hosts")
        win.configure(bg=BG)
        win.geometry("560x560")
        win.minsize(560, 560)   # compact floor so content isn't hidden
        dlg_header(win, "Apache virtual hosts")
        tk.Label(win, text="Each virtual host serves a document root on its own port (localhost-only). "
                 "Use a free port, not one the kit already uses. Changes apply when Apache restarts.",
                 bg=BG, fg=SUB, font=("Segoe UI", 8), wraplength=520,
                 justify="left").pack(anchor="w", padx=14, pady=(0, 8))
        lb = tk.Listbox(win, height=6, font=("Consolas", 10))
        lb.pack(fill="x", padx=14)

        def reload_lb():
            lb.delete(0, "end")
            for v in vhosts:
                lb.insert("end", "%-22s :%-6s %s" % (v.get("serverName", ""), v.get("port", ""),
                                                     v.get("docRoot", "")))
        reload_lb()
        form = tk.Frame(win, bg=BG)
        form.pack(fill="x", padx=14, pady=8)
        e_name = _labeled_entry(form, "Name / label", width=14)
        e_server = _labeled_entry(form, "ServerName", width=14)
        e_port = _labeled_entry(form, "Port", width=14)
        drfr = tk.Frame(form, bg=BG)
        drfr.pack(fill="x", pady=2)
        tk.Label(drfr, text="DocumentRoot", bg=BG, fg=INK, width=14, anchor="w",
                 font=("Segoe UI", 10)).pack(side="left")
        e_root = tk.Entry(drfr, font=("Segoe UI", 10))
        e_root.pack(side="left", fill="x", expand=True)
        rbtn(drfr, "\u2026", width=40, kind="neutral",
             command=lambda: (lambda d: (e_root.delete(0, "end"), e_root.insert(0, d)) if d else None)(
                 filedialog.askdirectory())).pack(side="left", padx=2)
        e_alias = _labeled_entry(form, "ServerAlias", width=14)

        def load_sel(_ev=None):
            s = lb.curselection()
            if not s:
                return
            v = vhosts[s[0]]
            for e, k in ((e_name, "name"), (e_server, "serverName"), (e_port, "port"),
                         (e_root, "docRoot"), (e_alias, "aliases")):
                e.delete(0, "end")
                e.insert(0, str(v.get(k, "")))
        lb.bind("<<ListboxSelect>>", load_sel)

        def add_update():
            name = e_name.get().strip() or e_server.get().strip()
            server = e_server.get().strip() or "localhost"
            root_dir = e_root.get().strip()
            if re.search(r'[\s"<>]', server):
                messagebox.showerror("Virtual host", "ServerName is a host name: no spaces or quotes.")
                return
            if not name or not root_dir:
                messagebox.showerror("Virtual host", "A name and a DocumentRoot are required.")
                return
            if not e_port.get().strip().isdigit():
                messagebox.showerror("Virtual host", "Port must be a number.")
                return
            port = int(e_port.get().strip())
            if not (1 <= port <= 65535) or port in reserved:
                messagebox.showerror("Virtual host", "Use a free port 1-65535 that the kit isn't using.")
                return
            v = {"name": name, "serverName": server, "port": port, "docRoot": root_dir,
                 "aliases": e_alias.get().strip()}
            for i, ex in enumerate(vhosts):
                if ex.get("name") == name:
                    vhosts[i] = v
                    break
            else:
                vhosts.append(v)
            reload_lb()

        def delete_sel():
            s = lb.curselection()
            if s:
                del vhosts[s[0]]
                reload_lb()

        def save_all():
            save_apache_vhosts(vhosts)
            messagebox.showinfo("Virtual hosts", "Saved. Restart Apache (Stack 1) to apply.")
            win.destroy()
        bar = tk.Frame(win, bg=BG)
        bar.pack(fill="x", padx=14, pady=10)
        rbtn(bar, "Add / Update", kind="primary", command=add_update).pack(side="left")
        rbtn(bar, "Delete selected", kind="danger", command=delete_sel).pack(side="left", padx=6)
        rbtn(bar, "Save & close", kind="primary", command=save_all).pack(side="right")
        rbtn(bar, "Cancel", kind="neutral", command=win.destroy).pack(side="right", padx=6)

    def nginx_proxy_dialog():
        data = nginx_proxies()
        ups = [dict(u) for u in data.get("upstreams", [])]
        locs = [dict(x) for x in data.get("locations", [])]
        win = tk.Toplevel(root)
        win.title("Nginx reverse proxy & load balancing")
        win.configure(bg=BG)
        win.geometry("600x640")
        win.minsize(600, 640)   # compact floor so content isn't hidden
        dlg_header(win, "Nginx reverse proxy & load balancing")
        tk.Label(win, text="Upstreams are pools of backend servers (load balanced). Locations map a URL "
                 "path to an upstream, or straight to a host:port. Changes apply when Nginx restarts.",
                 bg=BG, fg=SUB, font=("Segoe UI", 8), wraplength=560,
                 justify="left").pack(anchor="w", padx=14, pady=(0, 8))

        tk.Label(win, text="Upstreams (load-balanced pools)", bg=BG, fg=INK,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w", padx=14, pady=(6, 0))
        ulb = tk.Listbox(win, height=5, font=("Consolas", 9))
        ulb.pack(fill="x", padx=14)

        def reload_ulb():
            ulb.delete(0, "end")
            for u in ups:
                ulb.insert("end", "%-14s %-12s %s" % (u.get("name", ""), u.get("method", "round_robin"),
                                                      ", ".join(u.get("servers", []))))
        reload_ulb()
        uf = tk.Frame(win, bg=BG)
        uf.pack(fill="x", padx=14, pady=4)
        e_uname = _labeled_entry(uf, "Name", width=10)
        method_var = tk.StringVar(value="round_robin")
        mfr = tk.Frame(uf, bg=BG)
        mfr.pack(fill="x", pady=2)
        tk.Label(mfr, text="Method", bg=BG, fg=INK, width=10, anchor="w",
                 font=("Segoe UI", 10)).pack(side="left")
        choice_btn(mfr, method_var, ["round_robin", "least_conn", "ip_hash"], width=150).pack(side="left")
        e_usrv = _labeled_entry(uf, "Servers", width=10)
        tk.Label(uf, text="comma-separated host:port, e.g. 127.0.0.1:5001, 127.0.0.1:5002",
                 bg=BG, fg=SUB, font=("Segoe UI", 8)).pack(anchor="w", padx=(70, 0))

        def ulb_sel(_e=None):
            s = ulb.curselection()
            if not s:
                return
            u = ups[s[0]]
            e_uname.delete(0, "end")
            e_uname.insert(0, u.get("name", ""))
            method_var.set(u.get("method", "round_robin"))
            e_usrv.delete(0, "end")
            e_usrv.insert(0, ", ".join(u.get("servers", [])))
        ulb.bind("<<ListboxSelect>>", ulb_sel)

        def u_add():
            nm = e_uname.get().strip()
            servers = [x.strip() for x in e_usrv.get().split(",") if x.strip()]
            if not nm or not servers:
                messagebox.showerror("Upstream", "A name and at least one server are required.")
                return
            u = {"name": nm, "method": method_var.get(), "servers": servers}
            for i, ex in enumerate(ups):
                if ex.get("name") == nm:
                    ups[i] = u
                    break
            else:
                ups.append(u)
            reload_ulb()

        def u_del():
            s = ulb.curselection()
            if s:
                del ups[s[0]]
                reload_ulb()
        ubar = tk.Frame(win, bg=BG)
        ubar.pack(fill="x", padx=14, pady=(2, 8))
        rbtn(ubar, "Add / Update upstream", kind="primary", command=u_add).pack(side="left")
        rbtn(ubar, "Delete upstream", kind="danger", command=u_del).pack(side="left", padx=6)

        tk.Label(win, text="Locations (path \u2192 backend)", bg=BG, fg=INK,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w", padx=14, pady=(6, 0))
        llb = tk.Listbox(win, height=5, font=("Consolas", 9))
        llb.pack(fill="x", padx=14)

        def reload_llb():
            llb.delete(0, "end")
            for x in locs:
                llb.insert("end", "%-16s \u2192  %s" % (x.get("path", ""), x.get("target", "")))
        reload_llb()
        lf = tk.Frame(win, bg=BG)
        lf.pack(fill="x", padx=14, pady=4)
        e_lpath = _labeled_entry(lf, "Path", width=10)
        e_ltarget = _labeled_entry(lf, "Target", width=10)
        tk.Label(lf, text="target = an upstream name above, or a host:port / http URL",
                 bg=BG, fg=SUB, font=("Segoe UI", 8)).pack(anchor="w", padx=(70, 0))

        def llb_sel(_e=None):
            s = llb.curselection()
            if not s:
                return
            x = locs[s[0]]
            e_lpath.delete(0, "end")
            e_lpath.insert(0, x.get("path", ""))
            e_ltarget.delete(0, "end")
            e_ltarget.insert(0, x.get("target", ""))
        llb.bind("<<ListboxSelect>>", llb_sel)

        def l_add():
            p, t = e_lpath.get().strip(), e_ltarget.get().strip()
            if not p or not t:
                messagebox.showerror("Location", "A path and a target are required.")
                return
            x = {"path": p, "target": t}
            for i, ex in enumerate(locs):
                if ex.get("path") == p:
                    locs[i] = x
                    break
            else:
                locs.append(x)
            reload_llb()

        def l_del():
            s = llb.curselection()
            if s:
                del locs[s[0]]
                reload_llb()
        lbar = tk.Frame(win, bg=BG)
        lbar.pack(fill="x", padx=14, pady=(2, 8))
        rbtn(lbar, "Add / Update location", kind="primary", command=l_add).pack(side="left")
        rbtn(lbar, "Delete location", kind="danger", command=l_del).pack(side="left", padx=6)

        def save_all():
            save_nginx_proxies({"upstreams": ups, "locations": locs})
            messagebox.showinfo("Nginx", "Saved. Restart Nginx (Stack 3) to apply.")
            win.destroy()
        sbar = tk.Frame(win, bg=BG)
        sbar.pack(fill="x", padx=14, pady=10)
        rbtn(sbar, "Save & close", kind="primary", command=save_all).pack(side="right")
        rbtn(sbar, "Cancel", kind="neutral", command=win.destroy).pack(side="right", padx=6)

    def restart_running_servers():
        for n in ("apache", "tomcat", "nginx"):
            if running(n):
                stop_service(n)
                start_service(n)

    def auto_hosts_dialog():
        win = tk.Toplevel(root)
        win.title("Auto virtual hosts")
        win.configure(bg=BG)
        win.geometry("660x540")
        win.minsize(660, 540)   # compact floor so content isn't hidden
        dlg_header(win, "Auto virtual hosts")
        tk.Label(win, text="Scans workspace\\php, \\static, \\java, \\python, \\node and maps each project "
                 "folder to a friendly host across the 3 stacks. PHP/static \u2192 Apache name-based vhosts; "
                 "Python/Node \u2192 Nginx name-based proxies (run the app on the shown port); Java \u2192 "
                 "Tomcat auto-deploy. No admin needed.", bg=BG, fg=SUB, font=("Segoe UI", 8),
                 wraplength=620, justify="left").pack(anchor="w", padx=14, pady=(0, 6))
        srow = tk.Frame(win, bg=BG)
        srow.pack(fill="x", padx=14, pady=2)
        tk.Label(srow, text="Host suffix", bg=BG, fg=INK, width=12, anchor="w",
                 font=("Segoe UI", 10)).pack(side="left")
        suffix_var = tk.StringVar(value=autohosts().get("suffix", "localhost"))
        choice_btn(srow, suffix_var, ["localhost", "127.0.0.1.nip.io"], width=170).pack(side="left")
        tk.Label(srow, text="  (.localhost: Chrome/Edge resolve it offline, no admin)", bg=BG, fg=SUB,
                 font=("Segoe UI", 8)).pack(side="left")
        box = scrolledtext.ScrolledText(win, height=14, font=("Consolas", 9), bg="#0f141a",
                                        fg="#d7dde3", relief="flat", state="disabled")
        box.pack(fill="both", expand=True, padx=14, pady=6)

        def show(lines):
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("1.0", "\n".join(lines))
            box.configure(state="disabled")

        def do_scan():
            plan = auto_hosts_scan()
            if not plan:
                show(["(no project folders found under workspace\\php, \\static, \\java, \\python, \\node)"])
                return
            suf = suffix_var.get()
            out = ["Found %d project(s):" % len(plan), ""]
            for stack, lang, name, folder, port in plan:
                if stack == "Apache":
                    out.append("  [Apache] %-18s http://%s.%s:%d/" % (name, name, suf, s["httpPort"]))
                elif stack == "Nginx":
                    out.append("  [Nginx]  %-18s http://%s.%s:%d/  (run app on :%s)"
                               % (name, name, suf, s.get("nginxPort", 8081), port))
                else:
                    out.append("  [Tomcat] %-18s http://localhost:%d/%s/" % (name, s["tomcatPort"], name))
            out += ["", "Click Apply to generate the vhosts/proxies, then restart Apache and Nginx."]
            show(out)
        do_scan()

        def do_apply():
            auto_hosts_apply(suffix_var.get())
            run_bg("Applying auto virtual hosts", restart_running_servers)
            urls = auto_hosts_urls()
            show(["Applied. Friendly URLs:", ""] + ["  [%s] %-16s %s" % u for u in urls]
                 + ["", "Apache and Nginx are restarting to pick them up."])
        bar = tk.Frame(win, bg=BG)
        bar.pack(fill="x", padx=14, pady=10)
        rbtn(bar, "Rescan", kind="accent", command=do_scan).pack(side="left")
        rbtn(bar, "Apply (generate + restart)", kind="primary", command=do_apply).pack(side="left", padx=6)
        rbtn(bar, "Close", kind="neutral", command=win.destroy).pack(side="right")

    def harden_dialog():
        win = tk.Toplevel(root)
        win.title("Public exposure hardening")
        win.configure(bg=BG)
        win.geometry("600x450")
        win.minsize(600, 450)   # compact floor so content isn't hidden
        on = exposed_mode()
        dlg_header(win, "Public exposure hardening  \u2014  currently %s" % ("ON" if on else "OFF"),
                   hue=(RBTN_KIND["danger"] if on else ACCENT))
        tk.Label(win, text=(
            "Turn this ON before exposing any stack through a tunnel (OpenTunnel, ngrok, cloudflared\u2026). "
            "A tunnel forwards requests as loopback, so normal 'localhost-only' rules do NOT protect you "
            "\u2014 this denies the risky surface to everyone instead.\n\nWhen ON:\n"
            "  \u2022 phpMyAdmin, the OWASP demos (/code/), /server-status, /server-info \u2014 denied (Apache)\n"
            "  \u2022 /python/, /node/, /nginx_status \u2014 denied (Nginx)\n"
            "  \u2022 Tomcat Web Application Manager and the Java demo (/webdemo/) \u2014 not deployed\n"
            "  \u2022 Auto Hosts \u2014 switched off\n"
            "  \u2022 Xdebug \u2014 turned off (remote debug is remote code execution)\n"
            "  \u2022 WAF \u2014 installed if needed and set to blocking (check the Activity log)\n\n"
            "Expose only one specific, hardened app on its own port, never the shared dev stack, and put "
            "your own authentication in front (a tunnel URL is not a password)."),
            bg=BG, fg=SUB, font=("Segoe UI", 9), wraplength=560, justify="left").pack(anchor="w", padx=14)

        def toggle():
            target = not exposed_mode()
            if target and not messagebox.askyesno("Enable exposed mode?",
                    "Lock down management + demos, disable Xdebug and set WAF to blocking, then restart "
                    "the servers?\n\nOnly expose a hardened app you trust."):
                return

            def work():
                apply_exposed(target)
                restart_running_servers()
            run_bg(("Enabling" if target else "Disabling") + " exposed mode", work)
            win.destroy()
        bar = tk.Frame(win, bg=BG)
        bar.pack(side="bottom", fill="x", padx=14, pady=12)
        rbtn(bar, ("Turn OFF exposed mode" if on else "Turn ON exposed mode"),
             kind=("primary" if on else "warn"), command=toggle).pack(side="left")
        rbtn(bar, "Close", kind="neutral", command=win.destroy).pack(side="right")

    def grid_files(parent):   # Explorer + Workspace folded into one
        mb = RoundBtn(parent, icon_text("Files"), anchor="w", width=140, height=32)
        m = tk.Menu(mb, tearoff=0)
        m.add_command(label="Open kit folder", command=lambda: open_file(ROOT))
        m.add_command(label="Open workspace (your code)", command=lambda: open_file(path_of("workspace")))
        mb.configure(menu=m)
        return mb

    def grid_terminal(parent):   # Shell + Git Bash folded into one
        mb = RoundBtn(parent, icon_text("Terminal"), anchor="w", width=140, height=32)
        m = tk.Menu(mb, tearoff=0)
        m.add_command(label="Shell  (php, mysql and tools on PATH)", command=open_shell_window)
        if tool_dir("git"):
            m.add_command(label="Git Bash", command=lambda: launch_tool("git"))
        mb.configure(menu=m)
        return mb

    def grid_settings(parent):
        # Settings consolidates the config dialog and the account/maintenance actions (DB password,
        # Accounts, Backup, Certificates, Debug) that used to be separate buttons.
        mb = RoundBtn(parent, icon_text("Settings"), anchor="w", width=140, height=32)
        m = tk.Menu(mb, tearoff=0)
        m.add_command(label="Server settings (ports, HTTPS, config files)\u2026", command=settings_dialog)
        m.add_separator()
        m.add_command(label="Apache virtual hosts\u2026", command=apache_vhosts_dialog)
        m.add_command(label="Nginx reverse proxy & load balancing\u2026", command=nginx_proxy_dialog)
        m.add_command(label="Tomcat Manager accounts\u2026", command=tomcat_accounts_dialog)
        m.add_separator()
        m.add_command(label="Accounts (Git, API keys)\u2026", command=accounts_dialog)
        m.add_command(label="Database password\u2026", command=show_password)
        m.add_command(label="Back up all databases now",
                      command=do("Backing up databases", backup_database))
        m.add_separator()
        cm = tk.Menu(m, tearoff=0)
        cm.add_command(label="Trust a corporate / campus CA (fixes TLS-inspection errors)\u2026",
                       command=cert_add)
        cm.add_command(label="Regenerate the HTTPS dev certificate", command=cert_regen)
        cm.add_command(label="Where certificates live\u2026", command=cert_where)
        m.add_cascade(label="Certificates", menu=cm)
        dm = tk.Menu(m, tearoff=0)
        dm.add_command(label="Set up all debuggers (Xdebug + debugpy + launch configs)",
                       command=lambda: run_bg("Setting up debuggers", setup_debuggers))
        dm.add_separator()
        dm.add_command(label="PHP: install + enable Xdebug",
                       command=lambda: run_bg("Installing Xdebug", lambda: setup_xdebug(True)))
        dm.add_command(label="PHP: disable Xdebug",
                       command=lambda: run_bg("Disabling Xdebug", lambda: setup_xdebug(False)))
        dm.add_command(label="Python: install debugpy",
                       command=lambda: run_bg("Installing debugpy", install_debugpy))
        dm.add_command(label="Write VS Code launch configs",
                       command=lambda: run_bg("Writing launch.json", write_debug_configs))
        m.add_cascade(label="Debug", menu=dm)
        mb.configure(menu=m)
        return mb

    # Bottom zone: a big Activity box on the left, the global action buttons as a 2-column panel on the
    # right, side by side - so the Activity log gets most of the width and height.
    bottom = tk.Frame(root, bg=BG)
    bottom.pack(fill="both", expand=True, padx=14, pady=(4, 12))

    gridcard = tk.Frame(bottom, bg=CARD, highlightbackground="#e4e0f2", highlightthickness=1)
    gridcard.pack(side="right", anchor="n")
    tk.Label(gridcard, text="Actions", bg=CARD, fg=SUB,
             font=("Segoe UI Semibold", 9)).pack(anchor="w", padx=12, pady=(8, 0))
    bar = tk.Frame(gridcard, bg=CARD)
    bar.pack(fill="both", padx=8, pady=(4, 8))
    COLS = 2
    for c in range(COLS):
        bar.grid_columnconfigure(c, weight=1, uniform="yampbtn")

    # Ordered action controls. Files (Explorer+Workspace), Terminal (Shell+Git Bash) and Settings
    # (config + DB password, Accounts, Backup, Certificates, Debug) are consolidated menubuttons.
    # VS Code appears only when it is installed here.
    specs = [("Start all", do("Starting the stack", start_stack)),
             ("Stop all", do("Stopping the stack", stop_stack)),
             ("Netstat", netstat),
             ("Files", None),
             ("Terminal", None),
             ("Security", None),
             ("Tools", tools_dialog)]
    if tool_dir("vscodium"):
        specs.append((TOOL_SPECS["vscodium"]["label"], (lambda: launch_tool("vscodium"))))
    if tool_dir("chromium"):
        specs.append(("Chromium", lambda: launch_chromium("http://localhost:%d/" % http_port)))
    specs += [("Settings", None),
              ("Auto Hosts", auto_hosts_dialog),
              ("Harden", harden_dialog),
              ("Help", show_help),
              ("Quit", on_quit)]

    action_buttons = []
    for i, (label, cmd) in enumerate(specs):
        if label == "Security":
            w = grid_security(bar)
        elif label == "Files":
            w = grid_files(bar)
        elif label == "Terminal":
            w = grid_terminal(bar)
        elif label == "Settings":
            w = grid_settings(bar)
        else:
            w = grid_button(bar, label, cmd)
        w.grid(row=i // COLS, column=i % COLS, sticky="ew", padx=4, pady=4)
        action_buttons.append((label, w))

    left = tk.Frame(bottom, bg=BG)
    left.pack(side="left", fill="both", expand=True, padx=(0, 10))
    tk.Label(left, text="Activity  (select text, right-click to copy or save)", bg=BG, fg=SUB,
             font=("Segoe UI", 9)).pack(anchor="w")
    # Read-only but selectable: the widget stays 'normal' (so the mouse can select and Ctrl+C copies);
    # a key handler blocks typing. A right-click menu copies, selects, saves or opens the log file.
    logbox = scrolledtext.ScrolledText(left, bg="#191330", fg="#e7e1fb",
                                       insertbackground="#e7e1fb", font=("Consolas", 9),
                                       relief="flat", padx=8, pady=6)
    logbox.pack(fill="both", expand=True, pady=(2, 0))

    def log_copy(_e=None):
        try:
            txt = logbox.get("sel.first", "sel.last")
        except tk.TclError:
            txt = logbox.get("1.0", "end-1c")
        root.clipboard_clear()
        root.clipboard_append(txt)
        return "break"

    def log_select_all(_e=None):
        logbox.tag_add("sel", "1.0", "end-1c")
        return "break"

    def log_clear():
        logbox.delete("1.0", "end")

    def log_save():
        p = filedialog.asksaveasfilename(defaultextension=".log", initialfile="yamp-activity.log",
                                         filetypes=[("Log files", "*.log"), ("All files", "*.*")])
        if p:
            try:
                with open(p, "w", encoding="utf-8") as f:
                    f.write(logbox.get("1.0", "end-1c"))
            except OSError as e:
                messagebox.showerror("Save log", str(e))
    logmenu = tk.Menu(logbox, tearoff=0)
    logmenu.add_command(label="Copy", command=log_copy)
    logmenu.add_command(label="Select all", command=log_select_all)
    logmenu.add_separator()
    logmenu.add_command(label="Save activity as\u2026", command=log_save)
    logmenu.add_command(label="Open the activity log file", command=lambda: open_in_editor(activity_log_path))
    logmenu.add_command(label="Clear view", command=log_clear)
    logbox.bind("<Button-3>", lambda e: logmenu.tk_popup(e.x_root, e.y_root))
    logbox.bind("<Control-c>", log_copy)
    logbox.bind("<Control-C>", log_copy)
    logbox.bind("<Control-a>", log_select_all)
    logbox.bind("<Control-A>", log_select_all)
    logbox.bind("<Key>", lambda e: None if (e.state & 0x4) else "break")   # read-only; allow Ctrl-combos

    def set_buttons(state):
        for r in rows.values():
            for k in ("toggle", "admin", "config", "logs"):
                r[k].configure(state=state)
            if r["kill"]:
                r["kill"].configure(state=state)
        for text, b in action_buttons:
            if text not in ("Quit", "Help"):  # Quit and Help stay available
                b.configure(state=state)
        for k in ("toggle", "admin", "config", "logs"):
            stack3[k].configure(state=state)

    def refresh():
        try:
            refresh_once()
        except Exception as e:   # one bad reading must not end the status updates for good
            if refresh_error[0] != str(e):
                refresh_error[0] = str(e)
                log("Status refresh: %s" % e)
        root.after(1500, refresh)

    refresh_error = [None]

    def refresh_once():
        for key, r in rows.items():
            pid = running(key)
            holder = None if pid else port_owner(r["port_num"])
            if pid:
                r["dot"].configure(fg=GREEN_)
                r["state"].configure(text="running  \u00b7  PID %d  \u00b7  port %d" % (pid, r["port_num"]))
            else:
                r["dot"].configure(fg=RED_)
                r["state"].configure(text="stopped  \u00b7  port %d" % r["port_num"])
            if not busy.is_set():
                r["toggle"].configure(text="Stop" if pid else "Start")
            if holder and not busy.is_set():
                hpid, hname = holder
                r["port"].configure(text="Port %d is in use by %s (PID %d)." % (r["port_num"], hname, hpid))
                r["port"].grid()
                if not r["kill"]:
                    r["kill"] = RoundBtn(r["port"].master, "Free port %d" % r["port_num"], width=110,
                                         solid=RBTN_KIND["danger"], hi=darker(RBTN_KIND["danger"]))
                r["kill"].configure(command=lambda p=r["port_num"], n=hname, i=hpid: kill_holder(p, n, i),
                                    state="normal")
                r["kill"].grid(row=2, column=2, sticky="e", padx=(0, 10), pady=(0, 8))
            else:
                r["port"].grid_remove()                 # collapse the row so cards stay a uniform height
                if r["kill"]:
                    r["kill"].grid_remove()
        ng_installed = bool(tool_dir("nginx"))   # live, so installing Nginx shows up without reopening
        ng = running("nginx") if ng_installed else None
        pyr, ndr = demo_running("python"), demo_running("node")

        def part(name, pid, port):
            return ("%s \u25cf PID %d \u00b7 :%d" % (name, pid, port)) if pid \
                else ("%s \u25cb :%d" % (name, port))
        bits = [part("Nginx", ng, nginx_port) if ng_installed else "Nginx (not installed)"]
        bits.append(part("Python", pyr, py_port))
        bits.append(part("Node", ndr, nd_port))
        stack3["state"].configure(text="   ".join(bits))
        anyrun = bool(ng or pyr or ndr)
        stack3["dot"].configure(fg=GREEN_ if anyrun else RED_)
        if not busy.is_set():
            stack3["toggle"].configure(text="Stop" if anyrun else "Start")

    # ---- Minimize to system tray. Pure Win32 via ctypes (Shell_NotifyIcon) - NO external packages, so
    # it works on locked-down PCs with no pip/pystray. A tiny hidden window + message loop runs in a
    # daemon thread; tray clicks are marshalled back to the Tk thread through a queue. If anything fails,
    # YAMP just minimises normally.
    import queue as _queue
    tray = {"hwnd": None, "ready": False, "tried": False, "q": _queue.Queue(), "keep": {}}

    WM_TRAYCB, WM_ADDICON, WM_DELICON, WM_QUITICON = 0x0414, 0x0415, 0x0416, 0x0417
    _WM_LBUTTONUP, _WM_LBUTTONDBLCLK, _WM_RBUTTONUP = 0x0202, 0x0203, 0x0205
    _ID_SHOW, _ID_QUIT = 1, 2

    def _tray_post(msg):
        hwnd = tray["hwnd"]
        if hwnd and ON_WINDOWS:
            try:
                import ctypes
                from ctypes import wintypes as wt
                pm = ctypes.windll.user32.PostMessageW
                pm.restype = wt.BOOL
                pm.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]   # 64-bit-safe handle passing
                pm(hwnd, msg, 0, 0)
            except Exception:
                pass

    def _restore_window():
        _tray_post(WM_DELICON)                      # take the icon out of the tray
        try:
            root.deiconify(); root.state("normal"); root.lift(); root.focus_force()
        except tk.TclError:
            pass

    def _tray_quit():
        _restore_window()   # on_quit may ask, or refuse while busy; the panel must stay reachable
        on_quit()           # a real quit removes the tray icon through the <Destroy> binding

    def _drain_tray():                              # run tray-menu actions back on the Tk thread
        try:
            while True:
                act = tray["q"].get_nowait()
                if act == "show":
                    _restore_window()
                elif act == "quit":
                    _tray_quit()
                elif act == "added":                   # icon is in the tray -> now hide the window
                    if tray.get("noicon"):
                        log("Tray icon added without its image (Windows rejected the icon handle), "
                            "but minimise-to-tray works.")
                    try:
                        root.withdraw()
                    except tk.TclError:
                        pass
                elif act == "addfail":
                    e = tray.get("lasterr", 0)
                    log("Couldn't add a tray icon (Shell_NotifyIcon failed, error 0x%08X); this PC's "
                        "policy may restrict the notification area. Minimising normally."
                        % (e & 0xFFFFFFFF))
        except Exception:
            pass
        root.after(100, _drain_tray)

    def _build_tray():                              # daemon thread: build hidden window + run message loop
        try:
            import ctypes
            from ctypes import wintypes as wt
            u = ctypes.WinDLL("user32", use_last_error=True)
            shell = ctypes.WinDLL("shell32", use_last_error=True)
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            LRESULT = ctypes.c_ssize_t
            c_int, c_void_p, POINTER = ctypes.c_int, ctypes.c_void_p, ctypes.POINTER
            HICON, HWND, HINSTANCE, HANDLE = wt.HICON, wt.HWND, wt.HINSTANCE, wt.HANDLE
            HMENU, HMODULE, LPVOID = wt.HMENU, wt.HMODULE, wt.LPVOID
            WPARAM, LPARAM, UINT, DWORD, LPCWSTR, BOOL = (wt.WPARAM, wt.LPARAM, wt.UINT, wt.DWORD,
                                                          wt.LPCWSTR, wt.BOOL)

            class GUID(ctypes.Structure):
                _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort),
                            ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]

            class NID(ctypes.Structure):   # full current NOTIFYICONDATAW (cbSize = sizeof is accepted)
                _fields_ = [("cbSize", DWORD), ("hWnd", HWND), ("uID", UINT), ("uFlags", UINT),
                            ("uCallbackMessage", UINT), ("hIcon", HICON),
                            ("szTip", ctypes.c_wchar * 128), ("dwState", DWORD), ("dwStateMask", DWORD),
                            ("szInfo", ctypes.c_wchar * 256), ("uVersion", UINT),
                            ("szInfoTitle", ctypes.c_wchar * 64), ("dwInfoFlags", DWORD),
                            ("guidItem", GUID), ("hBalloonIcon", HICON)]

            class WNDCLASS(ctypes.Structure):
                _fields_ = [("style", UINT), ("lpfnWndProc", c_void_p),
                            ("cbClsExtra", c_int), ("cbWndExtra", c_int),
                            ("hInstance", HINSTANCE), ("hIcon", HICON), ("hCursor", wt.HANDLE),
                            ("hbrBackground", wt.HBRUSH), ("lpszMenuName", LPCWSTR),
                            ("lpszClassName", LPCWSTR)]

            # 64-bit Windows passes handles as 64-bit pointers; without argtypes ctypes would truncate
            # them to 32-bit ints and every call would silently fail. Declare them all.
            kernel.GetModuleHandleW.restype = HMODULE
            kernel.GetModuleHandleW.argtypes = [LPCWSTR]
            kernel.Sleep.argtypes = [DWORD]
            u.LoadIconW.restype = HICON
            u.LoadIconW.argtypes = [HINSTANCE, c_void_p]
            u.LoadImageW.restype = HANDLE
            u.LoadImageW.argtypes = [HINSTANCE, LPCWSTR, UINT, c_int, c_int, UINT]
            u.RegisterClassW.restype = wt.ATOM
            u.RegisterClassW.argtypes = [POINTER(WNDCLASS)]
            u.CreateWindowExW.restype = HWND
            u.CreateWindowExW.argtypes = [DWORD, LPCWSTR, LPCWSTR, DWORD, c_int, c_int, c_int, c_int,
                                          HWND, HMENU, HINSTANCE, LPVOID]
            u.DefWindowProcW.restype = LRESULT
            u.DefWindowProcW.argtypes = [HWND, UINT, WPARAM, LPARAM]
            u.DestroyWindow.argtypes = [HWND]
            u.PostQuitMessage.argtypes = [c_int]
            u.GetMessageW.restype = c_int
            u.GetMessageW.argtypes = [POINTER(wt.MSG), HWND, UINT, UINT]
            u.TranslateMessage.argtypes = [POINTER(wt.MSG)]
            u.DispatchMessageW.restype = LRESULT
            u.DispatchMessageW.argtypes = [POINTER(wt.MSG)]
            u.CreatePopupMenu.restype = HMENU
            u.AppendMenuW.argtypes = [HMENU, UINT, c_void_p, LPCWSTR]
            u.TrackPopupMenu.argtypes = [HMENU, UINT, c_int, c_int, c_int, HWND, LPVOID]
            u.DestroyMenu.argtypes = [HMENU]
            u.GetCursorPos.argtypes = [POINTER(wt.POINT)]
            u.SetForegroundWindow.argtypes = [HWND]
            u.PostMessageW.restype = BOOL
            u.PostMessageW.argtypes = [HWND, UINT, WPARAM, LPARAM]
            shell.Shell_NotifyIconW.restype = BOOL
            shell.Shell_NotifyIconW.argtypes = [DWORD, POINTER(NID)]

            hinst = kernel.GetModuleHandleW(None)
            ico = path_of(".defaults/yamp.ico")        # a real multi-size icon ships in the kit
            hicon = 0
            if os.path.isfile(ico):
                hicon = u.LoadImageW(None, ico, 1, 0, 0, 0x10 | 0x40)  # IMAGE_ICON, LR_LOADFROMFILE|LR_DEFAULTSIZE
            if not hicon:
                hicon = u.LoadIconW(None, c_void_p(32512))            # IDI_APPLICATION (stock fallback)

            nid = NID()
            nid.cbSize = ctypes.sizeof(NID)
            nid.uID = 1
            nid.uFlags = (0x01 | 0x04) | (0x02 if hicon else 0)      # NIF_MESSAGE|NIF_TIP (+NIF_ICON if we have one)
            nid.uCallbackMessage = WM_TRAYCB
            nid.hIcon = hicon or 0
            nid.szTip = "YAMP Control Panel"

            def menu_popup(hwnd):
                hm = u.CreatePopupMenu()
                u.AppendMenuW(hm, 0x0000, _ID_SHOW, "Show YAMP")   # MF_STRING
                u.AppendMenuW(hm, 0x0000, _ID_QUIT, "Quit")
                pt = wt.POINT(); u.GetCursorPos(ctypes.byref(pt))
                u.SetForegroundWindow(hwnd)
                u.TrackPopupMenu(hm, 0x0002, pt.x, pt.y, 0, hwnd, None)  # TPM_RIGHTBUTTON -> WM_COMMAND
                u.PostMessageW(hwnd, 0x0000, 0, 0)       # WM_NULL, per docs after TrackPopupMenu
                u.DestroyMenu(hm)

            def py_wndproc(hwnd, msg, wparam, lparam):
                if msg == WM_TRAYCB:
                    ev = lparam & 0xFFFF
                    if ev in (_WM_LBUTTONUP, _WM_LBUTTONDBLCLK):
                        tray["q"].put("show")
                    elif ev == _WM_RBUTTONUP:
                        menu_popup(hwnd)
                    return 0
                if msg == WM_ADDICON:
                    def _try_add():
                        last = 0
                        for _i in range(8):
                            shell.Shell_NotifyIconW(2, ctypes.byref(nid))        # NIM_DELETE (clear stale)
                            if shell.Shell_NotifyIconW(0, ctypes.byref(nid)):    # NIM_ADD
                                return True, 0
                            last = ctypes.get_last_error()
                            kernel.Sleep(120)                                    # shell may be transiently busy
                        return False, last
                    ok, err = _try_add()
                    if not ok and (nid.uFlags & 0x02):      # retry without the icon to isolate a bad handle
                        nid.uFlags &= ~0x02                 # clear NIF_ICON
                        ok, err = _try_add()
                        if ok:
                            tray["noicon"] = True
                    if ok:
                        tray["q"].put("added")
                    else:
                        tray["lasterr"] = err
                        tray["q"].put("addfail")
                    return 0
                if msg == WM_DELICON:
                    shell.Shell_NotifyIconW(2, ctypes.byref(nid)); return 0   # NIM_DELETE
                if msg == WM_QUITICON:
                    shell.Shell_NotifyIconW(2, ctypes.byref(nid))
                    u.DestroyWindow(hwnd); return 0
                if msg == 0x0111:                        # WM_COMMAND (menu)
                    cid = wparam & 0xFFFF
                    if cid == _ID_SHOW:
                        tray["q"].put("show")
                    elif cid == _ID_QUIT:
                        tray["q"].put("quit")
                    return 0
                if msg == 0x0002:                        # WM_DESTROY
                    u.PostQuitMessage(0); return 0
                return u.DefWindowProcW(hwnd, msg, wparam, lparam)

            WNDPROCTYPE = ctypes.WINFUNCTYPE(LRESULT, HWND, UINT, WPARAM, LPARAM)
            wndproc_c = WNDPROCTYPE(py_wndproc)

            wc = WNDCLASS()
            wc.lpfnWndProc = ctypes.cast(wndproc_c, c_void_p)
            wc.hInstance = hinst
            wc.lpszClassName = "YAMPTrayWindow"
            u.RegisterClassW(ctypes.byref(wc))
            hwnd = u.CreateWindowExW(0, "YAMPTrayWindow", "YAMPTray", 0, 0, 0, 0, 0,
                                     None, None, hinst, None)
            if not hwnd:
                raise OSError("CreateWindowExW returned NULL")
            nid.hWnd = hwnd               # REQUIRED: the notification is bound to this window
            # keep Python objects alive for the window's lifetime (else the callback is GC'd -> crash)
            tray["keep"].update(dict(proc=wndproc_c, nid=nid, wc=wc, hicon=hicon))
            tray["hwnd"] = int(hwnd)
            tray["ready"] = True

            msg = wt.MSG()
            while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                u.TranslateMessage(ctypes.byref(msg))
                u.DispatchMessageW(ctypes.byref(msg))
        except Exception as e:
            root.after(0, lambda e=e: log("System tray unavailable (%s); YAMP will minimise normally." % e))

    def _ensure_tray_started():
        if not tray["tried"]:
            tray["tried"] = True
            threading.Thread(target=_build_tray, daemon=True).start()

    def _on_unmap(ev=None):
        if ev is not None and ev.widget is not root:   # ignore child-widget unmaps bubbling up
            return
        try:
            if root.state() != "iconic" or not settings().get("tray", True):
                return
            if tray["ready"] and tray["hwnd"]:
                _tray_post(WM_ADDICON)                 # add the icon; _drain_tray withdraws once it's in
            # if the tray isn't ready yet, leave it as a normal taskbar minimise
        except tk.TclError:
            pass

    if ON_WINDOWS:
        _ensure_tray_started()                         # warm it up so the first minimise is instant
        root.bind("<Unmap>", _on_unmap)
        root.bind("<Destroy>", lambda e: _tray_post(WM_QUITICON) if e.widget is root else None)
        _drain_tray()

    def _watch_second_start():      # YAMP was started again: show this window instead
        if panel_asked_to_show():
            if root.state() in ("iconic", "withdrawn"):
                _restore_window()
            try:
                root.attributes("-topmost", True)
                root.lift()
                root.focus_force()
                root.after(300, lambda: root.attributes("-topmost", False))
            except tk.TclError:
                pass
            log("YAMP is already open, so the second start only brought this window to the front.")
        root.after(300, _watch_second_start)

    _watch_second_start()
    root.protocol("WM_DELETE_WINDOW", on_quit)
    pump_log()
    refresh()
    # Compact but safe: floor the Control Panel at the size its widgets actually need, so the bottom
    # buttons can never be hidden by shrinking the window (and it still opens at the 860x940 geometry).
    try:
        root.update_idletasks()
        root.minsize(max(720, root.winfo_reqwidth()), max(760, root.winfo_reqheight()))
    except Exception:
        pass
    try:
        root.mainloop()
    finally:
        release_panel()


# ---------------------------------------------------------------- command line

def path_dirs_for_tools():
    """Every bin directory that should be on PATH: the active Python, then each installed tool
    (its active version). Returns absolute dirs that exist, de-duplicated, in order."""
    dirs = []
    pydir = active_python_dir()   # the chosen Python version (bundled, or an installed extra)
    dirs += [pydir, os.path.join(pydir, "Scripts")]
    for name, spec in TOOL_SPECS.items():
        if name == "python":
            continue
        base = tool_dir(name)
        if not base:
            continue
        for rel in spec.get("path", []):
            dirs.append(os.path.join(base, rel) if rel else base)
    seen, out = set(), []
    for d in dirs:
        if os.path.isdir(d) and d.lower() not in seen:
            seen.add(d.lower())
            out.append(d)
    return out


def tool_home_vars():
    """Environment variables like JAVA_HOME for tools that declare a "home" in their spec."""
    out = {}
    for name, spec in TOOL_SPECS.items():
        var = spec.get("home")
        base = tool_dir(name) if var else None
        if var and base and os.path.isdir(base):
            out[var] = base
    return out


def merge_path(parts, want):
    """The user's PATH entries with the kit's own ones brought up to date. Windows runs the first match,
    so entries for other versions are dropped, and the current ones go where the kit's entries were
    (or ahead of the Python that runs the kit, when that is the user's own). Everything else stays put."""
    def key(p):
        return os.path.normcase(os.path.normpath(p.strip('"')))
    homes = tuple(key(path_of(d)) + os.sep for d in ("runtime/tools", "runtime/winpy"))
    boot = {key(bootstrap_python_dir()), key(os.path.join(bootstrap_python_dir(), "Scripts"))}
    kept, at = [], None
    for p in parts:
        mine = key(p).startswith(homes)
        if at is None and (mine or key(p) in boot):
            at = len(kept)
        if not mine:
            kept.append(p)
    have = {key(p) for p in kept}
    new = [d for d in want if key(d) not in have]
    at = len(kept) if at is None else at
    return kept[:at] + new + kept[at:]


def add_self_to_path(announce=True):
    """Add the active Python AND every installed tool (git, node, java, ...) to the user's PATH,
    and set JAVA_HOME etc. Windows, user scope, no admin. This is Python (not a .ps1/.cmd), so it
    runs where scripts are blocked by execution policy or AppLocker. Called by the `path` command
    and automatically after a tool is installed or switched."""
    if os.name != "nt":
        if announce:
            note("The path command is for Windows; nothing to do on this system.")
        return
    import winreg
    want = path_dirs_for_tools()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ) as k:
            try:
                cur = winreg.QueryValueEx(k, "Path")[0]
            except FileNotFoundError:
                cur = ""
    except OSError as e:
        raise StackError("Could not read your PATH: %s" % e)
    parts = [p for p in cur.split(os.pathsep) if p]
    merged = merge_path(parts, want)
    added = [d for d in merged if d not in parts]
    homes = tool_home_vars()
    if merged != parts:
        newv = os.pathsep.join(merged)
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "Path", 0, winreg.REG_EXPAND_SZ, newv)
        except OSError as e:
            raise StackError("Could not write your PATH: %s" % e)
    for var, val in homes.items():   # JAVA_HOME and friends
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, var, 0, winreg.REG_EXPAND_SZ, val)
        except OSError:
            pass
    if announce:
        if added:
            ok("Added to your PATH: " + ", ".join(os.path.basename(os.path.dirname(a)) or a
                                                  for a in added))
        else:
            ok("Python and all installed tools are already on your PATH.")
    try:  # tell running shells to reload the environment (best effort)
        import ctypes
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x1A, 0, "Environment", 0x0002, 5000, None)
    except Exception:
        pass
    if announce:
        note("Open a NEW terminal (or sign out and in) for the change to apply.")


def make_double_clickable():
    """Register a per-user association so double-clicking YAMP.pyw (and any .pyw) opens it with the
    windowless pythonw.exe - no console, no 'open with?' prompt. Per-user (HKCU), no admin. Runs as
    Python using winreg, so it works where PowerShell .ps1 files or COM are blocked."""
    if not ON_WINDOWS:
        note("Double-click association is a Windows feature; nothing to do on this system.")
        return
    import winreg
    exe_path = os.path.abspath(sys.executable)
    pyw = os.path.join(os.path.dirname(exe_path), "pythonw.exe")
    if not os.path.exists(pyw):
        raise StackError("pythonw.exe not found next to %s" % exe_path)
    progid = "YAMP.pyw"
    cmd = '"%s" "%%1" %%*' % pyw
    def setkey(path, value):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as k:
            winreg.SetValueEx(k, None, 0, winreg.REG_SZ, value)
    setkey(r"Software\Classes\%s" % progid, "YAMP launcher")
    setkey(r"Software\Classes\%s\DefaultIcon" % progid, pyw + ",0")
    setkey(r"Software\Classes\%s\shell\open\command" % progid, cmd)
    setkey(r"Software\Classes\.pyw", progid)
    # Remove any stale "you must choose an app" UserChoice so our association takes effect.
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER,
                         r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.pyw\UserChoice")
    except OSError:
        pass
    try:  # tell Explorer the association changed
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)  # SHCNE_ASSOCCHANGED
    except Exception:
        pass
    ok("Done. Double-click YAMP.pyw to open the control panel (no console).")
    note("For a desktop icon: right-click YAMP.pyw > Send to > Desktop (create shortcut), "
         "or right-click it > Pin to Start.")


DEMO_PORTS = {"python": 8000, "node": 3000, "java": 9090}  # defaults; settings.json can override


def demo_port(lang):
    return int(settings().get("demo%sPort" % lang.capitalize(), DEMO_PORTS[lang]))


def demo_running(lang):
    # The Java demo runs as a servlet on Tomcat; the others are standalone background servers.
    return running("tomcat") if lang == "java" else running("demo-" + lang)


def demo_url(lang):
    if lang == "java":
        return "http://localhost:%d/webdemo/" % int(settings().get("tomcatPort", 9090))
    return "http://localhost:%d/" % demo_port(lang)


def pick_jdbc_jar(jars):
    """From candidate mariadb-java-client*.jar paths, pick the one the kit targets: the highest 3.x
    driver (MariaDB's Java 8-25 / JDBC 4.5 line, matching the pom). Only if no 3.x jar is present does
    it fall back to the highest available. This keeps a stray 4.x jar (Java 17+, new major line) from
    being used even if it was installed earlier."""
    def ver(p):
        m = re.search(r"mariadb-java-client-([0-9][0-9.]*)\.jar$", os.path.basename(p))
        return tuple(int(x) for x in m.group(1).split(".")) if m else (0,)
    threex = [j for j in jars if ver(j)[:1] == (3,)]
    return sorted(threex or jars, key=ver)[-1]


def deploy_java_tomcat():
    """Compile the Java demo servlet against Tomcat's servlet-api + MariaDB Connector/J and stage it as
    the webapp workspace/java/webdemo/, which Tomcat (appBase = workspace/java) serves at /webdemo/."""
    home, jdk = tool_dir("tomcat"), tool_dir("java")
    if not home:
        raise StackError("Tomcat isn't installed. Run: python stack.py tool tomcat install")
    if not jdk:
        raise StackError("Java isn't installed. Run: python stack.py tool java install")
    jd = tool_dir("mysqlconnector")
    jars = glob.glob(os.path.join(jd, "**", "mariadb-java-client*.jar"), recursive=True) if jd else []
    if not jars:
        raise StackError("The MariaDB driver isn't installed. Run: python stack.py deps java")
    jar = pick_jdbc_jar(jars)          # the 3.x driver, even if a 4.x jar is also cached
    app = path_of("workspace/java/webdemo")
    classes, lib = os.path.join(app, "WEB-INF", "classes"), os.path.join(app, "WEB-INF", "lib")
    # Rebuild WEB-INF\classes from scratch so a stale class can't linger. The JDBC driver is NOT put
    # in WEB-INF\lib: it goes on Tomcat's shared lib (see write_tomcat_base), where the common
    # classloader registers it once at startup. Remove any old per-app driver copy to avoid a
    # double-loaded driver on the classpath.
    if os.path.isdir(classes):
        shutil.rmtree(classes)
    new_dir(classes)
    if os.path.isdir(lib):
        shutil.rmtree(lib)
    # Tomcat 10/11 (Jakarta EE) ship the API as jakarta.servlet-api.jar; Tomcat 9 and earlier
    # called it servlet-api.jar. Match either, with a wildcard fallback for any future rename.
    api = (glob.glob(os.path.join(home, "lib", "jakarta.servlet-api.jar"))
           or glob.glob(os.path.join(home, "lib", "servlet-api.jar"))
           or glob.glob(os.path.join(home, "lib", "*servlet-api.jar")))
    if not api:
        raise StackError("Tomcat's servlet API jar (jakarta.servlet-api.jar) was not found under %s/lib." % home)
    src = os.path.join(app, "src", "WebDemoServlet.java")
    step("Compiling the Java demo servlet")
    r = run_native([exe(jdk + "/bin", "javac"), "-cp", os.pathsep.join(api + [jar]),
                    "-d", classes, src])
    if r.returncode != 0:
        raise StackError("The demo servlet did not compile:\n%s" % r.text)


def local_jar(prefix):
    """Find a hand-placed jar in downloads\\ (e.g. mariadb-java-client-3.5.11.jar) for offline install
    when Maven Central is blocked. Returns (version, filename) or None."""
    d = path_of("downloads")
    if not os.path.isdir(d):
        return None
    rx = re.compile(r"^%s-([0-9][\w.\-]*)\.jar$" % re.escape(prefix), re.I)
    hits = [(m.group(1), f.name) for f in os.scandir(d) if (m := rx.match(f.name))]
    return sorted(hits)[-1] if hits else None


def node_npm():
    """Return [node.exe, npm-cli.js] so npm runs via node (the .exe), never npm.cmd - a .cmd is a
    script and can be blocked by AppLocker on managed PCs; invoking the bundled npm-cli.js with the
    node binary sidesteps that gate."""
    nd = tool_dir("node")
    if not nd:
        raise StackError("Node.js isn't installed. Run: python stack.py tool node install")
    cli = os.path.join(nd, "node_modules", "npm", "bin", "npm-cli.js")
    if not os.path.isfile(cli):
        raise StackError("npm not found inside the Node install at %s" % nd)
    return [exe(nd, "node"), cli]


def maven_run(args):
    """Run Maven through java + the classworlds launcher (not mvn.cmd), so it works on managed PCs
    where AppLocker blocks .cmd scripts. Streams Maven's output; returns its exit code."""
    mdir = tool_dir("maven")
    if not mdir:
        raise StackError("Maven isn't installed. Run: python stack.py tool maven install")
    jdk = tool_dir("java")
    java = exe(jdk + "/bin", "java") if jdk else shutil.which("java")
    if not java:
        raise StackError("Maven needs Java. Run: python stack.py tool java install")
    boot = glob.glob(os.path.join(mdir, "boot", "plexus-classworlds-*.jar"))
    if not boot:
        raise StackError("Maven's boot jar was not found under %s\\boot." % mdir)
    conf = os.path.join(mdir, "bin", "m2.conf")
    new_dir(maven_repo_local())
    cmd = [java, "-classpath", boot[0], "-Dclassworlds.conf=" + conf, "-Dmaven.home=" + mdir,
           "-Dmaven.repo.local=" + maven_repo_local(),   # keep Java deps inside the workspace, not ~/.m2
           "-Dmaven.multiModuleProjectDirectory=" + os.getcwd(),
           "org.codehaus.plexus.classworlds.launcher.Launcher"] + list(args)
    env = dict(os.environ)
    if jdk:
        env["JAVA_HOME"] = jdk
    return subprocess.call(cmd, env=env)


def sync_editor_tooling():
    """Point VS Code's Java/Maven at the kit's bundled tools, so Maven projects build in the editor
    without the user configuring paths. Refreshed each time VS Code is opened from the panel."""
    cw = path_of("workspace/yamp.code-workspace")
    if not os.path.exists(cw):
        return
    try:
        data = read_json(cw)
    except Exception:
        return
    s = data.setdefault("settings", {})
    # Point the Python extension at the kit's bundled interpreter, so it never prompts to download
    # and install Python (e.g. via uv from the web) - which is both unnecessary and blocked on a
    # managed PC. active_python_dir() is the WinPython running the kit, or a Tools-installed Python.
    pyexe = venv_python_in(active_env("python")) or venv_python()   # prefer the active project's venv
    if not pyexe:
        pydir = active_python_dir()
        pyexe = exe(pydir, "python") if pydir else None
    if pyexe and os.path.exists(pyexe):
        s["python.defaultInterpreterPath"] = pyexe
    mdir = tool_dir("maven")
    if mdir:
        s["maven.executable.path"] = os.path.join(mdir, "bin", "mvn.cmd" if ON_WINDOWS else "mvn")
    jdk = tool_dir("java")
    if jdk:
        s["java.jdt.ls.java.home"] = jdk
        s["maven.terminal.customEnv"] = [{"environmentVariable": "JAVA_HOME", "value": jdk}]
    write_json(cw, data)


# ---------------------------------------------------------------- per-language isolation
# Each stack gets a clean, self-contained dependency space so one course/project can't pollute
# another (or the kit's own interpreter):
#   Python -> workspace/python/.venv      (venv + pip)   -- created on first `deps python`
#   Node   -> workspace/node/node_modules (npm, per-folder)        -- already isolated
#   PHP    -> workspace/php/vendor         (Composer, per-folder)   -- Composer fetched on demand
#   Java   -> workspace/java/.m2           (Maven local repo)       -- pinned below

def venv_dir():
    return path_of("workspace/python/.venv")


def venv_python():
    """Interpreter inside the workspace venv, or None if it hasn't been created yet."""
    base = venv_dir()
    p = exe(os.path.join(base, "Scripts" if ON_WINDOWS else "bin"), "python")
    return p if os.path.exists(p) else None


def ensure_python_venv():
    """Create workspace\\python\\.venv on first use and return its interpreter. If venv creation is
    blocked (e.g. a managed PC), fall back to the kit interpreter with a note - demos still run."""
    vp = venv_python()
    if vp:
        return vp
    new_dir(path_of("workspace/python"))
    step("Creating a Python virtual environment (workspace\\python\\.venv)")
    r = run_native([sys.executable, "-m", "venv", venv_dir()], timeout=300)
    vp = venv_python()
    if r.returncode != 0 or not vp:
        note("Could not create the venv; using the kit's Python instead.\n" + (r.text or "")[:300])
        return sys.executable
    ok("Virtual environment ready: workspace\\python\\.venv")
    return vp


def maven_repo_local():
    """A project-local Maven repository, so Java deps don't land in the user's global ~/.m2."""
    return path_of("workspace/java/.m2")


COMPOSER_URL = "https://getcomposer.org/download/latest-stable/composer.phar"


def composer_phar():
    """The installed composer.phar, or None. A signed phar ends in "GBMB"; a cut-off download does not,
    so a broken file left by an older kit is fetched again."""
    p = path_of("runtime/tools/composer/composer.phar")
    try:
        with open(p, "rb") as fh:
            fh.seek(-4, os.SEEK_END)
            return p if fh.read() == b"GBMB" else None
    except OSError:
        return None


def ensure_composer():
    """Fetch composer.phar on demand (trust-on-first-use; it's a signed PHP phar). Returns its path."""
    p = composer_phar()
    if p:
        return p
    dest_dir = path_of("runtime/tools/composer")
    new_dir(dest_dir)
    dest = os.path.join(dest_dir, "composer.phar")
    step("Downloading Composer (composer.phar)")
    part = dest + ".part"
    try:
        download(COMPOSER_URL, part, verified_only=True)
        os.replace(part, dest)
    finally:
        if os.path.exists(part):
            os.remove(part)
    if not composer_phar():
        os.remove(dest)
        raise StackError("What getcomposer.org sent is not a complete composer.phar.")
    ok("Composer installed: runtime\\tools\\composer\\composer.phar")
    return dest


def composer_run(args, cwd):
    """Run Composer via php.exe (never a .bat, which AppLocker can block), with COMPOSER_HOME pinned
    inside the kit so the user's real %APPDATA% is never touched. vendor/ lands in cwd = per-project."""
    r = runtime()
    php = exe(r["phpDir"], "php")
    phar = ensure_composer()
    env = dict(os.environ)
    env["COMPOSER_HOME"] = path_of("runtime/tools/composer/home")
    new_dir(env["COMPOSER_HOME"])
    return subprocess.call([php, phar, "--no-interaction"] + list(args), cwd=cwd, env=env)


# ---------------------------------------------------------------- per-language package manager
# CRUD a project's dependencies with the right tool, targeting a directory:
#   PHP  -> Composer (composer.json + vendor\)      Python -> pip into that dir's .venv
#   Java -> Maven (pom.xml dependencies)            Node   -> npm (package.json + node_modules)

def pkg_default_dir(lang):
    if lang == "java":
        d = path_of("workspace/java/maven-demo")
        return d if os.path.exists(os.path.join(d, "pom.xml")) else path_of("workspace/java")
    return path_of("workspace/%s" % lang)


def venv_python_in(directory):
    base = os.path.join(directory, ".venv")
    p = exe(os.path.join(base, "Scripts" if ON_WINDOWS else "bin"), "python")
    return p if os.path.exists(p) else None


def ensure_venv_in(directory):
    vp = venv_python_in(directory)
    if vp:
        return vp
    new_dir(directory)
    step("Creating a virtual environment in %s\\.venv" % directory)
    r = run_native([sys.executable, "-m", "venv", os.path.join(directory, ".venv")], timeout=300)
    vp = venv_python_in(directory)
    if r.returncode != 0 or not vp:
        note("Could not create the venv; using the kit Python.\n" + (r.text or "")[:200])
        return sys.executable
    return vp


def _pom_deps(directory):
    p = os.path.join(directory, "pom.xml")
    if not os.path.exists(p):
        return []
    out = []
    for dep in re.findall(r"<dependency>(.*?)</dependency>", read_text(p), re.S):
        g = re.search(r"<groupId>([^<]+)</groupId>", dep)
        a = re.search(r"<artifactId>([^<]+)</artifactId>", dep)
        v = re.search(r"<version>([^<]+)</version>", dep)
        if g and a:
            out.append("%s:%s%s" % (g.group(1).strip(), a.group(1).strip(),
                                    (":" + v.group(1).strip()) if v else ""))
    return out


MINIMAL_POM = ('<?xml version="1.0" encoding="UTF-8"?>\n'
               '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
               '  <modelVersion>4.0.0</modelVersion>\n'
               '  <groupId>yamp.workspace</groupId>\n  <artifactId>%s</artifactId>\n'
               '  <version>1.0.0</version>\n  <packaging>jar</packaging>\n'
               '  <dependencies>\n  </dependencies>\n</project>\n')


def pkg_list(lang, directory):
    """Return the declared/installed dependencies in `directory` as display strings (newest-first order
    is not guaranteed). Raises StackError on a tool error."""
    if lang == "python":
        vp = venv_python_in(directory) or sys.executable
        r = run_native([vp, "-m", "pip", "list", "--format=freeze"], timeout=120)
        if r.returncode != 0:
            raise StackError(r.text)
        return [ln.strip() for ln in r.text.splitlines() if ln.strip() and not ln.startswith("#")]
    if lang == "node":
        p = os.path.join(directory, "package.json")
        if not os.path.exists(p):
            return []
        data = read_json(p)
        deps = dict(data.get("dependencies", {}))
        deps.update({k + "  (dev)": v for k, v in data.get("devDependencies", {}).items()})
        return ["%s  %s" % (k, v) for k, v in sorted(deps.items())]
    if lang == "php":
        p = os.path.join(directory, "composer.json")
        if not os.path.exists(p):
            return []
        req = read_json(p).get("require", {})
        return ["%s  %s" % (k, v) for k, v in sorted(req.items()) if k.lower() != "php"]
    if lang == "java":
        return _pom_deps(directory)
    raise StackError("Unknown language %s" % lang)


def pkg_add(lang, directory, spec):
    new_dir(directory)
    if lang == "python":
        vp = ensure_venv_in(directory)
        step("pip install %s  (in %s\\.venv)" % (spec, directory))
        r = run_native([vp, "-m", "pip", "install", spec], timeout=600)
        (ok if r.returncode == 0 else note)("Installed %s" % spec if r.returncode == 0 else r.text)
        return
    if lang == "node":
        if not os.path.exists(os.path.join(directory, "package.json")):
            run_native(node_npm() + ["init", "-y"], cwd=directory, timeout=120)
        step("npm install %s  (in %s)" % (spec, directory))
        r = run_native(node_npm() + ["install", spec, "--no-audit", "--no-fund"], cwd=directory, timeout=600)
        (ok if r.returncode == 0 else note)("Installed %s" % spec if r.returncode == 0 else r.text)
        return
    if lang == "php":
        step("composer require %s  (in %s)" % (spec, directory))
        rc = composer_run(["require", spec], cwd=directory)
        (ok if rc == 0 else note)("Added %s to composer.json / vendor." % spec if rc == 0
                                  else "Composer exited with code %d." % rc)
        return
    if lang == "java":
        # spec = groupId:artifactId[:version]; insert a <dependency> into pom.xml, then resolve.
        parts = spec.split(":")
        if len(parts) < 2:
            note("Use groupId:artifactId:version, e.g. com.google.guava:guava:33.3.1-jre")
            return
        g, a = parts[0], parts[1]
        v = parts[2] if len(parts) > 2 else ""
        p = os.path.join(directory, "pom.xml")
        if not os.path.exists(p):
            write_text(p, MINIMAL_POM % os.path.basename(directory.rstrip("/\\")))
        txt = read_text(p)
        block = ("    <dependency>\n      <groupId>%s</groupId>\n      <artifactId>%s</artifactId>\n"
                 % (g, a)) + (("      <version>%s</version>\n" % v) if v else "") + "    </dependency>\n"
        if "<dependencies>" in txt:
            txt = txt.replace("<dependencies>", "<dependencies>\n" + block, 1)
        else:
            txt = txt.replace("</project>", "  <dependencies>\n" + block + "  </dependencies>\n</project>")
        write_text(p, txt)
        step("Added %s:%s to pom.xml; resolving with Maven" % (g, a))
        code = maven_run(["-f", slash(p), "dependency:resolve"])
        (ok if code == 0 else note)("Maven resolved the dependency." if code == 0
                                    else "Maven exited with code %d (dependency is in pom.xml)." % code)
        return
    raise StackError("Unknown language %s" % lang)


def pkg_remove(lang, directory, name):
    if lang == "python":
        vp = venv_python_in(directory) or sys.executable
        step("pip uninstall %s" % name)
        r = run_native([vp, "-m", "pip", "uninstall", "-y", name.split("==")[0]], timeout=300)
        (ok if r.returncode == 0 else note)("Removed %s" % name if r.returncode == 0 else r.text)
        return
    if lang == "node":
        step("npm uninstall %s" % name)
        r = run_native(node_npm() + ["uninstall", name.split()[0]], cwd=directory, timeout=300)
        (ok if r.returncode == 0 else note)("Removed %s" % name if r.returncode == 0 else r.text)
        return
    if lang == "php":
        step("composer remove %s" % name)
        rc = composer_run(["remove", name.split()[0]], cwd=directory)
        (ok if rc == 0 else note)("Removed %s" % name if rc == 0 else "Composer exited with code %d." % rc)
        return
    if lang == "java":
        p = os.path.join(directory, "pom.xml")
        if not os.path.exists(p):
            return
        g, a = (name.split(":") + ["", ""])[:2]
        txt = read_text(p)
        new = re.sub(r"\s*<dependency>(?:(?!</dependency>).)*?<groupId>%s</groupId>(?:(?!</dependency>).)*?"
                     r"<artifactId>%s</artifactId>.*?</dependency>" % (re.escape(g), re.escape(a)),
                     "", txt, flags=re.S)
        write_text(p, new)
        ok("Removed %s:%s from pom.xml" % (g, a))
        return
    raise StackError("Unknown language %s" % lang)


# ---- active environment per language (which project subfolder is "current") + manifest export.

def active_env(lang):
    d = settings().get("activeEnv", {}).get(lang)
    return d if d and os.path.isdir(d) else pkg_default_dir(lang)


def set_active_env(lang, directory):
    p = path_of("config/settings.json")
    cfg = read_json(p) if os.path.exists(p) else {}
    cfg.setdefault("activeEnv", {})[lang] = directory
    write_json(p, cfg)


def manifest_path(lang, directory):
    return os.path.join(directory, {"python": "requirements.txt", "node": "package.json",
                                    "php": "composer.json", "java": "pom.xml"}[lang])


def export_manifest(lang, directory):
    """Write/refresh the project's dependency manifest. For Python this freezes the venv into
    requirements.txt; the other tools keep a live manifest already (package.json / composer.json /
    pom.xml), so this just returns its path (creating a minimal one for Node/PHP if missing)."""
    if lang == "python":
        vp = venv_python_in(directory) or sys.executable
        r = run_native([vp, "-m", "pip", "freeze"], timeout=120)
        if r.returncode != 0:
            raise StackError(r.text)
        req = os.path.join(directory, "requirements.txt")
        write_text(req, r.text)
        ok("Wrote %s (%d packages)." % (req, len([x for x in r.text.splitlines() if x.strip()])))
        return req
    p = manifest_path(lang, directory)
    if lang == "node" and not os.path.exists(p):
        run_native(node_npm() + ["init", "-y"], cwd=directory, timeout=120)
    if lang == "php" and not os.path.exists(p):
        write_text(p, '{\n  "name": "yamp/%s",\n  "require": {}\n}\n'
                   % os.path.basename(directory.rstrip("/\\")))
    if lang == "java" and not os.path.exists(p):
        write_text(p, MINIMAL_POM % os.path.basename(directory.rstrip("/\\")))
    ok("Manifest: %s" % p)
    return p


# ---------------------------------------------------------------- debuggers (Step 3)
# Xdebug for PHP, debugpy for Python; Node and Java debug through their VS Code extensions. The
# Xdebug DLL is matched to the *actual* bundled PHP build read from `php -i`, then verified to load
# before it is wired into Apache's php.ini - a mismatched zend_extension would stop Apache, so we
# never guess and never enable an unverified DLL.

XDEBUG_BEGIN = "; >>> yamp xdebug (managed) >>>"
XDEBUG_END = "; <<< yamp xdebug <<<"
XDEBUG_INI = "\n".join([XDEBUG_BEGIN, "[xdebug]", "xdebug.mode=debug,develop",
                        "xdebug.start_with_request=trigger", "xdebug.client_host=127.0.0.1",
                        "xdebug.client_port=9003", XDEBUG_END])


def _persist_setting(key, value):
    p = path_of("config/settings.json")
    s = read_json(p) if os.path.exists(p) else {}
    s[key] = value
    write_json(p, s)


def write_xdebug_ini_block():
    p = path_of("config/php.ini")
    txt = read_text(p) if os.path.exists(p) else ""
    if XDEBUG_BEGIN in txt:
        return
    write_text(p, (txt.rstrip() + "\n\n" + XDEBUG_INI + "\n") if txt.strip() else XDEBUG_INI + "\n")


def remove_xdebug_ini_block():
    p = path_of("config/php.ini")
    if not os.path.exists(p):
        return
    write_text(p, re.sub(re.escape(XDEBUG_BEGIN) + r".*?" + re.escape(XDEBUG_END) + r"\n?",
                         "", read_text(p), flags=re.S))


def php_build_info(r=None):
    """Read the real bundled PHP build from `php -i`: version, thread-safety, compiler, architecture.
    This is what lets us pick an Xdebug DLL that matches exactly instead of guessing."""
    r = r or runtime()
    out = run_native([exe(r["phpDir"], "php"), "-i"]).text

    def find(rx, default=""):
        m = re.search(rx, out, re.I)
        return m.group(1).strip() if m else default
    ver = find(r"PHP Version\s*=>\s*([0-9]+\.[0-9]+\.[0-9]+)") or r.get("php", "")
    build = find(r"PHP Extension Build\s*=>\s*(API[^\r\n]+)")   # e.g. API20230831,TS,VS16
    cm = re.search(r",\s*(V[CS]\d+)", build, re.I)
    arch_raw = find(r"Architecture\s*=>\s*(x\d+)") or ("x64" if sys.maxsize > 2 ** 32 else "x86")
    return {"version": ver, "minor": ".".join(ver.split(".")[:2]),
            "ts": "NTS" if re.search(r",\s*NTS", build, re.I) else "TS",
            "compiler": (cm.group(1).lower() if cm else "vs16"),
            "arch": "x86_64" if arch_raw.lower() in ("x64", "x86_64", "amd64") else "x86",
            "phpdir": r["phpDir"]}


def latest_xdebug_dll(info):
    """Newest Xdebug DLL matching this PHP build -> (version, url). xdebug.org no longer serves a
    /files/ directory index (it 404s); the current DLLs are listed on the download page, in the form
    php_xdebug-<ver>-<minor>-<ts|nts>-<vs16|vs17>-<arch>.dll. The files themselves still live under
    /files/, so we read the page for the right filename and fetch it from there."""
    pages, err = [], None
    for src in ("https://xdebug.org/download", "https://xdebug.org/download/historical"):
        try:
            pages.append(web_text(src))
        except Exception as e:
            err = e
    if not pages:
        raise err or StackError("Could not reach xdebug.org/download.")
    idx = "\n".join(pages)
    want_nts = info["ts"] == "NTS"
    best = None
    for m in re.finditer(r'php_xdebug-(\d+\.\d+\.\d+)-%s-([a-z0-9_\-]+?)\.dll'
                         % re.escape(info["minor"]), idx, re.I):
        parts = [t for t in m.group(2).lower().split("-") if t]
        if ("nts" in parts) != want_nts:          # new filenames tag both ts and nts; only nts must match the build
            continue
        if info["compiler"] not in parts or info["arch"] not in parts:
            continue
        key = tuple(int(x) for x in m.group(1).split("."))
        if best is None or key > best[0]:
            best = (key, m.group(1), "https://xdebug.org/files/" + m.group(0))
    if not best:
        raise StackError("No Xdebug build matched PHP %s (%s, %s, %s). See xdebug.org/download."
                         % (info["minor"], info["ts"], info["compiler"], info["arch"]))
    return best[1], best[2]


def local_xdebug_dll(info):
    """A hand-placed Xdebug DLL (php_xdebug-<ver>-<minor>-...-<compiler>-<arch>.dll) for offline install
    when xdebug.org is blocked. Looks in the kit's downloads cache and the YAMP root folder. Returns
    (version, path) of the newest matching build, or None. The build is re-verified by load-probe anyway."""
    want_nts = info["ts"] == "NTS"
    rx = re.compile(r"^php_xdebug-(\d+\.\d+\.\d+)-%s-([a-z0-9_\-]+?)\.dll$" % re.escape(info["minor"]), re.I)
    best, seen = None, set()
    for d in (path_of("downloads"), ROOT):
        if not d or d in seen or not os.path.isdir(d):
            continue
        seen.add(d)
        for f in os.scandir(d):
            m = rx.match(f.name)
            if not m:
                continue
            parts = [t for t in m.group(2).lower().split("-") if t]
            if ("nts" in parts) != want_nts:
                continue
            if info["compiler"] not in parts or info["arch"] not in parts:
                continue
            key = tuple(int(x) for x in m.group(1).split("."))
            if best is None or key > best[0]:
                best = (key, m.group(1), f.path)
    return (best[1], best[2]) if best else None


def _xdebug_offline_help(info):
    tail = "%s-%s-%s" % ("ts" if info["ts"] == "TS" else "nts", info["compiler"], info["arch"])
    return ("Cannot reach xdebug.org (it looks blocked on this network). Install Xdebug offline:\n"
            "  1) On a PC with internet, open https://xdebug.org/download (or paste your `php -i`\n"
            "     output into https://xdebug.org/wizard, which names the exact file).\n"
            "  2) Download the DLL for THIS PHP build - PHP %s, %s, %s, %s - named like:\n"
            "       php_xdebug-<version>-%s-%s.dll\n"
            "  3) Put that .dll in your YAMP folder (e.g. C:\\dev\\yamp\\), then run\n"
            "     'Set up all debuggers' again (Settings -> Debug).\n"
            "  (debugpy, Node and Java debugging are already set up and are unaffected.)"
            % (info["minor"], info["ts"], info["compiler"], info["arch"], info["minor"], tail))


def install_xdebug_dll(info):
    """Put a matching Xdebug DLL into this PHP and return its version. The DLL is proven to load
    before it replaces anything, so a failure leaves an earlier working Xdebug in place."""
    dll = os.path.join(info["phpdir"], "ext", "php_xdebug.dll")
    new = path_of("run/tmp/php_xdebug-new.dll")
    new_dir(os.path.dirname(new))
    try:
        local = local_xdebug_dll(info)
        if local:
            ver, src = local
            step("Using Xdebug %s from your YAMP folder (offline)" % ver)
            shutil.copy(src, new)
        else:
            try:
                ver, url = latest_xdebug_dll(info)
                step("Downloading Xdebug %s" % ver)
                download(url, new, verified_only=True)
            except Exception as e:
                raise StackError("%s\n\n%s" % (e, _xdebug_offline_help(info)))
        probe = run_native([exe(info["phpdir"], "php"), "-dzend_extension=%s" % new, "-v"])
        if probe.returncode != 0 or "Xdebug" not in probe.text:
            raise StackError("The Xdebug DLL did not load (build mismatch); nothing was changed.\n"
                             + (probe.text or "")[:400])
        try:
            shutil.copy(new, dll)
        except PermissionError:   # Windows locks a DLL that a running Apache has loaded
            raise StackError("Xdebug is in use. Stop Apache, then run this again.")
        return ver
    finally:
        if os.path.exists(new):
            os.remove(new)


def carry_xdebug(candidate):
    """Give a newly installed PHP its own Xdebug, if Xdebug is on. Best effort: without one the new
    PHP simply runs without Xdebug."""
    if "xdebug" not in settings().get("phpExtensions", []) or exposed_mode():
        return
    if os.path.exists(os.path.join(candidate["phpDir"], "ext", "php_xdebug.dll")):
        return
    try:
        ver = install_xdebug_dll(php_build_info(candidate))
        ok("Xdebug %s added to PHP %s" % (ver, candidate["php"]))
    except Exception as e:
        note("PHP %s will run without Xdebug for now. Add it later with: python stack.py debug xdebug\n%s"
             % (candidate["php"], str(e).splitlines()[0]))


def enable_xdebug_settings():
    exts = list(settings().get("phpExtensions", []))
    if "xdebug" not in exts:
        _persist_setting("phpExtensions", exts + ["xdebug"])
    write_xdebug_ini_block()


def setup_xdebug(enable=True):
    if not enable:   # settings only, so it also works before PHP is installed
        exts = list(settings().get("phpExtensions", []))
        if "xdebug" in exts:
            exts.remove("xdebug")
            _persist_setting("phpExtensions", exts)
        remove_xdebug_ini_block()
        ok("Xdebug disabled. Restart Apache (Stop all -> Start all) to apply.")
        return
    assert_not_exposed("Xdebug")
    info = php_build_info()
    step("PHP build: %s  %s  %s  %s" % (info["version"], info["ts"], info["compiler"], info["arch"]))
    ver = install_xdebug_dll(info)
    enable_xdebug_settings()
    ok("Xdebug %s installed and verified. Restart Apache to debug PHP (listen on port 9003)." % ver)


def install_debugpy():
    py = ensure_python_venv()
    step("pip install debugpy (into the .venv)")
    r = run_native([py, "-m", "pip", "install", "--disable-pip-version-check", "debugpy"], timeout=600)
    (ok if r.returncode == 0 else note)(
        "debugpy installed into the venv." if r.returncode == 0 else "pip reported:\n" + r.text)


def write_debug_configs():
    """Write workspace\\.vscode\\launch.json with one debug profile per language. Created only if
    absent, so hand-edited configs are never clobbered."""
    d = path_of("workspace/.vscode")
    new_dir(d)
    p = os.path.join(d, "launch.json")
    if os.path.exists(p):
        note("launch.json already exists; left as-is.")
        return
    vp = venv_python() or "python"
    write_json(p, {"version": "0.2.0", "configurations": [
        {"name": "PHP: Listen for Xdebug", "type": "php", "request": "launch", "port": 9003,
         "pathMappings": {}},
        {"name": "Python: Current File", "type": "debugpy", "request": "launch", "program": "${file}",
         "console": "integratedTerminal", "python": vp},
        {"name": "Node: Current File", "type": "node", "request": "launch", "program": "${file}"},
        {"name": "Java: Current File", "type": "java", "request": "launch", "mainClass": "${file}"},
    ]})
    ok("Wrote workspace\\.vscode\\launch.json (PHP / Python / Node / Java).")


def setup_debuggers():
    step("Setting up debuggers for all four stacks")
    try:
        setup_xdebug(enable=True)
    except StackError as e:
        note("Xdebug skipped: %s" % e)
    try:
        install_debugpy()
    except StackError as e:
        note("debugpy skipped: %s" % e)
    write_debug_configs()
    note("Also install the 'PHP Debug' (xdebug.php-debug) and Python extensions from VS Code's "
         "Extensions view (Open VSX) so the launch profiles have their debug adapters.")
    ok("Debugger setup complete.")


def deps(lang):
    """Install each language's third-party libraries into its own isolated environment, so versions
    are controlled per language in one place and never leak between courses:
        Python -> workspace/python/requirements.txt  into  workspace/python/.venv   (venv + pip)
        Node   -> workspace/node/package.json         into  workspace/node/node_modules (npm)
        PHP    -> workspace/php/composer.json          into  workspace/php/vendor   (Composer, if present)
        Java   -> MariaDB Connector/J jar                (kit tool)
    Edit the manifest to pin a different version, then run this again."""
    workspace()
    langs = [lang] if lang in ("python", "node", "java", "php") else ["python", "node", "java", "php"]
    for lg in langs:
        if lg == "python":
            req = path_of("workspace/python/requirements.txt")
            py = ensure_python_venv()
            step("pip install -r %s  (into the .venv)" % os.path.relpath(req, ROOT))
            r = run_native([py, "-m", "pip", "install", "--disable-pip-version-check",
                            "-r", req], timeout=600)
            (ok if r.returncode == 0 else note)(
                "Python libraries installed into workspace\\python\\.venv."
                if r.returncode == 0 else "pip reported:\n" + r.text)
        elif lg == "node":
            wd = path_of("workspace/node")
            step("npm install in %s" % os.path.relpath(wd, ROOT))
            r = run_native(node_npm() + ["install", "--no-audit", "--no-fund"], cwd=wd, timeout=600)
            (ok if r.returncode == 0 else note)(
                "Node libraries installed." if r.returncode == 0 else "npm reported:\n" + r.text)
        elif lg == "java":
            local = local_jar("mariadb-java-client")   # offline path: a jar dropped in downloads\
            if local:
                ver, fname = local
                step("Installing MariaDB Connector/J %s from downloads\\%s" % (ver, fname))
                install_tool("mysqlconnector",
                             {"version": ver, "file": fname, "urls": ["(local file)"], "trust": True})
                set_tool_version("mysqlconnector", ver)
                add_self_to_path(announce=False)
                ok("MariaDB Connector/J %s installed from your downloads folder." % ver)
            else:
                try:
                    step("Fetching the MariaDB Connector/J driver")
                    v = install_one_tool("mysqlconnector")
                    ok("MariaDB Connector/J %s is installed." % v)
                except StackError as e:
                    note("Could not fetch MariaDB Connector/J: %s" % e)
                    note("If Maven Central is blocked here, download "
                         "'mariadb-java-client-<version>.jar' from "
                         "https://mariadb.com/downloads/connectors/ (or Maven Central) on any machine, "
                         "drop it into the downloads\\ folder, and run: python stack.py deps java")
        elif lg == "php":
            cj = path_of("workspace/php/composer.json")
            if os.path.exists(cj):
                step("composer install in %s  (vendor/ is per-project)" %
                     os.path.relpath(path_of("workspace/php"), ROOT))
                try:
                    rc = composer_run(["install", "--no-progress"], cwd=path_of("workspace/php"))
                    (ok if rc == 0 else note)(
                        "PHP libraries installed into workspace\\php\\vendor."
                        if rc == 0 else "Composer exited with code %d." % rc)
                except StackError as e:
                    note("Composer could not run: %s" % e)
            else:
                ok("PHP needs no download: PDO_mysql is built into PHP (enabled in config/php.ini). "
                   "Add a workspace\\php\\composer.json to pull in Composer packages into vendor/.")


def demo_args(lang):
    """Build the command to run a workspace web-demo, compiling the Java one against the bundled
    MariaDB JDBC driver if needed. Raises a clear StackError if a runtime isn't installed."""
    if lang == "python":
        return [venv_python_in(active_env("python")) or venv_python() or sys.executable,
                path_of("workspace/python/web-demo/app.py")]
    if lang == "node":
        node = exe(tool_dir("node"), "node") if tool_dir("node") else "node"
        if tool_dir("node") is None and not shutil.which("node"):
            raise StackError("Node.js isn't installed. Run: python stack.py tools")
        return [node, "--no-warnings", path_of("workspace/node/web-demo/app.js")]
    if lang == "java":
        jdk = tool_dir("java")
        if not jdk:
            raise StackError("Java isn't installed. Run: python stack.py tools")
        jd = tool_dir("mysqlconnector")
        jars = glob.glob(os.path.join(jd, "**", "mariadb-java-client*.jar"), recursive=True) if jd else []
        if not jars:
            raise StackError("The MariaDB JDBC driver isn't installed. Run: python stack.py deps java")
        jar, demo = pick_jdbc_jar(jars), path_of("workspace/java/web-demo")
        src, cls = os.path.join(demo, "WebDemo.java"), os.path.join(demo, "WebDemo.class")
        if not os.path.exists(cls) or os.path.getmtime(src) > os.path.getmtime(cls):
            step("Compiling WebDemo.java")
            r = run_native([exe(jdk + "/bin", "javac"), "-cp", jar, src])
            if r.returncode != 0:
                raise StackError("Java demo did not compile:\n%s" % r.text)
        return [exe(jdk + "/bin", "java"), "-cp", jar + os.pathsep + demo, "WebDemo"]
    raise StackError("Unknown demo language: %s" % lang)


def demo_command(lang, action):
    """Start/stop/status for the workspace web-demo servers (Python :8090, Node :8091). These are
    standalone apps, run windowless in the background, separate from the Apache/MariaDB services."""
    workspace()
    if lang not in DEMO_PORTS:
        raise StackError("Usage: python stack.py demo <python|node|java> <start|stop|status>")
    if lang == "java":                     # the Java demo is a servlet on Tomcat, not standalone
        if action in ("status", ""):
            print("java demo (Tomcat): %s" % ("running on %s" % demo_url("java")
                                              if running("tomcat") else "stopped"))
            return
        if action == "stop":
            stop_tomcat()
            return
        if action != "start":
            raise StackError("Usage: python stack.py demo java <start|stop|status>")
        assert_not_exposed("The Java demo")
        deploy_java_tomcat()
        if running("tomcat"):          # reload so the freshly compiled servlet is picked up
            stop_tomcat()
        start_tomcat(runtime())
        ok("Java demo on Tomcat: %s  (stop with: python stack.py demo java stop)" % demo_url("java"))
        return
    port = demo_port(lang)
    key = "demo-" + lang
    if action in ("status", ""):
        pid = running(key)
        print("%s demo: %s" % (lang, "running (pid %s) on http://localhost:%d/" % (pid, port)
                               if pid else "stopped"))
        return
    if action == "stop":
        if not stop_demo(lang):
            note("%s demo was not running." % lang)
        return
    if action != "start":
        raise StackError("Usage: python stack.py demo <python|node|java> <start|stop|status>")
    if running(key):
        ok("%s demo already running on http://localhost:%d/" % (lang, port))
        return
    if port_listening(port):
        raise StackError("Port %d is already in use; stop whatever is on it first." % port)
    args = demo_args(lang)
    pid = start_background(key, args, env={"YAMP_DEMO_PORT": str(port)}).pid
    for _ in range(20):
        time.sleep(0.3)
        if not process_alive(pid):
            raise StackError("%s demo stopped at once.\n%s" % (lang, log_tail("%s-launch.log" % key)))
        if port_listening(port):
            ok("%s demo on http://localhost:%d/  (stop with: python stack.py demo %s stop)"
               % (lang, port, lang))
            return
    note("%s demo started (pid %s) but is not listening on %d yet." % (lang, pid, port))


HELP = """YAMP · Apache + MariaDB + PHP

  python stack.py setup [latest]    install the developer tools, same as "tools" ("start" installs the servers)
  python stack.py path              add Python + every installed tool to your PATH (Windows, no admin)
  python stack.py demo python|node|java start|stop   run a workspace web-demo server (no window)
  python stack.py nginx             test the Nginx configuration, then start Nginx (Stack 3)
  python stack.py shortcut          make YAMP.pyw double-clickable (per-user, no admin)
  python stack.py ui                control panel (one per kit: a second start shows the open one)
  python stack.py start | stop | restart | status
  python stack.py check             compare installed versions with the publishers
  python stack.py update php        patch PHP now (also: apache, mysql, phpmyadmin, cacert, all installed: all)
  python stack.py use 8.6           move to another PHP branch
  python stack.py rollback php      return to the version before the last update
  python stack.py shell             YAMP Shell: php, mysql, openssl, composer and the tools on the PATH
  python stack.py mysql             MariaDB client
  python stack.py password [reset]  show or replace the MariaDB root password
  python stack.py backup            dump all databases into data\\backups\\
  python stack.py import x.sql [db] load a dump, for example from XAMPP
  python stack.py doctor            look for common problems
  python stack.py tools [latest]    install the developer tools: Git, VSCodium, Node, Java 21 + 25, Tomcat,
                                    Nginx, Maven, Syft, Grype and more
  python stack.py tool <name> list|install|use VER   per-tool: versions + switch (multi-version)
  python stack.py deps python|node|java|php   install a language's libraries (MariaDB driver, ORM)
  python stack.py mvn <args>        run Maven (AppLocker-safe), e.g. mvn -f path\\pom.xml package
  python stack.py composer <args>   run Composer in the current folder, e.g. composer install
  python stack.py debug [off]       set up the debuggers (Xdebug, debugpy, VS Code) | turn Xdebug off
  python stack.py secure            security check: updates, end-of-life versions, known advisories
  python stack.py waf on|off|detect|block|status   Web Application Firewall (ModSecurity + OWASP CRS)
                                    add --trust if Apache Lounge has no published checksum
  python stack.py bom               write CycloneDX SBOM, CBOM and AIBOM into bom\\
  python stack.py help              show this list
"""


def run_command(command, rest):
    first = rest[0] if rest else ""
    second = rest[1] if len(rest) > 1 else ""
    third = rest[2] if len(rest) > 2 else ""
    if command == "setup":
        workspace()
        install_tools(latest=(first == "latest"))
        ok("Dev tools ready: " + ", ".join(TOOL_SPECS[n]["label"] for n in TOOL_SPECS if tool_version(n)))
        ok("Open the panel with 'python stack.py ui'. Start the web server when you need it: 'python stack.py start'.")
    elif command == "start":
        start_stack()
    elif command == "stop":
        stop_stack()
    elif command == "restart":
        restart_stack()
    elif command == "status":
        show_status()
    elif command == "check":
        show_table(["Component", "Installed", "Latest", "Status"], update_report())
        show_php_support()
    elif command == "update":
        workspace()
        update_all() if first == "all" else update_names([first or "php"])
    elif command == "use":
        use_php_branch(first)
    elif command == "rollback":
        undo_component(first)
    elif command == "shell":
        open_shell("shell")
    elif command == "mysql":
        open_shell("mysql")
    elif command == "password":
        reset_password() if first == "reset" else show_password()
    elif command == "backup":
        backup_database()
    elif command == "import":
        import_database(first, second)
    elif command == "path":
        add_self_to_path()
    elif command == "demo":
        demo_command(first, second)
    elif command == "shortcut":
        make_double_clickable()
    elif command == "doctor":
        doctor()
    elif command == "tool":
        tool_subcommand(first, second, third)
    elif command == "deps":
        deps(first)
    elif command in ("secure", "security", "cve"):
        security_check()
    elif command == "nginx":   # diagnose: show the config test, then start
        nb = nginx_bin()
        if not nb:
            raise StackError("Nginx is not installed. Run: python stack.py tool nginx install")
        write_nginx_conf(runtime())
        prefix = slash(path_of("run/nginx")) + "/"
        conf = slash(path_of("run/nginx/conf/nginx.conf"))
        step("nginx -t (configuration test)")
        print(run_native([nb, "-t", "-p", prefix, "-c", conf]).text)
        start_nginx()
    elif command == "debug":
        if first in ("off", "disable", "xdebug-off"):
            setup_xdebug(enable=False)
        elif first == "xdebug":
            setup_xdebug(enable=True)
        elif first == "debugpy":
            install_debugpy()
        else:
            setup_debuggers()
    elif command == "mvn":
        code = maven_run(rest)
        if code != 0:
            raise StackError("Maven exited with code %d" % code)
    elif command == "composer":
        code = composer_run(rest, os.getcwd())
        if code != 0:
            raise StackError("Composer exited with code %d" % code)
    elif command == "tools":
        workspace()
        install_tools(latest=(first == "latest"))
        ok("Tools ready: " + ", ".join(TOOL_SPECS[n]["label"] for n in TOOL_SPECS if tool_version(n)))
    elif command == "waf":
        waf_command(first, second)
    elif command == "bom":
        import tools.bom as bom
        bom.main()
    elif command == "ui":
        if first != "child" and relaunch_ui_windowless():
            return   # handed off to pythonw.exe; this console is free again
        run_ui()
    elif command in ("help", "-h", "--help"):
        print(HELP)
    else:
        print(HELP)
        raise StackError("Unknown command: " + command)


MENU = [("1", "Start", "start"), ("2", "Stop", "stop"), ("3", "Check for updates", "check"),
        ("4", "Update PHP now", "update php"), ("5", "Update everything", "update all"),
        ("6", "Roll back PHP", "rollback php"), ("7", "Show MariaDB password", "password"),
        ("8", "Back up databases", "backup"), ("9", "Command prompt", "shell"), ("0", "Exit", "")]


def menu():
    while True:
        print(CYAN + "\nYAMP · Apache + MariaDB + PHP" + RESET)
        show_status()
        for key, label, _ in MENU:
            print("  %s  %s" % (key, label))
        try:
            choice = input("Choose: ").strip()
        except EOFError:
            break
        if choice == "0":
            break
        item = [m for m in MENU if m[0] == choice]
        if not item:
            continue
        words = item[0][2].split()
        if not words:
            break
        try:
            run_command(words[0], words[1:])
        except StackError as e:
            print(RED + "ERROR: " + str(e) + RESET)


def main():
    for stream in (sys.stdout, sys.stderr):   # redirected output may use a code page without our symbols
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = sys.argv[1:]
    if "#" in args:   # a note copied along with the command: PowerShell drops it, Command Prompt does not
        args = args[:args.index("#")]
    if args:
        try:
            run_command(args[0], args[1:])
        except StackError as e:
            print(RED + "ERROR: " + str(e) + RESET)
            sys.exit(1)
        except KeyboardInterrupt:
            sys.exit(130)
    else:
        menu()


if __name__ == "__main__":
    main()
