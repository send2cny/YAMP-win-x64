#!/usr/bin/env python3
"""Build dist/yamp-*.zip from a clean checkout. Run by GitHub Actions; works on a PC too."""
import glob
import ntpath
import os
import re
import shutil
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import stack  # noqa: E402


# What a learner needs beside the programs. tests/smoke.py checks that the finished ZIP has all of it.
SHIPPED = ("stack.py", "YAMP.pyw", "SETUP.md", "README.md", "SECURITY.md", "DIRECTORY.md", "TOOLS-WALKTHROUGH.md",
           "LICENSE", "NOTICE", "versions.lock.json", "docs", "tools")

# component: (licence, source repository on GitHub, how the publisher names the tag of a version)
SOURCE = {
    "php": ("PHP License", "php/php-src", "php-{v}"),
    "apache": ("Apache-2.0", "apache/httpd", "{first}"),
    "mysql": ("GPL-2.0 (MariaDB)", "MariaDB/server", "mariadb-{v}"),
    "phpmyadmin": ("GPL-2.0", "phpmyadmin/phpmyadmin", "RELEASE_{under}"),
    "python": ("MIT (WinPython), PSF (Python)", "winpython/winpython", "{v}"),
    "git": ("GPL-2.0, and others for the MSYS2 tools in it", "git-for-windows/git", "v{v}"),
    "vscodium": ("MIT", "VSCodium/vscodium", "{v}"),
    "node": ("MIT", "nodejs/node", "v{v}"),
    "java": ("GPL-2.0 with Classpath Exception", "adoptium/jdk21u", "{v}"),
    "java25": ("GPL-2.0 with Classpath Exception", "adoptium/jdk25u", "{v}"),
    "tomcat": ("Apache-2.0", "apache/tomcat", "{v}"),
    "nginx": ("BSD-2-Clause", "nginx/nginx", "release-{v}"),
    "bouncycastle": ("MIT", "bcgit/bc-java", "r1rv{minor}"),
    "mysqlconnector": ("LGPL-2.1", "mariadb-corporation/mariadb-connector-j", "{v}"),
    "maven": ("Apache-2.0", "apache/maven", "maven-{v}"),
    "chromium": ("BSD-3-Clause and others", "ungoogled-software/ungoogled-chromium-windows", "{v}"),
    "syft": ("Apache-2.0", "anchore/syft", "v{v}"),
    "grype": ("Apache-2.0", "anchore/grype", "v{v}"),
    "modsecurity": ("Apache-2.0", "owasp-modsecurity/ModSecurity", "v{v}"),
    "crs": ("Apache-2.0", "coreruleset/coreruleset", "v{v}"),
}


def source_of(component, version):
    """(licence, address of the source code of exactly this version)"""
    if component == "cacert":   # a list of certificates: the file is its own source
        return "MPL-2.0", "https://curl.se/docs/caextract.html"
    licence, repo, tag = SOURCE[component]
    v = version[1:] if re.match(r"v\d", version) else version
    tag = tag.format(v=v, first=v.split("-")[0], under=v.replace(".", "_"), minor=(v.split(".") + [""])[1])
    return licence, "https://github.com/%s/tree/%s" % (repo, tag.replace("+", "%2B"))


def sources_page(bom):
    rows = ["# Third-party software in this ZIP", "",
            "YAMP itself is Apache-2.0 (see LICENSE). The programs under `runtime\\` are unchanged copies of their",
            "publishers' packages, each under its own licence. This table gives the source code of each version.", "",
            "| Component | Version | Licence | Source code | Package |", "|---|---|---|---|---|"]
    for b in sorted(bom, key=lambda b: (b["component"], b["version"])):
        licence, url = source_of(b["component"], b["version"])
        rows.append("| %s | %s | %s | <%s> | <%s> |" % (b["component"], b["version"], licence, url, b.get("url", "")))
    rows += ["", "Portable Git also contains MSYS2 programs (Bash and others, mostly GPL). Their source code is at",
             "<https://repo.msys2.org/msys/sources/> and <https://repo.msys2.org/mingw/sources/>.", "",
             "`runtime\\vcredist`, if present, is the Microsoft Visual C++ runtime, under Microsoft's licence terms.", ""]
    return "\n".join(rows)


RELEASE_INTRO = """Portable web-development and security-teaching kit for Windows 11 (64-bit). Python and all tools are inside.

1. Download the `yamp-*.zip` file below (not "Source code").
2. Right-click it > **Properties** > **Unblock**, then extract it to `C:\\dev`, so that `C:\\dev\\yamp\\stack.py` exists.
3. Follow **Step 3** in `SETUP.md`.

`SOURCES.md` in the ZIP lists the licence and the source code of every program in it.

"""


def newest_vcredist(dlls):
    """The folder of the newest runtime among paths like ...\\MSVC\\14.44.35112\\x64\\Microsoft.VC143.CRT\\x.dll"""
    best, best_ver = None, ()
    for dll in dlls:
        m = re.search(r"\\MSVC\\(\d+(?:\.\d+)*)\\", dll)
        ver = tuple(int(x) for x in m.group(1).split(".")) if m else ()
        if ver > best_ver:
            best, best_ver = ntpath.dirname(dll), ver
    return best


def gather_vcredist():
    # Include the newest Microsoft runtime from Visual Studio's redistributable folder,
    # so target PCs need no installer.
    if not stack.ON_WINDOWS:
        return
    roots = [p for p in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")) if p]
    best = newest_vcredist(dll for pf in roots for dll in glob.glob(
        pf + r"\Microsoft Visual Studio\*\*\VC\Redist\MSVC\14.*\x64\Microsoft.VC*.CRT\vcruntime140.dll"))
    if best:
        dst = stack.path_of("runtime/vcredist")
        stack.new_dir(dst)
        for dll in glob.glob(best + r"\*.dll"):
            shutil.copy(dll, dst)
        stack.ok("Visual C++ runtime from " + best)
    else:
        stack.note("No Visual C++ runtime found to include; target PCs will need vc_redist.x64.exe.")


def seal_sha256():
    # Record the SHA-256 of each shipped package so every later install verifies the download against it.
    lock_path = stack.path_of("versions.lock.json")
    lock = stack.read_json(lock_path)
    entries = list(lock["php"].values()) + list(lock["mysql"].values()) + [lock["apache"], lock["phpmyadmin"]]
    sealed = False
    markers = {}
    for m in glob.glob(stack.path_of("runtime") + "/*/*/.installed.json"):
        i = stack.read_json(m)
        markers[i["file"]] = i["sha256"]
    for e in entries:
        if not e.get("sha256") and e["file"] in markers:
            e["sha256"] = markers[e["file"]]
            sealed = True
    if sealed:
        stack.write_json(lock_path, lock)
    return lock


def _seal_section(lock, section, base):
    lock.setdefault(section, {})
    for m in glob.glob(stack.path_of(base) + "/*/*/.installed.json"):
        i = stack.read_json(m)
        lock[section][i["component"]] = {"version": i["version"], "file": i["file"],
                                         "sha256": i["sha256"], "urls": [i["url"]]}
    stack.write_json(stack.path_of("versions.lock.json"), lock)


def seal_tools(lock):
    _seal_section(lock, "tools", "runtime/tools")


def seal_waf(lock):
    _seal_section(lock, "waf", "runtime/waf")


def main():
    if os.path.exists(stack.path_of("data")):
        raise SystemExit("This copy has been used (data\\ exists). Build from a clean checkout "
                         "so no password or database is packaged.")
    gather_vcredist()
    stack.install_tools(with_python=True, strict=True)   # dev tools (WinPython bundled) - the primary package
    stack.install_stack()   # then the web server
    try:
        stack.install_waf()
    except Exception as e:
        stack.note("WAF not bundled: %s" % e)
    lock = seal_sha256()
    seal_tools(lock)
    seal_waf(lock)

    stack.step("Generating bills of materials")
    import tools.bom as bomgen
    bomgen.main()

    stack.step("Packaging")
    dist = stack.path_of("dist")
    staging = os.path.join(dist, "yamp")
    if os.path.exists(dist):
        shutil.rmtree(dist)
    stack.new_dir(staging)
    # .defaults now holds the shipped templates and the welcome/health app (old app\ + defaults\).
    for x in (".defaults", "runtime", "bom"):
        src = stack.path_of(x)
        if os.path.exists(src):
            shutil.copytree(src, os.path.join(staging, x))
    for x in SHIPPED:
        src = os.path.join(stack.ROOT, x)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(staging, x), ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy(src, staging)

    bom = [stack.read_json(m) for m in glob.glob(staging + "/runtime/**/.installed.json", recursive=True)]
    stack.write_json(os.path.join(staging, "manifest.json"), bom)
    stack.write_text(os.path.join(staging, "SOURCES.md"), sources_page(bom))

    name = "yamp-php%s-win-x64.zip" % stack.active_version("php")
    zip_path = os.path.join(dist, name)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(staging):
            for f in files:
                full = os.path.join(root, f)
                zf.write(full, os.path.relpath(full, dist))
    shutil.rmtree(staging)
    stack.write_text(zip_path + ".sha256", "%s  %s\n" % (stack.file_hash(zip_path, "sha256"), name))
    shutil.copy(stack.path_of("versions.lock.json"), dist)
    if os.path.exists(stack.path_of("bom")):
        shutil.copytree(stack.path_of("bom"), os.path.join(dist, "bom"), dirs_exist_ok=True)
    notes = ["| Component | Version | SHA-256 of source file |", "|---|---|---|"]
    notes += ["| %s | %s | `%s` |" % (b["component"], b["version"], b["sha256"]) for b in bom]
    stack.write_text(os.path.join(dist, "notes.md"), RELEASE_INTRO + "\n".join(notes) + "\n")
    stack.ok(zip_path)


if __name__ == "__main__":
    main()
