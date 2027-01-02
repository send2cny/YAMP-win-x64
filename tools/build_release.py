#!/usr/bin/env python3
"""Build dist/yamp-*.zip from a clean checkout. Run by GitHub Actions; works on a PC too."""
import glob
import os
import shutil
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import stack  # noqa: E402


# The whole release: YAMP itself and nothing from other publishers. Each PC downloads the programs from
# their publishers during setup, so that the release does not redistribute them.
SHIPPED = ("stack.py", "YAMP.pyw", "SETUP.md", "README.md", "SECURITY.md", "DIRECTORY.md", "TOOLS-WALKTHROUGH.md",
           "LICENSE", "NOTICE", "versions.lock.json", "docs", "tools", ".defaults",
           "runtime/winpy/_PASTE-WINPYTHON-HERE.txt")

RELEASE_INTRO = """Portable web-development and security-teaching kit for Windows 11 (64-bit).

1. Download `yamp-kit.zip` below (not "Source code").
2. Right-click it > **Properties** > **Unblock**, then extract it to `C:\\dev`, so that `C:\\dev\\yamp\\stack.py` exists.
3. Follow `SETUP.md` from **Step 2**. Setup downloads the programs from their publishers, so it needs internet.

The ZIP contains only YAMP. It was tested with these versions:

"""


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
    stack.install_tools(with_python=True, strict=True)   # dev tools and WinPython, to test with
    stack.install_stack()   # then the web server
    try:
        stack.install_waf()
    except Exception as e:
        stack.note("WAF not installed: %s" % e)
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
    for x in SHIPPED:
        src, dst = os.path.join(stack.ROOT, x), os.path.join(staging, x)
        if os.path.isdir(src):
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "logs"))
        else:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy(src, dst)

    bom = [stack.read_json(m) for m in glob.glob(stack.path_of("runtime") + "/**/.installed.json", recursive=True)]
    name = "yamp-kit.zip"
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
