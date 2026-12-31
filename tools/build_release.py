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
    for x in ("stack.py", "versions.lock.json", "README.md", "LICENSE", "NOTICE"):
        shutil.copy(stack.path_of(x), staging)
    shutil.copytree(stack.path_of("tools"), os.path.join(staging, "tools"))

    bom = [stack.read_json(m) for m in glob.glob(staging + "/runtime/**/.installed.json", recursive=True)]
    stack.write_json(os.path.join(staging, "manifest.json"), bom)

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
    stack.write_text(os.path.join(dist, "notes.md"), "\n".join(notes))
    stack.ok(zip_path)


if __name__ == "__main__":
    main()
