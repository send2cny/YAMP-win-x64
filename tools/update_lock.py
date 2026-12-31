#!/usr/bin/env python3
"""Refresh versions.lock.json from the publishers. Run daily by GitHub Actions; safe by hand."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import stack  # noqa: E402

LOCK = stack.path_of("versions.lock.json")
changes, problems = [], []


def update_entry(parent, key, label, latest):
    old = parent.get(key, {})
    try:
        new = latest()
    except Exception as e:
        problems.append("%s: %s" % (label, e))
        return
    if stack.compare_version(new["version"], old.get("version", "0")) > 0:
        parent[key] = new
        changes.append("%s %s -> %s" % (label, old.get("version", "0"), new["version"]))


def main():
    lock = stack.read_json(LOCK)
    for b in list(lock["php"].keys()):
        update_entry(lock["php"], b, "PHP", lambda b=b: stack.latest_php(b))
    php_failed = len(problems) > 0
    update_entry(lock, "apache", "Apache", stack.latest_apache)
    for b in list(lock["mysql"].keys()):
        update_entry(lock["mysql"], b, "MariaDB", lambda b=b: stack.latest_mariadb(b))
    update_entry(lock, "phpmyadmin", "phpMyAdmin", stack.latest_phpmyadmin)
    lock.setdefault("tools", {})
    for tname, spec in stack.TOOL_SPECS.items():
        update_entry(lock["tools"], tname, spec["label"], lambda t=tname: stack.latest_tool(t))
    lock.setdefault("waf", {})
    update_entry(lock["waf"], "modsecurity", "ModSecurity", stack.latest_modsecurity)
    update_entry(lock["waf"], "crs", "OWASP CRS", stack.latest_crs)

    if changes:
        stack.write_json(LOCK, lock)
    report = ["## Version check"] + ["- " + c for c in changes]
    if not changes:
        report.append("No new versions.")
    report += ["- Could not check " + p for p in problems]
    print("\n".join(report))

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(report) + "\n")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="ascii") as fh:
            fh.write("changed=%s\n" % ("true" if changes else "false"))
    if os.environ.get("GITHUB_ACTIONS"):
        for p in problems:
            print("::warning::Could not check " + p.replace("\n", " "))
    # PHP is the point of this check, so failing to read its versions must be noticed.
    sys.exit(1 if php_failed else 0)


if __name__ == "__main__":
    main()
