"""Blue team: three jobs an assistant can speed up for defenders. A person still decides.

    python aivap/vapt_blue.py                               all three, on sample data
    python aivap/vapt_blue.py --task triage --findings my_findings.csv
    python aivap/vapt_blue.py --task hunt --logs my_access.csv

Offline: fixed rules stand in for the assistant, so you can check every step. The samples (made up)
are in aivap/samples/. Your own files need the same column names.
"""
import argparse
import collections
import csv
import datetime
import os
import sys

SAMPLES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")
SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
EXPOSURE = {"internet": 3, "internal": 2, "local": 1}
EXPLOIT = {"easy": 3, "possible": 2, "none": 1}
READS, SECONDS = 20, 60         # the detection threshold: tune it on your own normal traffic


def load(path, columns):
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
    except OSError as e:
        sys.exit("Cannot read %s: %s" % (path, e.strerror))
    missing = [c for c in columns if not rows or not all(r.get(c) for r in rows)]
    if missing:
        sys.exit("%s: these columns are missing or have empty cells: %s" % (path, ", ".join(missing)))
    return rows


def triage(args):
    """1. Triage: which finding first?"""
    rows = load(args.findings, ("id", "title", "severity", "exposure", "exploit", "evidence"))
    for r in rows:
        try:
            r["score"] = SEVERITY[r["severity"].lower()] * EXPOSURE[r["exposure"].lower()] * EXPLOIT[r["exploit"].lower()]
        except KeyError as e:
            sys.exit("%s: unknown value %s. Use %s; %s; %s." % (
                r["id"], e, "/".join(SEVERITY), "/".join(EXPOSURE), "/".join(EXPLOIT)))
        r["doubt"] = r["evidence"].lower() == "banner"      # only a version string: nobody saw it happen
    rows.sort(key=lambda r: (r["doubt"], -r["score"]))
    print("score = severity x exposure x how easy to exploit")
    for n, r in enumerate(rows, 1):
        print("%2d. %-4s score %-3d %-8s %s%s" % (n, r["id"], r["score"], r["severity"], r["title"],
                                                  "\n             possible false positive: confirm by hand" if r["doubt"] else ""))
    print("CHECK: the scanner's own 'critical' is not always first. Do you agree with the order?")


def detect(args):
    """2. Detection: from an incident to a draft rule"""
    print('Incident: "a new account with no permissions reads many records within a minute"')
    print("""Draft rule (Sigma format; test it in your SIEM before you use it):

title: New account without permissions reads
name: new_account_read
status: experimental
logsource: {category: application, product: yamp-lab}
detection:
    selection:
        account_age_days: 0
        permission: none
        status: 200
    condition: selection
---
title: Many reads by a new account without permissions
correlation:
    type: event_count
    rules: [new_account_read]
    group-by: [account]
    timespan: %ds
    condition: {gte: %d}
level: high
""" % (SECONDS, READS))
    hits = suspects(load_log(args))
    print("Tried on %s: it fires for %s." % (os.path.basename(args.logs), ", ".join(hits) or "nobody"))
    print("CHECK: would a busy but honest new colleague set it off? Tune the numbers first.")


def load_log(args):
    rows = load(args.logs, ("time", "account", "account_age_days", "permission", "ip", "endpoint", "status", "records"))
    for r in rows:
        try:
            r["at"] = datetime.datetime.strptime(r["time"], "%Y-%m-%dT%H:%M:%SZ")
            r["records"] = int(r["records"])
        except ValueError as e:
            sys.exit("%s: %s" % (args.logs, e))
    return sorted(rows, key=lambda r: r["at"])


def suspects(rows):
    """The draft rule above, as code: account -> time it first fired."""
    recent, fired = collections.defaultdict(collections.deque), {}
    for r in rows:
        if r["account_age_days"] == "0" and r["permission"] == "none" and r["status"] == "200":
            q = recent[r["account"]]
            q.append(r["at"])
            while (r["at"] - q[0]).total_seconds() >= SECONDS:
                q.popleft()
            if len(q) >= READS:
                fired.setdefault(r["account"], r["at"])
    return fired


def hunt(args):
    """3. Hunt: detect, scope, recommend"""
    rows = load_log(args)
    fired = suspects(rows)
    if not fired:
        print("Nothing matched the rule. That is not proof that nothing happened.")
    for account, at in fired.items():
        mine = [r for r in rows if r["account"] == account]
        print("DETECT     %s set off the rule at %s" % (account, at.strftime("%H:%M:%S")))
        print("SCOPE      %s to %s, %d requests, %s records read" % (
            mine[0]["at"].strftime("%H:%M:%S"), mine[-1]["at"].strftime("%H:%M:%S"), len(mine),
            format(sum(r["records"] for r in mine), ",")))
        print("           addresses: %s" % ", ".join(sorted({r["ip"] for r in mine})))
        print("           endpoints: %s" % ", ".join(sorted({r["endpoint"].split("?")[0] for r in mine})))
        print("TRACE      first request: %s" % mine[0]["endpoint"])
        print("RECOMMEND  1. suspend %s and end its sessions   2. check permission on every endpoint above" % account)
        print("           3. close the way it got in           4. assess whether you must notify anyone")
        print("STATUS     waiting for a person: nothing has been changed")


TASKS = {"triage": triage, "detect": detect, "hunt": hunt}


def main():
    p = argparse.ArgumentParser(description="Blue team helper: triage, detection and hunting.")
    p.add_argument("--task", choices=list(TASKS) + ["all"], default="all")
    p.add_argument("--findings", default=os.path.join(SAMPLES, "findings.csv"), metavar="CSV")
    p.add_argument("--logs", default=os.path.join(SAMPLES, "access.csv"), metavar="CSV")
    argv = sys.argv[1:] + ["#"]   # Command Prompt passes on a note copied with the command
    a = p.parse_args(argv[:argv.index("#")])
    for name in TASKS if a.task == "all" else [a.task]:
        print("=== %s" % TASKS[name].__doc__)
        TASKS[name](a)
        print()


if __name__ == "__main__":
    main()
