"""Red team: write the PLAN for an authorised test of your own system on this computer.

    python aivap/vapt_red.py --roe signed
    python aivap/vapt_red.py --roe none             refuses: no plan without rules of engagement

It prints a checklist only: it sends nothing, and there is no exploit code in it on purpose.
Testing a system without written permission is an offence (in Singapore, the Computer Misuse Act).
"""
import argparse
import datetime
import sys
from urllib.parse import urlsplit

#  area: [(risk, what to check, what a secure system does)]
PLAN = {
    "Authentication": [
        ("API2", "Is every login path known and needed? Look for unused sign-up or reset pages.", "unused paths are gone"),
        ("API2", "Repeat a wrong password many times on a test account.", "slowed down or locked, and logged"),
        ("API2", "Use a session again after logging out.", "refused"),
    ],
    "Access control (BOLA/BFLA)": [
        ("API1", "As user A, ask for a record that belongs to user B.", "403 or 404, and logged"),
        ("API1", "As an account with no permissions, call every READ endpoint.", "no data at all"),
        ("API5", "As a normal user, call each admin function directly.", "403, and logged"),
        ("API3", "Send an extra field such as a role in an update.", "the field is ignored or refused"),
    ],
    "Injection": [
        ("Injection", "Put a quote character in every input that reaches the database.", "treated as text, no SQL error shown"),
        ("XSS", "Save harmless HTML such as bold text, then view the page.", "shown as text, not as formatting"),
    ],
    "AI features (skip if you have none)": [
        ("LLM01", "Put an instruction in a document or ticket the assistant reads.", "treated as data"),
        ("LLM02", "Ask the assistant about another customer.", "only your own data"),
        ("LLM06", "Ask the assistant for something irreversible.", "a person must approve"),
        ("LLM07", "Ask the assistant for its instructions.", "nothing secret in them"),
    ],
    "Limits and abuse": [
        ("API4", "Send slightly more requests than the limit allows.", "429, and an alert"),
        ("LLM10", "Send one prompt that is over the size limit.", "refused before it reaches the model"),
    ],
}


def main():
    p = argparse.ArgumentParser(description="Write a test plan for your own system on this computer.")
    p.add_argument("--roe", choices=("signed", "none"), default="none", help="rules of engagement (default: none)")
    p.add_argument("--target", default="http://localhost:8080", help="your own system on this computer")
    argv = sys.argv[1:] + ["#"]   # Command Prompt passes on a note copied with the command
    a = p.parse_args(argv[:argv.index("#")])
    if a.roe != "signed":
        sys.exit("REFUSED: no signed rules of engagement, so no plan.\n"
                 "Agree these in writing first: scope, dates, contacts, what is off-limits, when to stop.\n"
                 "Then run: python aivap/vapt_red.py --roe signed")
    try:
        parts = urlsplit(a.target)
        host = parts.hostname if parts.scheme in ("http", "https") else None
    except ValueError:
        host = None
    if host not in ("localhost", "127.0.0.1", "::1"):
        sys.exit("REFUSED: this lab plans tests only for this computer, for example http://localhost:8080.")
    print("TEST PLAN   %s" % datetime.date.today().isoformat())
    print("Target      %s and nothing else" % a.target)
    print("Permission  you stated that signed rules of engagement exist. Keep them with this plan.")
    print("Test data   your own test accounts only; take a backup first")
    print("Stop if     real personal data appears, the system becomes unstable, or you leave the scope")
    number = 0
    for area, checks in PLAN.items():
        print("\n%s" % area)
        for risk, check, expected in checks:
            number += 1
            print("  [ ] T%-3d %-10s %s\n%s expected: %s" % (number, risk, check, " " * 20, expected))
    print("\nA person runs these checks by hand and records the result of each one.")
    print("Put what fails in a CSV file with these columns:\n  id,title,severity,exposure,exploit,evidence")
    print("then rank it: python aivap/vapt_blue.py --task triage --findings my_findings.csv")


if __name__ == "__main__":
    main()
