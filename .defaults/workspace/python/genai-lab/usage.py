"""Who used the most tokens? Run  python lab.py --attack consumption  first.

    python usage.py top --window 6h
    python usage.py top --window 6h --defended
"""
import argparse
import collections
import csv
import os
import re
import sys
import time

LOGS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")


def window(text):
    m = re.match(r"^(\d+)([mhd])$", text)
    if not m:
        raise argparse.ArgumentTypeError("use a number and m, h or d, for example 6h")
    return int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]


def main():
    p = argparse.ArgumentParser(description="Token use per API key, highest first.")
    p.add_argument("command", choices=["top"])
    p.add_argument("--window", type=window, default="6h", help="for example 30m, 6h or 1d")
    p.add_argument("--defended", action="store_true", help="the defended run")
    argv = sys.argv[1:] + ["#"]   # Command Prompt passes on a note copied with the command
    a = p.parse_args(argv[:argv.index("#")])
    path = os.path.join(LOGS, "defended" if a.defended else "", "usage.csv")
    if not os.path.exists(path):
        raise SystemExit("No usage recorded yet. Run: python lab.py --attack consumption")
    reqs, tokens = collections.Counter(), collections.Counter()
    with open(path, newline="") as f:
        for t, key, n, used in csv.reader(f):
            if float(t) >= time.time() - a.window:
                reqs[key] += int(n)
                tokens[key] += int(used)
    for key, used in tokens.most_common():
        print("key=%-11s tokens=%-12s reqs=%-8s avg_prompt=%s tokens"
              % (key, format(used, ","), format(reqs[key], ","), format(used // reqs[key], ",")))


if __name__ == "__main__":
    main()
