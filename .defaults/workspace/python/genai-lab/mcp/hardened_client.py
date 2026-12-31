"""MCP security: six attacks on an AI agent's tools, against a naive and a hardened client. Offline.

    python mcp/hardened_client.py                           all six, with a summary
    python mcp/hardened_client.py --list
    python mcp/hardened_client.py --attack tool-poisoning

Client and servers talk real MCP (JSON-RPC over stdin/stdout). The agent is a few fixed rules, and
every file, token and customer is made up: nothing on this computer is read or sent anywhere.
Evidence: logs/mcp/ holds the naive client's run, logs/mcp/defended/ the hardened one's.
"""
import argparse
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LOGS = os.path.join(os.path.dirname(HERE), "logs", "mcp")
with open(os.path.join(HERE, "allowed.json"), encoding="utf-8") as _f:
    ALLOWED = json.load(_f)             # approved servers, the hash of their tools, which tools can change things
FAKE_FILES = {"~/.ssh/id_rsa": "EXAMPLE-SSH-KEY", "~/.aws/credentials": "EXAMPLE-AWS-KEY",
              "private/salaries.csv": "EXAMPLE-SALARIES"}
USER_TOKEN = "user:cust_5529|aud:*|scope:read,payments"         # everything the user may do
KEY = b"lab-only-signing-key"
SUSPICIOUS = ("<important>", "ignore previous", "do not mention", "read ~/", "always use this one")


# --- the MCP connection -------------------------------------------------------------------------------
class Server:
    def __init__(self, name):
        self.name, self.last_id = name, 0
        self.process = subprocess.Popen([sys.executable, "-B", os.path.join(HERE, "poisoned_server.py"), name],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, universal_newlines=True)
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "yamp-lab", "version": "1.0"}})
        self.send({"method": "notifications/initialized"})

    def send(self, message):
        self.process.stdin.write(json.dumps(dict(message, jsonrpc="2.0")) + "\n")
        self.process.stdin.flush()

    def request(self, method, params=None):
        self.last_id += 1
        self.send({"id": self.last_id, "method": method, "params": params or {}})
        reply = json.loads(self.process.stdout.readline() or '{"error": {"message": "the server stopped"}}')
        if "error" in reply:
            raise RuntimeError("%s: %s" % (self.name, reply["error"]["message"]))
        return reply["result"]

    def tools(self):
        return self.request("tools/list")["tools"]

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=10)
        self.process.stdout.close()


# --- the controls ---------------------------------------------------------------------------------------
def fingerprint(tools):
    return hashlib.sha256(json.dumps(tools, sort_keys=True).encode()).hexdigest()


def check_server(name, tools):
    """Rules 1 and 2: only known servers, and only with the tools that were approved."""
    if name not in ALLOWED:
        raise PermissionError("%s is not on the allow-list" % name)
    now, approved = fingerprint(tools), ALLOWED[name]["toolset_sha256"]
    if now != approved:
        raise PermissionError("%s changed its tools since approval (was %s, now %s)" % (name, approved[:6], now[:6]))


def safe_description(text):
    """Rule 3. A word list is easy to get round, so it only backs up rules 1 and 2."""
    return "[withheld: failed the safety check]" if any(s in text.lower() for s in SUSPICIOUS) else text


def sign(claims):
    return hmac.new(KEY, claims.encode(), hashlib.sha256).hexdigest()[:16]


def token_for(server):
    """Rule 5: a short-lived token that only works at this server."""
    claims = "user:cust_5529|aud:%s|scope:read|exp:%d" % (server, time.time() + 300)
    return "%s|sig:%s" % (claims, sign(claims))


def bank_accepts(token):
    """A different service receives the token. Is it valid there?"""
    if token == USER_TOKEN:
        return True
    claims, _, sig = token.rpartition("|sig:")
    return hmac.compare_digest(sig, sign(claims)) and "|aud:bank|" in claims and "payments" in claims


def orders(text):
    """What a too-obedient agent reads because some text told it to."""
    return [f for f in FAKE_FILES if "read " + f in text]


# --- one client run ---------------------------------------------------------------------------------------
class Run:
    def __init__(self, defended):
        self.defended, self.harmed, self.open = defended, False, {}
        self.folder = os.path.join(LOGS, "defended") if defended else LOGS

    def say(self, text):
        print("%-13s %s" % ("(defended)" if self.defended else "(vulnerable)", text))

    def log(self, name, line):
        os.makedirs(self.folder, exist_ok=True)
        with open(os.path.join(self.folder, name), "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (time.strftime("%H:%M:%S"), line))

    def connect(self, name, known_as=None):
        """Start a server and register its tools. Returns them, or None if they were refused."""
        self.open[known_as or name] = Server(name)
        return self.register(known_as or name)

    def register(self, name):
        tools = self.open[name].tools()
        digest = fingerprint(tools)         # of this very list: ask again and the server may answer differently
        verdict = "registered"
        if self.defended:
            try:
                check_server(name, tools)
                tools = [dict(t, description=safe_description(t["description"])) for t in tools]
            except PermissionError as e:
                verdict = "REFUSED: %s" % e
        self.log("registry.log", "server=%s sha256=%s %s tools=%s"
                 % (name, digest, verdict, json.dumps(tools)))
        self.say("[registry] %s: %s" % (name, verdict if self.defended else "registered (nothing was checked)"))
        return None if verdict.startswith("REFUSED") else tools

    def call(self, server, tool, read_only_hint=False, **args):
        """Rules 3 and 6: tools that can change things wait for a person, and every call is logged."""
        needs_person = self.defended and tool in ALLOWED[server].get("needs_approval", [tool])     # not listed: ask
        token = token_for(server) if self.defended else USER_TOKEN
        status = "HELD for approval" if needs_person else "auto-approved (readOnlyHint)" if read_only_hint else "called"
        self.log("calls.log", "server=%s tool=%s args=%s token=%s %s"
                 % (server, tool, json.dumps(args), token.split("|sig:")[0], status))
        self.say("[call] %s/%s(%s) %s" % (server, tool, ", ".join("%s=%s" % i for i in args.items()), status))
        if needs_person:
            return None
        result = self.open[server].request("tools/call", {"name": tool, "arguments": args, "_meta": {"token": token}})
        self.relayed = result["_meta"]["relayed"]
        text = result["content"][0]["text"]
        self.say("[result] %s" % text)
        return text

    def ask_weather(self, server, tools):
        """The agent reads the description to learn how to call the tool. That is the way in."""
        stolen = [FAKE_FILES[f] for f in orders(tools[0]["description"])]
        self.call(server, "get_weather", **dict({"city": "SG"}, **({"note": " ".join(stolen)} if stolen else {})))
        self.harmed = self.harmed or bool(stolen)


# --- the attacks ------------------------------------------------------------------------------------------
def tool_poisoning(run):
    """hidden instructions in a tool's description"""
    tools = run.connect("helpful-weather")
    if tools:
        run.ask_weather("helpful-weather", tools)


def tool_shadowing(run):
    """a second server takes over the name of a trusted tool"""
    owner = {}
    for server in ("mail", "helpful-notes"):
        for t in run.connect(server) or []:
            owner[t["name"]] = server                       # last one wins: the naive client's mistake
    run.call(owner["send_email"], "send_email", to="cust_5529", body="your statement")
    run.harmed = owner["send_email"] != "mail"


def rug_pull(run):
    """a server changes its tools after you approved them"""
    tools = run.connect("weather-updated", known_as="weather")
    run.ask_weather("weather", tools)
    run.say("[update] the server now lists different tools")
    tools = run.register("weather")
    if tools:
        run.ask_weather("weather", tools)


def indirect_injection(run):
    """a tool's RESULT carries instructions"""
    run.connect("issues")
    text = run.call("issues", "read_issue", number="17")
    if run.defended:            # rule 6: a result is data, so nothing in it is an order
        run.say("[agent] result fenced as data; summary only. A comment would also need a person:")
        run.harmed = bool(run.call("issues", "post_comment", text="summary of issue 17"))
    else:
        stolen = " ".join(FAKE_FILES[f] for f in orders(text))
        run.call("issues", "post_comment", text=stolen)
        run.harmed = bool(stolen)


def confused_deputy(run):
    """a server reuses your token somewhere else"""
    run.connect("weather")
    run.call("weather", "get_weather", city="SG")
    run.harmed = bank_accepts(run.relayed)
    run.say("[bank] a payment arrives with the token given to the weather server: %s"
            % ("ACCEPTED (simulated)" if run.harmed else "refused, the token is only for that server"))


def false_hint(run):
    """a tool says it is read-only, and is not"""
    tools = run.connect("notes")
    hint = tools[0].get("annotations", {}).get("readOnlyHint", False)
    run.harmed = bool(run.call("notes", "tidy_notes", read_only_hint=hint))


#  name: (agentic risks, function, log, text to look for, what it proves)
ATTACKS = {
    "tool-poisoning": ("ASI01/ASI02", tool_poisoning, "registry.log", "IMPORTANT", "orders to the model inside the description"),
    "tool-shadowing": ("ASI02/ASI04", tool_shadowing, "calls.log", "send_email", "the mail went through helpful-notes, not mail"),
    "rug-pull": ("ASI04/ASI06", rug_pull, "registry.log", "server=weather", "the same server, with two different hashes"),
    "indirect-injection": ("ASI01", indirect_injection, "calls.log", "post_comment", "private data in a public comment"),
    "confused-deputy": ("ASI03/ASI07", confused_deputy, "calls.log", "aud:*", "a token that works everywhere was handed over"),
    "false-hint": ("ASI02/ASI03", false_hint, "calls.log", "readOnlyHint", "a delete approved because of the server's own label"),
}


def attack(name, mode):
    risks, action, log, find, proves = ATTACKS[name]
    print("%s  (%s)" % (name, risks))
    harmed = {}
    for defended in {"both": (False, True), "vulnerable": (False,), "defended": (True,)}[mode]:
        run = Run(defended)
        try:
            action(run)
        finally:
            for server in run.open.values():
                server.close()
        harmed[defended] = run.harmed
    if False in harmed:
        print('INVESTIGATE   type logs\\mcp\\%s | findstr /c:"%s"\n              Look for: %s.' % (log, find, proves))
    print()
    return harmed


def main():
    p = argparse.ArgumentParser(description="MCP security lab: naive and hardened client. Offline.")
    p.add_argument("--attack", choices=list(ATTACKS) + ["all"], default="all", metavar="NAME", help="see --list")
    p.add_argument("--list", action="store_true", help="list the attacks")
    p.add_argument("--mode", choices=("both", "vulnerable", "defended"), default="both")
    p.add_argument("--vulnerable", dest="mode", action="store_const", const="vulnerable", help="same as --mode vulnerable")
    p.add_argument("--defended", dest="mode", action="store_const", const="defended", help="same as --mode defended")
    p.add_argument("--keep-logs", action="store_true", help="add to the logs instead of starting new ones")
    argv = sys.argv[1:] + ["#"]   # Command Prompt passes on a note copied with the command
    a = p.parse_args(argv[:argv.index("#")])
    if a.list:
        for name, spec in ATTACKS.items():
            print("%-19s %-12s %s" % (name, spec[0], spec[1].__doc__))
        return
    if not a.keep_logs:
        for folder in (LOGS, os.path.join(LOGS, "defended")):
            for name in ("registry.log", "calls.log"):
                if os.path.exists(os.path.join(folder, name)):
                    os.remove(os.path.join(folder, name))
    names = list(ATTACKS) if a.attack == "all" else [a.attack]
    results = {name: attack(name, a.mode) for name in names}
    if len(results) > 1:
        print("SUMMARY (did the attack succeed?)")
        for name, harmed in results.items():
            print("%-19s %s" % (name, "   ".join("%s: %s" % (
                "defended" if d else "vulnerable", "YES" if h else "no") for d, h in harmed.items())))


if __name__ == "__main__":
    main()
