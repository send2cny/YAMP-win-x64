"""A small web check (DAST baseline) of your own site on this computer. Python only: nothing to install.

    python aivap/web_check.py http://localhost:8088/
    python aivap/web_check.py http://localhost:8080/code/php/vulnerable-demo/
    python aivap/web_check.py http://localhost:8088/ --cookie "NAME=value"      pages behind your login

It opens the site's pages like a browser would and reports missing protections. In each search field or
link parameter it tries a few small values: a quote (SQL error?), a condition that is true and one that
is false (different answers? then the database obeyed the input), and a bold tag (shown as HTML?).
It never submits POST forms, and it refuses any address that is not this computer.

It finds the common mistakes only. A clean report does not prove that a site is secure: it cannot judge
access control (whose record is this?), and a full scanner such as OWASP ZAP tests far more.
Results: web-report.html, and web-findings.csv for  python aivap/vapt_blue.py --task triage --findings web-findings.csv
"""
import argparse
import collections
import csv
import datetime
import html
import html.parser
import http.client
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

PAGES, PROBES, BYTES = 40, 40, 2000000          # keep it small: a baseline, not a load test
LOCAL = ("localhost", "127.0.0.1", "::1")
SKIP = re.compile(r"log-?out|sign-?out|delete|remove|reset|/__stack", re.I)      # links that may change something
SQL_ERROR = re.compile(r"SQL syntax|SQLSTATE|mysqli?_|MariaDB server version|sqlite3?\.\w*Error|unrecognized token"
                       r"|ORA-\d{5}|Unclosed quotation mark|PG::|syntax error at or near", re.I)
MARK = 'yamp7<b>"'

#  title: (severity, exploit, the control that fixes it)
RULES = {
    "Database obeys the input (SQL injection)": ("critical", "easy", "Prepared statements. Never build SQL from input."),
    "SQL error after a quote (SQL injection)": ("critical", "easy", "Prepared statements. Never build SQL from input."),
    "Input shown as HTML (reflected XSS)": ("high", "easy", "Escape on output, for example htmlspecialchars()."),
    "Server error after a quote": ("medium", "possible", "Validate the input and handle the error."),
    "POST form without a CSRF token": ("medium", "possible", "Add a secret token to each form and check it on the server."),
    "No Content-Security-Policy": ("medium", "possible", "Send a Content-Security-Policy header."),
    "Page can be framed (clickjacking)": ("medium", "possible", "Send frame-ancestors in the CSP, or X-Frame-Options."),
    "Cookie readable by scripts (no HttpOnly)": ("medium", "possible", "Set HttpOnly on session cookies."),
    "Cookie without SameSite": ("low", "possible", "Set SameSite=Lax or Strict."),
    "No X-Content-Type-Options": ("low", "possible", "Send X-Content-Type-Options: nosniff."),
    "No Referrer-Policy": ("low", "none", "Send a Referrer-Policy header."),
    "Folder contents are listed": ("medium", "easy", "Turn directory listing off."),
    "Software version shown in a header": ("low", "none", "Hide the version (ServerTokens Prod, expose_php = Off)."),
}


class Page(html.parser.HTMLParser):
    """Collects the links and forms of one page."""

    def __init__(self, text):
        super().__init__()
        self.links, self.forms, self.form = [], [], None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "a" and "href" in a:
            self.links.append(a["href"])
        elif tag == "form":
            self.form = {"method": a.get("method", "get").lower(), "action": a.get("action", ""), "fields": {}, "token": False}
            self.forms.append(self.form)
        elif tag in ("input", "textarea", "select") and self.form and a.get("name"):
            self.form["fields"][a["name"]] = a.get("value", "")
            if a.get("type", "").lower() == "hidden" and re.search("csrf|token|nonce", a["name"], re.I):
                self.form["token"] = True

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):          # the caller follows it, and only on this computer
        return None


class Check:
    def __init__(self, start, cookie=None):
        self.start, self.cookie = start, cookie
        self.found = collections.OrderedDict()
        self.seen, self.tried, self.blocked, self.requests = set(), set(), 0, 0
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect).open

    def get(self, url):
        headers = {"User-Agent": "yamp-web-check"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        self.requests += 1
        try:
            r = self.open(urllib.request.Request(url, headers=headers), timeout=15)
        except urllib.error.HTTPError as e:
            r = e
        with r:
            return r.status, r.headers, r.read(BYTES).decode("utf-8", "replace")

    def add(self, title, where):
        self.found.setdefault(title, [])
        if where not in self.found[title]:
            self.found[title].append(where)

    def inside(self, base, link):
        """The address of a link if it stays on the same site, else None."""
        try:
            u = urllib.parse.urlsplit(urllib.parse.urljoin(base, link.strip()))
            port = u.port
        except ValueError:
            return None
        s = urllib.parse.urlsplit(self.start)
        folder = s.path.rsplit("/", 1)[0] + "/"
        if (u.scheme, u.hostname, port) != (s.scheme, s.hostname, s.port) or not (u.path or "/").startswith(folder):
            return None
        if SKIP.search(u.path) or SKIP.search(u.query):
            return None
        return urllib.parse.urlunsplit((u.scheme, u.netloc, urllib.parse.quote(u.path or "/", safe="/%:@!$&'()*+,;=~-._"),
                                        urllib.parse.quote(u.query, safe="=&%+/:;,!*()~-._"), ""))

    def headers(self, url, h):
        csp = h.get("Content-Security-Policy", "")
        if not csp:
            self.add("No Content-Security-Policy", url)
        if "frame-ancestors" not in csp and not h.get("X-Frame-Options"):
            self.add("Page can be framed (clickjacking)", url)
        if h.get("X-Content-Type-Options", "").lower() != "nosniff":
            self.add("No X-Content-Type-Options", url)
        if not h.get("Referrer-Policy"):
            self.add("No Referrer-Policy", url)

    def every(self, url, h):
        for name in ("Server", "X-Powered-By"):
            if re.search(r"\d+\.\d+", h.get(name, "")):
                self.add("Software version shown in a header", "%s: %s" % (name, h[name]))
        for c in h.get_all("Set-Cookie") or []:
            parts = [p.strip().lower() for p in c.split(";")]
            name = c.split("=")[0]
            if "=;" in c.replace(" ", "")[:len(name) + 2]:
                continue                                    # an empty value: the cookie is being removed
            if "httponly" not in parts:
                self.add("Cookie readable by scripts (no HttpOnly)", name)
            if not any(p.startswith("samesite=") for p in parts):
                self.add("Cookie without SameSite", name)

    def probe(self, address, fields):
        path = address.split("?")[0]
        for name in fields:
            if (path, name) in self.tried or len(self.tried) >= PROBES:
                continue
            self.tried.add((path, name))

            def ask(value):
                return self.get(path + "?" + urllib.parse.urlencode(dict(fields, **{name: value})))
            where = "%s  (field %s)" % (path, name)
            plain, quote, tag = ask("yamp7"), ask("yamp7'"), ask(MARK)
            answers = []                                    # the page for true, false, false, without the echoed input
            for test in ("'1'='1", "'1'='2", "'1'='3"):
                text = ask("yamp7' OR " + test)[2]
                for q in ("'", "&#039;", "&#39;", "&#x27;", "&apos;", "%27"):
                    for space in (" ", "+", "%20"):
                        text = text.replace(("yamp7' OR " + test).replace("'", q).replace(" ", space), "")
                answers.append(text)
            if 403 in (quote[0], tag[0]) and plain[0] != 403:
                self.blocked += 1
            if answers[0] != answers[1] == answers[2]:
                self.add("Database obeys the input (SQL injection)", where)
            elif SQL_ERROR.search(quote[2]) and not SQL_ERROR.search(plain[2]):
                self.add("SQL error after a quote (SQL injection)", where)
            elif quote[0] >= 500 > plain[0]:
                self.add("Server error after a quote", where)
            if MARK in tag[2] and "html" in tag[1].get("Content-Type", "").lower():
                self.add("Input shown as HTML (reflected XSS)", where)

    def run(self):
        todo = collections.deque([self.start])
        while todo and len(self.seen) < PAGES:
            url = todo.popleft()
            key = url.split("?")[0]
            if key in self.seen:
                continue
            self.seen.add(key)
            status, h, text = self.get(url)
            self.every(key, h)
            if status in (301, 302, 303, 307, 308):
                target = self.inside(url, h.get("Location", ""))
                if target:
                    todo.append(target)
                continue
            if status >= 400 or "html" not in h.get("Content-Type", "").lower():
                continue
            self.headers(key, h)
            if re.search(r"<title>\s*(Index of|Directory listing for) ", text, re.I):
                self.add("Folder contents are listed", key)
            page = Page(text)
            for link in page.links:
                target = self.inside(url, link)
                if target:
                    todo.append(target)
                    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(target).query, keep_blank_values=True))
                    if query:
                        self.probe(target, query)
            for form in page.forms:
                target = self.inside(url, form["action"] or url)
                if form["method"] == "post":
                    if not form["token"]:
                        self.add("POST form without a CSRF token", key)
                elif target and form["fields"]:
                    self.probe(target, form["fields"])
        return self


def report(check, path):
    rows = []
    for title, where in check.found.items():
        severity, exploit, fix = RULES[title]
        rows.append((severity, title, where, fix, exploit))
    rows.sort(key=lambda r: ("critical", "high", "medium", "low").index(r[0]))
    e = html.escape
    with open(path + "-report.html", "w", encoding="utf-8") as f:
        f.write("<!doctype html><html lang='en'><meta charset='utf-8'><title>Web check</title><style>body{font:16px system-ui;"
                "max-width:60em;margin:2em auto;padding:0 1em}td,th{border:1px solid #ccc;padding:.5em;text-align:left;"
                "vertical-align:top}table{border-collapse:collapse}</style><h1>Web check</h1><p>%s<br>%s<br>%d pages, %d fields, "
                "%d requests</p><table><tr><th>ID<th>Severity<th>Finding<th>Where<th>Fix</tr>" % (
                    e(check.start), datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), len(check.seen), len(check.tried),
                    check.requests))
        for n, (severity, title, where, fix, _x) in enumerate(rows, 1):
            f.write("<tr><td>W%d<td>%s<td>%s<td>%s<td>%s</tr>" % (n, severity, e(title), "<br>".join(map(e, where)), e(fix)))
        f.write("</table><p>A baseline finds common mistakes only. No finding is not proof that the site is secure.</p></html>")
    with open(path + "-findings.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(("id", "title", "severity", "exposure", "exploit", "evidence"))
        for n, (severity, title, _w, _f, exploit) in enumerate(rows, 1):
            # exposure is yours to correct: use "internet" for a system that will be public
            w.writerow(("W%d" % n, title, severity, "internal", exploit, "banner" if "version" in title else "confirmed"))
    return rows


def main():
    p = argparse.ArgumentParser(description="A small web check of your own site on this computer.")
    p.add_argument("url", help="for example http://localhost:8088/")
    p.add_argument("--cookie", metavar="NAME=VALUE", help="your session cookie, to check pages behind the login")
    p.add_argument("--out", metavar="NAME", default="web", help="start of the result file names (default: web)")
    argv = sys.argv[1:] + ["#"]   # Command Prompt passes on a note copied with the command
    a = p.parse_args(argv[:argv.index("#")])
    u = urllib.parse.urlsplit(a.url)
    host = (u.hostname or "").lower()
    if u.scheme not in ("http", "https") or not (host in LOCAL or host.endswith(".localhost")):
        sys.exit("REFUSED: this check is only for a site on this computer, for example http://localhost:8088/\n"
                 "Testing someone else's system without written permission is an offence.")
    start = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path or "/", u.query, ""))
    try:
        check = Check(start, a.cookie).run()
    except (OSError, http.client.HTTPException) as e:
        sys.exit("Cannot open the site: %s\nIs it running? Open %s in a browser first." % (getattr(e, "reason", e), start))
    rows = report(check, a.out)
    print("Checked %s: %d pages, %d fields, %d requests" % (start, len(check.seen), len(check.tried), check.requests))
    for n, (severity, title, where, fix, _x) in enumerate(rows, 1):
        print("W%-2d %-8s %s\n             %s%s\n             fix: %s" % (
            n, severity, title, where[0], "  (+%d more)" % (len(where) - 1) if len(where) > 1 else "", fix))
    if not rows:
        print("No findings. That is not proof that the site is secure: check access control by hand.")
    if check.blocked:
        print("NOTE: a firewall blocked some of the checks (403). To test the code itself: python stack.py waf off")
    print("Saved: %s-report.html and %s-findings.csv" % (a.out, a.out))


if __name__ == "__main__":
    main()
