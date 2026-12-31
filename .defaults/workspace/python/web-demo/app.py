#!/usr/bin/env python3
"""TEACHING ONLY - intentionally vulnerable web app (Python), backed by the kit's MariaDB.
Same lesson as the PHP demo: SQL injection (string-built query) and reflected XSS, each shown
vulnerable vs fixed. The data lives in MariaDB (database app_demo, table users), exactly like PHP,
so all four languages now share one database.

Needs the MariaDB driver:  python stack.py deps python   (installs PyMySQL, pinned in requirements.txt)
Run:  python app.py      then open  http://localhost:8090/?q=alice&name=hi
Never expose this; never copy the vulnerable patterns into real code."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

PORT = int(os.environ.get("YAMP_DEMO_PORT", "8000"))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _json(rel, default=None):
    try:
        with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {} if default is None else default


def connect():
    """Connect to the kit's MariaDB as root, using the password the kit generated in
    data/secrets.json and the port from config/settings.json - the same source the PHP demo uses."""
    import pymysql   # imported here so the server still starts with a clear message if it's missing
    secrets = _json("data/secrets.json")
    settings = _json("config/settings.json")
    pw = secrets.get("mysqlRootPassword", "")
    port = int(settings.get("mysqlPort", 3306))
    con = pymysql.connect(host="127.0.0.1", port=port, user="root", password=pw,
                          autocommit=True, charset="utf8mb4")
    with con.cursor() as c:                       # make sure the demo data exists
        c.execute("CREATE DATABASE IF NOT EXISTS app_demo")
        c.execute("USE app_demo")
        c.execute("CREATE TABLE IF NOT EXISTS users ("
                  "id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64))")
        c.execute("SELECT COUNT(*) FROM users")
        if c.fetchone()[0] == 0:
            c.executemany("INSERT INTO users (name) VALUES (%s)",
                          [("alice",), ("bob",), ("carol",)])
    con.select_db("app_demo")
    return con


def page(con, q, name):
    # --- SQL injection (A03) ---
    vuln_sql = "SELECT name FROM users WHERE name = '%s'" % q   # VULNERABLE: input concatenated
    with con.cursor() as c:
        try:
            c.execute(vuln_sql)
            vuln_rows = [r[0] for r in c.fetchall()]
        except Exception as e:
            vuln_rows = ["(error: %s)" % e]
    with con.cursor() as c:                        # FIXED: parameterised - q bound as a value
        c.execute("SELECT name FROM users WHERE name = %s", (q,))
        fixed_rows = [r[0] for r in c.fetchall()]

    def rows(r):
        return html.escape(", ".join(r)) if r else "<em>no rows</em>"

    return """<!doctype html><meta charset="utf-8"><title>Vulnerable demo (Python/MariaDB)</title>
<body style="font-family:system-ui;max-width:44rem;margin:2rem auto">
<p style="background:#fde;padding:.5rem">Intentionally vulnerable. Teaching only. Localhost. (Python &rarr; MariaDB)</p>
<h2>A03 Injection &mdash; SQL (live, against MariaDB)</h2>
<p>Query built (vulnerable): <code>%s</code></p>
<p><b>Vulnerable result:</b> %s</p>
<p><b>Fixed result (parameterised):</b> %s</p>
<p>Fix: <code>cursor.execute("... WHERE name = %%s", (q,))</code></p>
<h2>A03 Injection &mdash; Reflected XSS</h2>
<p>Vulnerable output: %s</p>
<p>Fixed output: %s</p>
<p>Try <code>?q=' OR '1'='1</code> and <code>?name=&lt;script&gt;alert(1)&lt;/script&gt;</code></p>
</body>""" % (
        html.escape(vuln_sql), rows(vuln_rows), rows(fixed_rows),
        name,                              # VULNERABLE: raw reflection
        html.escape(name),                 # FIXED: escaped on output
    )


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        try:
            con = connect()
            body = page(con, qs.get("q", [""])[0], qs.get("name", [""])[0]).encode()
            con.close()
        except Exception as e:
            body = ("<p>Cannot reach MariaDB: %s</p><p>Start MariaDB in YAMP, then "
                    "run <code>python stack.py deps python</code> for the driver.</p>"
                    % html.escape(str(e))).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print("Vulnerable demo (Python/MariaDB) on http://localhost:%d/" % PORT)
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
