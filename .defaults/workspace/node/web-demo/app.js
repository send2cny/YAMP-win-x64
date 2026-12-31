// TEACHING ONLY - intentionally vulnerable web app (Node.js), backed by the kit's MySQL.
// Same lesson as the PHP demo: SQL injection (string-built query) and reflected XSS, each shown
// vulnerable vs fixed. Data lives in MySQL (database app_demo, table users) - the same database
// all four languages now share.
//
// Needs the MySQL driver:  python stack.py deps node   (installs mysql2, pinned in package.json)
// Run:  node app.js        then open  http://localhost:8091/?q=alice&name=hi
// Never expose this; never copy the vulnerable patterns into real code.
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const PORT = Number(process.env.YAMP_DEMO_PORT) || 3000;
const ROOT = path.resolve(__dirname, "..", "..", "..");

function readJson(rel) {
  try { return JSON.parse(fs.readFileSync(path.join(ROOT, rel), "utf8")); }
  catch { return {}; }
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" }[c]));

async function connect() {
  // Connect to the kit's MySQL as root, using the generated password in data/secrets.json and
  // the port from config/settings.json - the same source the PHP demo uses.
  const mysql = require("mysql2/promise");   // required here so a missing driver gives a message
  const secrets = readJson("data/secrets.json");
  const settings = readJson("config/settings.json");
  const con = await mysql.createConnection({
    host: "127.0.0.1", port: Number(settings.mysqlPort) || 3306,
    user: "root", password: secrets.mysqlRootPassword || "", multipleStatements: false,
  });
  await con.query("CREATE DATABASE IF NOT EXISTS app_demo");
  await con.changeUser({ database: "app_demo" });
  await con.query("CREATE TABLE IF NOT EXISTS users (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64))");
  const [[{ n }]] = await con.query("SELECT COUNT(*) AS n FROM users");
  if (n === 0) await con.query("INSERT INTO users (name) VALUES ('alice'),('bob'),('carol')");
  return con;
}

async function page(con, q, name) {
  // --- SQL injection (A03) ---
  const vulnSql = "SELECT name FROM users WHERE name = '" + q + "'";   // VULNERABLE: concatenated
  let vuln;
  try { const [r] = await con.query(vulnSql); vuln = r.map((x) => x.name); }
  catch (e) { vuln = ["(error: " + e.message + ")"]; }
  // FIXED: parameterised - q is bound as a value, never parsed as SQL
  const [fr] = await con.execute("SELECT name FROM users WHERE name = ?", [q]);
  const fixed = fr.map((x) => x.name);
  const rows = (r) => (r.length ? esc(r.join(", ")) : "<em>no rows</em>");
  return `<!doctype html><meta charset="utf-8"><title>Vulnerable demo (Node/MySQL)</title>
<body style="font-family:system-ui;max-width:44rem;margin:2rem auto">
<p style="background:#fde;padding:.5rem">Intentionally vulnerable. Teaching only. Localhost. (Node &rarr; MySQL)</p>
<h2>A03 Injection &mdash; SQL (live, against MySQL)</h2>
<p>Query built (vulnerable): <code>${esc(vulnSql)}</code></p>
<p><b>Vulnerable result:</b> ${rows(vuln)}</p>
<p><b>Fixed result (parameterised):</b> ${rows(fixed)}</p>
<p>Fix: <code>con.execute("... WHERE name = ?", [q])</code></p>
<h2>A03 Injection &mdash; Reflected XSS</h2>
<p>Vulnerable output: ${name}</p>
<p>Fixed output: ${esc(name)}</p>
<p>Try <code>?q=' OR '1'='1</code> and <code>?name=&lt;script&gt;alert(1)&lt;/script&gt;</code></p>
</body>`;
}

http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://localhost");
  let body;
  try {
    const con = await connect();
    body = await page(con, u.searchParams.get("q") || "", u.searchParams.get("name") || "");
    await con.end();
  } catch (e) {
    body = `<p>Cannot reach MySQL: ${esc(e.message)}</p><p>Start MySQL in YAMP, then run ` +
           `<code>python stack.py deps node</code> for the driver.</p>`;
  }
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(body);
}).listen(PORT, "127.0.0.1", () =>
  console.log(`Vulnerable demo (Node/MySQL) on http://localhost:${PORT}/`));
