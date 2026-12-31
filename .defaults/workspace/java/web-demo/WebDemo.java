// TEACHING ONLY - intentionally vulnerable web app (Java), backed by the kit's MariaDB.
// Same lesson as the PHP demo, in Java: SQL injection (string-built query) and reflected XSS, each
// shown vulnerable vs fixed. Data lives in MariaDB (database app_demo, table users) - the same
// database all four languages now share, via the MariaDB Connector/J JDBC driver.
//
// Get the driver:  python stack.py deps java   (downloads mariadb-java-client, pinned in the kit)
// Compile:  javac -cp mariadb-java-client.jar WebDemo.java
// Run:      java  -cp "mariadb-java-client.jar;."  WebDemo     (Windows; use ':' on Linux/macOS)
//           then open  http://localhost:8092/?q=alice&name=hi
// Never expose this; never copy the vulnerable patterns into real code.
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class WebDemo {
    static final int PORT = parsePort();
    static final Path ROOT = Paths.get("").toAbsolutePath()
            .getParent().getParent().getParent();   // workspace/java/web-demo -> kit root

    static int parsePort() {
        String p = System.getenv("YAMP_DEMO_PORT");
        try { return p == null ? 8092 : Integer.parseInt(p); } catch (Exception e) { return 8092; }
    }

    // Connect to the kit's MariaDB as root, using the generated password in data/secrets.json and
    // the port from config/settings.json - the same source the PHP demo uses. A fresh connection
    // per request keeps the demo simple. sslMode=disable keeps the local link plaintext for the
    // lesson; MariaDB uses mysql_native_password by default, so no key-retrieval dance is needed.
    static Connection connect() throws Exception {
        String pw = jsonValue(ROOT.resolve("data/secrets.json"), "mysqlRootPassword", "");
        String port = jsonValue(ROOT.resolve("config/settings.json"), "mysqlPort", "3306");
        Class.forName("org.mariadb.jdbc.Driver");   // register the driver explicitly (robust everywhere)
        String url = "jdbc:mariadb://127.0.0.1:" + port
                + "/?sslMode=disable";
        Connection c = DriverManager.getConnection(url, "root", pw);
        try (Statement s = c.createStatement()) {
            s.execute("CREATE DATABASE IF NOT EXISTS app_demo");
            s.execute("USE app_demo");
            s.execute("CREATE TABLE IF NOT EXISTS users "
                    + "(id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64))");
            try (ResultSet rs = s.executeQuery("SELECT COUNT(*) FROM users")) {
                rs.next();
                if (rs.getInt(1) == 0)
                    s.execute("INSERT INTO users (name) VALUES ('alice'),('bob'),('carol')");
            }
        }
        return c;
    }

    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", PORT), 0);
        server.createContext("/", ex -> {
            byte[] body;
            try (Connection db = connect()) {
                Map<String, String> p = parseQuery(ex.getRequestURI().getRawQuery());
                body = page(db, p.getOrDefault("q", ""), p.getOrDefault("name", ""))
                        .getBytes(StandardCharsets.UTF_8);
            } catch (Exception e) {
                body = ("<p>Cannot reach MariaDB: " + esc(e.getMessage()) + "</p>"
                        + "<p>Start MariaDB in YAMP, then run <code>python stack.py deps java</code>"
                        + " for the driver.</p>").getBytes(StandardCharsets.UTF_8);
            }
            ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(body); }
        });
        System.out.println("Vulnerable demo (Java/MariaDB) on http://localhost:" + PORT + "/");
        server.start();
    }

    static String page(Connection db, String q, String name) throws Exception {
        // VULNERABLE: user input concatenated into SQL.
        String vulnSql = "SELECT name FROM users WHERE name = '" + q + "'";
        String vulnRows;
        try (Statement s = db.createStatement(); ResultSet rs = s.executeQuery(vulnSql)) {
            vulnRows = rows(rs);
        } catch (Exception e) { vulnRows = "(error: " + e.getMessage() + ")"; }
        // FIXED: prepared statement - q is bound as a value, never parsed as SQL.
        String fixedRows;
        try (PreparedStatement ps = db.prepareStatement("SELECT name FROM users WHERE name = ?")) {
            ps.setString(1, q);
            try (ResultSet rs = ps.executeQuery()) { fixedRows = rows(rs); }
        }
        return "<!doctype html><meta charset=\"utf-8\"><title>Vulnerable demo (Java/MariaDB)</title>"
            + "<body style=\"font-family:system-ui;max-width:44rem;margin:2rem auto\">"
            + "<p style=\"background:#fde;padding:.5rem\">Intentionally vulnerable. Teaching only. Localhost. (Java &rarr; MariaDB)</p>"
            + "<h2>A03 Injection &mdash; SQL (live, against MariaDB)</h2>"
            + "<p>Query built (vulnerable): <code>" + esc(vulnSql) + "</code></p>"
            + "<p><b>Vulnerable result:</b> " + vulnRows + "</p>"
            + "<p><b>Fixed result (prepared statement):</b> " + fixedRows + "</p>"
            + "<p>Fix: <code>ps = db.prepareStatement(\"... WHERE name = ?\"); ps.setString(1, q);</code></p>"
            + "<h2>A03 Injection &mdash; Reflected XSS</h2>"
            + "<p>Vulnerable output: " + name + "</p>"                 // VULNERABLE: raw reflection
            + "<p>Fixed output: " + esc(name) + "</p>"                 // FIXED: escaped on output
            + "<p>Try <code>?q=' OR '1'='1</code> and <code>?name=&lt;script&gt;alert(1)&lt;/script&gt;</code></p>"
            + "</body>";
    }

    static String rows(ResultSet rs) throws Exception {
        StringBuilder sb = new StringBuilder();
        while (rs.next()) { if (sb.length() > 0) sb.append(", "); sb.append(esc(rs.getString(1))); }
        return sb.length() == 0 ? "<em>no rows</em>" : sb.toString();
    }

    static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    // Minimal JSON string/number reader for one top-level key (no dependency on a JSON library).
    static String jsonValue(Path file, String key, String fallback) {
        try {
            String text = Files.readString(file);
            Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"?([^\",}\\s]+)")
                    .matcher(text);
            return m.find() ? m.group(1) : fallback;
        } catch (Exception e) { return fallback; }
    }

    static Map<String, String> parseQuery(String raw) {
        Map<String, String> m = new HashMap<>();
        if (raw == null) return m;
        for (String pair : raw.split("&")) {
            int i = pair.indexOf('=');
            if (i < 0) continue;
            m.put(URLDecoder.decode(pair.substring(0, i), StandardCharsets.UTF_8),
                  URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8));
        }
        return m;
    }
}
