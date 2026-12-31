// TEACHING ONLY - intentionally vulnerable web app (Java, as a Tomcat servlet), backed by the kit's
// MariaDB. Same lesson as the other demos: SQL injection (string-built query) and reflected XSS, each
// shown vulnerable vs fixed. This is the Tomcat deployment of the Java demo - a real servlet in a
// real servlet container, instead of the standalone HttpServer version (WebDemo.java).
//
// The kit compiles this against Tomcat's servlet-api + MariaDB Connector/J and deploys it as the
// webapp  workspace/java/webdemo/, served by Tomcat at  http://localhost:9090/webdemo/.
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class WebDemoServlet extends HttpServlet {

    // The kit root is passed to Tomcat as -Dyamp.root so the servlet can find data/secrets.json.
    private static Path root() {
        return Paths.get(System.getProperty("yamp.root", "."));
    }

    private Connection connect() throws Exception {
        Path r = root();
        String pw = json(r.resolve("data/secrets.json"), "mysqlRootPassword", "");
        String port = json(r.resolve("config/settings.json"), "mysqlPort", "3306");
        // Load the driver explicitly. Inside a servlet container, relying on JDBC auto-registration
        // (ServiceLoader) from WEB-INF/lib is unreliable - DriverManager's scan can run under a
        // different classloader and miss the webapp's driver, giving "No suitable driver found".
        Class.forName("org.mariadb.jdbc.Driver");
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

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String q = req.getParameter("q") == null ? "" : req.getParameter("q");
        String name = req.getParameter("name") == null ? "" : req.getParameter("name");
        resp.setContentType("text/html; charset=utf-8");
        try (Connection db = connect()) {
            resp.getWriter().write(page(db, q, name));
        } catch (Exception e) {
            resp.getWriter().write("<p>Cannot reach MariaDB: " + esc(e.getMessage()) + "</p>"
                    + "<p>Start MariaDB in YAMP, then run <code>python stack.py deps java</code>.</p>");
        }
    }

    private String page(Connection db, String q, String name) throws Exception {
        String vulnSql = "SELECT name FROM users WHERE name = '" + q + "'";   // VULNERABLE
        String vulnRows;
        try (Statement s = db.createStatement(); ResultSet rs = s.executeQuery(vulnSql)) {
            vulnRows = rows(rs);
        } catch (Exception e) { vulnRows = "(error: " + e.getMessage() + ")"; }
        String fixedRows;
        try (PreparedStatement ps = db.prepareStatement("SELECT name FROM users WHERE name = ?")) {
            ps.setString(1, q);                                              // FIXED: bound value
            try (ResultSet rs = ps.executeQuery()) { fixedRows = rows(rs); }
        }
        return "<!doctype html><meta charset=\"utf-8\"><title>Vulnerable demo (Java/Tomcat)</title>"
            + "<body style=\"font-family:system-ui;max-width:44rem;margin:2rem auto\">"
            + "<p style=\"background:#fde;padding:.5rem\">Intentionally vulnerable. Teaching only. "
            + "Localhost. (Java servlet on Tomcat &rarr; MariaDB)</p>"
            + "<h2>A03 Injection &mdash; SQL (live, against MariaDB)</h2>"
            + "<p>Query built (vulnerable): <code>" + esc(vulnSql) + "</code></p>"
            + "<p><b>Vulnerable result:</b> " + vulnRows + "</p>"
            + "<p><b>Fixed result (prepared statement):</b> " + fixedRows + "</p>"
            + "<h2>A03 Injection &mdash; Reflected XSS</h2>"
            + "<p>Vulnerable output: " + name + "</p>"
            + "<p>Fixed output: " + esc(name) + "</p>"
            + "<p>Try <code>?q=' OR '1'='1</code> and <code>?name=&lt;script&gt;alert(1)&lt;/script&gt;</code></p>"
            + "</body>";
    }

    private static String rows(ResultSet rs) throws Exception {
        StringBuilder sb = new StringBuilder();
        while (rs.next()) { if (sb.length() > 0) sb.append(", "); sb.append(esc(rs.getString(1))); }
        return sb.length() == 0 ? "<em>no rows</em>" : sb.toString();
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static String json(Path file, String key, String fallback) {
        try {
            Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"?([^\",}\\s]+)")
                    .matcher(Files.readString(file));
            return m.find() ? m.group(1) : fallback;
        } catch (Exception e) { return fallback; }
    }
}
