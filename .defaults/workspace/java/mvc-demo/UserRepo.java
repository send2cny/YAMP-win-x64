// MODEL - the data layer for the MVC sample (Java).
//
// Plain JDBC (built into the JDK) over the kit's MariaDB via the Connector/J driver. A small
// repository class is the only code that touches the database; every value goes through a
// PreparedStatement, so there is no SQL injection. Its own table (app_users), separate from the
// OWASP web-demo's `users`. (JDBI/Hibernate would be the heavier "full ORM" step up from this.)
//
// Get the driver:  python stack.py deps java
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class UserRepo {
    public record User(int id, String name, String email) {}

    private static final Path ROOT = Paths.get("").toAbsolutePath()
            .getParent().getParent().getParent();   // mvc-demo -> java -> workspace -> kit root

    private Connection open() throws Exception {
        String pw = json(ROOT.resolve("data/secrets.json"), "mysqlRootPassword", "");
        String port = json(ROOT.resolve("config/settings.json"), "mysqlPort", "3306");
        // Load the driver explicitly - this MVC sample also runs as a Tomcat webapp, where JDBC
        // auto-registration from WEB-INF/lib can't be relied on ("No suitable driver found").
        Class.forName("org.mariadb.jdbc.Driver");
        String url = "jdbc:mariadb://127.0.0.1:" + port
                + "/?sslMode=disable";
        return DriverManager.getConnection(url, "root", pw);
    }

    /** Create the database + table the first time and seed two rows (self-seeding demo). */
    public void init() throws Exception {
        try (Connection c = open(); Statement s = c.createStatement()) {
            s.execute("CREATE DATABASE IF NOT EXISTS app_demo");
            s.execute("USE app_demo");
            s.execute("CREATE TABLE IF NOT EXISTS app_users "
                    + "(id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64) NOT NULL, "
                    + "email VARCHAR(120) NOT NULL DEFAULT '')");
            try (ResultSet rs = s.executeQuery("SELECT COUNT(*) FROM app_users")) {
                rs.next();
                if (rs.getInt(1) == 0) {
                    add("Alice Tan", "alice@example.sg");
                    add("Bob Lim", "bob@example.sg");
                }
            }
        }
    }

    public List<User> all() throws Exception {
        List<User> out = new ArrayList<>();
        try (Connection c = open(); Statement s = c.createStatement()) {
            s.execute("USE app_demo");
            try (ResultSet rs = s.executeQuery("SELECT id,name,email FROM app_users ORDER BY id")) {
                while (rs.next()) out.add(new User(rs.getInt(1), rs.getString(2), rs.getString(3)));
            }
        }
        return out;
    }

    public void add(String name, String email) throws Exception {
        try (Connection c = open()) {
            c.createStatement().execute("USE app_demo");
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO app_users (name,email) VALUES (?,?)")) {   // bound - safe
                ps.setString(1, name);
                ps.setString(2, email);
                ps.executeUpdate();
            }
        }
    }

    public void delete(int id) throws Exception {
        try (Connection c = open()) {
            c.createStatement().execute("USE app_demo");
            try (PreparedStatement ps = c.prepareStatement("DELETE FROM app_users WHERE id = ?")) {
                ps.setInt(1, id);
                ps.executeUpdate();
            }
        }
    }

    // Minimal JSON reader for one top-level key (no JSON library needed).
    static String json(Path file, String key, String fallback) {
        try {
            Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"?([^\",}\\s]+)")
                    .matcher(Files.readString(file));
            return m.find() ? m.group(1) : fallback;
        } catch (Exception e) { return fallback; }
    }
}
