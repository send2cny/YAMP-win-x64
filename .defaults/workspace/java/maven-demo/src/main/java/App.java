// Maven-built Java example for the kit. Proves Maven resolves MariaDB Connector/J (from
// repo.maven.apache.org) and connects to the kit's MariaDB - the "proper" Java build toolchain,
// alongside the single-jar `deps java` route. Run from the project folder so it finds data/secrets.json:
//   python stack.py mvn -f workspace\java\maven-demo\pom.xml exec:java
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class App {
    public static void main(String[] args) throws Exception {
        Path root = Paths.get("").toAbsolutePath().getParent().getParent().getParent();  // -> kit root
        String pw = json(root.resolve("data/secrets.json"), "mysqlRootPassword", "");
        String port = json(root.resolve("config/settings.json"), "mysqlPort", "3306");
        Class.forName("org.mariadb.jdbc.Driver");   // register the driver explicitly (robust everywhere)
        String url = "jdbc:mariadb://127.0.0.1:" + port
                + "/?sslMode=disable";
        try (Connection c = DriverManager.getConnection(url, "root", pw);
             Statement s = c.createStatement()) {
            s.execute("CREATE DATABASE IF NOT EXISTS app_demo");
            s.execute("USE app_demo");
            s.execute("CREATE TABLE IF NOT EXISTS users (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(64))");
            try (ResultSet rs = s.executeQuery("SELECT COUNT(*) FROM users")) {
                rs.next();
                if (rs.getInt(1) == 0)
                    s.execute("INSERT INTO users (name) VALUES ('alice'),('bob'),('carol')");
            }
            System.out.println("Connected via Maven-resolved Connector/J. Users:");
            try (ResultSet rs = s.executeQuery("SELECT id, name FROM users ORDER BY id")) {
                while (rs.next()) System.out.println("  " + rs.getInt(1) + "  " + rs.getString(2));
            }
        }
    }

    static String json(Path file, String key, String fallback) {
        try {
            Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"?([^\",}\\s]+)")
                    .matcher(Files.readString(file));
            return m.find() ? m.group(1) : fallback;
        } catch (Exception e) { return fallback; }
    }
}
