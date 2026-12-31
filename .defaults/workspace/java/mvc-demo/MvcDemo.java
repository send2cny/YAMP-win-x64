// CONTROLLER + entry point (Java MVC sample).
//
// A compact Model-View-Controller app on the kit's MariaDB. The controller (these handlers) takes the
// request, calls the model (UserRepo) for data, and hands the result to the view (UserView). No SQL
// or HTML lives here - that separation is the point of MVC.
//
// Setup:   python stack.py deps java        (downloads MariaDB Connector/J)
// Compile: javac -cp mariadb-java-client.jar *.java
// Run:     java -cp "mariadb-java-client.jar;." MvcDemo    (Windows; use ':' on Linux/macOS)
//          then open  http://localhost:8103/
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class MvcDemo {
    static final UserRepo repo = new UserRepo();
    static final int PORT = port();
    static final Pattern DELETE = Pattern.compile("^/delete/(\\d+)$");

    static int port() {
        String p = System.getenv("YAMP_MVC_PORT");          // env override wins
        if (p != null) { try { return Integer.parseInt(p); } catch (Exception ignore) { } }
        try {   // else config/settings.json (mvcJavaPort)
            java.nio.file.Path root = java.nio.file.Paths.get("").toAbsolutePath()
                    .getParent().getParent().getParent();
            return Integer.parseInt(UserRepo.json(root.resolve("config/settings.json"),
                                                  "mvcJavaPort", "8003"));
        } catch (Exception e) { return 8103; }
    }

    public static void main(String[] args) throws Exception {
        repo.init();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", PORT), 0);
        server.createContext("/", MvcDemo::route);
        System.out.println("MVC + ORM sample (Java) on http://localhost:" + PORT + "/");
        server.start();
    }

    static void route(HttpExchange ex) {
        try {
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            Matcher del = DELETE.matcher(path);
            if (method.equals("POST") && path.equals("/create")) {
                Map<String, String> f = form(ex);
                repo.add(f.getOrDefault("name", ""), f.getOrDefault("email", ""));
                redirect(ex);
            } else if (method.equals("POST") && del.matches()) {
                repo.delete(Integer.parseInt(del.group(1)));
                redirect(ex);
            } else {
                send(ex, 200, UserView.usersPage(repo.all()));
            }
        } catch (Exception e) {
            try {
                send(ex, 200, "<p>Cannot reach MariaDB: " + UserView.esc(e.getMessage()) + "</p>"
                        + "<p>Start MariaDB in YAMP, then run <code>python stack.py deps java</code>.</p>");
            } catch (Exception ignore) { }
        }
    }

    static void redirect(HttpExchange ex) throws Exception {
        ex.getResponseHeaders().add("Location", "/");
        ex.sendResponseHeaders(302, -1);
        ex.close();
    }

    static void send(HttpExchange ex, int code, String html) throws Exception {
        byte[] body = html.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(code, body.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(body); }
    }

    static Map<String, String> form(HttpExchange ex) throws Exception {
        String raw = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        Map<String, String> m = new HashMap<>();
        for (String pair : raw.split("&")) {
            int i = pair.indexOf('=');
            if (i < 0) continue;
            m.put(URLDecoder.decode(pair.substring(0, i), StandardCharsets.UTF_8),
                  URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8));
        }
        return m;
    }
}
