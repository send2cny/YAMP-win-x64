// VIEW - presentation only (Java MVC sample).
// Escapes every value, so output is XSS-safe - the opposite of the vulnerable web-demo. The view
// never touches the database.
import java.util.List;

public class UserView {
    static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    public static String usersPage(List<UserRepo.User> users) {
        StringBuilder rows = new StringBuilder();
        for (UserRepo.User u : users) {
            rows.append("<tr><td>").append(u.id()).append("</td><td>").append(esc(u.name()))
                .append("</td><td>").append(esc(u.email()))
                .append("</td><td><form method='post' action='/delete/").append(u.id())
                .append("'><button>delete</button></form></td></tr>");
        }
        return "<!doctype html><meta charset='utf-8'><title>Users &middot; MVC + ORM (Java)</title>"
            + "<body style='font-family:system-ui;max-width:40rem;margin:2rem auto'>"
            + "<h1>Users</h1>"
            + "<p style='color:#555'>Java &middot; HttpServer (controller) &middot; template (view) "
            + "&middot; JDBC repository (model) &middot; MariaDB</p>"
            + "<table border='1' cellpadding='6' style='border-collapse:collapse;width:100%'>"
            + "<tr><th>ID</th><th>Name</th><th>Email</th><th></th></tr>" + rows + "</table>"
            + "<h2>Add a user</h2>"
            + "<form method='post' action='/create'>"
            + "<input name='name' placeholder='Name' required>"
            + "<input name='email' placeholder='Email' type='email' required>"
            + "<button>Add</button></form></body>";
    }
}
