// VIEW - presentation only (Node MVC sample).
// Turns data into HTML and ESCAPES every value, so output is XSS-safe - the opposite of the
// vulnerable web-demo. The view never touches the database.
const esc = (s) => String(s).replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" }[c]));

function usersPage(users) {
  const rows = users.map((u) => `
    <tr>
      <td>${u.id}</td><td>${esc(u.name)}</td><td>${esc(u.email)}</td>
      <td><form method="post" action="/delete/${u.id}"><button>delete</button></form></td>
    </tr>`).join("");
  return `<!doctype html><meta charset="utf-8"><title>Users &middot; MVC + ORM (Node)</title>
<body style="font-family:system-ui;max-width:40rem;margin:2rem auto">
  <h1>Users</h1>
  <p style="color:#555">Node &middot; Express (controller) &middot; template (view) &middot; Knex (model) &middot; MySQL</p>
  <table border="1" cellpadding="6" style="border-collapse:collapse;width:100%">
    <tr><th>ID</th><th>Name</th><th>Email</th><th></th></tr>${rows}
  </table>
  <h2>Add a user</h2>
  <form method="post" action="/create">
    <input name="name" placeholder="Name" required>
    <input name="email" placeholder="Email" type="email" required>
    <button>Add</button>
  </form>
</body>`;
}

module.exports = { usersPage };
