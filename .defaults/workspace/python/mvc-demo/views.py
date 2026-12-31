"""VIEW - presentation only (Python MVC sample).

Turns data into HTML. Jinja2 (bundled with Flask) auto-escapes every value, so output is XSS-safe by
default - the opposite of the vulnerable web-demo. The view never touches the database.
"""
from flask import render_template_string

PAGE = """<!doctype html><meta charset="utf-8"><title>Users &middot; MVC + ORM (Python)</title>
<body style="font-family:system-ui;max-width:40rem;margin:2rem auto">
  <h1>Users</h1>
  <p style="color:#555">Python &middot; Flask (controller) &middot; Jinja2 (view) &middot; SQLAlchemy Core (model) &middot; MariaDB</p>
  <table border="1" cellpadding="6" style="border-collapse:collapse;width:100%">
    <tr><th>ID</th><th>Name</th><th>Email</th><th></th></tr>
    {% for u in users %}
    <tr>
      <td>{{ u.id }}</td><td>{{ u.name }}</td><td>{{ u.email }}</td>
      <td><form method="post" action="/delete/{{ u.id }}"><button>delete</button></form></td>
    </tr>
    {% endfor %}
  </table>
  <h2>Add a user</h2>
  <form method="post" action="/create">
    <input name="name" placeholder="Name" required>
    <input name="email" placeholder="Email" type="email" required>
    <button>Add</button>
  </form>
</body>"""


def users_page(users):
    return render_template_string(PAGE, users=users)
