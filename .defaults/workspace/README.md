# Your code

One folder per language. Put your projects in the matching folder.

| Folder    | Language | How to run it |
|-----------|----------|---------------|
| `php/`    | PHP      | Served by Apache at http://localhost:8080/code/php/ |
| `python/` | Python   | `python <file>.py` in Shell (Python is on the PATH) |
| `node/`   | Node.js  | `python stack.py deps node` then `npm start` in Shell |
| `java/`   | Java     | Build a `.war` or exploded app into here; Tomcat serves it at http://localhost:9090/ |
| `static/` | HTML/CSS/JS | Served by Apache at http://localhost:8080/code/static/ |

Open the whole set in the editor with the **VS Code** button, which opens
`yamp.code-workspace` (one window, every language, recommended extensions).

## OWASP Web Top 10 demos — the same lesson in all four languages

Each is an intentionally-vulnerable app showing SQL injection and reflected XSS, vulnerable vs fixed.
Localhost only; never expose them.

| Language | File | Run | URL |
|---|---|---|---|
| PHP | `php/vulnerable-demo/` | served by Apache (live, MariaDB) | http://localhost:8080/code/php/vulnerable-demo/ |
| Python | `python/web-demo/app.py` | `python stack.py deps python`, then Panel → Python demo | http://localhost:8000/ |
| Node.js | `node/web-demo/app.js` | `python stack.py deps node`, then Panel → Node.js demo | http://localhost:3000/ |
| Java | `java/webdemo/` (Tomcat servlet) | `python stack.py deps java`, then Panel → Java demo (Tomcat) | http://localhost:9090/webdemo/ |

Try `?q=' OR '1'='1&name=<script>alert(1)</script>` on each: the **vulnerable** query returns every
user and the raw output reflects the script; the **fixed** (parameterised query + output escaping)
returns nothing and escapes the text. **All four languages now use the kit's MariaDB** (database
`app_demo`, table `users`) — there is no SQLite. Start MariaDB first, then install each language's
driver with `python stack.py deps <lang>` (PHP needs none; PDO_mysql is built in).

The **Java demo runs on Tomcat** as a real servlet (`java/webdemo/`): Panel → Java demo (Tomcat)
compiles it against Tomcat's servlet-api + Connector/J, deploys it under `workspace\java`, and starts
Tomcat at http://localhost:9090/webdemo/. The standalone `java/web-demo/WebDemo.java` (plain HttpServer)
is kept as a simpler reference you can still run by hand:
```
$jar = (gci runtime\tools\mysqlconnector -Recurse -Filter *.jar | select -First 1).FullName
javac workspace\java\web-demo\WebDemo.java
java  -cp "$jar;workspace\java\web-demo" WebDemo
```

## MVC + ORM samples — `<lang>/mvc-demo/`

A compact **Model-View-Controller** "Users" app in each language, all on MariaDB, with a clean
model/view/controller split and a lightweight data layer (SQLAlchemy Core · Knex · PDO · JDBC).
Unlike the vulnerable demos above, the MVC views **escape every value**, so they are XSS-safe by
design. Install the libraries with `python stack.py deps <lang>`, then run, e.g.:
`python workspace\python\mvc-demo\app.py` (Python :8100), `node workspace\node\mvc-demo\app.js`
(Node :8101), `php -S localhost:8102 workspace\php\mvc-demo\index.php` (PHP), or compile the Java
set with the Connector/J jar on the classpath (`:8103`).
