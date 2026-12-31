# Java / Tomcat

Two ways to serve a web app here (Tomcat's app base points at this folder):

1. **Exploded app:** make a folder, e.g. `hello/`, with `WEB-INF/web.xml` and your
   JSP/servlets, then start Tomcat. It appears at http://localhost:8081/hello/
2. **WAR file:** drop `hello.war` here and start Tomcat; it deploys automatically.

Compile servlets with the bundled JDK (`javac` is on the PATH in Shell). A static
JSP needs no build: put `hello/index.jsp` here and open http://localhost:8081/hello/

The folder `ROOT/` (if you create it) is served at http://localhost:8081/
