// Run in Shell:  npm start   (or: node app.js)
const http = require("http");
const port = 3000;
http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
  res.end(`Node works on ${process.version}. Edit workspace/node/app.js\n`);
}).listen(port, "127.0.0.1", () => console.log(`http://localhost:${port}/`));
