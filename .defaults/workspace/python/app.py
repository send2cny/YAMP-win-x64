# Run in Shell:  python app.py
# A tiny HTTP server using only the standard library.
from http.server import HTTPServer, BaseHTTPRequestHandler


class Hello(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"Python works. Edit workspace/python/app.py\n")


if __name__ == "__main__":
    print("http://localhost:5000/  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", 5000), Hello).serve_forever()
