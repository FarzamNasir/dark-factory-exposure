"""HTTP front: parses requests, hands them to the Service, writes JSON responses."""
import gc
import json
import os
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import validate
from store import Service

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
PAGES = {"/dashboard": ("dashboard.html", "text/html; charset=utf-8"),
         "/dashboard/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
         "/dashboard/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8")}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    service: Service
    wbufsize = 65536

    def setup(self):
        super().setup()
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def log_message(self, *_args):
        pass

    def page(self, name, content_type):
        with open(os.path.join(STATIC, name), "rb") as handle:
            data = handle.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()

    def respond(self, status, body):
        data = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()

    def token(self):
        header = self.headers.get("Authorization", "")
        scheme, _, value = header.partition(" ")
        return value.strip() if scheme.lower() == "bearer" and value.strip() else None

    def serve(self, method):
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        body = None
        if method == "POST":
            try:
                body = json.loads(raw.decode("utf-8"))
            except ValueError:
                body = validate.Invalid
        if method == "GET" and parts.path in PAGES:
            return self.page(*PAGES[parts.path])
        if method == "GET" and parts.path == "/health":
            return self.respond(200, {"status": "ok"})
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        status, answer = self.service.request(method, parts.path, self.token(),
                                              self.headers.get("Idempotency-Key"), body, query)
        return self.respond(status, answer)

    def do_GET(self):
        self.serve("GET")

    def do_POST(self):
        self.serve("POST")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256


def main():
    Handler.service = Service(os.environ.get("DATA_DIR", "/data"))
    gc.collect()
    gc.freeze()                         # the state is long-lived: keep collections off the
    gc.set_threshold(100_000, 50, 100)  # path of a request (a full one can take 100 ms)
    port = int(os.environ.get("PORT", "8080"))
    print(f"listening on {port}", file=sys.stderr, flush=True)
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
