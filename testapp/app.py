#!/usr/bin/env python3
"""
Mini WAF test application ("Demo Shop").

A small backend used to exercise the WAF with realistic traffic. It is safe by
construction: nothing is executed, no files are read from disk and no URLs are
fetched; "dangerous" endpoints only simulate their behaviour so the WAF can be
observed in front of them. Python standard library only.

    python3 testapp/app.py --port 8000
"""
import argparse
import html
import json
import sys
import threading
import time
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PRODUCTS = [
    {"id": 1, "name": "Trail Running Shoes", "category": "shoes", "price": 89.90},
    {"id": 2, "name": "Waterproof Hiking Boots", "category": "shoes", "price": 149.00},
    {"id": 3, "name": "Merino Wool Socks", "category": "accessories", "price": 14.50},
    {"id": 4, "name": "Lightweight Rain Jacket", "category": "clothing", "price": 119.00},
    {"id": 5, "name": "Insulated Water Bottle", "category": "accessories", "price": 24.99},
    {"id": 6, "name": "O'Neill Beach Shorts", "category": "clothing", "price": 39.00},
]

DOCUMENTS = {
    "terms.txt": "Terms of service for the demo shop.",
    "shipping.txt": "Orders ship within two business days.",
    "privacy.txt": "We only store what we need to process your order.",
}

USERS = {"demo": "demo123"}

COMMENTS = []
COMMENTS_LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoShop/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------ helpers
    def log_message(self, fmt, *args):  # quieter default logging
        if not self.server.quiet:
            sys.stderr.write("testapp: %s - %s\n" % (self.address_string(), fmt % args))

    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "Python/DemoShop")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_html(self, status, markup):
        body = markup.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def parsed_body(self, raw):
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                return json.loads(raw or b"{}")
            except ValueError:
                return None
        if "application/x-www-form-urlencoded" in ctype:
            return {k: v[0] for k, v in parse_qs(raw.decode(errors="replace")).items()}
        return None

    # ------------------------------------------------------------ routing
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        path = url.path

        if path == "/":
            items = "".join(
                f"<li>{html.escape(p['name'])} - ${p['price']:.2f}</li>" for p in PRODUCTS)
            return self.send_html(200, f"<!doctype html><title>Demo Shop</title>"
                                       f"<h1>Demo Shop</h1><ul>{items}</ul>")
        if path == "/health":
            return self.send_json(200, {"status": "ok", "time": time.time()})
        if path == "/search":
            term = q.get("q", "").lower()
            hits = [p for p in PRODUCTS if term in p["name"].lower() or term == p["category"]]
            return self.send_json(200, {"query": q.get("q", ""), "results": hits})
        if path.startswith("/products/"):
            pid = path.rsplit("/", 1)[-1]
            for p in PRODUCTS:
                if str(p["id"]) == pid:
                    return self.send_json(200, p)
            return self.send_json(404, {"error": "product not found"})
        if path == "/api/comments":
            with COMMENTS_LOCK:
                return self.send_json(200, {"comments": list(COMMENTS)})
        if path == "/files":
            name = q.get("name", "")
            if name in DOCUMENTS:
                return self.send_json(200, {"name": name, "content": DOCUMENTS[name]})
            return self.send_json(404, {"error": "no such document"})
        if path == "/fetch":
            # Simulated "URL preview" feature; never performs a request.
            return self.send_json(200, {"would_fetch": q.get("url", ""), "fetched": False})
        if path == "/redirect":
            return self.send_json(200, {"next": q.get("to", "/")})
        if path == "/debug/error":
            # Simulates a verbose error page that leaks database details.
            return self.send_html(500, "<h1>Internal Server Error</h1><pre>You have an error in your "
                                       "SQL syntax; check the manual that corresponds to your MySQL "
                                       "server version for the right syntax near ''' at line 1</pre>")
        if path == "/big":
            size = min(int(q.get("kb", "256")), 4096) * 1024
            body = (b"0123456789abcdef" * (size // 16 + 1))[:size]
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return None
        if path == "/echo":
            return self.echo(b"")
        return self.send_json(404, {"error": "not found", "path": path})

    def do_POST(self):
        url = urlparse(self.path)
        raw = self.read_body()
        if url.path == "/login":
            data = self.parsed_body(raw) or {}
            user, pw = str(data.get("username", "")), str(data.get("password", ""))
            if USERS.get(user) == pw:
                return self.send_json(200, {"ok": True, "user": user})
            return self.send_json(401, {"ok": False, "error": "invalid credentials"})
        if url.path == "/api/comments":
            data = self.parsed_body(raw)
            if not isinstance(data, dict) or not str(data.get("text", "")).strip():
                return self.send_json(400, {"error": "text is required"})
            with COMMENTS_LOCK:
                comment = {"id": len(COMMENTS) + 1, "author": str(data.get("author", "anonymous"))[:64],
                           "text": str(data["text"])[:2000]}
                COMMENTS.append(comment)
            return self.send_json(201, comment)
        if url.path == "/upload":
            ctype = self.headers.get("Content-Type", "")
            if not ctype.startswith("multipart/form-data"):
                return self.send_json(400, {"error": "multipart/form-data expected"})
            msg = BytesParser(policy=policy.HTTP).parsebytes(
                b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + raw)
            files = []
            for part in msg.iter_parts() if msg.is_multipart() else []:
                if part.get_filename():
                    files.append({"field": part.get_param("name", header="content-disposition"),
                                  "filename": part.get_filename(),
                                  "size": len(part.get_payload(decode=True) or b"")})
            return self.send_json(200, {"received": files})
        if url.path == "/echo":
            return self.echo(raw)
        return self.send_json(404, {"error": "not found"})

    def do_PUT(self):
        self.do_POST()

    def do_PATCH(self):
        self.do_POST()

    def do_DELETE(self):
        self.send_json(200, {"deleted": urlparse(self.path).path})

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def echo(self, raw):
        """Reports what the backend received, so tests can verify the proxy's rewriting."""
        return self.send_json(200, {
            "method": self.command,
            "path": self.path,
            "headers": {k: v for k, v in self.headers.items()},
            "body_length": len(raw),
            "body": raw.decode(errors="replace")[:4096],
        })


def main():
    ap = argparse.ArgumentParser(description="Mini WAF demo backend")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    server.quiet = args.quiet
    print(f"testapp listening on http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
