"""
Integration test harness.

Starts the real WAF binary and the demo backend on free local ports with an
isolated data directory, and provides small HTTP helpers. Every request is
sent from its own loopback source address (127.x.y.z) so that rate limiting,
correlation and IP blocks in one test never affect another.

Environment:
    WAF_BIN   path to the binary under test (default build/miniwaf)
"""
import http.client
import itertools
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WAF_BIN = os.path.abspath(os.environ.get("WAF_BIN", os.path.join(ROOT, "build", "miniwaf")))
TOKEN = "integration-test-token-0123456789"

_addr_counter = itertools.count(1)


def next_source_ip():
    """A fresh loopback address for each logical client (127.10.0.1, 127.10.0.2, ...)."""
    n = next(_addr_counter)
    return "127.%d.%d.%d" % (10 + n // 65025, (n // 255) % 255, n % 255 + 1)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.05)
    return False


class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    def header(self, name):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None

    def json(self):
        return json.loads(self.body.decode())

    def text(self):
        return self.body.decode(errors="replace")


class Backend:
    """The demo shop application used as upstream."""

    def __init__(self):
        self.port = free_port()
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "testapp", "app.py"), "--port", str(self.port), "--quiet"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_for_port(self.port):
            self.stop()
            raise RuntimeError("test backend did not start")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


class Waf:
    """A running WAF instance with its own ports and data directory."""

    def __init__(self, upstream_port, extra_env=None, tls=None):
        self.dir = tempfile.mkdtemp(prefix="miniwaf-it-")
        self.port = free_port()
        self.admin_port = free_port()
        self.tls = tls
        env = dict(os.environ)
        env.update({
            "WAF_LISTEN_ADDR": "127.0.0.1",
            "WAF_LISTEN_PORT": str(self.port),
            "WAF_ADMIN_ADDR": "127.0.0.1",
            "WAF_ADMIN_PORT": str(self.admin_port),
            "WAF_UPSTREAM_HOST": "127.0.0.1",
            "WAF_UPSTREAM_PORT": str(upstream_port),
            "WAF_ADMIN_TOKEN": TOKEN,
            "WAF_DATA_DIR": os.path.join(self.dir, "data"),
            "WAF_EVENT_LOG": os.path.join(self.dir, "logs", "events.jsonl"),
            "WAF_RULES_FILE": os.path.join(ROOT, "rules", "default.rules"),
            "WAF_DASHBOARD_DIR": os.path.join(ROOT, "dashboard"),
            "WAF_WORKERS": "16",
            # generous defaults; tests that exercise these features lower them via the API
            "WAF_RATE_LIMIT_RPS": "1000",
            "WAF_RATE_LIMIT_BURST": "2000",
            "WAF_CORRELATION_ENABLED": "off",
            "WAF_LOG_LEVEL": "warn",
            "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=0",
        })
        if tls:
            env["WAF_TLS_CERT"], env["WAF_TLS_KEY"] = tls
        env.update(extra_env or {})
        self.log_path = os.path.join(self.dir, "waf.stderr")
        self._log = open(self.log_path, "wb")
        self.proc = subprocess.Popen([WAF_BIN, "-c", "/dev/null"], cwd=ROOT, env=env,
                                     stdout=self._log, stderr=subprocess.STDOUT)
        if not wait_for_port(self.port) or not wait_for_port(self.admin_port):
            self.stop()
            raise RuntimeError("WAF did not start:\n" + self.stderr())

    @property
    def event_log(self):
        return os.path.join(self.dir, "logs", "events.jsonl")

    def stderr(self):
        try:
            with open(self.log_path, "rb") as f:
                return f.read().decode(errors="replace")
        except OSError:
            return ""

    def stop(self):
        """Stops the WAF gracefully; returns its stderr (sanitizer reports end up here)."""
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self._log.close()
        out = self.stderr()
        shutil.rmtree(self.dir, ignore_errors=True)
        return out

    # ------------------------------------------------------------ traffic
    def request(self, method, path, body=None, headers=None, source=None, timeout=10):
        """Sends one request through the WAF from `source` (a fresh address by default)."""
        source = source or next_source_ip()
        hdrs = {"User-Agent": "Mozilla/5.0 (integration test)"}
        hdrs.update(headers or {})
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            hdrs.setdefault("Content-Type", "application/json")
        if isinstance(body, str):
            body = body.encode()
        if self.tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=timeout,
                                               source_address=(source, 0), context=ctx)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout, source_address=(source, 0))
        try:
            conn.request(method, path, body=body, headers=hdrs)
            r = conn.getresponse()
            return Response(r.status, r.getheaders(), r.read())
        finally:
            conn.close()

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def query(self, path, **params):
        return path + "?" + urllib.parse.urlencode(params)

    def raw(self, data, source=None, timeout=5):
        """Sends raw bytes (for malformed/smuggling tests) and returns the raw response."""
        source = source or next_source_ip()
        with socket.create_connection(("127.0.0.1", self.port), timeout=timeout, source_address=(source, 0)) as s:
            s.sendall(data)
            chunks = []
            try:
                while True:
                    b = s.recv(65536)
                    if not b:
                        break
                    chunks.append(b)
            except socket.timeout:
                pass
        return b"".join(chunks)

    # ------------------------------------------------------------ admin API
    def api(self, method, path, body=None, token=TOKEN, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.admin_port, timeout=10)
        hdrs = dict(headers or {})
        if token:
            hdrs["Authorization"] = "Bearer " + token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        try:
            conn.request(method, path, body=data, headers=hdrs)
            r = conn.getresponse()
            return Response(r.status, r.getheaders(), r.read())
        finally:
            conn.close()

    def events(self, **params):
        r = self.api("GET", "/api/events?" + urllib.parse.urlencode(params))
        assert r.status == 200, r.text()
        return r.json()["events"]

    def event_for(self, response):
        """Finds the security event belonging to a proxied response (via X-Request-ID)."""
        rid = response.header("X-Request-ID")
        for _ in range(20):
            evs = self.events(q=rid, limit=5)
            if evs:
                return evs[0]
            time.sleep(0.05)
        return None

    def set_config(self, **settings):
        r = self.api("PATCH", "/api/config", settings)
        assert r.status == 200, r.text()
        return r.json()
