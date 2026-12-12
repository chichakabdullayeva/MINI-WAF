"""
Admin API and dashboard file server tests.
"""
import unittest
import urllib.parse

from harness import TOKEN, Backend, Waf


class AdminApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.backend = Backend()
        cls.waf = Waf(cls.backend.port)

    @classmethod
    def tearDownClass(cls):
        out = cls.waf.stop()
        cls.backend.stop()
        if "Sanitizer" in out:
            raise AssertionError(out)

    def test_health_is_public_everything_else_needs_token(self):
        w = self.waf
        r = w.api("GET", "/api/health", token=None)
        self.assertEqual(r.status, 200)
        self.assertIn(r.json()["status"], ("ok", "degraded"))
        for path in ["/api/stats", "/api/events", "/api/rules", "/api/config", "/api/ip", "/api/exclusions"]:
            self.assertEqual(w.api("GET", path, token=None).status, 401, path)
            self.assertEqual(w.api("GET", path, token="wrong-token-wrong-token").status, 401, path)
            self.assertEqual(w.api("GET", path, token=TOKEN + "x").status, 401, path)
            self.assertEqual(w.api("GET", path).status, 200, path)
        self.assertEqual(w.api("GET", "/api/stats", token=None).header("WWW-Authenticate"), 'Bearer realm="miniwaf"')

    def test_mutations_require_json(self):
        w = self.waf
        r = w.api("PATCH", "/api/rules/2001", headers={"Content-Type": "text/plain"}, body=None)
        self.assertEqual(r.status, 415)
        conn_body = w.api("POST", "/api/ip", body=None, headers={"Content-Type": "application/json"})
        self.assertEqual(conn_body.status, 400)  # empty object -> missing fields

    def test_validation_errors(self):
        w = self.waf
        cases = [
            ("POST", "/api/rules", {"operator": "regex", "argument": "([", "message": "bad"}, 400),
            ("POST", "/api/rules", {"operator": "builtin", "argument": "smuggling", "message": "x"}, 400),
            ("POST", "/api/rules", {"targets": "NOWHERE", "argument": "x", "message": "x"}, 400),
            ("PATCH", "/api/rules/2001", {"enabled": "yes"}, 400),
            ("PATCH", "/api/rules/424242", {"enabled": False}, 404),
            ("DELETE", "/api/rules/2001", None, 400),
            ("PATCH", "/api/config", {"sensitivity": 9}, 400),
            ("PATCH", "/api/config", {"mode": "panic"}, 400),
            ("PATCH", "/api/config", {"listen_port": 1}, 400),
            ("PATCH", "/api/config", {}, 400),
            ("POST", "/api/ip", {"list": "deny", "cidr": "999.1.1.1"}, 400),
            ("POST", "/api/ip", {"list": "nope", "cidr": "1.2.3.4"}, 400),
            ("POST", "/api/ip/temp", {"ip": "10.0.0.0/8"}, 400),
            ("POST", "/api/ip/temp", {"ip": "10.0.0.1", "seconds": 0}, 400),
            ("POST", "/api/exclusions", {"rule_id": 0}, 400),
            ("POST", "/api/exclusions", {"rule_id": 99999999, "path_prefix": "/x"}, 400),
            ("POST", "/api/exclusions", {"rule_id": 2001, "path_prefix": "no-slash"}, 400),
            ("DELETE", "/api/exclusions/999", None, 404),
            ("GET", "/api/events?action=MAYBE", None, 400),
            ("GET", "/api/events?limit=0", None, 400),
            ("GET", "/api/events/999999", None, 404),
            ("POST", "/api/events/999999/false-positive", {}, 404),
            ("GET", "/api/does-not-exist", None, 404),
            ("PUT", "/api/rules", {}, 404),
        ]
        for method, path, body, status in cases:
            with self.subTest(method=method, path=path, body=body):
                r = w.api(method, path, body)
                self.assertEqual(r.status, status, r.text())
                self.assertIn("error", r.json())

    def test_partial_config_patch_is_atomic(self):
        w = self.waf
        before = w.api("GET", "/api/config").json()
        r = w.api("PATCH", "/api/config", {"rate_limit_rps": 7, "sensitivity": 99})
        self.assertEqual(r.status, 400)
        self.assertEqual(w.api("GET", "/api/config").json()["rate_limit_rps"], before["rate_limit_rps"])

    def test_config_roundtrip_and_static_fields(self):
        w = self.waf
        r = w.api("PATCH", "/api/config", {"temp_block_seconds": 123, "log_allowed": True, "allowed_methods": "GET,POST"})
        self.assertEqual(r.status, 200, r.text())
        cfg = r.json()
        self.assertEqual(cfg["temp_block_seconds"], 123)
        self.assertTrue(cfg["log_allowed"])
        self.assertEqual(cfg["static"]["upstream_port"], self.backend.port)
        self.assertEqual(w.request("PUT", "/echo", body="x").status, 405)
        w.api("PATCH", "/api/config", {"log_allowed": False, "allowed_methods": "GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS"})
        self.assertEqual(w.request("PUT", "/echo", body="x").status, 200)

    def test_rules_listing(self):
        data = self.waf.api("GET", "/api/rules").json()
        ids = {r["id"] for r in data["rules"]}
        for rid in (1001, 1002, 2001, 3001, 4001, 5001, 6001, 7001, 9001):
            self.assertIn(rid, ids)
        self.assertIn("smuggling", data["builtins"])
        rule = next(r for r in data["rules"] if r["id"] == 2001)
        self.assertEqual(rule["operator"], "detect")
        self.assertFalse(rule["custom"])

    def test_dry_run_endpoint(self):
        w = self.waf
        before = w.api("GET", "/api/stats").json()["total"]
        r = w.api("POST", "/api/test", {"method": "GET", "path": "/x?id=1%27%20OR%201%3D1--"})
        self.assertEqual(r.status, 200)
        res = r.json()
        self.assertEqual(res["verdict"], "BLOCK")
        self.assertEqual(res["matches"][0]["location"], "ARGS:id")
        r = w.api("POST", "/api/test", {"method": "GET", "path": "/x?q=boots"})
        self.assertEqual(r.json()["verdict"], "ALLOW")
        r = w.api("POST", "/api/test", {"method": "GET", "path": "/x", "headers": {"X-Bad": "a\r\nInjected: 1"}})
        self.assertEqual(r.status, 400)
        r = w.api("POST", "/api/test", {"method": "GET", "path": "no-slash"})
        self.assertEqual(r.status, 422)
        self.assertEqual(w.api("GET", "/api/stats").json()["total"], before, "dry runs must not be counted")

    def test_event_filters(self):
        w = self.waf
        w.get(w.query("/search", q="<script>alert(1)</script>"))
        w.get(w.query("/search", q="' or 1=1--"))
        evs = w.events(category="xss")
        self.assertTrue(evs and all("xss" in e["categories"] for e in evs))
        evs = w.events(action="BLOCK", severity="critical", limit=1)
        self.assertEqual(len(evs), 1)
        data = w.api("GET", "/api/events?" + urllib.parse.urlencode({"q": "tautology"})).json()
        self.assertGreaterEqual(data["total"], 1)

    def test_static_dashboard_and_traversal(self):
        w = self.waf
        r = w.api("GET", "/", token=None)
        self.assertEqual(r.status, 200)
        self.assertIn(b"Mini WAF", r.body)
        csp = r.header("Content-Security-Policy")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(r.header("X-Frame-Options"), "DENY")
        self.assertEqual(w.api("GET", "/app.js", token=None).header("Content-Type"), "text/javascript; charset=utf-8")
        for bad in ["/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/..%2f..%2fREADME.md", "/Makefile", "/.git/config"]:
            with self.subTest(path=bad):
                self.assertIn(w.api("GET", bad, token=None).status, (400, 404))


if __name__ == "__main__":
    unittest.main()
