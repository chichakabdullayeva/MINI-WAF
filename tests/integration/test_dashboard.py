"""
Browser test of the dashboard: logs in and exercises every interactive
control, checking the effect through the admin API. Skipped when Playwright
or a Chromium/Chrome binary is not available.
"""
import os
import shutil
import unittest

from harness import TOKEN, Backend, Waf, next_source_ip

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:  # pragma: no cover
    sync_playwright = None

# Note: the dashboard's CSP forbids eval, so waits use locator assertions
# (expect) rather than page.wait_for_function with string expressions.

CHROME = os.environ.get("CHROME_BIN") or shutil.which("google-chrome") or shutil.which("chromium") \
    or shutil.which("chromium-browser")


@unittest.skipUnless(sync_playwright, "playwright not installed")
class Dashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.backend = Backend()
        cls.waf = Waf(cls.backend.port)
        w = cls.waf
        cls.attacker = next_source_ip()
        for q in ["<script>alert(1)</script>", "' or 1=1--", "../../etc/passwd"]:
            w.get(w.query("/search", q=q), source=cls.attacker)
        w.get("/search?q=boots")
        cls.pw = sync_playwright().start()
        try:
            kwargs = {"executable_path": CHROME} if CHROME else {}
            cls.browser = cls.pw.chromium.launch(**kwargs)
        except Exception as exc:  # pragma: no cover
            cls.pw.stop()
            cls.waf.stop()
            cls.backend.stop()
            raise unittest.SkipTest(f"no usable browser: {exc}")

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        out = cls.waf.stop()
        cls.backend.stop()
        if "Sanitizer" in out:
            raise AssertionError(out)

    def setUp(self):
        self.page = self.browser.new_page(viewport={"width": 1400, "height": 950})
        self.errors = []
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
        self.page.on("dialog", lambda d: d.accept())
        self.page.goto(f"http://127.0.0.1:{self.waf.admin_port}/")

    def tearDown(self):
        self.page.close()
        # 401s from the deliberate bad-token login are expected console noise
        real = [e for e in self.errors if "401" not in e]
        self.assertEqual(real, [], f"browser errors: {real}")

    def login(self):
        p = self.page
        p.fill("#token-input", TOKEN)
        p.click("#login-form button")
        p.wait_for_selector("#kpis .kpi")

    def expect_toast(self, text):
        expect(self.page.locator("#toast")).to_contain_text(text, ignore_case=True)

    def test_login_rejects_bad_token_and_logout_works(self):
        p = self.page
        p.fill("#token-input", "definitely-not-the-token")
        p.click("#login-form button")
        expect(p.locator("#login-error")).not_to_have_text("")
        self.assertTrue(p.is_visible("#login"))
        self.login()
        self.assertTrue(p.is_visible("#app"))
        p.click("#logout")
        self.assertTrue(p.is_visible("#login"))

    def test_overview_shows_backend_data(self):
        p = self.page
        self.login()
        p.wait_for_selector("#recent-events tr.clickable")
        kpi = p.locator(".kpi.blocked .value").inner_text()
        self.assertGreaterEqual(int(kpi.replace(",", "")), 3)
        self.assertGreater(p.locator("#chart-activity rect").count(), 0)
        self.assertIn(self.attacker, p.locator("#top-ips").inner_text())
        self.assertGreater(p.locator("#chart-categories .bar-row").count(), 0)
        # category bar opens the filtered event list
        p.locator("#chart-categories .bar-row").first.click()
        p.wait_for_selector("#view-events:not(.hidden) #events-body tr.clickable")
        self.assertNotEqual(p.locator("#filter-category").input_value(), "")
        # refresh button and live toggle
        p.click("button.tab[data-view=overview]")
        p.click("#refresh-now")
        p.uncheck("#auto-refresh")
        p.check("#auto-refresh")
        # "Block 1h" from top attackers
        p.locator("#top-ips button:has-text('Block 1h')").first.click()
        self.expect_toast("blocked for")
        temp = [e["cidr"] for e in self.waf.api("GET", "/api/ip").json()["temp"]]
        self.assertTrue(temp)

    def test_events_filters_pagination_and_drawer(self):
        p = self.page
        self.login()
        p.click("button.tab[data-view=events]")
        p.wait_for_selector("#events-body tr.clickable")
        p.select_option("#event-filters select[name=action]", "BLOCK")
        p.fill("#event-filters input[name=ip]", self.attacker)
        p.click("#event-filters button[type=submit]")
        expect(p.locator("#events-page")).to_contain_text("of 3")
        p.click("#filters-reset")
        p.wait_for_selector("#events-body tr.clickable")
        self.assertTrue(p.is_disabled("#events-prev"))
        p.locator("#events-body tr.clickable").first.click()
        p.wait_for_selector("#drawer:not(.hidden)")
        expect(p.locator("#drawer")).to_contain_text("Detections", ignore_case=True)
        p.click("#drawer button:has-text('All events from this IP')")
        p.wait_for_selector("#drawer.hidden", state="attached")
        self.assertNotEqual(p.input_value("#event-filters input[name=ip]"), "")

    def test_false_positive_and_denylist_from_drawer(self):
        p = self.page
        w = self.waf
        r = w.get(w.query("/cms/save", body="<b onclick=go()>x</b>"))
        self.assertEqual(r.status, 403)
        ev = w.event_for(r)
        self.login()
        p.click("button.tab[data-view=events]")
        p.fill("#event-filters input[name=q]", r.header("X-Request-ID"))
        p.click("#event-filters button[type=submit]")
        p.locator("#events-body tr.clickable").first.click()
        p.wait_for_selector("#drawer:not(.hidden)")
        p.select_option("#drawer select", "parameter")
        p.click("#drawer button:has-text('Mark as false positive')")
        self.expect_toast("Exclusion created")
        excl = w.api("GET", "/api/exclusions").json()["exclusions"]
        self.assertTrue(any(x["path_prefix"] == "/cms/save" and x["param"] == "body" for x in excl))
        self.assertTrue(w.api("GET", f"/api/events/{ev['id']}").json()["false_positive"])
        p.click("#drawer button:has-text('Add IP to denylist')")
        self.expect_toast("denylist")
        p.click("#drawer button:has-text('Block IP for 1 hour')")
        self.expect_toast("blocked for")
        p.click("#drawer-close")

    def test_rules_toggle_create_delete(self):
        p = self.page
        w = self.waf
        self.login()
        p.click("button.tab[data-view=rules]")
        p.wait_for_selector("#rules-body tr")
        p.fill("#rules-search", "1202")
        row = p.locator("#rules-body tr").first
        row.locator("input.toggle").click()
        self.expect_toast("disabled")
        self.assertFalse(next(r for r in w.api("GET", "/api/rules").json()["rules"] if r["id"] == 1202)["enabled"])
        row.locator("input.toggle").click()
        self.expect_toast("enabled")
        p.fill("#rules-search", "")
        p.select_option("#rules-category", "xss")
        self.assertTrue(all("xss" in t for t in p.locator("#rules-body tr td:nth-child(3)").all_inner_texts()))
        p.select_option("#rules-category", "")
        p.select_option("#rules-state", "off")
        p.select_option("#rules-state", "")
        # create a custom rule
        p.click("#rule-new-toggle")
        p.fill("#rule-form input[name=argument]", "forbidden-dashboard-word")
        p.fill("#rule-form input[name=message]", "Dashboard test rule")
        p.select_option("#rule-form select[name=action]", "deny")
        p.click("#rule-form button[type=submit]")
        self.expect_toast("created")
        self.assertEqual(w.get(w.query("/search", q="forbidden-dashboard-word")).status, 403)
        p.select_option("#rules-state", "custom")
        p.locator("#rules-body button:has-text('Delete')").first.click()
        self.expect_toast("deleted")
        self.assertEqual(w.get(w.query("/search", q="forbidden-dashboard-word")).status, 200)
        p.click("#rule-new-toggle")
        p.click("#rule-form-cancel")
        self.assertTrue(p.is_hidden("#rule-form"))

    def test_ip_access_forms(self):
        p = self.page
        w = self.waf
        self.login()
        p.click("button.tab[data-view=ip]")
        p.fill("#ip-form input[name=cidr]", "203.0.113.0/24")
        p.fill("#ip-form input[name=note]", "dashboard test")
        p.click("#ip-form button[type=submit]")
        self.expect_toast("denylist")
        p.select_option("#ip-form select[name=list]", "allow")
        p.fill("#ip-form input[name=cidr]", "198.51.100.7")
        p.click("#ip-form button[type=submit]")
        p.fill("#temp-form input[name=ip]", "192.0.2.44")
        p.fill("#temp-form input[name=seconds]", "120")
        p.click("#temp-form button[type=submit]")
        p.wait_for_selector("#ip-temp tr:has-text('192.0.2.44')")
        lists = w.api("GET", "/api/ip").json()
        self.assertIn("203.0.113.0/24", [e["cidr"] for e in lists["deny"]])
        self.assertIn("198.51.100.7", [e["cidr"] for e in lists["allow"]])
        p.locator("#ip-temp tr:has-text('192.0.2.44') button").click()
        p.wait_for_selector("#ip-temp tr:has-text('192.0.2.44')", state="detached")
        p.locator("#ip-deny tr:has-text('203.0.113.0/24') button").click()
        p.wait_for_selector("#ip-deny tr:has-text('203.0.113.0/24')", state="detached")
        p.locator("#ip-allow tr:has-text('198.51.100.7') button").click()
        p.wait_for_selector("#ip-allow tr:has-text('198.51.100.7')", state="detached")

    def test_exclusions_view(self):
        p = self.page
        self.login()
        p.click("button.tab[data-view=exclusions]")
        p.fill("#excl-form input[name=rule_id]", "3001")
        p.fill("#excl-form input[name=path_prefix]", "/editor/")
        p.fill("#excl-form input[name=param]", "html")
        p.click("#excl-form button[type=submit]")
        p.wait_for_selector("#excl-body tr:has-text('/editor/')")
        p.locator("#excl-body tr:has-text('/editor/') button").click()
        p.wait_for_selector("#excl-body tr:has-text('/editor/')", state="detached")

    def test_playground_presets(self):
        p = self.page
        self.login()
        p.click("button.tab[data-view=playground]")
        expected = {"Normal search": "ALLOW", "SQL injection": "BLOCK", "XSS (JSON body)": "BLOCK",
                    "Path traversal": "BLOCK", "Command injection": "BLOCK", "SSRF": "BLOCK", "Log4Shell": "BLOCK"}
        for preset, verdict in expected.items():
            with self.subTest(preset=preset):
                p.click(f"#pg-presets button:has-text('{preset}')")
                p.click("#pg-form button[type=submit]")
                expect(p.locator("#pg-result .big")).to_have_text(verdict)

    def test_settings_save_discard_and_reset(self):
        p = self.page
        w = self.waf
        self.login()
        p.click("button.tab[data-view=settings]")
        expect(p.locator("#settings-form select[name=mode]")).to_have_value("block")
        p.select_option("#settings-form select[name=mode]", "detect")
        p.fill("#settings-form input[name=rate_limit_burst]", "77")
        p.click("#settings-form button[type=submit]")
        self.expect_toast("Saved")
        cfg = w.api("GET", "/api/config").json()
        self.assertEqual(cfg["mode"], "detect")
        self.assertEqual(cfg["rate_limit_burst"], 77)
        expect(p.locator("#pill-mode")).to_contain_text("detect")
        p.select_option("#settings-form select[name=mode]", "off")
        p.click("#settings-reload")
        expect(p.locator("#settings-form select[name=mode]")).to_have_value("detect")
        p.select_option("#settings-form select[name=mode]", "block")
        p.click("#settings-form button[type=submit]")
        expect(p.locator("#pill-mode")).to_contain_text("block")
        p.click("#stats-reset")
        self.expect_toast("reset")
        self.assertEqual(w.api("GET", "/api/stats").json()["total"], 0)


if __name__ == "__main__":
    unittest.main()
