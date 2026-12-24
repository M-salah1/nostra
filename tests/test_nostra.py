#!/usr/bin/env python3
import os, sys, tempfile, unittest
os.environ["NOSTRA_HOME"] = tempfile.mkdtemp(prefix="nostra-test-")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import nostra as N


class TestNostra(unittest.TestCase):
    def test_normalize(self):
        url, host = N.normalize_target("Example.COM/path?x=1")
        self.assertEqual(host, "example.com")
        self.assertTrue(url.startswith("https://"))
        with self.assertRaises(ValueError):
            N.normalize_target("https://user:pass@example.com/")

    def test_registrable(self):
        self.assertEqual(N.registrable_domain("www.aadl.dz"), "aadl.dz")
        self.assertEqual(N.registrable_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(N.registrable_domain("sub.example.com"), "example.com")

    def test_private_guard(self):
        self.assertTrue(N.is_private_host("127.0.0.1"))
        self.assertTrue(N.is_private_host("192.168.1.1"))
        self.assertTrue(N.is_private_host("localhost"))
        self.assertFalse(N.is_private_host("example.com"))

    def test_cookie_values_never_kept(self):
        cks = N.parse_cookie_flags(
            ["session=SECRETVALUE123; Path=/; Secure; HttpOnly; SameSite=Lax"])
        self.assertEqual(cks[0]["name"], "session")
        self.assertTrue(cks[0]["secure"] and cks[0]["httponly"])
        self.assertNotIn("SECRETVALUE123", str(cks))

    def test_cookie_findings(self):
        cks = N.parse_cookie_flags(["a=1; Path=/"])
        f = N.cookie_findings(cks, https=True)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "medium")

    def test_robots(self):
        r = N.parse_robots("User-agent: *\nDisallow: /admin/\n"
                           "Sitemap: https://x.dz/sitemap.xml\n")
        self.assertEqual(r["disallow"], ["/admin/"])
        self.assertEqual(len(r["sitemaps"]), 1)

    def test_sitemap(self):
        urls, total = N.parse_sitemap(
            "<urlset><url><loc>https://x.dz/a</loc></url>"
            "<url><loc>https://x.dz/b</loc></url></urlset>")
        self.assertEqual((len(urls), total), (2, 2))

    def test_scope_hmac(self):
        N.create_scope("example.com")
        self.assertIsNotNone(N.valid_scope("example.com"))
        self.assertIsNone(N.valid_scope("other.com"))
        scopes = N.load_scopes()
        scopes[0]["expires"] = "2999-01-01T00:00:00+00:00"  # tamper
        N.scope_path().write_text(__import__("json").dumps(scopes))
        self.assertIsNone(N.valid_scope("example.com"))

    def test_scan_requires_scope(self):
        with self.assertRaises(PermissionError):
            N.run_scan("https://unscoped-example-xyz.com", authorized=False)

    def test_private_scan_refused(self):
        with self.assertRaises(PermissionError):
            N.run_scan("http://127.0.0.1", authorized=True, lab=False)

    def test_scoring_separate_metrics(self):
        f = [N.finding("X", "t", "high", "e", "fix", 95),
             N.finding("Y", "t", "low", "e", "fix", 70)]
        m = N.score_report(f, 4, 5)
        self.assertEqual(m["score"], 82)
        self.assertEqual(m["coverage_pct"], 80)
        self.assertIn("confidence_pct", m)
        self.assertIn("verification_pct", m)

    def test_correlation_chain(self):
        f = [N.finding("HDR-HSTS", "t", "high", "e", "fix"),
             N.finding("COOKIE-FLAGS", "t", "medium", "e", "fix")]
        chains = N.correlate(f, {"ct": {}})
        self.assertEqual(len(chains), 1)
        self.assertIn("probability_estimate_pct", chains[0])

    def test_dns_findings_mail(self):
        dns = {"records": {"A": ["1.2.3.4"], "MX": ["10 mail.x.dz"], "TXT": []},
               "dnssec_ad": False, "spf": None, "dmarc": None, "caa": []}
        ids = {f["id"] for f in N.dns_findings(dns, "x.dz")}
        self.assertTrue({"MAIL-NO-SPF", "MAIL-NO-DMARC", "DNS-NO-CAA"} <= ids)

    def test_form_password_get_critical(self):
        paths = {"security_txt": {"url": "x"}, "sensitive_named_paths": [],
                 "_mixed_content": 0, "_scripts_no_sri": [],
                 "forms": [{"action": "/login", "method": "get",
                            "inputs": [{"type": "password", "name": "p",
                                        "autocomplete": None}]}]}
        f = N.path_findings(paths, {"url": "https://x.dz/"})
        self.assertEqual(f[0]["severity"], "critical")

    def test_html_report_escapes(self):
        r = {"host": "x.dz", "target": "https://x.dz/<script>", "scan_id": "NOS-1",
             "timestamp": "t", "metrics": N.score_report([], 1, 1),
             "findings": [N.finding("X", "<b>t</b>", "low", "e", "fix")],
             "chains": [], "evidence_sha256": "abc"}
        html_out = N.render_html(r)
        self.assertNotIn("<script>", html_out)
        self.assertIn("&lt;b&gt;", html_out)

    def test_no_offensive_surface(self):
        src = open(os.path.join(os.path.dirname(__file__), "..", "nostra.py"),
                   encoding="utf-8").read().lower()
        for bad in ("sqlmap", "hydra", "metasploit", "brute_force(",
                    "password_list", "session_hijack"):
            self.assertNotIn(bad, src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
