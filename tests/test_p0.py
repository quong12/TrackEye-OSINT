"""Offline tests for the audit's P0 items. Run from the osint/ folder:

    python -m unittest discover -s tests -v

No network is needed: the server is started on a random local port, everything else is pure functions.
"""
from __future__ import annotations

import http.client
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from osint_app import net, report, server                     # noqa: E402
from osint_app.scans import crypto, handles, photo            # noqa: E402


class FakeJob:
    def __init__(self):
        self.events = []

    def __getattr__(self, name):
        return lambda *a, **k: self.events.append((name, a, k))


# ------------------------------------------------------------------------------------------- P0.5 crypto
class CryptoAmounts(unittest.TestCase):
    def test_exact_formatting(self):
        self.assertEqual(crypto.fmt(2_000_000, 6), "2")
        self.assertEqual(crypto.fmt(10 ** 18, 18), "1")
        self.assertEqual(crypto.fmt(1, 18), "0.000000000000000001")
        self.assertEqual(crypto.fmt(7, 0), "7")
        self.assertEqual(crypto.fmt(-150_000_000, 8), "-1.5")

    def test_assets_are_never_added_together(self):
        f = crypto.Flows()
        f.add("0xC", "in", 2_000_000, "USDT (0xdac17f95…)", 6)
        f.add("0xC", "in", 10 ** 18, "ETH", 18)
        job = FakeJob()
        f.report(job, "Ethereum", "0xME")
        table = next(e for e in job.events if e[0] == "table")
        row = table[1][1][0][1]
        self.assertIn("in 2 USDT", row)
        self.assertIn("in 1 ETH", row)
        self.assertNotIn("3", row.split("·")[1])

    def test_labels_are_labels_not_owners(self):
        f = crypto.Flows()
        f.add("0xX", "out", 5, "ETH", 18, label="Binance 14")
        job = FakeJob()
        f.report(job, "Base", "0xME")
        org = [e for e in job.events if e[0] == "hit" and e[1][0] == "org"][0]
        self.assertIn("explorer label", org[1][1])
        self.assertIn("not a verified owner", org[2]["meta"]["role"])

    def test_wallet_nodes_keep_the_chain(self):
        f = crypto.Flows()
        f.add("0xAb", "in", 1, "ETH", 18)
        job = FakeJob()
        f.report(job, "Polygon", "0xME")
        wallet = [e for e in job.events if e[0] == "hit" and e[1][0] == "wallet"][0]
        self.assertEqual(wallet[1][2], "Polygon:0xAb")


# ------------------------------------------------------------------------------------------- P0.2 report
class Report(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def case(self, label="x"):
        return {"nodes": [{"id": "a", "kind": "username", "label": label, "value": label,
                           "url": "javascript:alert(1)", "meta": {"k": "<img src=x onerror=alert(1)>"}, "sources": ["t"]}],
                "edges": []}

    def test_markup_is_inert(self):
        html_ = report.render(report.validate(self.case("<script>alert(1)</script>")), {}, "", "now")
        self.assertNotIn("<script>alert", html_)
        self.assertIn("&lt;script&gt;", html_)
        self.assertNotIn('href="javascript', html_)
        self.assertNotIn("<img src=x", html_)
        self.assertIn("default-src 'none'", html_)
        self.assertNotRegex(html_, r"<script|https?://(?!.*Content-Security)")    # no script, no remote load

    def test_snapshot_must_be_a_real_png(self):
        fake = "data:image/png;base64," + "PHN2Zz48L3N2Zz4="               # "<svg></svg>"
        self.assertEqual(report._png(fake), "")
        self.assertEqual(report._png("javascript:alert(1)"), "")

    def test_two_exports_in_the_same_second_do_not_collide(self):
        a = report.save(self.dir, self.case(), {}, "")
        b = report.save(self.dir, self.case(), {}, "")
        self.assertNotEqual(a, b)
        self.assertEqual(len([f for f in os.listdir(self.dir) if f.endswith(".html")]), 2)

    def test_invalid_case_is_refused(self):
        with self.assertRaises(ValueError):
            report.save(self.dir, {"nodes": "x"}, {}, "")


# ------------------------------------------------------------------------------------------- P0.2 photo
class Photos(unittest.TestCase):
    def test_non_images_are_refused(self):
        for data in (b"", b"<svg onload=alert(1)>", b"<html></html>", b"%PDF-1.4"):
            with self.assertRaises(photo.BadImage):
                photo.check_image(data)

    def test_real_png_is_accepted_with_its_real_type(self):
        from PIL import Image
        buf = io.BytesIO()
        Image.new("RGB", (4, 4)).save(buf, "PNG")
        self.assertEqual(photo.check_image(buf.getvalue()), "image/png")

    def test_media_store_is_bounded(self):
        for _ in range(photo.MEDIA_MAX + 10):
            photo.store(b"x", "image/png")
        self.assertLessEqual(len(photo.MEDIA), photo.MEDIA_MAX)


# ------------------------------------------------------------------------------------------- P0.1 outbound
class OutboundPolicy(unittest.TestCase):
    def test_local_and_private_destinations_are_refused(self):
        for u in ("http://127.0.0.1/", "http://localhost/", "http://10.1.2.3/", "http://192.168.1.1/",
                  "http://169.254.169.254/latest", "http://[::1]/", "file:///etc/passwd", "ftp://8.8.8.8/",
                  "http://user:pw@8.8.8.8/", "http://8.8.8.8:22/"):
            with self.assertRaises(net.Refused, msg=u):
                net.check_public_url(u)

    def test_public_ip_is_allowed(self):
        self.assertEqual(net.check_public_url("https://8.8.8.8/"), "https://8.8.8.8/")

    def test_site_operator_uses_dns_boundaries(self):
        r = lambda url: {"title": "x", "snippet": "", "url": url}
        q = 'site:instagram.com "x"'
        self.assertTrue(net._relevant(q, r("https://www.instagram.com/x/")))
        self.assertFalse(net._relevant(q, r("https://evil.com/?u=instagram.com/x")))
        self.assertFalse(net._relevant(q, r("https://notinstagram.com/x")))


# ------------------------------------------------------------------------------------------- P0.4 leads
class Leads(unittest.TestCase):
    def score(self, handle, display, region=None):
        c = {"handle": handle, "display": display, "bio": "", "region": region}
        handles.score(c, "Jean", "Jacques", "FR", "")
        return c

    def test_abbreviation_and_flag_rank_first(self):
        self.assertGreater(self.score("jean_jcq22", "Jean 🇫🇷", "FR")["pts"], self.score("jean_dupont", "Jean 🇫🇷", "FR")["pts"])

    def test_display_name_equal_to_username_is_not_a_real_name(self):
        c = self.score("jeanjacques", "jeanjacques")
        self.assertNotIn("last name in display name", c["why"])

    def test_numbers_hint(self):
        self.assertIn("22", handles.numbers("22"))
        self.assertIn("02", handles.numbers("2002"))


# ------------------------------------------------------------------------------------------- P0.1 server
class LocalServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.serve(0, with_eye=False)
        cls.port = cls.httpd.server_address[1]
        cls.host = f"127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def req(self, method, path, body=None, headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": host or self.host, **(headers or {})}
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def cookie(self):
        r, _ = self.req("GET", "/")
        m = re.search(r"te_session=([^;]+)", r.getheader("Set-Cookie") or "")
        self.assertIsNotNone(m)
        self.assertIn("HttpOnly", r.getheader("Set-Cookie"))
        self.assertIn("SameSite=Strict", r.getheader("Set-Cookie"))
        return f"te_session={m.group(1)}"

    def test_page_is_served_with_csp(self):
        r, _ = self.req("GET", "/")
        self.assertEqual(r.status, 200)
        self.assertIn("frame-ancestors 'none'", r.getheader("Content-Security-Policy"))

    def test_api_needs_the_session(self):
        self.assertEqual(self.req("GET", "/api/status")[0].status, 403)
        self.assertEqual(self.req("GET", "/api/config")[0].status, 403)
        self.assertEqual(self.req("GET", "/media/m1")[0].status, 403)
        self.assertEqual(self.req("GET", "/eye.mjpg")[0].status, 403)
        self.assertEqual(self.req("GET", "/api/health")[0].status, 200)
        self.assertEqual(self.req("GET", "/api/config", headers={"Cookie": self.cookie()})[0].status, 200)

    def test_foreign_host_is_refused(self):                 # DNS rebinding
        self.assertEqual(self.req("GET", "/", host=f"evil.example:{self.port}")[0].status, 403)
        self.assertEqual(self.req("GET", "/api/health", host="127.0.0.1:1")[0].status, 403)

    def test_cross_origin_writes_are_refused(self):
        h = {"Cookie": self.cookie(), "Content-Type": "application/json", "Origin": "https://evil.example"}
        self.assertEqual(self.req("POST", "/api/config", b"{}", h)[0].status, 403)
        h = {"Cookie": self.cookie(), "Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"}
        self.assertEqual(self.req("POST", "/api/config", b"{}", h)[0].status, 403)

    def test_bad_bodies_get_precise_errors(self):
        ck = self.cookie()
        self.assertEqual(self.req("POST", "/api/scan", b"{}", {"Cookie": ck, "Content-Type": "text/plain"})[0].status, 415)
        self.assertEqual(self.req("POST", "/api/scan", b"{nope", {"Cookie": ck, "Content-Type": "application/json"})[0].status, 400)
        big = b"{" + b" " * (server.DEFAULT_LIMIT + 10) + b"}"
        self.assertEqual(self.req("POST", "/api/scan", big, {"Cookie": ck, "Content-Type": "application/json"})[0].status, 413)
        r, data = self.req("POST", "/api/scan", json.dumps({"module": "nope"}).encode(),
                           {"Cookie": ck, "Content-Type": "application/json"})
        self.assertEqual(r.status, 400)
        self.assertEqual(json.loads(data)["error"], "unknown module")

    def test_open_refuses_local_links(self):
        r, _ = self.req("POST", "/api/open", json.dumps({"url": "http://127.0.0.1:1/"}).encode(),
                        {"Cookie": self.cookie(), "Content-Type": "application/json"})
        self.assertEqual(r.status, 400)

    def test_photo_upload_checks_the_real_format(self):
        r, _ = self.req("POST", "/api/photo", b"<svg onload=alert(1)></svg>",
                        {"Cookie": self.cookie(), "Content-Type": "image/jpeg", "X-Filename": "x.jpg"})
        self.assertEqual(r.status, 415)

    def test_static_files_are_confined(self):
        for p in ("/../server.py", "/..%2fserver.py", "/%2e%2e/server.py", "/web/../../osint.py", "/C:/Windows/win.ini",
                  "/app.js%00.html", "/nope.py"):
            self.assertEqual(self.req("GET", p)[0].status, 404, p)
        self.assertEqual(self.req("GET", "/app.js")[0].status, 200)

    def test_head_does_not_open_a_stream(self):
        self.assertEqual(self.req("HEAD", "/api/events")[0].status, 405)


if __name__ == "__main__":
    unittest.main()
