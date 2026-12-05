"""Offline tests for the audit's P1.1 item: the persistent case file. Run from the osint/ folder:

    python -m unittest discover -s tests -v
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

from osint_app import report, server, store                   # noqa: E402


def scan(st, cid, module, target, events, job="j1"):
    """Feeds events the way a running scan emits them."""
    st.ingest(cid, module, target, job, {"type": "start", "module": module, "target": target})
    for ev in events:
        st.ingest(cid, module, target, job, ev)
    st.ingest(cid, module, target, job, {"type": "end", "status": "done", "hits": len(events), "seconds": 1})


HITS = [
    {"type": "hit", "kind": "account", "label": "GitHub", "value": "https://github.com/jdoe",
     "url": "https://github.com/jdoe", "meta": {"engine": "maigret"}},
    {"type": "hit", "kind": "username", "label": "jean_jcq22", "value": "jean_jcq22",
     "meta": {"from": "TikTok", "lead": True, "score": 9}},
    {"type": "fact", "field": "Location", "value": "Lyon", "source": "github.com", "url": "https://github.com/jdoe"},
    {"type": "log", "level": "warn", "text": "TikTok refused after 40 checks"},
    {"type": "progress", "done": 1, "total": 2},
    {"type": "table", "title": "Profile", "rows": [["Name", "J. Doe"]], "key": "p"},
]


class Dossier(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.st = store.Store(self.dir)

    def tearDown(self):
        self.st.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_scan_events_keep_their_provenance(self):
        cid = self.st.create_case("A")
        scan(self.st, cid, "username", "jdoe", HITS)
        d = self.st.dossier(cid)
        keys = {o["key"] for o in d["objects"]}
        self.assertIn("username:jdoe", keys)
        self.assertIn("account:https://github.com/jdoe", keys)
        gh = next(o for o in d["observations"] if o["object"] == "account:https://github.com/jdoe")
        self.assertEqual((gh["source"], gh["module"], gh["status"]), ("maigret", "username", "observed"))
        self.assertTrue(gh["observed_utc"].endswith("Z"))
        lead = next(o for o in d["observations"] if o["object"] == "username:jean_jcq22")
        self.assertEqual(lead["status"], "lead")
        loc = next(o for o in d["observations"] if o["field"] == "Location")
        self.assertEqual((loc["object"], loc["source"]), ("username:jdoe", "github.com"))
        rel = next(r for r in d["relations"] if r["dst"] == "account:https://github.com/jdoe")
        self.assertEqual(rel["src"], "username:jdoe")                     # directed: target -> finding
        self.assertEqual(rel["evidence"], [gh["id"]])
        kinds = [e["kind"] for e in d["events"]]
        self.assertIn("warn", kinds)
        self.assertEqual(kinds.count("scan"), 2)                          # start and end
        self.assertEqual(d["extracts"][0]["data"]["rows"], [["Name", "J. Doe"]])

    def test_cases_are_isolated(self):
        a, b = self.st.create_case("A"), self.st.create_case("B")
        scan(self.st, a, "username", "jdoe", HITS)
        scan(self.st, b, "username", "jdoe", HITS[:1])
        self.st.remove_object(a, "account:https://github.com/jdoe")
        self.assertNotIn("account:https://github.com/jdoe", {o["key"] for o in self.st.dossier(a)["objects"]})
        self.assertIn("account:https://github.com/jdoe", {o["key"] for o in self.st.dossier(b)["objects"]})
        self.assertEqual(len(self.st.dossier(b)["relations"]), 1)

    def test_case_survives_a_restart(self):
        cid = self.st.create_case("A")
        scan(self.st, cid, "email", "x@example.com", HITS[:2])
        self.st.add_note(cid, "seen on a forum too", "email:x@example.com")
        before = self.st.dossier(cid)
        self.st.close()
        self.st = store.Store(self.dir)
        self.assertEqual(self.st.dossier(cid), before)

    def test_same_name_different_content_stays_two_files(self):
        cid = self.st.create_case("A")
        f1 = self.st.add_file(cid, b"first", "proof.png")
        f2 = self.st.add_file(cid, b"second", "proof.png")
        again = self.st.add_file(cid, b"first", "proof (copy).png")
        self.assertNotEqual(f1["sha256"], f2["sha256"])
        self.assertTrue(again["duplicate"])
        d = self.st.dossier(cid)
        self.assertEqual(len(d["files"]), 2)
        self.assertEqual(self.st.read_file(cid, f2["sha256"])[0], b"second")

    def test_shared_content_is_only_deleted_when_unused(self):
        a, b = self.st.create_case("A"), self.st.create_case("B")
        sha = self.st.add_file(a, b"same", "x.txt")["sha256"]
        self.st.add_file(b, b"same", "y.txt")
        self.st.delete_case(a)
        self.assertEqual(self.st.read_file(b, sha)[0], b"same")
        self.st.remove_file(b, sha)
        self.assertFalse(os.path.exists(self.st.blob_path(sha)))
        with self.assertRaises(store.NotFound):
            self.st.dossier(a)

    def test_decisions_need_a_reason_and_are_logged(self):
        cid = self.st.create_case("A")
        scan(self.st, cid, "username", "jdoe", HITS[:2])
        rid = self.st.dossier(cid)["relations"][0]["id"]
        with self.assertRaises(ValueError):
            self.st.decide(cid, rid, "confirmed", "  ")
        self.st.decide(cid, rid, "confirmed", "same avatar and same bio")
        d = self.st.dossier(cid)
        self.assertEqual(d["relations"][0]["status"], "confirmed")
        self.assertTrue(any("same avatar" in n["text"] and n["relation_id"] == rid for n in d["notes"]))
        self.assertEqual(d["events"][-1]["kind"], "decision")
        other = self.st.create_case("B")
        with self.assertRaises(store.NotFound):                            # a relation of A, through B
            self.st.decide(other, rid, "rejected", "x")

    def test_export_and_reimport_lose_nothing(self):
        cid = self.st.create_case("A")
        scan(self.st, cid, "username", "jdoe", HITS)
        self.st.add_file(cid, b"img", "a.png")
        rid = self.st.dossier(cid)["relations"][0]["id"]
        self.st.decide(cid, rid, "rejected", "different person")
        self.st.link(cid, "username:jean_jcq22", "username:jdoe", "same person as", "same photo")
        d = json.loads(json.dumps(self.st.dossier(cid)))                  # through a file
        new = self.st.import_dossier(d)
        e = self.st.dossier(new)

        def rels(x):
            return sorted((r["src"], r["dst"], r["type"], r["status"], len(r["evidence"])) for r in x["relations"])

        def obs(x):
            return sorted((o["object"], o["field"], o["value"], o["source"], o["status"], o["observed_utc"])
                          for o in x["observations"])

        self.assertEqual(rels(d), rels(e))
        self.assertEqual(obs(d), obs(e))
        self.assertEqual({o["key"] for o in d["objects"]}, {o["key"] for o in e["objects"]})
        self.assertEqual([f["sha256"] for f in d["files"]], [f["sha256"] for f in e["files"]])
        self.assertEqual(len([n for n in e["notes"] if n["relation_id"]]), 2)
        self.assertIn("same person as", [r["type"] for r in e["relations"]])

    def test_legacy_browser_case_is_imported_as_legacy(self):
        old = {"nodes": [{"id": "username:jdoe", "kind": "username", "label": "jdoe", "value": "jdoe", "target": True,
                          "sources": ["username"]},
                         {"id": "email:a@b.c", "kind": "email", "label": "a@b.c", "value": "a@b.c", "sources": []}],
               "edges": ["email:a@b.c|username:jdoe"]}
        raw = json.dumps(old).encode()
        cid = self.st.import_legacy(old, raw)
        d = self.st.dossier(cid)
        self.assertEqual(d["case"]["origin"], "legacy")
        self.assertTrue(all(o["status"] == "legacy" for o in d["observations"] if o["field"] != "file added"))
        self.assertIn("direction unknown", d["relations"][0]["type"])
        snap = next(f for f in d["files"] if f["origin"] == "legacy")
        self.assertEqual(self.st.read_file(cid, snap["sha256"])[0], raw)    # the old snapshot is kept as it was

    def test_report_sections_and_redaction(self):
        cid = self.st.create_case("Arnaque <b>")
        scan(self.st, cid, "email", "victim.friend@mail.com", [
            {"type": "hit", "kind": "phone", "label": "+33 6 12 34 56 78", "meta": {"from": "site"}},
            {"type": "fact", "field": "Sent", "value": "out 1.5 ETH to 0xabc", "source": "etherscan",
             "url": "https://etherscan.io/tx/0x1"},
            {"type": "hit", "kind": "username", "label": "jean_jcq22", "meta": {"lead": True}}])
        self.st.add_file(cid, b"x", "screenshot_of_chat.png")
        d = self.st.dossier(cid)
        full = report.render_dossier(d, [], "", "now")
        for title in ("Observed facts", "Open hypotheses", "Decisions", "Attachments", "Chronology"):
            self.assertIn(title, full)
        self.assertIn("victim.friend@mail.com", full)
        self.assertIn("Arnaque &lt;b&gt;", full)
        self.assertNotIn("<script", full)
        red = report.render_dossier(d, ["contacts", "urls", "amounts", "files"], "", "now")
        for secret in ("victim.friend@mail.com", "12 34 56 78", "1.5 ETH", "https://etherscan.io/tx", "screenshot_of_chat"):
            self.assertNotIn(secret, red, secret)
        self.assertIn("[link: etherscan.io]", red)
        self.assertIn(d["files"][0]["sha256"], red)                        # the hash still proves the file

    def test_redacted_export_has_no_json(self):
        cid = self.st.create_case("A")
        out = tempfile.mkdtemp()
        try:
            n1 = report.save_dossier(out, self.st.dossier(cid), [])
            n2 = report.save_dossier(out, self.st.dossier(cid), ["contacts"])
            self.assertTrue(os.path.exists(os.path.join(out, n1 + ".json")))
            self.assertFalse(os.path.exists(os.path.join(out, n2 + ".json")))
        finally:
            shutil.rmtree(out, ignore_errors=True)


class AuditFixes(unittest.TestCase):
    """Second audit: redaction of free text, token identity in crypto sums, moving a case between computers."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.st = store.Store(os.path.join(self.dir, "a"))

    def tearDown(self):
        self.st.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_hidden_names_cover_notes_and_chronology(self):
        cid = self.st.create_case("Enquête Jean Dupont")
        scan(self.st, cid, "person", "Jean Dupont", [
            {"type": "hit", "kind": "person", "label": "Jean Dupont", "meta": {"from": "web"}},
            {"type": "hit", "kind": "username", "label": "jdupont", "meta": {}}])
        self.st.add_note(cid, "Sa sœur Marcel Truchot a payé")             # a name nothing else knows
        rid = self.st.dossier(cid)["relations"][0]["id"]
        self.st.decide(cid, rid, "confirmed", "Marcel Truchot l'a reconnu")
        html_ = report.render_dossier(self.st.dossier(cid), ["identities"], "", "now")
        for secret in ("Marcel", "Truchot", "Jean", "Dupont"):
            self.assertNotIn(secret, html_, secret)
        self.assertIn("[free text hidden]", html_)

    def test_redacted_report_never_embeds_the_graph(self):
        import base64
        from PIL import Image
        buf = io.BytesIO()
        Image.new("RGB", (2, 2)).save(buf, "PNG")
        png = buf.getvalue()
        snap = "data:image/png;base64," + base64.b64encode(png).decode()
        cid = self.st.create_case("A")
        out = os.path.join(self.dir, "out")
        full = report.save_dossier(out, self.st.dossier(cid), [], snap)
        red = report.save_dossier(out, self.st.dossier(cid), ["identities"], snap)
        self.assertIn("<img", open(os.path.join(out, full + ".html"), encoding="utf-8").read())
        self.assertNotIn("<img", open(os.path.join(out, red + ".html"), encoding="utf-8").read())

    def test_same_symbol_same_prefix_tokens_are_not_added(self):
        from osint_app.scans import crypto
        a = "0x1234567890aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        b = "0x1234567890bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        f = crypto.Flows()
        f.add("0xC", "in", 2, f"Base:{a}", 0, display=crypto.token_name("TEST", a))
        f.add("0xC", "in", 7, f"Base:{b}", 0, display=crypto.token_name("TEST", b))
        job = []

        class J:
            def __getattr__(self, n):
                return lambda *x, **k: job.append((n, x, k))
        f.report(J(), "Base", "0xME")
        row = next(e for e in job if e[0] == "table")[1][1][0][1]
        self.assertIn("in 2 TEST", row)
        self.assertIn("in 7 TEST", row)
        self.assertNotIn("9", row)

    def test_archive_moves_a_case_with_its_originals(self):
        cid = self.st.create_case("A")
        scan(self.st, cid, "username", "jdoe", HITS)
        sha = self.st.add_file(cid, b"original screenshot bytes", "chat.png")["sha256"]
        path = os.path.join(self.dir, "case.zip")
        self.st.write_archive(cid, path)
        other = store.Store(os.path.join(self.dir, "fresh"))              # another computer: empty storage
        try:
            new = other.import_archive(open(path, "rb").read())
            self.assertEqual(other.read_file(new, sha)[0], b"original screenshot bytes")
            self.assertEqual(len(other.dossier(new)["relations"]), len(self.st.dossier(cid)["relations"]))
            self.assertNotIn("not on this computer", other.dossier(new)["events"][-1]["text"])
        finally:
            other.close()

    def test_altered_archive_is_refused(self):
        import zipfile
        cid = self.st.create_case("A")
        sha = self.st.add_file(cid, b"real", "x.txt")["sha256"]
        path = os.path.join(self.dir, "case.zip")
        self.st.write_archive(cid, path)
        bad = os.path.join(self.dir, "bad.zip")
        with zipfile.ZipFile(path) as src, zipfile.ZipFile(bad, "w") as dst:
            for i in src.infolist():
                dst.writestr(i, b"fake" if i.filename == f"files/{sha}" else src.read(i))
        with self.assertRaises(ValueError):
            store.Store(os.path.join(self.dir, "fresh2")).import_archive(open(bad, "rb").read())


class CaseApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        store.use(cls.dir)
        cls.httpd = server.serve(0, with_eye=False)
        cls.port = cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        store.get().close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def req(self, method, path, body=None, ctype="application/json", extra=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": f"127.0.0.1:{self.port}"}
        if not hasattr(self, "_ck"):
            c.request("GET", "/", headers=h)
            r = c.getresponse()
            r.read()
            type(self)._ck = re.search(r"te_session=([^;]+)", r.getheader("Set-Cookie")).group(0)
        h.update({"Cookie": self._ck, "Content-Type": ctype, **(extra or {})})
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, (json.loads(data) if r.getheader("Content-Type") == "application/json" else data)

    def test_case_lifecycle(self):
        code, d = self.req("POST", "/api/cases", {"name": "Case A"})
        self.assertEqual(code, 200)
        cid = d["id"]
        self.assertIn(cid, [c["id"] for c in self.req("GET", "/api/cases")[1]["cases"]])
        code, f = self.req("POST", f"/api/cases/{cid}/files", b"\x89PNG fake", "application/octet-stream",
                           {"X-Filename": "..%2F..%2Fevil.png"})
        self.assertEqual(code, 200)
        self.assertEqual(f["name"], "evil.png")
        code, data = self.req("GET", f"/api/cases/{cid}/files/{f['sha256']}")
        self.assertEqual((code, data), (200, b"\x89PNG fake"))
        self.assertEqual(self.req("POST", f"/api/cases/{cid}/notes", {"text": "hello"})[0], 200)
        self.assertEqual(self.req("POST", f"/api/cases/{cid}/delete", {})[0], 400)       # needs confirm
        self.assertEqual(self.req("POST", f"/api/cases/{cid}/delete", {"confirm": True})[0], 200)
        self.assertEqual(self.req("GET", f"/api/cases/{cid}")[0], 404)

    def test_bad_case_ids_and_types(self):
        self.assertEqual(self.req("GET", "/api/cases/c_000000000000")[0], 404)
        self.assertEqual(self.req("GET", "/api/cases/../../x")[0], 404)
        self.assertEqual(self.req("POST", "/api/scan", {"module": "username", "target": "x", "case_id": "nope"})[0], 404)
        cid = self.req("POST", "/api/cases", {"name": "B"})[1]["id"]
        self.assertEqual(self.req("POST", f"/api/cases/{cid}/files", b"x", "text/plain")[0], 415)
        self.assertEqual(self.req("POST", f"/api/cases/{cid}/notes", {"text": " "})[0], 400)
        self.assertEqual(self.req("POST", "/api/cases/import", {"dossier": {"format": "other"}})[0], 400)


if __name__ == "__main__":
    unittest.main()
