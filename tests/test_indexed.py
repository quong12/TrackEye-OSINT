"""Offline tests for walled platforms (Instagram, Facebook, Threads, LinkedIn, Reddit) and the coverage table.
Run from the osint/ folder:  python -m unittest discover -s tests -v"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from osint_app.scans import indexed, username                  # noqa: E402

IG_RESULTS = [
    {"url": "https://www.instagram.com/jdoe.photo/", "title": "Other (@jdoe.photo) • Instagram photos and videos",
     "snippet": "12 followers"},
    {"url": "https://www.instagram.com/jdoe/", "title": "Jean Doe (@jdoe) • Instagram photos and videos",
     "snippet": "1,234 followers · 210 following · 57 posts · Lyon 🇫🇷 photographe, @jd_backup"},
]


def fake(results, engine="Google"):
    return lambda q: (results, engine)


class Lookup(unittest.TestCase):
    def test_exact_profile_is_found_with_what_the_index_shows(self):
        r = indexed.lookup("Instagram", "jdoe", fake(IG_RESULTS))
        self.assertEqual(r["status"], "found")
        self.assertEqual(r["url"], "https://www.instagram.com/jdoe/")
        self.assertEqual(r["name"], "Jean Doe")
        self.assertEqual(r["extra"]["followers"], "1,234")
        self.assertEqual(r["extra"]["posts"], "57")
        self.assertIn("@jd_backup", r["bio"])

    def test_longer_username_is_not_a_match(self):
        r = indexed.lookup("Instagram", "jdoe", fake(IG_RESULTS[:1]))
        self.assertEqual(r["status"], "absent")

    def test_a_post_of_the_account_proves_it_exists(self):
        res = [{"url": "https://www.instagram.com/jdoe/p/Cx12ab/", "title": "Jean on Instagram", "snippet": ""}]
        r = indexed.lookup("Instagram", "jdoe", fake(res))
        self.assertEqual((r["status"], r["kind"]), ("found", "post"))
        self.assertIsNone(r["name"])                          # a post title is not the profile's name

    def test_second_query_catches_what_the_first_missed(self):
        asked = []

        def search(q):
            asked.append(q)
            return ([], "Google") if len(asked) == 1 else ([dict(IG_RESULTS[1], url="https://www.instagram.com/jdoe/?hl=en")], "Google")
        r = indexed.lookup("Instagram", "jdoe", search)
        self.assertEqual((r["status"], r["name"], len(asked)), ("found", "Jean Doe", 2))

    def test_a_post_is_kept_when_the_second_query_finds_nothing(self):
        post = [{"url": "https://www.instagram.com/jdoe/reel/Ab1/", "title": "", "snippet": ""}]
        answers = iter([(post, "Google"), ([], "Google")])
        self.assertEqual(indexed.lookup("Instagram", "jdoe", lambda q: next(answers))["kind"], "post")

    def test_no_engine_answer_is_unchecked_not_absent(self):
        r = indexed.lookup("Instagram", "jdoe", lambda q: (None, ""))
        self.assertEqual(r["status"], "unchecked")

    def test_other_hosts_never_match(self):
        res = [{"url": "https://www.picuki.com/profile/jdoe", "title": "jdoe", "snippet": ""},
               {"url": "https://instagram.com.evil.example/jdoe/", "title": "x", "snippet": ""}]
        self.assertEqual(indexed.lookup("Instagram", "jdoe", fake(res))["status"], "absent")

    def test_platform_paths(self):
        cases = {"Threads": "https://www.threads.net/@jdoe", "LinkedIn": "https://fr.linkedin.com/in/jdoe",
                 "Reddit": "https://www.reddit.com/u/jdoe/", "Facebook": "https://www.facebook.com/jdoe"}
        for platform, url in cases.items():
            with self.subTest(platform=platform):
                r = indexed.lookup(platform, "jdoe", fake([{"url": url, "title": "Jean Doe - x", "snippet": ""}]))
                self.assertEqual(r["status"], "found")

    def test_platform_name_is_not_a_person_name(self):
        res = [{"url": "https://www.facebook.com/jdoe", "title": "Log in | Facebook", "snippet": ""}]
        self.assertIsNone(indexed.lookup("Facebook", "jdoe", fake(res))["name"])

    def test_walled_host(self):
        self.assertEqual(indexed.walled_host("https://m.facebook.com/jdoe"), "Facebook")
        self.assertEqual(indexed.walled_host("https://www.threads.net/@jdoe"), "Threads")
        self.assertIsNone(indexed.walled_host("https://github.com/jdoe"))


IG_PAGE = ('<html><head><title>Jean Doe (@jdoe) • Instagram photos and videos</title>'
           '<meta property="og:title" content="Jean Doe (@jdoe) &#x2022; Instagram photos and videos">'
           '<meta property="og:description" content="1,234 Followers, 210 Following, 57 Posts - See Instagram photos and videos from Jean Doe (@jdoe)">'
           '<meta property="og:image" content="https://cdn.example/p.jpg"></head></html>')


class Rendered(unittest.TestCase):
    def test_rendered_instagram_profile(self):
        r = indexed.from_render("Instagram", "jdoe", IG_PAGE)
        self.assertEqual((r["status"], r["name"], r["engine"]), ("found", "Jean Doe", "your browser"))
        self.assertEqual(r["extra"]["followers"], "1,234")
        self.assertEqual(r["avatar"], "https://cdn.example/p.jpg")

    def test_explicit_absence_and_login_walls(self):
        gone = "<title>Profile isn't available • Instagram</title>"
        self.assertEqual(indexed.from_render("Instagram", "jdoe", gone)["status"], "absent")
        self.assertEqual(indexed.from_render("Facebook", "jdoe", "<title>Log into Facebook</title>")["status"], "unchecked")
        self.assertEqual(indexed.from_render("Threads", "jdoe", "<title>Threads • Log in</title>")["status"], "unchecked")
        self.assertEqual(indexed.from_render("Instagram", "jdoe", "")["status"], "unchecked")

    def test_another_account_in_the_title_is_not_a_match(self):
        page = IG_PAGE.replace("@jdoe", "@jdoe2")
        self.assertNotEqual(indexed.from_render("Instagram", "jdoe", page)["status"], "found")

    def test_facebook_reads_the_page_title(self):
        page = ('<title>Jean Doe | Facebook</title><meta property="og:title" content="Jean Doe">'
                '<meta property="og:description" content="Jean Doe. 120 followers · 3 talking about this.">')
        r = indexed.from_render("Facebook", "jdoe", page)
        self.assertEqual((r["status"], r["name"], r["extra"].get("followers")), ("found", "Jean Doe", "120"))

    def test_index_first_then_the_page(self):
        calls = []
        render = lambda p, u: calls.append(p) or indexed.from_render(p, u, IG_PAGE)     # noqa: E731
        r = indexed.lookup("Instagram", "jdoe", fake([]), render)
        self.assertEqual((r["status"], r["engine"], calls), ("found", "your browser", ["Instagram"]))
        calls.clear()
        r = indexed.lookup("Instagram", "jdoe", fake(IG_RESULTS), render)
        self.assertEqual((r["engine"], calls), ("Google", []))          # indexed: the browser is not started


class Serper(unittest.TestCase):
    def test_free_plan_is_never_asked_more_than_10_per_page(self):
        from osint_app import net
        sent = []

        class R:
            ok = True

            def __init__(self, n):
                self.n = n

            def raise_for_status(self):
                pass

            def json(self):
                return {"organic": [{"title": "t", "link": f"https://e.com/{i}", "snippet": ""} for i in range(self.n)]}

        old = net.session.post
        net.session.post = lambda url, json=None, **k: (sent.append(json), R(10 if json["page"] == 1 else 4))[1]
        try:
            got = net.search_serper("q", "key", 20)
        finally:
            net.session.post = old
        self.assertTrue(all(j["num"] <= 10 for j in sent))
        self.assertEqual(len(got), 14)


class Job:
    def __init__(self):
        self.events = []

    def __getattr__(self, name):
        return lambda *a, **k: self.events.append((name, a, k))


class Engines(unittest.TestCase):
    def test_engine_claims_on_walled_sites_are_not_listed(self):
        job = Job()
        run = username.Run(job, "jdoe")
        self.assertFalse(run.account("Instagram", "https://instagram.com/jdoe", "sherlock"))
        self.assertEqual(run.accounts, {})
        self.assertEqual(run.walled, {"Instagram": {"sherlock"}})
        self.assertTrue(run.account("Instagram", "https://www.instagram.com/jdoe/", "search index", meta={"indexed": True}))

    def test_coverage_never_says_absent_for_an_unchecked_site(self):
        job = Job()
        run = username.Run(job, "jdoe")
        run.coverage = {"Instagram": ("found", "profile in the Google index"), "TikTok": ("unchecked", "blocked by the site"),
                        "GitHub": ("absent", "no profile page")}
        username.coverage(run)
        rows = dict(next(e[1][1] for e in job.events if e[0] == "table"))
        self.assertTrue(rows["Instagram"].startswith("✓"))
        self.assertTrue(rows["TikTok"].startswith("?"))
        self.assertTrue(rows["GitHub"].startswith("—"))
        self.assertTrue(rows["Reddit"].startswith("?"))       # never checked: unknown, not absent
        self.assertTrue(any(e[0] == "log" and "INCOMPLETE" in e[1][0] for e in job.events))


if __name__ == "__main__":
    unittest.main()


class HoleheStatus(unittest.TestCase):
    def test_holehe_rate_limit_flag_is_split_into_refused_and_out_of_date(self):
        from osint_app.scans.email import _probe_status
        self.assertEqual(_probe_status([{"exists": True}], [200], ""), "registered")
        self.assertEqual(_probe_status([{"exists": False}], [200], ""), "free")
        self.assertEqual(_probe_status([{"rateLimit": True}], [429], ""), "limited")
        self.assertEqual(_probe_status([{"rateLimit": True}], [200], ""), "broken")      # parsing failed on a 200
        self.assertEqual(_probe_status([], [200], "IndexError"), "broken")
        self.assertEqual(_probe_status([{"rateLimit": True}], [403], ""), "blocked")
        self.assertEqual(_probe_status([], [403], "KeyError"), "blocked")
        self.assertEqual(_probe_status([{"rateLimit": True}], [], ""), "unreachable")


class WhatsMyName(unittest.TestCase):
    SITE = {"name": "Ex", "uri_check": "https://ex.example/u/{account}", "e_code": 200, "e_string": "profile-card",
            "m_code": 404, "m_string": "Not found", "cat": "social"}

    def test_both_markers_are_needed(self):
        from osint_app.scans import wmn
        self.assertEqual(wmn.judge(self.SITE, 200, "<div class=profile-card>"), "found")
        self.assertEqual(wmn.judge(self.SITE, 200, "<html>home page</html>"), "unknown")     # 200 alone is not enough
        self.assertEqual(wmn.judge(self.SITE, 404, "Not found"), "missing")
        self.assertEqual(wmn.judge(self.SITE, 429, "slow down"), "unknown")

    def test_protected_nsfw_and_invalid_sites_are_not_probed(self):
        from osint_app.scans import wmn
        data = {"sites": [self.SITE, {**self.SITE, "name": "P", "protection": ["cloudflare"]},
                          {**self.SITE, "name": "N", "cat": "xx NSFW xx"}, {**self.SITE, "name": "V", "valid": False},
                          {**self.SITE, "name": "H", "uri_check": "http://ex.example/{account}"}]}
        todo, walled = wmn.sites(data)
        self.assertEqual([s["name"] for s in todo], ["Ex"])
        self.assertEqual([s["name"] for s in walled], ["P"])

    def test_bad_characters_are_stripped(self):
        from osint_app.scans import wmn
        self.assertEqual(wmn.account_name({"strip_bad_char": "."}, "jean.doe"), "jeandoe")

    def test_saved_copy_is_used_offline_and_junk_is_refused(self):
        import json as _json
        import tempfile as _tf
        from osint_app.scans import wmn
        d = _tf.mkdtemp()
        path = os.path.join(d, "wmn.json")
        with open(path, "w", encoding="utf-8") as fh:
            _json.dump({"sites": [self.SITE] * 60}, fh)
        wmn._data = None
        self.assertEqual(len(wmn.load(path, fetch=False)["sites"]), 60)
        wmn._data = None
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('{"sites": []}')
        self.assertIsNone(wmn.load(path, fetch=False))
        wmn._data = None


class UserScanner(unittest.TestCase):
    """user-scanner runs next to Holehe: fake modules, no network."""

    def run_with(self, mods, already=frozenset()):
        import threading
        from osint_app.scans import email
        from user_scanner.core.result import Result  # noqa: F401
        saved = list(email._USCAN_MODS)
        email._USCAN_MODS[:] = mods
        hits, logs = [], []
        job = type("J", (), {})()
        job.cancel = threading.Event()
        job.log = lambda t, lvl="info": logs.append(t)
        job.progress = lambda *a, **k: None
        job.hit = lambda kind, label, value="", url="", meta=None, **k: hits.append((kind, label, meta or {}))
        job.table = lambda *a, **k: None
        job.check = lambda: None
        try:
            email.user_scanner(job, "a@b.example", already)
        finally:
            email._USCAN_MODS[:] = saved
        return hits, logs

    def test_registered_becomes_a_hit_and_errors_are_not_absence(self):
        from user_scanner.core.result import Result

        async def taken(e):
            return Result.taken(url="https://ex.example", extra={"Name": "Jo"})

        async def free(e):
            return Result.available()

        def broken(e):
            raise ValueError("boom")

        hits, logs = self.run_with([("Ex", "social", taken), ("Fr", "social", free), ("Br", "dev", broken)])
        self.assertEqual([(h[0], h[1]) for h in hits], [("account", "Ex")])
        self.assertEqual(hits[0][2]["via"], "user-scanner")
        self.assertEqual(hits[0][2]["name"], "Jo")
        self.assertTrue(any("1 of 2 websites that answered" in t for t in logs))

    def test_site_already_found_by_holehe_is_not_counted_twice(self):
        from osint_app.scans.email import site_key
        from user_scanner.core.result import Result

        async def taken(e):
            return Result.taken(url="https://instagram.com")

        hits, logs = self.run_with([("Instagram", "social", taken)], {site_key("instagram.com")})
        self.assertEqual(hits, [])
        self.assertTrue(any("Holehe said so too" in t for t in logs))

    def test_reasons_are_sorted_like_holehe(self):
        from osint_app.scans.email import _uscan_status
        from user_scanner.core.result import Result
        self.assertEqual(_uscan_status(Result.error("HTTP 429")), "limited")
        self.assertEqual(_uscan_status(Result.error("CSRF token not found (IP may be flagged)")), "blocked")
        self.assertEqual(_uscan_status(Result.error("timed out after 25 s")), "unreachable")
        self.assertEqual(_uscan_status(Result.error("Unexpected 200 response body")), "broken")

    def test_loud_modules_are_never_loaded(self):
        from osint_app.scans import email
        from user_scanner.core.helpers import is_loud
        mods = email._uscan_modules()
        self.assertGreater(len(mods), 50)
        self.assertFalse(any(is_loud(s, is_email=True) for s, _, _ in mods))


class UserScannerSpeed(unittest.TestCase):
    def test_sites_load_once_even_when_asked_at_the_same_time(self):
        import threading
        from osint_app.scans import email
        saved = list(email._USCAN_MODS)
        email._USCAN_MODS.clear()
        try:
            ts = [threading.Thread(target=email.userscanner_count) for _ in range(4)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            names = [s for s, _, _ in email._USCAN_MODS]
            self.assertEqual(len(names), len(set(names)))     # 338 = every site twice: the old bug
        finally:
            email._USCAN_MODS[:] = saved

    def test_both_tools_run_side_by_side_and_share_one_bar(self):
        import threading
        import time as t
        from osint_app.scans import email
        from user_scanner.core.result import Result

        async def taken(e):
            return Result.taken(url="https://site.example")

        def fake_holehe(job, addr, bar):
            bar.grow(3)
            t.sleep(0.3)                                   # user-scanner works meanwhile
            [bar.tick() for _ in range(3)]
            return {email.site_key("insta.com")}

        saved_mods, saved_h = list(email._USCAN_MODS), email.holehe
        email._USCAN_MODS[:] = [("Insta", "social", taken), ("Other", "social", taken)]
        email.holehe = fake_holehe
        bars, hits = [], []
        job = type("J", (), {})()
        job.cancel = threading.Event()
        job.log = lambda *a, **k: None
        job.progress = lambda n, total, label="": bars.append((n, total))
        job.hit = lambda kind, label, *a, **k: hits.append(label)
        job.table = job.check = lambda *a, **k: None
        try:
            email.both_at_once(job, "a@b.example")
        finally:
            email._USCAN_MODS[:], email.holehe = saved_mods, saved_h
        self.assertEqual(hits, ["Other"])                  # Insta was Holehe's already
        self.assertEqual(bars[-1], (5, 5))                 # 3 Holehe + 2 user-scanner on one bar


class UserScannerIsolation(unittest.TestCase):
    def test_a_module_that_blocks_its_loop_does_not_time_out_the_others(self):
        import asyncio
        import threading
        import time as t
        from osint_app.scans import email
        from user_scanner.core.result import Result

        async def blocker(e):
            t.sleep(1.5)                                   # blocking call inside async code, as some modules do
            return Result.available()

        async def fast(e):
            await asyncio.sleep(0.1)
            return Result.available()

        saved, saved_to = list(email._USCAN_MODS), email.USCAN_TIMEOUT
        email._USCAN_MODS[:] = [("Block", "x", blocker)] + [(f"Fast{i}", "x", fast) for i in range(6)]
        email.USCAN_TIMEOUT = 1
        logs = []
        job = type("J", (), {})()
        job.cancel = threading.Event()
        job.log = lambda text, lvl="info": logs.append(text)
        job.progress = job.hit = job.table = job.check = lambda *a, **k: None
        try:
            r = email._uscan_probe(job, "a@b.example", email._Bar(job))
        finally:
            email._USCAN_MODS[:], email.USCAN_TIMEOUT = saved, saved_to
        _, final = r
        for i in range(6):                                 # none of them waited on the blocked loop
            self.assertEqual(final[f"Fast{i}"][0], "free")

    def test_reasons_are_grouped(self):
        from osint_app.scans.email import _by_reason
        from user_scanner.core.result import Result
        final = {s: ("unreachable", "x", Result.error("timed out after 20 s")) for s in ("A", "B")}
        final["C"] = ("unreachable", "x", Result.error("ConnectError: https://c.example/x refused"))
        self.assertEqual(_by_reason(final, ["A", "B", "C"])[0], ("timed out after 20 s", ["A", "B"]))
        self.assertNotIn("https", _by_reason(final, ["C"])[0][0])
