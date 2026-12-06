"""Offline tests for Deep Search: id dates, identity correlation, pivot selection, report section.
Run from the osint/ folder:  python -m unittest discover -s tests -v"""
from __future__ import annotations

import io
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from osint_app import identity, idtime, report, store       # noqa: E402
from osint_app.scans import deep                             # noqa: E402


def png(pattern: int) -> bytes:
    from PIL import Image
    img = Image.new("L", (64, 64))
    img.putdata([((x * pattern + y * 7) % 256) for y in range(64) for x in range(64)])
    out = io.BytesIO()
    img.save(out, "PNG")
    return out.getvalue()


def acc(site, url, **kw):
    return {"site": site, "url": url, "handle": identity.handle_of(url), "links": [], "depth": 0, **kw}


class IdDates(unittest.TestCase):
    def test_documented_ids(self):
        self.assertEqual(idtime.date_from_id("Discord", 175928847299117063), "2016-04-30")   # Discord's docs
        self.assertEqual(idtime.date_from_id("X / Twitter", 1212092628029698048), "2019-12-31")
        self.assertEqual(idtime.date_from_id("TikTok", 6813563486435214341), "2020-04-09")

    def test_nonsense_is_refused(self):
        for p, v in (("TikTok", 12345), ("X", 20), ("Discord", "abc"), ("Instagram", 123456789), ("Discord", -4)):
            self.assertIsNone(idtime.date_from_id(p, v), (p, v))


class Correlation(unittest.TestCase):
    def test_same_picture_and_cross_link_make_a_high_identity(self):
        h = identity.dhash(png(3))
        a = acc("TikTok", "https://www.tiktok.com/@jdoe", name="Jean D", ahash=h,
                links=["https://www.instagram.com/jd.photo/"])
        b = acc("Instagram", "https://www.instagram.com/jd.photo/", name="Jean Doe", ahash=h)
        c = acc("Steam", "https://steamcommunity.com/id/jdoe", name="Gamer 42")
        res = identity.build([a, b, c])
        self.assertEqual(len(res["identities"]), 1)
        ident = res["identities"][0]
        self.assertEqual(ident["confidence"], "high")
        self.assertEqual({x["site"] for x in ident["accounts"]}, {"TikTok", "Instagram"})
        kinds = {e["kind"] for e in ident["evidence"]}
        self.assertTrue({"link", "avatar"} <= kinds)
        self.assertEqual([u["site"] for u in res["unlinked"]], ["Steam"])

    def test_same_username_alone_never_merges(self):
        accs = [acc(s, f"https://{s}.com/jdoe") for s in ("github", "gitlab", "steam", "roblox")]
        self.assertEqual(identity.build(accs)["identities"], [])

    def test_same_site_pictures_prove_nothing(self):
        h = identity.dhash(png(3))
        self.assertEqual(identity.build([acc("Snapchat", "https://snapchat.com/add/aaa", ahash=h),
                                         acc("Snapchat", "https://snapchat.com/add/bbb", ahash=h)])["identities"], [])

    def test_conflicting_names_are_reported(self):
        h = identity.dhash(png(5))
        a = acc("X", "https://x.com/jdoe", name="Jean Doe", location="Lyon", ahash=h)
        b = acc("Twitch", "https://twitch.tv/jdoe", name="Marc Petit", location="Oslo", ahash=h)
        ident = identity.build([a, b])["identities"][0]
        self.assertTrue(any(c.startswith("Names") for c in ident["conflicts"]))
        self.assertTrue(any(c.startswith("Locations") for c in ident["conflicts"]))

    def test_partial_name_is_not_a_conflict(self):
        h = identity.dhash(png(5))
        ident = identity.build([acc("X", "https://x.com/jdoe", name="Jean Doe", ahash=h),
                                acc("Twitch", "https://twitch.tv/jdoe", name="Jean", ahash=h)])["identities"][0]
        self.assertEqual(ident["conflicts"], [])

    def test_flat_default_avatars_are_ignored(self):
        from PIL import Image
        out = io.BytesIO()
        Image.new("L", (64, 64), 200).save(out, "PNG")
        self.assertIsNone(identity.dhash(out.getvalue()))

    def test_timeline_is_ordered_and_says_how(self):
        res = identity.build([acc("A", "https://a.com/x", created="2021-05-01"),
                              acc("B", "https://b.com/x", created="2019-01-02", created_how="computed from the id")])
        self.assertEqual([t["site"] for t in res["timeline"]], ["B", "A"])
        self.assertEqual(res["timeline"][0]["how"], "computed from the id")


class Child:
    def __init__(self, depth=0, target="jdoe", module="username"):
        self.depth, self.target, self.module = depth, target, module


class Pivots(unittest.TestCase):
    def setUp(self):
        self.inv = deep.Inventory("jdoe", max_depth=2)

    def test_only_observed_values_become_pivots(self):
        inv = self.inv
        inv.observe(Child(), "hit", {"kind": "username", "value": "jd_backup", "pivot": "username", "meta": {}})
        inv.observe(Child(), "hit", {"kind": "username", "value": "jdoe_guess", "pivot": "username", "meta": {"lead": True}})
        inv.observe(Child(), "fact", {"field": "Other username", "value": "@jean.photo", "source": "TikTok"})
        inv.observe(Child(), "fact", {"field": "Link", "value": "https://www.instagram.com/jd.insta/", "source": "TikTok"})
        inv.observe(Child(), "fact", {"field": "Email", "value": "jean@mail.example.org", "source": "GitHub"})
        values = {l["value"] for l in inv.leads.values()}
        self.assertEqual(values, {"jd_backup", "jean.photo", "jd.insta", "jean@mail.example.org"})

    def test_generic_root_and_too_deep_values_are_dropped(self):
        inv = self.inv
        for v in ("jdoe", "instagram", "12345678", "ab", "share"):
            inv.observe(Child(), "fact", {"field": "Other username", "value": v, "source": "x"})
        inv.observe(Child(depth=2), "fact", {"field": "Other username", "value": "level3name", "source": "x"})
        self.assertEqual(inv.leads, {})

    def test_waves_respect_the_budget_and_never_repeat(self):
        for v in ("aaa1", "bbb2", "ccc3"):
            self.inv.lead("username", v, 1, "t")
        first = self.inv.next_wave(1, 2)
        self.assertEqual(len(first), 2)
        self.assertEqual(len(self.inv.next_wave(1, 5)), 1)
        self.assertEqual(self.inv.next_wave(1, 5), [])
        self.inv.lead("username", "aaa1", 2, "again")
        self.assertNotIn(("username", "aaa1"), {k for k, l in self.inv.leads.items() if l["depth"] == 2})

    def test_profile_facts_fill_the_account_and_ids_give_dates(self):
        inv = self.inv
        url = "https://www.tiktok.com/@jdoe"
        inv.observe(Child(), "hit", {"kind": "account", "label": "TikTok", "url": url, "meta": {"verified": True}})
        inv.observe(Child(), "fact", {"field": "Name", "value": "Jean D", "url": url, "source": "TikTok"})
        inv.observe(Child(), "fact", {"field": "TikTok: id", "value": "6813563486435214341", "url": url, "source": "TikTok"})
        a = inv.accounts[identity.norm_url(url)]
        self.assertTrue(a["solid"])
        self.assertEqual((a["name"], a["created"], a["created_how"]), ("Jean D", "2020-04-09", "computed from the id"))


class InCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.st = store.Store(self.dir)

    def tearDown(self):
        self.st.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_identity_is_kept_and_reported_and_redacted(self):
        cid = self.st.create_case("D")
        ev = {"type": "identity", "n": 1, "score": 9, "confidence": "high",
              "accounts": [{"site": "TikTok", "url": "https://www.tiktok.com/@jdoe", "handle": "jdoe", "name": "Jean Doe"}],
              "attributes": {}, "evidence": [{"kind": "name", "weight": 2, "text": "same display name «Jean Doe»"}],
              "conflicts": ["Names: «Jean Doe» (X) vs «Marc Petit» (Twitch)"]}
        self.st.ingest(cid, "deep", "jdoe", "j1", {"type": "start", "module": "deep", "target": "jdoe"})
        self.st.ingest(cid, "deep", "jdoe", "j1", ev)
        d = self.st.dossier(cid)
        self.assertTrue(any(x["type"] == "identity" for x in d["extracts"]))
        self.assertIn("username:jdoe", {o["key"] for o in d["objects"]})
        full = report.render_dossier(d)
        self.assertIn("Probable identities", full)
        self.assertIn("Jean Doe", full)
        hidden = report.render_dossier(d, redact=["identities"])
        self.assertNotIn("Jean Doe", hidden)
        self.assertNotIn("Marc Petit", hidden)

    def test_deep_email_target_is_an_email(self):
        cid = self.st.create_case("E")
        self.st.ingest(cid, "deep", "jean@example.org", "j1", {"type": "start", "module": "deep", "target": "jean@example.org"})
        self.assertIn("email:jean@example.org", {o["key"] for o in self.st.dossier(cid)["objects"]})


if __name__ == "__main__":
    unittest.main()
