"""Deep Search: one identifier in, an investigation out.

  1. the full scan of the starting point (username or email)
  2. recursive pivots: every username and email *read on a profile* (never a computed guess) is scanned in
     turn, wave after wave, up to a depth and a budget the investigator chooses
  3. identity correlation (identity.py): which accounts are probably the same person, with the clues
  4. a timeline of the accounts (dates read on the profiles, or computed from the ids)
  5. evidence capture: a screenshot of the main profiles, kept in the case with its SHA-256

Each pivot is a real scan of its own in the case (its own target, its own provenance), so the chain
"found X on Y, which led to Z" stays readable in the dossier."""
from __future__ import annotations

import re
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

from .. import capture, identity, idtime, net
from ..jobs import Job
from . import email as email_scan
from . import username as username_scan

SOCIAL_HOSTS = ("instagram.com", "tiktok.com", "x.com", "twitter.com", "facebook.com", "t.me", "youtube.com",
                "snapchat.com", "github.com", "twitch.tv", "threads.com", "threads.net", "reddit.com", "linktr.ee",
                "soundcloud.com", "pinterest.com", "steamcommunity.com", "bsky.app")
GENERIC = {"instagram", "tiktok", "twitter", "facebook", "youtube", "snapchat", "telegram", "github", "twitch", "admin",
           "user", "users", "profile", "official", "support", "contact", "info", "home", "about", "help", "linktree",
           "linktr", "discord", "reddit", "threads", "spotify", "soundcloud", "gmail", "hotmail", "outlook", "null",
           "none", "undefined", "share", "intent", "channel", "watch", "explore", "login", "signup", "popular",
           "trending", "music", "video", "videos", "photos", "news", "shop", "store", "link", "links", "bio"}
PROFILE_SOURCES = ("profile", "search index")
FIELD = {"Name": "name", "Bio": "bio", "Location": "location", "Created": "created", "Avatar": "avatar"}


class Inventory:
    """Everything the child scans observed, by account, plus the pivots waiting to be scanned."""

    def __init__(self, root: str, max_depth: int) -> None:
        self.root = root.lower()
        self.max_depth = max_depth
        self.lock = threading.Lock()
        self.accounts: Dict[str, dict] = {}
        self.leads: Dict[tuple, dict] = {}            # (kind, value) -> {kind, value, depth, why}
        self.scanned: set = {("username" if "@" not in root else "email", root.lower())}

    # -- leads ------------------------------------------------------------------------------------------
    def lead(self, kind: str, value: str, depth: int, why: str) -> None:
        v = (value or "").strip().lstrip("@").strip(".,;:!?)('\"").lower()
        if kind == "username":
            v = re.sub(r"\s*\(.*\)$", "", v)
            if not re.fullmatch(r"[a-z0-9_.\-]{3,40}", v) or v.isdigit() or v in GENERIC or v.strip("._-") in GENERIC:
                return
        elif kind == "email":
            if not re.fullmatch(net.EMAIL_RE.pattern, v) or v.endswith(("@example.com", ".png", ".jpg")):
                return
        else:
            return
        if depth > self.max_depth:
            return
        with self.lock:
            if (kind, v) in self.scanned or (kind, v) in self.leads:
                return
            self.leads[(kind, v)] = {"kind": kind, "value": v, "depth": depth, "why": why}

    def next_wave(self, depth: int, budget: int) -> List[dict]:
        with self.lock:
            wave = [l for l in self.leads.values() if l["depth"] == depth and (l["kind"], l["value"]) not in self.scanned]
            wave.sort(key=lambda l: (l["kind"] != "email", l["value"]))
            wave = wave[:max(0, budget)]
            for l in wave:
                self.scanned.add((l["kind"], l["value"]))
            return wave

    # -- what the child scans emit ----------------------------------------------------------------------
    def _acc(self, url: str) -> Optional[dict]:
        return self.accounts.get(identity.norm_url(url)) if url else None

    def observe(self, child: "Child", type_: str, d: dict) -> None:
        depth = child.depth
        if type_ == "hit":
            meta = d.get("meta") or {}
            kind = d.get("kind")
            if kind == "account" and d.get("url", "").startswith("http"):
                key = identity.norm_url(d["url"])
                solid = bool(meta.get("verified") or meta.get("indexed")) and not meta.get("lead")
                with self.lock:
                    acc = self.accounts.setdefault(key, {
                        "site": d.get("label") or "", "url": d["url"], "handle": identity.handle_of(d["url"]),
                        "links": [], "depth": depth, "via": child.target, "solid": False})
                    acc["solid"] = acc["solid"] or solid
                    for k in ("name", "avatar"):
                        if meta.get(k) and not acc.get(k):
                            acc[k] = str(meta[k])
                    if meta.get("indexed"):
                        acc["indexed"] = True
            elif kind == "username" and d.get("pivot") == "username" and not meta.get("lead"):
                self.lead("username", d.get("value") or d.get("label"), depth + 1, f"found by the {child.module} scan of {child.target}")
            elif kind == "email" and not meta.get("lead"):
                self.lead("email", d.get("value") or d.get("label"), depth + 1, f"found by the {child.module} scan of {child.target}")
        elif type_ == "fact":
            field, value, url, source = d.get("field", ""), str(d.get("value", "")), d.get("url", ""), d.get("source", "")
            acc = self._acc(url)
            if acc is not None:
                with self.lock:
                    if field in FIELD and not acc.get(FIELD[field]):
                        acc[FIELD[field]] = value
                    elif field == "Link":
                        acc["links"].append(value)
                    elif field.endswith(": id") and not acc.get("created"):
                        date = idtime.date_from_id(field.split(":")[0], value)
                        if date:
                            acc["created"], acc["created_how"] = date, "computed from the id"
            if field == "Other username":
                self.lead("username", value, depth + 1, f"read on {source}")
            elif field == "Email":
                self.lead("email", value, depth + 1, f"read on {source}")
            elif field == "Link" and any(h in value.lower() for h in SOCIAL_HOSTS):
                h = identity.handle_of(value)
                if h:
                    self.lead("username", h, depth + 1, f"profile link on {source}")


class Child(Job):
    """A real scan (own target, own provenance in the case) whose events are also read by the Deep Search."""

    def __init__(self, parent: Job, inv: Inventory, module: str, target: str, depth: int) -> None:
        super().__init__(module, target)
        self.case_id = parent.case_id
        self.cancel = parent.cancel
        self.parent, self.inv, self.depth = parent, inv, depth

    def emit(self, type_: str, **data) -> None:
        super().emit(type_, **data)
        try:
            self.inv.observe(self, type_, data)
        except Exception as error:                           # bookkeeping never stops a scan
            print(f"[deep] {type(error).__name__}: {error}")


def _child_scan(job: Job, inv: Inventory, kind: str, value: str, depth: int, root: bool, opts: dict) -> None:
    module = "email" if kind == "email" else "username"
    child = Child(job, inv, module, value, depth)
    job.emit("child", child=child.id, module=module, target=value, depth=depth)
    child.emit("start", module=module, target=value)
    status = "done"
    try:
        if module == "email":
            email_scan.run(child, value, {"holehe": root, "userscanner": root})
        else:
            username_scan.run(child, value, {"depth": opts.get("depth", "quick"), "light": not root,
                                             "sherlock": root})
    except Exception as error:
        status = "error"
        child.log(f"[!] {type(error).__name__}: {error}", "err")
    child.emit("end", status="cancelled" if job.cancel.is_set() else status, hits=child.hits, seconds=0)


def _avatar_bytes(url: str) -> bytes:
    r = net.public_get(url, timeout=10, max_bytes=3_000_000)          # public hosts only, size capped
    return r.content if r.status_code == 200 else b""


def _capture(job: Job, accounts: List[dict], limit: int) -> None:
    if not job.case_id:
        job.log("[i] evidence capture skipped: no open case to keep the files in", "dim")
        return
    if not capture.available():
        job.log("[i] evidence capture skipped: no Chromium-based browser (Edge, Chrome, Brave) found", "dim")
        return
    from .. import store
    todo = accounts[:limit]
    job.log(f"[*] evidence capture  ::  {len(todo)} profile pages, screenshot by your browser (headless, empty profile)", "head")

    def one(a):
        if job.cancel.is_set():
            return a, None
        try:
            net.check_public_url(a["url"])
        except net.Refused:
            return a, None
        return a, capture.screenshot(a["url"])

    with ThreadPoolExecutor(3) as pool:
        for a, png in pool.map(one, todo):
            if not png:
                job.log(f"[~] {a['site']:<14} capture failed", "dim")
                continue
            stamp = store.utc()
            safe = re.sub(r"[^\w.-]+", "_", f"{a['site']}_{a['handle']}")[:60]
            row = store.get().add_file(job.case_id, png, f"capture_{safe}_{stamp[:19].replace(':', '')}.png",
                                       "image/png", origin="capture")
            a["capture"] = row["sha256"]
            job.log(f"[+] {a['site']:<14} captured  sha256 {row['sha256'][:16]}…", "ok")
            job.emit("capture", site=a["site"], url=a["url"], sha=row["sha256"], case=job.case_id, utc=stamp)
            job.fact("Capture", f"{a['site']} {a['url']} · sha256 {row['sha256']}", "TrackEye capture", a["url"])


# ---------------------------------------------------------------------------------------------- entry
def run(job: Job, target: str, opts: dict) -> None:
    target = target.strip().lstrip("@")
    kind = "email" if "@" in target else "username"
    if kind == "username" and not re.fullmatch(r"[\w.\-]{1,64}", target):
        job.log("[!] Deep Search starts from a username or an email address", "err")
        return
    max_depth = max(0, min(int(opts.get("pivots_depth", 2) or 0), 3))
    budget = max(0, min(int(opts.get("budget", 12) or 0), 40))
    job.log(f"[*] DEEP SEARCH  ::  {target}  ::  pivot depth {max_depth}, budget {budget} pivots", "head")
    inv = Inventory(target, max_depth)

    # 1. the starting point, in full
    job.log(f"[*] wave 0  ::  full {kind} scan of {target}", "head")
    _child_scan(job, inv, kind, target.lower(), 0, True, opts)
    job.check()

    # 2. recursive pivots, wave by wave
    used = 0
    for depth in range(1, max_depth + 1):
        wave = inv.next_wave(depth, budget - used)
        if not wave:
            break
        used += len(wave)
        job.log(f"[*] wave {depth}  ::  {len(wave)} pivot(s): " + ", ".join(l["value"] for l in wave), "head")
        for l in wave:
            job.log(f"    → {l['value']}  ({l['why']})", "dim")
        with ThreadPoolExecutor(3) as pool:
            list(pool.map(lambda l: _child_scan(job, inv, l["kind"], l["value"], depth, False, opts), wave))
        job.check()
    left = [l for l in inv.leads.values() if (l["kind"], l["value"]) not in inv.scanned]
    if left:
        job.links("Pivots not scanned (budget or depth reached)",
                  [{"label": l["value"], "url": f"#pivot:{l['kind']}:{l['value']}"} for l in left[:30]])

    # 3. identity correlation
    solid = [a for a in inv.accounts.values() if a["solid"]]
    job.log(f"[*] identity correlation  ::  {len(solid)} confirmed accounts, comparing pictures, links, names, bios", "head")
    identity.fetch_avatar_hashes(solid, _avatar_bytes)
    job.check()
    res = identity.build(solid)
    for n, ident in enumerate(res["identities"][:8], 1):
        job.emit("identity", n=n, **ident)
        job.log(f"[+] identity {n}  ::  {len(ident['accounts'])} accounts, confidence {ident['confidence']}  ::  "
                + "; ".join(e["text"] for e in ident["evidence"][:3]), "ok")
        for c in ident["conflicts"]:
            job.log(f"[!] identity {n} conflict  ::  {c}", "warn")
    if not res["identities"]:
        job.log("[-] no two accounts share a strong enough clue (same picture, cross-links, same name...)", "dim")

    # 4. timeline
    if res["timeline"]:
        job.table("Account timeline (oldest first)",
                  [[t["date"], f"{t['site']}  ·  {t['url'].replace('https://', '')}"
                    + ("  (computed from the id)" if t["how"] != "read" else "")] for t in res["timeline"][:40]])

    # 5. evidence
    if opts.get("capture", True):
        first = res["identities"][0]["accounts"] if res["identities"] else []
        order = [inv.accounts[identity.norm_url(a["url"])] for a in first if identity.norm_url(a["url"]) in inv.accounts]
        order += [a for a in solid if a["depth"] == 0 and a not in order]
        _capture(job, order, int(opts.get("captures", 10) or 10))

    job.table("Deep Search", [["Start", target], ["Pivots scanned", used], ["Pivots left", len(left) or None],
                              ["Accounts confirmed", len(solid)], ["Accounts found in total", len(inv.accounts)],
                              ["Probable identities", len(res["identities"])],
                              ["Unlinked confirmed accounts", len(res["unlinked"])]])
