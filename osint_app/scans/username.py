"""Username, deep mode. Several engines run at the same time:
  1. profile extractors   21 platforms read directly (TikTok, X, Telegram, GitHub...) -> who is behind it
  2. Maigret              up to 3,000 sites, with profile parsing (real names, ids, creation dates, links)
  3. Sherlock             400+ sites
then: false positive check, Wayback Machine (deleted profiles), infostealer exposure (Hudson Rock),
web mentions, and an identity sheet that crosses everything that was found."""
from __future__ import annotations

import asyncio
import logging
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlparse

from .. import capture, net
from ..jobs import Cancelled, Job
from . import indexed, profiles, wmn

_sites_lock = threading.Lock()
_sites_cache: dict = {}
_maigret_db = None
DEPTHS = {"quick": 500, "deep": 1500, "full": 100_000}
WAYBACK_TARGETS = {
    "Instagram": "instagram.com/{u}/", "TikTok": "tiktok.com/@{u}", "X / Twitter": "twitter.com/{u}",
    "Facebook": "facebook.com/{u}", "Snapchat": "snapchat.com/add/{u}", "Telegram": "t.me/{u}",
}
SKIP_IDS = {"uid", "id", "_extractor", "image_bg", "is_locked", "is_bot", "xenforo_points", "gender_id", "steam_id"}
FACT_KEYS = {"fullname": "Name", "name": "Name", "first_name": "Name", "real_name": "Name", "location": "Location",
             "country": "Country", "city": "Location", "created_at": "Created", "registered_at": "Created",
             "bio": "Bio", "about": "Bio", "description": "Bio", "image": "Avatar", "avatar": "Avatar",
             "email": "Email", "phone": "Phone", "website": "Link", "links": "Link", "language": "Language",
             "birthday": "Birthday", "birth_date": "Birthday", "gender": "Gender", "occupation": "Occupation"}


def sherlock_version() -> str:
    try:
        from importlib.metadata import version
        return version("sherlock-project")
    except Exception:
        return ""


def maigret_version() -> str:
    try:
        from importlib.metadata import version
        return version("maigret")
    except Exception:
        return ""


def load_sites(nsfw: bool = False) -> dict:
    """Sherlock's site list: the live one from GitHub, else the copy shipped with the package."""
    key = "nsfw" if nsfw else "sfw"
    with _sites_lock:
        if key in _sites_cache:
            return _sites_cache[key]
        import sherlock_project
        from sherlock_project.sites import SitesInformation
        try:
            sites = SitesInformation()
        except Exception:
            local = os.path.join(os.path.dirname(sherlock_project.__file__), "resources", "data.json")
            sites = SitesInformation(local, honor_exclusions=False)
        if not nsfw:
            sites.remove_nsfw_sites()
        _sites_cache[key] = {site.name: site.information for site in sites}
        return _sites_cache[key]


def load_maigret():
    global _maigret_db
    with _sites_lock:
        if _maigret_db is None:
            from maigret import settings as msettings
            from maigret.db_updater import BUNDLED_DB_PATH, resolve_db_path
            from maigret.sites import MaigretDatabase
            st = msettings.Settings()
            st.load()
            try:
                path = resolve_db_path(db_file_arg="resources/data.json", no_autoupdate=False,
                                       meta_url=st.db_update_meta_url, check_interval_hours=24, color=False)
            except Exception:
                path = BUNDLED_DB_PATH
            import contextlib
            import io
            with contextlib.redirect_stdout(io.StringIO()):         # it prints one line per engine override
                _maigret_db = MaigretDatabase().load_from_path(path)
        return _maigret_db


def maigret_count() -> int:
    try:
        return sum(1 for s in load_maigret().sites if not s.disabled)
    except Exception:
        return 0


MONTHS = {m: i + 1 for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"))}


def _date(v: str) -> str:
    """Any date-looking string -> YYYY-MM-DD when possible."""
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", v)
    if m:
        return m.group(0)
    m = re.search(r"([A-Za-z]{3})[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})", v) \
        or re.search(r"(\d{1,2})(?:st|nd|rd|th)?\s+(?:of\s+)?([A-Za-z]{3})[a-z]*,?\s+(\d{4})", v)
    if m:
        a, b, y = m.groups()
        mon, day = (MONTHS.get(a.lower()[:3]), b) if a.isalpha() else (MONTHS.get(b.lower()[:3]), a)
        if mon:
            return f"{y}-{mon:02d}-{int(day):02d}"
    return v[:40]


def _norm(url: str) -> str:
    p = urlparse(url.lower())
    return (p.netloc.replace("www.", "").replace("m.", "", 1) if p.netloc.startswith("m.") else p.netloc.replace("www.", "")) \
        + p.path.rstrip("/")


class Run:
    """Shared state of one deep username scan."""

    def __init__(self, job: Job, username: str) -> None:
        self.job, self.u = job, username
        self.lock = threading.Lock()
        self.accounts: dict = {}            # normalised url -> info
        self.done = self.total = 0
        self.facts: set = set()
        self.coverage: dict = {}            # major platform -> (state, detail)
        self.walled: dict = {}              # walled platform -> engines that claimed it without being able to tell

    def tick(self, n: int = 1) -> None:
        with self.lock:
            self.done += n
            self.job.progress(min(self.done, self.total), self.total, "checks")

    def fact(self, field: str, value, source: str, url: str = "") -> None:
        if value in (None, "", [], {}) or str(value).lower() in ("none", "null", "false", "0", "true"):
            return
        value = str(value).strip()
        low = value.lower()
        if field == "Avatar":
            if value.startswith("//"):
                value = "https:" + value
            if any(x in low for x in ("default", "guest", "logo", "placeholder", "blank", "/static/", "/assets/",
                                      "no_avatar", "noavatar", "anonymous", ".svg")):
                return
        if field == "Name" and (low.replace(" ", "") == self.u.lower().replace("_", "").replace(".", "")
                                or low == self.u.lower() or len(value) < 2):
            return
        if field == "Bio" and (self.u.lower() + "'s" in low or low.startswith(("discover ", "join ", "welcome to"))
                               or len(value) < 3):
            return
        if field == "Created":
            value = _date(value)
        key = (field, value.lower())
        with self.lock:
            if (key, source) in self.facts:
                return
            self.facts.add((key, source))
        self.job.fact(field, value, source, url)
        if field == "Email":
            self.job.hit("email", value, pivot="email", meta={"from": source})
        elif field == "Name" and value.lower() != self.u.lower() and len(value) > 2:
            self.job.hit("person", value, meta={"from": source})
        elif field == "Location":
            self.job.hit("location", value, meta={"from": source})
        elif field == "Other username":
            clean = re.sub(r"\s*\(.*\)$", "", value).lstrip("@")
            if clean.lower() != self.u.lower():
                self.job.hit("username", clean, pivot="username", meta={"from": source})

    def account(self, site: str, url: str, source: str, verified: bool = False, meta: dict | None = None) -> bool:
        walled = indexed.walled_host(url)
        if walled and source in ("maigret", "sherlock") and not verified:
            # the logged-out page is the same for every name: such a claim says nothing either way
            with self.lock:
                self.walled.setdefault(walled, set()).add(source)
            return False
        key = _norm(url)
        with self.lock:
            if key in self.accounts:
                self.accounts[key]["sources"].add(source)
                if verified and not self.accounts[key]["verified"]:
                    self.accounts[key]["verified"] = True
                return False
            self.accounts[key] = {"site": site, "url": url, "sources": {source}, "verified": verified}
        host = urlparse(url).hostname or ""
        self.job.hit("account", site, url, url=url,
                     meta={"host": host, "via": source, "verified": verified, **(meta or {})})
        return True


# ----------------------------------------------------------------------------------------- engines
def run_profiles(run: Run) -> None:
    job, u = run.job, run.u
    job.log(f"[*] profile extractors  ::  reading {len(profiles.EXTRACTORS)} platforms directly", "head")

    def one(name):
        if job.cancel.is_set():
            return name, None, "cancelled"
        try:
            return name, profiles.EXTRACTORS[name](u), ""
        except Exception as e:                          # network error, changed page: unknown, not "absent"
            return name, None, type(e).__name__

    with ThreadPoolExecutor(10) as pool:
        for name, p, err in pool.map(one, profiles.EXTRACTORS):
            run.tick()
            if not p:
                if err or profiles.blocked(name):
                    run.coverage[name] = ("unchecked", "blocked by the site" if profiles.blocked(name) else f"error ({err})")
                    job.log(f"[~] {name:<14} could not be checked ({run.coverage[name][1]})", "warn")
                else:
                    run.coverage[name] = ("absent", "no profile page")
                    job.log(f"[-] {name:<14} no profile", "dim")
                continue
            run.coverage[name] = ("found", "profile read")
            job.log(f"[+] {name:<14} {p.get('name') or ''}  {p.get('url')}", "ok")
            run.account(name, p.get("url") or "", "profile", verified=True,
                        meta={"name": p.get("name"), "avatar": p.get("avatar")})
            run.fact("Name", p.get("name"), name, p.get("url"))
            run.fact("Bio", p.get("bio"), name, p.get("url"))
            run.fact("Location", p.get("location"), name, p.get("url"))
            run.fact("Created", p.get("created"), name, p.get("url"))
            run.fact("Avatar", p.get("avatar"), name, p.get("url"))
            for e in p.get("emails") or []:
                run.fact("Email", e, name, p.get("url"))
            for link in p.get("links") or []:
                run.fact("Link", link, name, p.get("url"))
            for other in p.get("usernames") or []:
                run.fact("Other username", other, name, p.get("url"))
            for k, v in (p.get("extra") or {}).items():
                if v not in (None, "", False):
                    field = {"region": "Country", "country": "Country", "language": "Language",
                             "speaks (UI language)": "Language"}.get(k, f"{name}: {k}")
                    run.fact(field, v, name, p.get("url"))
            for text in (p.get("bio") or "",):                 # clues hidden in bios
                c = net.clues(text)
                for e in c["emails"]:
                    run.fact("Email", e, f"{name} bio")
                for ph in c["phones"]:
                    run.fact("Phone", ph, f"{name} bio")
                for s in c["socials"]:
                    run.fact("Link", s, f"{name} bio")
                for w, coin in c["wallets"].items():
                    run.fact("Crypto wallet", f"{w} ({coin})", f"{name} bio")
                for handle in re.findall(r"(?<![\w.])@([A-Za-z0-9_.]{3,30})", text):
                    run.fact("Other username", handle, f"{name} bio")


def run_indexed(run: Run) -> None:
    """Instagram, Facebook, Threads, LinkedIn, Reddit: the logged-out page cannot tell, the search index can."""
    job, u = run.job, run.u
    job.log(f"[*] search index  ::  {', '.join(indexed.PLATFORMS)} (their pages are walled when logged out)", "head")

    def one(name):
        if job.cancel.is_set():
            return {"status": "unchecked", "platform": name}
        return indexed.lookup(name, u, render=indexed.render_profile if capture.available() else None)

    with ThreadPoolExecutor(len(indexed.PLATFORMS)) as pool:
        for res in pool.map(one, indexed.PLATFORMS):
            run.tick()
            name = res["platform"]
            if res["status"] == "unchecked":
                run.coverage[name] = ("unchecked", "search engines refused" if not net.has_search_key()
                                      else "search API error or quota")
                job.log(f"[~] {name:<14} could not be checked ({run.coverage[name][1]})", "warn")
                continue
            if res["status"] == "absent":
                if res["engine"].startswith("your browser"):
                    run.coverage[name] = ("absent", "the platform says this profile does not exist")
                else:
                    run.coverage[name] = ("absent", f"not in the {res['engine']} index (new or private accounts are often not indexed)")
                job.log(f"[-] {name:<14} {run.coverage[name][1]}", "dim")
                continue
            browser = res["engine"] == "your browser"
            src = f"{name} (page rendered by your browser)" if browser else f"{name} ({res['engine']} index)"
            seen = "profile" if res["kind"] == "profile" else "a post of the account"
            run.coverage[name] = ("found", "profile page read by your browser" if browser else f"{seen} in the {res['engine']} index")
            job.log(f"[+] {name:<14} {res.get('name') or ''}  {res['url']}   "
                    + ("(profile page rendered by your browser)" if browser else f"({seen} indexed by {res['engine']})"), "ok")
            run.account(name, res["url"], "search index" if res["engine"] != "your browser" else "browser",
                        verified=res["engine"] == "your browser",
                        meta={"indexed": res["engine"] != "your browser", "name": res.get("name"), "avatar": res.get("avatar"),
                              "evidence": res["evidence"], "engine": res["engine"]})
            run.fact("Avatar", res.get("avatar"), src, res["evidence"])
            run.fact("Name", res.get("name"), src, res["evidence"])
            run.fact("Bio", res.get("bio"), src, res["evidence"])
            for k, v in (res.get("extra") or {}).items():
                run.fact(f"{name}: {k}", v, src, res["evidence"])
            for text in (res.get("bio") or "",):
                for handle in re.findall(r"(?<![\w.])@([A-Za-z0-9_.]{3,30})", text):
                    run.fact("Other username", handle, src, res["evidence"])


MAJOR = ["Instagram", "TikTok", "Snapchat", "X / Twitter", "Facebook", "YouTube", "Threads", "Telegram",
         "LinkedIn", "Reddit", "Twitch", "Pinterest", "GitHub", "Steam", "Roblox"]


def coverage(run: Run) -> None:
    """One line per major platform: found, absent, or could not be checked. 'Not found' is only said when
    the check really ran."""
    marks = {"found": "✓", "absent": "—", "unchecked": "?"}
    rows = []
    for name in MAJOR:
        state, detail = run.coverage.get(name, ("unchecked", "not checked"))
        rows.append([name, f"{marks[state]}  {detail}"])
    run.job.table("Major platforms", rows)
    missing = [n for n in MAJOR if run.coverage.get(n, ("unchecked",))[0] == "unchecked"]
    if missing:
        run.job.log(f"[!] INCOMPLETE: {', '.join(missing)} could not be checked"
                    + ("" if net.has_search_key() else "  (a free search API key in Settings unlocks Instagram, "
                                                        "Facebook, Threads, LinkedIn and Reddit)"), "warn")


def run_maigret(run: Run, top: int) -> None:
    job, u = run.job, run.u
    try:
        from maigret.checking import maigret
        from maigret.result import MaigretCheckStatus
    except ImportError:
        job.log("[!] Maigret is not installed:  pip install maigret", "warn")
        return
    db = load_maigret()
    sites = dict(db.ranked_sites_dict(top=top, id_type="username"))
    with run.lock:
        run.total += len(sites)
    job.log(f"[*] Maigret {maigret_version()}  ::  {len(sites)} sites, profile parsing on", "head")
    log = logging.getLogger("trackeye.maigret")
    log.setLevel(logging.CRITICAL)
    log.propagate = False

    class Notify:
        def start(self, *a, **k): pass
        def finish(self, *a, **k): pass
        def success(self, *a, **k): pass
        def warning(self, *a, **k): pass
        def info(self, *a, **k): pass

        def update(self, r, is_similar=False):
            run.tick()
            if r.status != MaigretCheckStatus.CLAIMED:
                return
            ids = {k: v for k, v in (r.ids_data or {}).items() if k not in SKIP_IDS and v not in (None, "", "None")}
            tags = [t for t in (r.tags or []) if len(t) == 2]
            new = run.account(r.site_name, r.site_url_user, "maigret", verified=bool(ids),
                              meta={"tags": ", ".join(r.tags or [])[:80]} if r.tags else None)
            if new:
                job.log(f"[+] {r.site_name:<22} {r.site_url_user}{'   ' + str(ids)[:90] if ids else ''}", "ok")
            for k, v in ids.items():
                field = FACT_KEYS.get(k.lower())
                if field == "Bio" and k.lower() == "description":          # usually the site's own blurb
                    continue
                if field:
                    run.fact(field, v, r.site_name, r.site_url_user)
                elif "username" in k.lower() and str(v).lower() != u.lower():
                    run.fact("Other username", v, r.site_name, r.site_url_user)
                elif k.lower().endswith(("_url", "link", "links")) and str(v).startswith("http"):
                    run.fact("Link", v, r.site_name, r.site_url_user)

    async def main():
        task = asyncio.ensure_future(maigret(u, sites, log, query_notify=Notify(), timeout=12,
                                             is_parsing_enabled=True, no_progressbar=True, max_connections=50,
                                             retries=1))
        while not task.done():
            if job.cancel.is_set():
                task.cancel()
                break
            await asyncio.sleep(0.2)
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass

    asyncio.run(main())


def run_sherlock(run: Run, timeout: int) -> None:
    job, u = run.job, run.u
    try:
        from sherlock_project.notify import QueryNotify
        from sherlock_project.result import QueryStatus
        from sherlock_project.sherlock import sherlock
    except ImportError:
        job.log("[!] Sherlock is not installed:  pip install sherlock-project", "err")
        return
    site_data = load_sites()
    with run.lock:
        run.total += len(site_data)
    job.log(f"[*] Sherlock {sherlock_version()}  ::  {len(site_data)} sites", "head")

    class Notify(QueryNotify):
        def start(self, message=None): pass
        def finish(self, message=None): pass

        def update(self, result):
            if job.cancel.is_set():
                raise Cancelled()
            run.tick()
            if result.status == QueryStatus.CLAIMED:
                if run.account(result.site_name, result.site_url_user, "sherlock"):
                    job.log(f"[+] {result.site_name:<22} {result.site_url_user}", "ok")
            elif result.status == QueryStatus.WAF:
                job.log(f"[~] {result.site_name:<22} blocked by a firewall", "dim")

    try:
        sherlock(u, dict(site_data), Notify(), timeout=timeout)
    except Cancelled:
        pass


def run_wmn(run: Run) -> None:
    """WhatsMyName: ~650 sites, each judged on two markers (status code and a string of the page)."""
    job, u = run.job, run.u
    data = wmn.load()
    if not data:
        job.log("[~] WhatsMyName list unavailable (no network and no saved copy)", "warn")
        return
    todo, walled = wmn.sites(data)
    with run.lock:
        run.total += len(todo)
    job.log(f"[*] WhatsMyName  ::  {len(todo)} sites, two markers each ({len(walled)} behind an anti-bot service "
            "are not probed)", "head")
    unknown = []

    def one(site):
        if job.cancel.is_set():
            return site, "unknown", ""
        return (site, *wmn.check(site, u))

    with ThreadPoolExecutor(24) as pool:
        for site, verdict, url in pool.map(one, todo):
            run.tick()
            if verdict == "found":
                if run.account(site["name"], url, "whatsmyname", verified=True, meta={"category": site.get("cat")}):
                    job.log(f"[+] {site['name']:<22} {url}", "ok")
            elif verdict == "unknown":
                unknown.append(site["name"])
    if unknown:
        job.log(f"[i] WhatsMyName: {len(unknown)} site(s) gave an unclear answer (changed page, error, slow): "
                + ", ".join(sorted(unknown)[:40]) + (" ..." if len(unknown) > 40 else ""), "dim")
    if walled:
        job.links("Behind an anti-bot service: check by hand in your browser",
                  [{"label": s["name"], "url": (s.get("uri_pretty") or s["uri_check"]).replace(
                      "{account}", quote(wmn.account_name(s, u), safe=""))} for s in walled
                   if (s.get("uri_pretty") or s["uri_check"]).startswith("https://")][:70])


VERIFY_MAX = 400


def verify(run: Run) -> None:
    """Accounts no profile reader confirmed are opened: the name must appear in the page. Two engines that
    report the same URL are not two confirmations (they test the same page the same way), so they are
    checked too."""
    job, u = run.job, run.u
    todo = sorted((a for a in run.accounts.values() if not a["verified"] and not indexed.walled_host(a["url"])),
                  key=lambda a: -len(a["sources"]))[:VERIFY_MAX]      # walled: same page for every name, not testable
    if not todo:
        return
    job.log(f"[*] opening {len(todo)} unconfirmed accounts to look for the name on the page (false positive filter)", "head")
    pat = re.compile(re.escape(u), re.I)

    def check(acc):
        try:
            r = net.get(acc["url"], timeout=10, headers={"User-Agent": net.BROWSER_UA})
            return acc, r.status_code < 400 and bool(pat.search(r.text))
        except Exception:
            return acc, None

    with ThreadPoolExecutor(16) as pool:
        for acc, ok in pool.map(check, todo):
            if job.cancel.is_set():
                return
            if ok:
                acc["verified"] = True
                job.emit("verify", url=acc["url"], ok=True)
            elif ok is False:
                job.emit("verify", url=acc["url"], ok=False)
                job.log(f"[?] {acc['site']:<22} probably a false positive (name not on the page)", "warn")


def wayback(run: Run) -> None:
    job, u = run.job, run.u
    job.log("[*] Wayback Machine  ::  archived copies of the main profiles (deleted accounts stay there)", "head")
    found = []

    def one(item):
        name, pattern = item
        return name, net.wayback(pattern.format(u=u), limit=6)

    with ThreadPoolExecutor(6) as pool:
        for name, caps in pool.map(one, WAYBACK_TARGETS.items()):
            if caps:
                job.log(f"[+] {name:<14} {len(caps)} captures  {caps[0]['date']} -> {caps[-1]['date']}", "ok")
                found.append({"label": f"{name} · {caps[0]['date']}", "url": caps[0]["url"]})
                if len(caps) > 1:
                    found.append({"label": f"{name} · {caps[-1]['date']}", "url": caps[-1]["url"]})
                run.fact("Archived profile", f"{name}: {len(caps)} captures since {caps[0]['date']}", "Wayback", caps[-1]["url"])
            else:
                job.log(f"[-] {name:<14} never archived", "dim")
    if found:
        job.links("Archived profiles (Wayback Machine)", found)


def infostealer(run: Run) -> None:
    if not net.sensitive_enabled():
        run.job.log("[i] infostealer index skipped (sensitive sources are off in Settings)", "dim")
        return
    try:
        d = net.get_json("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username",
                         params={"username": run.u}, timeout=12)
    except Exception:
        return
    stealers = d.get("stealers") or []
    if stealers:
        run.job.log(f"[!] Hudson Rock: '{run.u}' appears in {len(stealers)} infostealer log(s)", "warn")
        rows = [[f"Infection {i + 1}", f"{(s.get('date_compromised') or '')[:10]}  ·  {s.get('operating_system') or '?'}  ·  "
                                       f"{s.get('total_user_services') or 0} saved logins"] for i, s in enumerate(stealers[:6])]
        run.job.table("Infostealer exposure (Hudson Rock)", rows)
        run.fact("Infostealer", f"{len(stealers)} infected computer(s), last {(stealers[0].get('date_compromised') or '')[:10]}",
                 "Hudson Rock")
    else:
        run.job.log("[-] Hudson Rock: not in known infostealer logs", "dim")


def mentions(run: Run) -> None:
    job, u = run.job, run.u
    queries = [f'"{u}"', f'"@{u}"']
    job.log(f"[*] web mentions  ::  {' , '.join(queries)}", "head")
    seen, items = set(run.accounts), []
    for q in queries:
        if job.cancel.is_set():
            return
        for r in net.search(q):
            if _norm(r["url"]) in seen:
                continue
            seen.add(_norm(r["url"]))
            items.append(r)
            for s in net.clues(r["snippet"] + " " + r["url"])["socials"]:
                run.fact("Link", s, "web search", r["url"])
    if items:
        job.log(f"[+] {len(items)} pages mention '{u}'", "ok")
        job.results("Web mentions", items[:40], queries[0])
    else:
        job.log("[-] no web mention found" + ("" if net.has_search_key() else
                                               "  (engines block automated searches: add a free API key in Settings)"), "dim")


def variants(u: str) -> list:
    base = re.sub(r"[._\-]", "", u)
    out = {u + "_", "_" + u, u + "1", u + "0", u + ".official", "real" + u, "the" + u, u + "official",
           base, u.replace("_", "."), u.replace(".", "_")}
    out.discard(u)
    return sorted(out)[:10]


# ----------------------------------------------------------------------------------------- entry
def run(job: Job, username: str, opts: dict) -> None:
    username = username.strip().lstrip("@")
    if not username or not re.fullmatch(r"[\w.\-]{1,64}", username):
        job.log("[!] a username is letters, digits, dot, dash or underscore", "err")
        return
    depth = opts.get("depth", "deep")
    light = bool(opts.get("light"))                 # a Deep Search pivot: the platforms that say who, not all sites
    r = Run(job, username)
    r.total = len(profiles.EXTRACTORS) + len(indexed.PLATFORMS)
    job.log(f"[*] target '{username}'  ::  " + ("light scan (profiles + search index)" if light else
                                               f"depth {depth}  ::  engines in parallel"), "head")
    job.progress(0, r.total, "checks")

    threads = [threading.Thread(target=run_profiles, args=(r,), daemon=True),
               threading.Thread(target=run_indexed, args=(r,), daemon=True)]
    if not light:
        threads.append(threading.Thread(target=run_maigret, args=(r, DEPTHS.get(depth, 1500)), daemon=True))
    if not light and opts.get("wmn", True):
        threads.append(threading.Thread(target=run_wmn, args=(r,), daemon=True))
    if opts.get("sherlock", True) and not light:
        threads.append(threading.Thread(target=run_sherlock, args=(r, int(opts.get("timeout", 15))), daemon=True))
    side = threading.Thread(target=(lambda: wayback(r)) if light else (lambda: (infostealer(r), wayback(r), mentions(r))),
                            daemon=True)
    for t in threads + [side]:
        t.start()
    for t in threads + [side]:
        while t.is_alive():
            t.join(0.3)
    job.check()
    verify(r)
    job.check()

    coverage(r)
    accounts = list(r.accounts.values())
    sure = sum(1 for a in accounts if a["verified"])
    both = sum(1 for a in accounts if not a["verified"] and len(a["sources"]) > 1)
    job.log(f"[=] {len(accounts)} accounts ({sure} with the name read on the profile page"
            + (f"; {both} reported by two engines but not confirmed: same URL, same test" if both else "") + ")", "head")
    job.table("Summary", [["Username", username], ["Accounts found", len(accounts)], ["Name read on the page", sure],
                          ["Two engines, unconfirmed", both or None],
                          ["Engines", "profiles, search index, Maigret, Sherlock, WhatsMyName"], ["Checks run", r.total]])
    if light:
        return
    job.links("Try close variants (scammers often add a character)",
              [{"label": v, "url": f"#pivot:username:{v}"} for v in variants(username)])
    job.links("Search it yourself", [
        {"label": "Google", "url": f'https://www.google.com/search?q="{username}"'},
        {"label": "Instagram (Picuki)", "url": f"https://www.picuki.com/profile/{username}"},
        {"label": "Instagram", "url": f"https://www.instagram.com/{username}/"},
        {"label": "Facebook search", "url": f"https://www.facebook.com/search/top?q={username}"},
        {"label": "X search", "url": f"https://x.com/search?q=%22{username}%22&f=user"},
        {"label": "TikTok search", "url": f"https://www.tiktok.com/search/user?q={username}"},
        {"label": "Telegram", "url": f"https://t.me/{username}"},
        {"label": "Snapchat", "url": f"https://www.snapchat.com/add/{username}"},
        {"label": "WhatsMyName", "url": f"https://whatsmyname.app/?q={username}"},
    ])
