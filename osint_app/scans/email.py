"""Email: mail server checks, Gravatar profile, then Holehe and user-scanner (sign-up / login / reset probes)."""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import inspect
import re
import threading
import time
from types import SimpleNamespace

from .. import net
from ..jobs import Cancelled, Job

PROVIDERS = {
    "google.com": "Google (Gmail / Workspace)", "googlemail.com": "Google (Gmail / Workspace)",
    "outlook.com": "Microsoft (Outlook / 365)", "protection.outlook.com": "Microsoft (Outlook / 365)",
    "hotmail.com": "Microsoft (Outlook / 365)", "protonmail.ch": "Proton Mail", "proton.me": "Proton Mail",
    "yahoodns.net": "Yahoo Mail", "icloud.com": "Apple iCloud", "orange.fr": "Orange", "free.fr": "Free",
    "sfr.fr": "SFR", "laposte.net": "La Poste", "ovh.net": "OVHcloud", "zoho.com": "Zoho Mail",
    "mail.ru": "Mail.ru", "yandex.net": "Yandex", "gmx.net": "GMX", "mimecast.com": "Mimecast",
    "pphosted.com": "Proofpoint",
}
DISPOSABLE = {"yopmail.com", "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
              "temp-mail.org", "trashmail.com", "sharklasers.com", "getnada.com", "dispostable.com",
              "maildrop.cc", "throwawaymail.com", "fakeinbox.com", "mohmal.com", "emailondeck.com"}
# modules that go through a real password reset: left out, the target would get an email
NOISY = ("adobe", "mail_ru", "odnoklassniki", "samsung")


def holehe_count() -> int:
    try:
        from holehe.core import get_functions, import_submodules
        return len(get_functions(import_submodules("holehe.modules"), SimpleNamespace(nopasswordrecovery=True)))
    except Exception:
        return 0


def run(job: Job, email: str, opts: dict) -> None:
    email = email.strip().lower()
    if not re.fullmatch(net.EMAIL_RE.pattern, email):
        job.log("[!] that does not look like an email address", "err")
        return
    local, domain = email.split("@", 1)
    job.log(f"[*] target  {email}", "head")
    job.hit("username", local, local, pivot="username", meta={"from": email})
    job.hit("domain", domain, domain, pivot="domain", meta={"from": email})

    # -- mail servers -------------------------------------------------------------------
    job.log(f"[*] MX lookup for {domain} (DNS over HTTPS)", "info")
    mx = net.doh(domain, "MX")
    hosts = [m.split()[-1] for m in mx]
    provider = next((name for key, name in PROVIDERS.items() if any(h.endswith(key) for h in hosts)), None)
    spf = next((t for t in net.doh(domain, "TXT") if t.lower().startswith("v=spf1")), None)
    dmarc = next((t for t in net.doh(f"_dmarc.{domain}", "TXT") if t.lower().startswith("v=dmarc1")), None)
    job.log(f"[{'+' if mx else '-'}] {len(mx)} mail server(s){' :: ' + provider if provider else ''}",
            "ok" if mx else "warn")
    job.table("Mail domain", [
        ["Address", email], ["Domain", domain],
        ["Accepts mail", "yes" if mx else "no MX record"],
        ["Provider", provider], ["MX", ", ".join(hosts[:4])],
        ["Disposable", "YES - throwaway inbox" if domain in DISPOSABLE else "no"],
        ["SPF", spf], ["DMARC", dmarc],
    ])
    job.check()

    # -- Gravatar --------------------------------------------------------------------------
    md5 = hashlib.md5(email.encode()).hexdigest()
    job.log(f"[*] Gravatar  md5 {md5}", "info")
    try:
        r = net.get(f"https://en.gravatar.com/{md5}.json", timeout=8)
        profile = r.json()["entry"][0] if r.status_code == 200 else None
    except Exception:
        profile = None
    if profile:
        job.log(f"[+] Gravatar profile: {profile.get('displayName') or profile.get('preferredUsername')}", "ok")
        avatar = f"https://gravatar.com/avatar/{md5}?s=240&d=404"
        job.image("Gravatar", avatar, profile.get("displayName", ""))
        rows = [["Display name", profile.get("displayName")], ["Username", profile.get("preferredUsername")],
                ["Location", profile.get("currentLocation")], ["About", profile.get("aboutMe")],
                ["Profile", profile.get("profileUrl")]]
        job.table("Gravatar", rows)
        job.hit("account", "Gravatar", profile.get("profileUrl", ""), url=profile.get("profileUrl", ""),
                meta={"host": "gravatar.com"})
        if profile.get("displayName"):
            job.hit("person", profile["displayName"], profile["displayName"], meta={"from": "gravatar"})
        if profile.get("preferredUsername"):
            job.hit("username", profile["preferredUsername"], pivot="username", meta={"from": "gravatar"})
        for acc in profile.get("accounts", []):
            job.hit("account", acc.get("name") or acc.get("shortname", "account"), acc.get("url", ""),
                    url=acc.get("url", ""), meta={"from": "gravatar"})
    else:
        job.log("[-] no Gravatar profile", "dim")
    job.check()

    # -- data breaches (names of the leaks only, never the leaked data) --------------------------
    sensitive = net.sensitive_enabled()
    if not sensitive:
        job.log("[i] breach / infostealer indexes and Holehe probes are off (Settings > Sensitive sources)", "dim")
    else:
        job.log("[*] data breaches  ::  LeakCheck public index", "info")
    try:
        if not sensitive:
            raise LookupError
        lc = net.get_json("https://leakcheck.io/api/public", params={"check": email}, timeout=12)
        if lc.get("success") and lc.get("found"):
            srcs = lc.get("sources") or []
            job.log(f"[!] found in {lc['found']} breach(es)", "warn")
            job.table("Data breaches", [[s.get("name", "?"), s.get("date") or "unknown date"] for s in srcs[:40]]
                      + [["Exposed data types", ", ".join(f for f in lc.get("fields", []) if f != "password")
                          + (" (+ passwords)" if "password" in lc.get("fields", []) else "")]])
            for s in srcs[:40]:
                job.fact("Breach", f"{s.get('name')} ({s.get('date') or '?'})", "LeakCheck")
        else:
            job.log("[-] not in LeakCheck's public breach index", "dim")
    except LookupError:
        pass
    except Exception:
        job.log("[~] LeakCheck did not answer", "warn")
    try:
        if not sensitive:
            raise LookupError
        hr = net.get_json("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email",
                          params={"email": email}, timeout=12)
        st = hr.get("stealers") or []
        if st:
            job.log(f"[!] Hudson Rock: this address is in {len(st)} infostealer log(s)", "warn")
            job.table("Infostealer exposure (Hudson Rock)",
                      [[f"Infection {i + 1}", f"{(s.get('date_compromised') or '')[:10]}  ·  {s.get('operating_system') or '?'}  ·  "
                                              f"{s.get('total_user_services') or 0} saved logins"] for i, s in enumerate(st[:6])])
        else:
            job.log("[-] Hudson Rock: not in known infostealer logs", "dim")
    except LookupError:
        pass
    except Exception:
        pass
    job.check()

    # -- GitHub commits signed with this address ------------------------------------------------
    try:
        gh = net.get_json("https://api.github.com/search/commits", params={"q": f"author-email:{email}", "per_page": 5},
                          headers={"Accept": "application/vnd.github+json"}, timeout=10)
        logins = {(i.get("author") or {}).get("login") for i in gh.get("items", [])} - {None}
        names = {i["commit"]["author"]["name"] for i in gh.get("items", [])}
        for login in logins:
            job.log(f"[+] GitHub account behind the commits: {login}", "ok")
            job.hit("username", login, pivot="username", meta={"from": "GitHub commits"})
            job.hit("account", "GitHub", f"https://github.com/{login}", url=f"https://github.com/{login}",
                    meta={"host": "github.com", "via": "commit email"})
        for n in names:
            job.fact("Name", n, "GitHub commits")
            job.hit("person", n, meta={"from": "GitHub commits"})
    except Exception:
        pass

    # -- the web ---------------------------------------------------------------------------------
    res = net.search(f'"{email}"')
    if res:
        job.log(f"[+] {len(res)} pages mention the address", "ok")
        job.results("Web mentions", res[:30], f'"{email}"')
    job.check()

    # -- Holehe ------------------------------------------------------------------------------
    use_holehe, use_uscan = bool(opts.get("holehe", True)), bool(opts.get("userscanner", True))
    if sensitive and use_holehe and use_uscan:
        both_at_once(job, email)
    elif sensitive and (use_holehe or use_uscan):
        holehe(job, email) if use_holehe else user_scanner(job, email)
    elif sensitive:
        job.log("[i] Holehe and user-scanner unticked: no site was asked about the address", "dim")
    job.links("Go further", [
        {"label": "Have I Been Pwned", "url": f"https://haveibeenpwned.com/account/{email}"},
        {"label": "Epieos", "url": "https://epieos.com/"},
        {"label": "Hunter.io (verify)", "url": f"https://hunter.io/email-verifier/{email}"},
        {"label": "Google", "url": f'https://www.google.com/search?q="{email}"'},
        {"label": "Intelligence X", "url": "https://intelx.io/"},
    ])


HOLEHE_AT_ONCE = 8            # probes in flight: 117 at once is what makes sites answer 429
HOLEHE_RETRY_PAUSE = 25      # seconds before the second, slower pass on the sites that refused


def _probe_status(results: list, http_codes: list, error: str) -> str:
    """Holehe calls every failure 'rateLimit'. What it really was:
      registered / free   the site answered the question
      limited             too many requests (429, 503): worth a slower second try
      blocked             anti-bot wall (403): refuses any script, whatever the pace
      unreachable         no answer at all (site down, DNS, TLS)
      broken              the site answered but the probe no longer understands it (site changed)"""
    r = results[0] if results else {}
    if not error and not r.get("rateLimit") and results:
        return "registered" if r.get("exists") else "free"
    if any(c in (429, 503) for c in http_codes):
        return "limited"
    if 403 in http_codes:
        return "blocked"
    if not http_codes:
        return "unreachable"
    return "broken"


def holehe(job: Job, email: str, bar: "_Bar | None" = None) -> set:
    """Returns the sites it found the address on (as site_key), so user-scanner does not report them twice."""
    try:
        import httpx
        import trio
        from holehe.core import get_functions, import_submodules
    except ImportError:
        job.log("[!] Holehe is not installed:  pip install holehe", "err")
        return set()
    websites = [w for w in get_functions(import_submodules("holehe.modules"), SimpleNamespace(nopasswordrecovery=True))
                if not any(n in str(w) for n in NOISY)]
    total = len(websites)
    job.log(f"[*] Holehe  ::  'forgot password' probes on {total} websites, {HOLEHE_AT_ONCE} at a time "
            "(no email is sent)", "head")
    bar = bar or _Bar(job)
    bar.grow(total)
    final: dict = {}                                  # module name -> (status, site, result)

    async def one(module, limiter, count=True) -> None:
        name = getattr(module, "__name__", str(module))
        out: list = []
        codes: list = []
        error = ""
        async with limiter:
            if job.cancel.is_set():
                return
            async def hook(resp):
                codes.append(resp.status_code)
            try:
                async with httpx.AsyncClient(timeout=12, event_hooks={"response": [hook]}) as client:
                    await module(email, client, out)
            except Exception as e:                    # the site changed, or refused, or the network failed
                error = type(e).__name__
        site = (out[0].get("domain") if out else "") or name
        final[name] = (_probe_status(out, codes, error), site, out[0] if out else {})
        if count:
            bar.tick()

    async def run_all(mods, at_once, count=True) -> None:
        limiter = trio.CapacityLimiter(at_once)
        async with trio.open_nursery() as nursery:
            async def watch() -> None:
                while True:
                    if job.cancel.is_set():
                        nursery.cancel_scope.cancel()
                        return
                    await trio.sleep(0.2)
            nursery.start_soon(watch)
            async with trio.open_nursery() as inner:
                for w in mods:
                    inner.start_soon(one, w, limiter, count)
            nursery.cancel_scope.cancel()

    trio.run(run_all, websites, HOLEHE_AT_ONCE)
    if job.cancel.is_set():
        raise Cancelled()

    limited = [w for w in websites if final.get(getattr(w, "__name__", str(w)), ("",))[0] == "limited"]
    if limited:
        job.log(f"[~] {len(limited)} site(s) answered 'too many requests': second pass in {HOLEHE_RETRY_PAUSE} s, "
                "two at a time", "warn")
        deadline = time.monotonic() + HOLEHE_RETRY_PAUSE
        while time.monotonic() < deadline:
            job.check()
            time.sleep(0.5)
        trio.run(run_all, limited, 2, False)
        if job.cancel.is_set():
            raise Cancelled()

    groups: dict = {"registered": [], "free": [], "limited": [], "blocked": [], "unreachable": [], "broken": []}
    for status, site, r in sorted(final.values(), key=lambda v: v[1]):
        groups[status].append(site)
        if status == "registered":
            extra = [x for x in (r.get("emailrecovery"), r.get("phoneNumber")) if x]
            job.log(f"[+] {site:<26} REGISTERED{'  ' + ' '.join(extra) if extra else ''}", "ok")
            job.hit("account", site, f"https://{site}", url=f"https://{site}",
                    meta={"host": site, "email": email, "recovery": r.get("emailrecovery"),
                          "phone": r.get("phoneNumber"), "via": "holehe"})
            if r.get("emailrecovery"):
                job.hit("email", r["emailrecovery"], meta={"partial": True, "from": site})
            if r.get("phoneNumber"):
                job.hit("phone", r["phoneNumber"], meta={"partial": True, "from": site})
    for site in groups["free"]:
        job.log(f"[-] {site:<26} not registered", "dim")
    if groups["limited"]:
        job.log(f"[~] still refused after the second pass ({len(groups['limited'])}): {', '.join(groups['limited'])}"
                "  -> retry in a while, or check them by hand", "warn")
    if groups["blocked"]:
        job.log(f"[~] anti-bot wall, refuses any automated check ({len(groups['blocked'])}): "
                f"{', '.join(groups['blocked'])}  -> check them by hand in your browser", "warn")
    if groups["blocked"] or groups["limited"]:
        job.links("Not checked automatically: try 'forgot password' by hand in your browser",
                  [{"label": site, "url": f"https://{site}"} for site in groups["blocked"] + groups["limited"]
                   if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", site)])
    if groups["unreachable"]:
        job.log(f"[i] no answer ({len(groups['unreachable'])}): {', '.join(groups['unreachable'])}", "dim")
    if groups["broken"]:
        job.log(f"[i] {len(groups['broken'])} probe(s) no longer work (the site changed since Holehe 1.61, "
                f"not a block): {', '.join(groups['broken'])}", "dim")
    job.table("Holehe", [["Registered", len(groups["registered"])], ["Not registered", len(groups["free"])],
                         ["Too many requests (unknown)", len(groups["limited"]) or None],
                         ["Anti-bot wall (unknown)", len(groups["blocked"]) or None],
                         ["No answer (unknown)", len(groups["unreachable"]) or None],
                         ["Probe out of date (unknown)", len(groups["broken"]) or None]])
    checked = len(groups["registered"]) + len(groups["free"])
    job.log(f"[=] email registered on {len(groups['registered'])} of {checked} websites that answered"
            f" ({total - checked} could not be checked)", "head")
    return {site_key(s) for s in groups["registered"]}


# -- user-scanner ----------------------------------------------------------------------------------
# Holehe has not been updated since 2023 and many of its probes no longer understand the sites.
# user-scanner (kaifcodec) is maintained and covers 200+ other sites, by category. Its "loud" modules,
# the ones that make the site send the target an email, are never run.

USCAN_AT_ONCE = 25            # each module asks a different site: more at once does not mean more 429s
USCAN_TIMEOUT = 20            # seconds for one site, all its requests included
_USCAN_MODS: list = []
_USCAN_LOCK = threading.Lock()


class _Bar:
    """One progress bar for Holehe and user-scanner running side by side."""
    def __init__(self, job: Job) -> None:
        self.job, self.n, self.total, self.lock = job, 0, 0, threading.Lock()

    def grow(self, k: int) -> None:
        with self.lock:
            self.total += k
            self.job.progress(self.n, self.total, "websites")

    def tick(self) -> None:
        with self.lock:
            self.n += 1
            self.job.progress(self.n, self.total, "websites")


def both_at_once(job: Job, email: str) -> None:
    """Holehe and user-scanner probe at the same time (the scan takes as long as the slower one,
    not the sum); user-scanner's report waits for Holehe's, so a site both found is reported once."""
    bar, box = _Bar(job), {}

    def side() -> None:
        try:
            box["r"] = _uscan_probe(job, email, bar)
        except BaseException as e:                   # Cancelled included: re-raised below
            box["e"] = e
    t = threading.Thread(target=side, daemon=True, name="user-scanner")
    t.start()
    seen = holehe(job, email, bar)          # on stop, Cancelled leaves here; the side thread sees the same flag
    t.join()
    if "e" in box:
        raise box["e"]
    if box.get("r"):
        _uscan_report(job, email, *box["r"], seen)


def site_key(name: str) -> str:
    """'www.Instagram.com', 'instagram.com' and 'Instagram' are the same site."""
    n = (name or "").lower().strip()
    n = re.sub(r"^https?://", "", n).split("/")[0]
    n = n[4:] if n.startswith("www.") else n
    if "." in n:
        n = n.rsplit(".", 1)[0]
    return re.sub(r"[^a-z0-9]", "", n)


def _uscan_modules() -> list:
    """(site, category, validate function) for every email module that does not alert the target.
    Loaded one file at a time: a module that fails to import is left out, it does not stop the others."""
    with _USCAN_LOCK:                                  # the status page and a scan can ask at the same moment
        if not _USCAN_MODS:
            _USCAN_MODS.extend(_uscan_load())
        return _USCAN_MODS


def _uscan_load() -> list:
    from user_scanner.core.helpers import get_scan_func, get_site_name, is_loud, load_categories
    out: list = []
    for cat, folder in sorted(load_categories(True, False).items()):
        for f in sorted(folder.glob("*.py")):
            if f.name == "__init__.py":
                continue
            try:
                spec = importlib.util.spec_from_file_location(f"user_scanner_email_{cat}_{f.stem}", str(f))
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
            except Exception:
                continue
            mod.__name__ = f.stem                              # get_site_name reads the file name
            func = get_scan_func(mod)
            site = get_site_name(mod)
            if func and not is_loud(site, is_email=True):
                out.append((site, cat, func))
    return out


def userscanner_count() -> int:
    try:
        return len(_uscan_modules())
    except Exception:
        return 0


def _uscan_status(res) -> str:
    """registered / free, or why the site could not say (same words as Holehe)."""
    from user_scanner.core.result import Status
    if res.status == Status.TAKEN:
        return "registered"
    if res.status == Status.AVAILABLE:
        return "free"
    if res.status == Status.SKIPPED:
        return "skipped"
    why = res.get_reason().lower()
    if re.search(r"429|rate.?limit|too many|slow down|try again later", why):
        return "limited"
    if re.search(r"403|captcha|cloudflare|blocked|flagged|forbidden|bot", why):
        return "blocked"
    if re.search(r"timed? ?out|timeout|connect|resolve|dns|network|unreachable|ssl|tls|closed", why):
        return "unreachable"
    return "broken"


def _by_reason(final: dict, sites: list) -> list:
    """[(short reason, [sites])], biggest group first: shows at a glance whether 100 sites failed
    for one shared reason (the network, a block on this IP) or each for its own."""
    out: dict = {}
    for site in sites:
        why = final[site][2].get_reason() or "no reason given"
        why = re.sub(r"https?://\S+", "", why)
        why = re.sub(r"\s+", " ", why).strip()[:90]
        out.setdefault(why, []).append(site)
    return sorted(out.items(), key=lambda kv: -len(kv[1]))


def user_scanner(job: Job, email: str, already: set = frozenset()) -> None:
    r = _uscan_probe(job, email, _Bar(job))
    if r:
        _uscan_report(job, email, *r, already)


def _uscan_probe(job: Job, email: str, bar: _Bar):
    """Asks every site; returns (modules, results) for _uscan_report, or None if user-scanner is missing."""
    try:
        mods = _uscan_modules()
        from user_scanner.core.result import Result
    except ImportError:
        job.log("[!] user-scanner is not installed:  pip install user-scanner", "err")
        return None
    total = len(mods)
    if not total:
        job.log("[!] user-scanner: no module could be loaded", "err")
        return None
    job.log(f"[*] user-scanner  ::  sign-up / login checks on {total} websites, {USCAN_AT_ONCE} at a time "
            "(modules that would email the target are left out)", "head")
    bar.grow(total)
    final: dict = {}                                    # site -> (status, category, Result)

    def one(site, cat, func, count) -> None:
        """One site, in its own thread with its own event loop: a module that blocks or hangs
        only holds its own slot, it cannot make the 24 others time out."""
        if job.cancel.is_set():
            return
        t0 = time.monotonic()
        try:
            kw = {"allow_loud": False} if "allow_loud" in inspect.signature(func).parameters else {}
            if inspect.iscoroutinefunction(func):
                res = asyncio.run(asyncio.wait_for(func(email, **kw), USCAN_TIMEOUT))
            else:
                res = func(email, **kw)
            if not isinstance(res, Result):
                res = Result.error("the module returned nothing usable")
        except (asyncio.TimeoutError, TimeoutError):
            res = Result.error(f"timed out after {USCAN_TIMEOUT} s")
        except Exception as e:                          # the site changed, refused, or the network failed
            res = Result.error(e)
        res.seconds = round(time.monotonic() - t0, 1)
        final[site] = (_uscan_status(res), cat, res)
        if count:
            bar.tick()

    def run_all(todo, at_once, count=True) -> None:
        from concurrent.futures import ThreadPoolExecutor, wait
        pool = ThreadPoolExecutor(max_workers=at_once, thread_name_prefix="user-scanner")
        pending = {pool.submit(one, s, c, f, count) for s, c, f in todo}
        while pending:
            if job.cancel.is_set():
                break
            _, pending = wait(pending, timeout=0.2)
        pool.shutdown(wait=False, cancel_futures=True)  # a hung module is left behind, not waited for

    run_all(mods, USCAN_AT_ONCE)
    if job.cancel.is_set():
        raise Cancelled()

    limited = [m for m in mods if final.get(m[0], ("",))[0] == "limited"]
    if limited:
        job.log(f"[~] {len(limited)} site(s) answered 'too many requests': second pass in {HOLEHE_RETRY_PAUSE} s, "
                "two at a time", "warn")
        deadline = time.monotonic() + HOLEHE_RETRY_PAUSE
        while time.monotonic() < deadline:
            job.check()
            time.sleep(0.5)
        run_all(limited, 2, False)
        if job.cancel.is_set():
            raise Cancelled()
    return mods, final


def _uscan_report(job: Job, email: str, mods: list, final: dict, already: set = frozenset()) -> None:
    total = len(mods)
    groups: dict = {k: [] for k in ("registered", "free", "limited", "blocked", "unreachable", "broken", "skipped")}
    both = []
    for site in sorted(final):
        status, cat, res = final[site]
        groups[status].append(site)
        if status != "registered":
            continue
        if site_key(site) in already:
            both.append(site)
            job.log(f"[+] {site:<26} REGISTERED  (Holehe said so too)", "ok")
            continue
        url = res.url or ""
        extra = {k: v for k, v in res.extra.items() if v not in ("", None)}
        shown = "  ".join(f"{k}: {v}" for k, v in list(extra.items())[:4])
        job.log(f"[+] {site:<26} REGISTERED{'  ' + shown if shown else ''}", "ok")
        job.hit("account", site, url or site, url=url,
                meta={"host": re.sub(r"^https?://(www\.)?", "", url).split("/")[0] or site, "email": email,
                      "category": cat, "via": "user-scanner", **{str(k): str(v) for k, v in extra.items()},
                      **({"avatar": res.media.get("avatar")} if res.media.get("avatar") else {})})
    for site in groups["free"]:
        job.log(f"[-] {site:<26} not registered", "dim")
    for label, key, level in (("still refused after the second pass", "limited", "warn"),
                              ("anti-bot wall or flagged IP", "blocked", "warn"),
                              ("no answer", "unreachable", "warn"),
                              ("module out of date or unexpected answer", "broken", "dim")):
        if not groups[key]:
            continue
        job.log(f"[~] {label} ({len(groups[key])}):", level)
        for why, sites in _by_reason(final, groups[key]):
            job.log(f"      {why}  ->  {', '.join(sites)}", level)
    job.table("user-scanner", [["Registered", len(groups["registered"])],
                               ["Also found by Holehe", len(both) or None],
                               ["Not registered", len(groups["free"])],
                               ["Too many requests (unknown)", len(groups["limited"]) or None],
                               ["Anti-bot wall (unknown)", len(groups["blocked"]) or None],
                               ["No answer (unknown)", len(groups["unreachable"]) or None],
                               ["Module out of date (unknown)", len(groups["broken"]) or None]])
    checked = len(groups["registered"]) + len(groups["free"])
    job.log(f"[=] user-scanner: registered on {len(groups['registered'])} of {checked} websites that answered"
            f" ({total - checked} could not be checked)", "head")
