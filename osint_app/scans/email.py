"""Email: mail server checks, Gravatar profile, then Holehe ("forgot password" probes on 120 sites)."""
from __future__ import annotations

import hashlib
import re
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
    if sensitive and opts.get("holehe", True):
        holehe(job, email)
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


def holehe(job: Job, email: str) -> None:
    try:
        import httpx
        import trio
        from holehe.core import get_functions, import_submodules
    except ImportError:
        job.log("[!] Holehe is not installed:  pip install holehe", "err")
        return
    websites = [w for w in get_functions(import_submodules("holehe.modules"), SimpleNamespace(nopasswordrecovery=True))
                if not any(n in str(w) for n in NOISY)]
    total = len(websites)
    job.log(f"[*] Holehe  ::  'forgot password' probes on {total} websites, {HOLEHE_AT_ONCE} at a time "
            "(no email is sent)", "head")
    job.progress(0, total, "websites")
    state = {"n": 0}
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
            state["n"] += 1
            job.progress(state["n"], total, "websites")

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
