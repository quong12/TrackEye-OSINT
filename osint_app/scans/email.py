"""Email: mail server checks, Gravatar profile, then Holehe ("forgot password" probes on 120 sites)."""
from __future__ import annotations

import hashlib
import re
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


def holehe(job: Job, email: str) -> None:
    try:
        import httpx
        import trio
        from holehe.core import get_functions, import_submodules, launch_module
    except ImportError:
        job.log("[!] Holehe is not installed:  pip install holehe", "err")
        return
    websites = [w for w in get_functions(import_submodules("holehe.modules"), SimpleNamespace(nopasswordrecovery=True))
                if not any(n in str(w) for n in NOISY)]
    total = len(websites)
    job.log(f"[*] Holehe  ::  'forgot password' probes on {total} websites (no email is sent)", "head")
    job.progress(0, total, "websites")
    state = {"n": 0, "used": 0}

    async def one(module, client) -> None:
        out: list = []
        if not job.cancel.is_set():
            await launch_module(module, email, client, out)
        state["n"] += 1
        job.progress(state["n"], total, "websites")
        for r in out:
            name, site = r.get("name", "?"), r.get("domain", "")
            if r.get("rateLimit"):
                job.log(f"[~] {site:<26} rate limited", "warn")
            elif r.get("exists"):
                state["used"] += 1
                extra = [x for x in (r.get("emailrecovery"), r.get("phoneNumber")) if x]
                job.log(f"[+] {site:<26} REGISTERED{'  ' + ' '.join(extra) if extra else ''}", "ok")
                job.hit("account", site, f"https://{site}", url=f"https://{site}",
                        meta={"host": site, "email": email, "recovery": r.get("emailrecovery"),
                              "phone": r.get("phoneNumber"), "via": "holehe"})
                if r.get("emailrecovery"):
                    job.hit("email", r["emailrecovery"], meta={"partial": True, "from": site})
                if r.get("phoneNumber"):
                    job.hit("phone", r["phoneNumber"], meta={"partial": True, "from": site})
            else:
                job.log(f"[-] {site:<26} not registered", "dim")

    async def main() -> None:
        async with httpx.AsyncClient(timeout=12) as client:
            async with trio.open_nursery() as nursery:
                async def watch() -> None:
                    while state["n"] < total:
                        if job.cancel.is_set():
                            nursery.cancel_scope.cancel()
                            return
                        await trio.sleep(0.2)
                nursery.start_soon(watch)
                for w in websites:
                    nursery.start_soon(one, w, client)

    trio.run(main)
    if job.cancel.is_set():
        raise Cancelled()
    job.log(f"[=] email registered on {state['used']} of {total} websites", "head")
