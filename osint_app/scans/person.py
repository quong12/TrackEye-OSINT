"""Person: from a first and last name to usernames, email addresses, profiles and public directories."""
from __future__ import annotations

import hashlib
import re
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, quote_plus

from .. import net
from ..jobs import Job
from . import handles, profiles

# platforms tried for every username guess (fast, reliable "exists / does not exist")
QUICK = ["TikTok", "X / Twitter", "Telegram", "Snapchat", "YouTube", "GitHub", "Twitch", "SoundCloud", "Pinterest",
         "Steam", "Linktree", "Duolingo", "Chess.com", "Roblox", "Keybase", "Gravatar"]
MAIL_DOMAINS = ["gmail.com", "hotmail.com", "outlook.com", "yahoo.com", "icloud.com", "live.com", "protonmail.com",
                "gmx.com", "hotmail.fr", "orange.fr", "yahoo.fr", "online.no", "hotmail.no", "live.no", "outlook.fr"]


def ascii_fold(s: str) -> str:
    s = s.replace("ø", "o").replace("Ø", "O").replace("æ", "ae").replace("Æ", "Ae").replace("ß", "ss")
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


def username_guesses(first: str, last: str) -> list:
    f, l = (re.sub(r"[^a-z0-9]", "", ascii_fold(x).lower()) for x in (first, last))
    if not f or not l:
        return [f or l]
    g = [f + l, f"{f}.{l}", f"{f}_{l}", f[0] + l, f + l[0], l + f, f"{l}.{f}", f"{f}-{l}", f"{f[0]}.{l}", f"{l}_{f}"]
    return list(dict.fromkeys(g))


def email_guesses(first: str, last: str) -> list:
    f, l = (re.sub(r"[^a-z0-9]", "", ascii_fold(x).lower()) for x in (first, last))
    locals_ = list(dict.fromkeys([f"{f}.{l}", f + l, f"{f}_{l}", f[0] + l, f"{f[0]}.{l}", f"{l}.{f}", f + l[0]]))
    return [f"{a}@{d}" for a in locals_ for d in MAIL_DOMAINS]


def directories(first: str, last: str, city: str = "") -> list:
    full = f"{first} {last}".strip()
    q, qc = quote_plus(full), quote_plus(f"{full} {city}".strip())
    return [
        ("Social networks", [
            {"label": "Facebook people", "url": f"https://www.facebook.com/search/people/?q={q}"},
            {"label": "LinkedIn people", "url": f"https://www.linkedin.com/search/results/people/?keywords={q}"},
            {"label": "Instagram (Google)", "url": f"https://www.google.com/search?q=site%3Ainstagram.com+%22{q}%22"},
            {"label": "TikTok users", "url": f"https://www.tiktok.com/search/user?q={q}"},
            {"label": "X users", "url": f"https://x.com/search?q=%22{q}%22&f=user"},
            {"label": "VK people", "url": f"https://vk.com/search/people?q={q}"},
        ]),
        ("Norway", [
            {"label": "1881.no", "url": f"https://www.1881.no/?query={qc}"},
            {"label": "Gule Sider", "url": f"https://www.gulesider.no/{quote(full)}/personer"},
            {"label": "Proff.no (company roles)", "url": f"https://www.proff.no/sok?q={q}"},
            {"label": "Purehelp.no", "url": f"https://www.purehelp.no/sok?query={q}"},
        ]),
        ("France", [
            {"label": "Pages Blanches", "url": f"https://www.pagesjaunes.fr/pagesblanches/recherche?quoiqui={q}&ou={quote_plus(city)}"},
            {"label": "Societe.com (dirigeants)", "url": f"https://www.societe.com/cgi-bin/search?champs={q}"},
            {"label": "Pappers (dirigeants)", "url": f"https://www.pappers.fr/recherche-dirigeants?q={q}"},
        ]),
        ("Sweden / Denmark / UK / US", [
            {"label": "Hitta.se", "url": f"https://www.hitta.se/s%C3%B6k?vad={q}"},
            {"label": "Ratsit.se", "url": f"https://www.ratsit.se/sok/person?vem={q}"},
            {"label": "Krak.dk", "url": f"https://www.krak.dk/{quote(full)}/personer"},
            {"label": "192.com (UK)", "url": f"https://www.192.com/search/people/{quote(full)}"},
            {"label": "TruePeopleSearch (US)", "url": f"https://www.truepeoplesearch.com/results?name={q}"},
        ]),
        ("Companies & records", [
            {"label": "OpenCorporates officers", "url": f"https://opencorporates.com/officers?q={q}"},
            {"label": "Google: CV / PDF", "url": f"https://www.google.com/search?q=%22{q}%22+(filetype%3Apdf+OR+filetype%3Adoc)"},
            {"label": "Google Images", "url": f"https://www.google.com/search?tbm=isch&q=%22{q}%22"},
        ]),
    ]


def name_matches(profile_name: str, first: str, last: str) -> int:
    """0: no, 1: first or last name, 2: both."""
    p = ascii_fold(profile_name or "").lower()
    return sum(1 for x in (first, last) if x and ascii_fold(x).lower() in p)


def run(job: Job, target: str, opts: dict) -> None:
    first = (opts.get("first") or "").strip()
    last = (opts.get("last") or "").strip()
    if not (first or last):
        parts = target.split()
        first, last = (parts[0], " ".join(parts[1:])) if len(parts) > 1 else (target, "")
    city = (opts.get("city") or "").strip()
    cc = (opts.get("country") or "").strip().upper()
    born = (opts.get("born") or "").strip()
    full = f"{first} {last}".strip()
    if len(full) < 3:
        job.log("[!] give at least a first and a last name", "err")
        return
    job.log(f"[*] target  {full}" + "".join(f"  ::  {x}" for x in (city, handles.flag(cc) + " " + cc if cc else "",
                                                                  f"numbers {born}" if born else "") if x), "head")
    job.fact("Name", full, "input")
    need = 2 if first and last else 1

    # 1. usernames built from the name ------------------------------------------------------
    guesses = username_guesses(first, last)
    pairs = [(g, p) for g in guesses for p in QUICK]
    job.log(f"[*] {len(guesses)} username guesses x {len(QUICK)} platforms = {len(pairs)} checks", "head")
    job.progress(0, len(pairs) + 120, "checks")
    done = [0]
    found_rows = []

    def check(pair):
        g, p = pair
        res = None if job.cancel.is_set() else profiles.extract(p, g)
        return g, p, res

    with ThreadPoolExecutor(16) as pool:
        for g, p, res in pool.map(check, pairs):
            done[0] += 1
            job.progress(done[0], len(pairs) + 120, "checks")
            if not res:
                continue
            score = name_matches(" ".join(str(res.get(k) or "") for k in ("name", "bio")), first, last)
            tag = ["no name match", "partial name match", "NAME MATCH"][score]
            job.log(f"[{'+' if score else '~'}] {p:<12} @{g:<20} {res.get('name') or ''}  ({tag})", "ok" if score else "dim")
            if score >= need:               # the whole name is on the profile: worth keeping
                where = str(res.get("location") or "")
                near = bool(city and ascii_fold(city).lower() in ascii_fold(where).lower())
                job.hit("account", f"{p} · @{g}", res.get("url", ""), url=res.get("url", ""),
                        meta={"host": (res.get("url") or "").split("/")[2] if res.get("url") else "", "name": res.get("name"),
                              "match": tag + (" + city" if near else ""), "username": g, "verified": True, "via": "name"})
                job.hit("username", g, pivot="username", meta={"from": p, "match": tag})
                found_rows.insert(0, [f"{p} · @{g}", f"{res.get('name') or ''}  ({tag}{' + CITY' if near else ''})"])
                for k, field in (("location", "Location"), ("created", "Created"), ("avatar", "Avatar"), ("bio", "Bio")):
                    if res.get(k):
                        job.fact(field, res.get(k), f"{p} @{g}", res.get("url", ""))
            elif score:                     # only half the name: often someone else, listed for a human to judge
                found_rows.append([f"{p} · @{g}", f"{res.get('name') or ''}  ({tag}, probably someone else)"])
    if found_rows:
        job.table("Accounts that match the name", found_rows)
    else:
        job.log("[-] no guessed username carries this name", "dim")
    job.check()

    # 1b. usernames that do not spell the name: display-name search, abbreviations, ranking ----------------
    handles.find(job, first, last, cc, city, born)
    job.check()

    # 2. email guesses checked against Gravatar ----------------------------------------------------
    emails = email_guesses(first, last) if net.sensitive_enabled() else []
    if emails:
        job.log(f"[*] {len(emails)} likely email addresses checked against Gravatar", "head")
    else:
        job.log("[i] guessed email addresses are not tested (Settings > Sensitive sources)", "dim")

    def grav(e):
        try:
            r = net.get(f"https://en.gravatar.com/{hashlib.md5(e.encode()).hexdigest()}.json", timeout=8)
            return e, r.json()["entry"][0] if r.status_code == 200 else None
        except Exception:
            return e, None

    hits = 0
    with ThreadPoolExecutor(12) as pool:
        for e, prof in pool.map(grav, emails):
            if prof:
                hits += 1
                job.log(f"[+] {e}  ::  Gravatar {prof.get('displayName', '')}", "ok")
                job.hit("email", e, pivot="email", meta={"gravatar": prof.get("profileUrl")})
                job.fact("Email", e, "Gravatar", prof.get("profileUrl", ""))
    if emails and not hits:
        job.log("[-] none of the guessed addresses has a Gravatar", "dim")
    likely = [e for e in emails if e.split("@")[1] in ("gmail.com", "hotmail.com", "outlook.com")][:6]
    if likely:
        job.links("Likely addresses (guesses, open one in Email to look at it)", [{"label": e, "url": f"#pivot:email:{e}"} for e in likely])
    job.check()

    # 3. GitHub knows real names ------------------------------------------------------------------
    try:
        q = f'fullname:"{full}"' + (f' location:"{city}"' if city else "")
        gh = net.get_json("https://api.github.com/search/users", params={"q": q, "per_page": 10}, timeout=10)
        # GitHub's fullname search is fuzzy: read each profile and keep only the ones that carry the name
        for item in gh.get("items", [])[:8]:
            try:
                u = net.get_json(f"https://api.github.com/users/{item['login']}", timeout=8)
            except Exception:
                continue
            if name_matches(u.get("name") or "", first, last) < need:
                continue
            job.log(f"[+] GitHub  {item['login']}  ::  {u.get('name')}  {u.get('location') or ''}", "ok")
            job.hit("account", f"GitHub · {item['login']}", item["html_url"], url=item["html_url"],
                    meta={"host": "github.com", "via": "real-name search", "name": u.get("name"), "verified": True})
            job.hit("username", item["login"], pivot="username", meta={"from": "GitHub real name"})
            for k, field in (("location", "Location"), ("email", "Email"), ("blog", "Link"), ("company", "Company"),
                             ("created_at", "Created")):
                if u.get(k):
                    job.fact(field, str(u[k])[:10] if k == "created_at" else u[k], f"GitHub @{item['login']}", item["html_url"])
    except Exception:
        pass

    # 4. the web ------------------------------------------------------------------------------------
    queries = [f'"{full}"', f'"{last} {first}"'] + ([f'"{full}" {city}'] if city else []) + \
              [f'"{full}" site:linkedin.com', f'"{full}" (instagram OR facebook OR tiktok)']
    items, seen = [], set()
    for qy in queries:
        if job.cancel.is_set():
            break
        job.log(f"[*] web  {qy}", "info")
        for r in net.search(qy):
            if r["url"] in seen:
                continue
            seen.add(r["url"])
            items.append(r)
            for s in net.clues(r["url"])["socials"]:
                job.hit("link", s, url=s, meta={"from": "web search"})
        done[0] += 24
        job.progress(min(done[0], len(pairs) + 120), len(pairs) + 120, "checks")
    if items:
        job.results("Web results", items[:50], queries[0])
        job.log(f"[+] {len(items)} web pages", "ok")
    else:
        job.log("[-] engines returned nothing usable" + ("" if net.has_search_key() else
                                                          "  (add a free search API key in Settings)"), "warn")
    for title, links in directories(first, last, city):
        job.links(f"Directories · {title}", links)
    job.progress(len(pairs) + 120, len(pairs) + 120, "checks")
