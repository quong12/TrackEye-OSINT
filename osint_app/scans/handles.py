"""Find the accounts of a real person whose username does not spell the name (jean_jcq22 for Jean Jacques).

1. harvest: search engines index profile pages as "Jean 🇫🇷 (@jean_jcq22) | TikTok", so searching the display
   name (full name, or first name + the country's flag / name / city) returns usernames of any shape.
2. guess: abbreviated usernames (jcq, jacq, jj ...) with the birth year or age, tried on TikTok.
3. score: every candidate is opened and ranked: name in the display name, abbreviation of the last name
   in the username, the country's flag, the account's country (TikTok gives it), the city in the bio.
"""
from __future__ import annotations

import datetime as dt
import re
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote_plus

from .. import net
from ..jobs import Job
from . import profiles

COUNTRY_NAMES = {
    "FR": "France", "BE": "Belgique", "CH": "Suisse", "CA": "Canada", "LU": "Luxembourg", "MA": "Maroc",
    "DZ": "Algérie", "TN": "Tunisie", "SN": "Sénégal", "CI": "Côte d'Ivoire", "NO": "Norge", "SE": "Sverige",
    "DK": "Danmark", "FI": "Suomi", "GB": "UK", "IE": "Ireland", "US": "USA", "DE": "Deutschland", "NL": "Nederland",
    "ES": "España", "PT": "Portugal", "IT": "Italia", "PL": "Polska", "RO": "România", "TR": "Türkiye",
}
PROFILE_URL = {
    "TikTok": "https://www.tiktok.com/@{}", "Instagram": "https://www.instagram.com/{}/", "X / Twitter": "https://x.com/{}",
    "Snapchat": "https://www.snapchat.com/add/{}", "YouTube": "https://www.youtube.com/@{}",
    "Facebook": "https://www.facebook.com/{}",
}
# where a username sits in a profile (or post) address
HANDLE_RES = [
    ("TikTok", re.compile(r"tiktok\.com/@([\w.]{2,24})", re.I)),
    ("Instagram", re.compile(r"instagram\.com/(?!p/|reels?/|explore|stories|accounts|tv/|direct|about|legal)([\w.]{2,30})/?(?:[?#]|$)", re.I)),
    ("X / Twitter", re.compile(r"(?:x|twitter)\.com/(?!search|hashtag|i/|intent|home|share|explore)(\w{2,15})/?(?:[?#]|$|status/)", re.I)),
    ("Snapchat", re.compile(r"snapchat\.com/add/([\w.-]{2,30})", re.I)),
    ("YouTube", re.compile(r"youtube\.com/@([\w.-]{2,30})", re.I)),
    ("Facebook", re.compile(r"facebook\.com/(?!people|pages|groups|watch|events|share|photo|profile\.php|search|story|reel|public|login)([\w.]{3,50})/?(?:[?#]|$)", re.I)),
]
TITLE_RE = re.compile(r"^\s*(.*?)\s*\(@?([\w.\-]{2,30})\)")
FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")
VERIFY = {"TikTok": 45, "X / Twitter": 8, "Snapchat": 8, "YouTube": 8}     # profiles opened per platform
MAX_GUESSES = 420


def fold(s: str) -> str:
    s = (s or "").replace("ø", "o").replace("Ø", "O").replace("æ", "ae").replace("ß", "ss")
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c)).lower()


def alnum(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", fold(s))


def flag(cc: str) -> str:
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper()) if re.fullmatch(r"[A-Za-z]{2}", cc or "") else ""


def flags_in(text: str) -> set:
    return {"".join(chr(ord(ch) - 0x1F1E6 + 65) for ch in m) for m in FLAG_RE.findall(text or "")}


def numbers(hint) -> list:
    """'2002, 75' -> ['02', '2002', '24', '23', '75'] : a birth year also gives the age, any other number is kept."""
    out, now = [], dt.date.today().year
    for tok in re.findall(r"\d{1,4}", str(hint or "")):
        n = int(tok)
        if len(tok) == 4 and 1930 < n <= now:
            out += [tok[2:], tok, str(now - n), str(now - n - 1)]
        else:
            out.append(tok)
    return list(dict.fromkeys(out))[:8]


# ------------------------------------------------------------------------------------------ guesses
def skeleton(word: str) -> str:
    """jacques -> jcqs : first letter + the consonants, a common way to shorten a name."""
    return word[:1] + re.sub(r"[aeiouy]", "", word[1:])


def guesses(first: str, last: str, nums: list) -> list:
    f, l = alnum(first), alnum(last)
    if not f:
        return []
    fs = list(dict.fromkeys([f, f[:4], f[:3], f[0]]))
    ls = list(dict.fromkeys(x for x in [l, skeleton(l)[:3], skeleton(l), l[:4], l[:3], l[:2], l[:1]] if x)) if l else [""]
    bases = []
    for a in fs:                                       # first name (or a piece) then last name (or a piece)
        for b in ls:
            if len(a) + len(b) < 4 or (len(a) == 1 and len(b) <= 2):
                continue
            for sep in ("_", "", "."):
                bases.append(f"{a}{sep}{b}" if b else a)
    for sep in ("_", "", "."):                         # last name first
        if l:
            bases += [f"{l}{sep}{f}", f"{skeleton(l)[:3]}{sep}{f}"]
    bases += [f, f"{f}{f[:1]}", f"{f}_{f[:1]}"] + ([l] if l else [])
    bases = [b for b in dict.fromkeys(bases) if 2 <= len(b) <= 24]
    out = list(bases)                                  # every bare form first
    for n in nums:                                     # then numbers on the most likely forms
        for b in bases[:40]:
            out += [b + n, f"{b}_{n}"]
    return list(dict.fromkeys(out))[:MAX_GUESSES]


# ------------------------------------------------------------------------------------------ scoring
def _subseq(t: str, w: str) -> bool:
    it = iter(w)
    return all(ch in it for ch in t)


def score(c: dict, first: str, last: str, cc: str, city: str) -> None:
    f, l = alnum(first), alnum(last)
    h = fold(c["handle"])
    display = c.get("display") or ""
    if alnum(display) == alnum(h):                     # "jeanjacques" for @jeanjacques: just the username again
        display = ""
    dn_a = alnum(display)
    blob = fold(f"{c.get('display') or ''} {c.get('bio') or ''}")
    pts, why, has_last = 0, [], False
    if f and f in dn_a:
        pts += 2; why.append("first name in display name")
    elif f and f in alnum(h):
        pts += 1; why.append("first name in username")
    if l and l in dn_a:
        pts += 4; why.append("last name in display name"); has_last = True
    elif l and l in alnum(h):
        pts += 3; why.append("last name in username"); has_last = True
    elif l and len(l) > 2:                             # jcq / jacq / jq: an abbreviation of the last name?
        toks = []
        for t in re.split(r"[^a-z]+", h):
            toks.append(t)
            if f and t.startswith(f) and len(t) > len(f):
                toks.append(t[len(f):])
            if f and t.endswith(f) and len(t) > len(f):
                toks.append(t[:-len(f)])
        ab = next((t for t in toks if 2 <= len(t) < len(l) and t[0] == l[0] and _subseq(t, l)
                   and not (f and f.startswith(t))), None)
        if ab:
            pts += 2; why.append(f"'{ab}' looks like {last}"); has_last = True
        elif l[0] in re.sub(r"[^a-z]", "", h.replace(f, "", 1) if f else h)[:1]:
            pts += 1; why.append(f"initial {l[0].upper()}")
    seen = flags_in(f"{c.get('display') or ''} {c.get('bio') or ''}")
    if cc and cc in seen:
        pts += 2; why.append(f"{flag(cc)} flag")
    elif cc and seen:
        pts -= 1; why.append("other flag " + " ".join(flag(x) for x in seen))
    region = (c.get("region") or "").upper()
    if cc and region:
        if region == cc:
            pts += 3; why.append(f"account country {region}")
        else:
            pts -= 3; why.append(f"account country {region}")
    if cc and COUNTRY_NAMES.get(cc) and fold(COUNTRY_NAMES[cc]) in blob:
        pts += 1; why.append(COUNTRY_NAMES[cc])
    if city and fold(city) in blob:
        pts += 2; why.append(f"{city} in profile")
    c["pts"], c["why"], c["has_last"] = pts, why, has_last


# ------------------------------------------------------------------------------------------ the search
def harvest(results: list, cands: dict, query: str) -> int:
    new = 0
    for r in results:
        for plat, rx in HANDLE_RES:
            m = rx.search(r["url"])
            if not m:
                continue
            handle = m.group(1).rstrip(".")
            key = (plat, handle.lower())
            t = TITLE_RE.match(r.get("title") or "")
            display = t.group(1) if t and t.group(2).lower().lstrip("@") == handle.lower() else ""
            c = cands.get(key)
            if not c:
                new += 1
                c = cands[key] = {"platform": plat, "handle": handle, "display": display, "bio": r.get("snippet", ""),
                                  "url": PROFILE_URL[plat].format(handle), "src": "search", "query": query}
            elif display and not c["display"]:
                c["display"] = display
            break
    return new


def find(job: Job, first: str, last: str, cc: str = "", city: str = "", born="") -> list:
    """Returns the ranked candidates; emits logs, a ranked list and hits for the strong ones."""
    full = f"{first} {last}".strip()
    cc = (cc or "").upper()
    nums = numbers(born)
    fl, cname = flag(cc), COUNTRY_NAMES.get(cc, "")
    cands: dict = {}

    # 1. display names in search engines --------------------------------------------------------------
    queries = [f'site:tiktok.com "{full}"', f'site:instagram.com "{full}"',
               f'(site:x.com OR site:snapchat.com OR site:youtube.com OR site:facebook.com) "{full}"']
    if cc:
        queries += [f'site:tiktok.com "{first}" {fl}', f'site:instagram.com "{first}" {fl}']
        if cname:
            queries += [f'site:tiktok.com "{first}" "{cname}"', f'site:instagram.com "{first}" "{cname}"']
    if city:
        queries += [f'site:tiktok.com "{first}" "{city}"', f'site:instagram.com "{first}" "{city}"']
    job.log(f"[*] display-name search  ::  {len(queries)} queries"
            + (f"  ::  {first} + {fl} {cname}" if cc else ""), "head")
    for q in queries:
        job.check()
        n = harvest(net.search(q), cands, q)
        job.log(f"[{'+' if n else '-'}] {n:>3} usernames  {q}", "ok" if n else "dim")
    if not net.has_search_key() and not cands:
        job.log("[i] engines refuse automated searches: a free Brave or Serper key (Settings) is what makes "
                "display-name search work", "warn")

    # 2. abbreviated usernames on TikTok -----------------------------------------------------------------
    gs = [g for g in guesses(first, last, nums) if ("TikTok", g) not in cands]
    job.log(f"[*] {len(gs)} abbreviated usernames on TikTok"
            + (f"  ::  numbers {', '.join(nums)}" if nums else
               "  ::  add a birth year, an age or a number you suspect for jean_jcq22-style usernames"), "head")
    job.progress(0, len(gs), "guesses")
    done, asked = [0], [0]

    def try_tiktok(g):
        if job.cancel.is_set() or profiles.blocked("TikTok"):
            return g, None
        time.sleep(0.4)                                # gentle: TikTok blocks bursts
        asked[0] += 1
        return g, profiles.extract("TikTok", g)

    with ThreadPoolExecutor(3) as pool:
        for g, res in pool.map(try_tiktok, gs):
            done[0] += 1
            if done[0] % 5 == 0 or done[0] == len(gs):
                job.progress(done[0], len(gs), "guesses")
            if res:
                job.log(f"[+] TikTok @{g:<24} exists  ::  {res.get('name') or ''}", "ok")
                cands[("TikTok", g)] = {"platform": "TikTok", "handle": g, "display": res.get("name") or "",
                                        "bio": res.get("bio") or "", "url": res["url"], "src": "guess", "data": res,
                                        "region": (res.get("extra") or {}).get("region")}
    if profiles.blocked("TikTok"):
        job.log(f"[!] TikTok started refusing requests after {asked[0]} checks (anti-bot). {len(gs) - asked[0]} usernames were NOT checked: "
                "wait 15-30 minutes, or change network (phone hotspot), then run again.", "err")
        job.links("Check TikTok by hand meanwhile", [
            {"label": f"TikTok user search: {full}", "url": f"https://www.tiktok.com/search/user?q={quote_plus(full)}"},
            {"label": f"TikTok user search: {first}", "url": f"https://www.tiktok.com/search/user?q={quote_plus(first)}"}])
    job.check()

    # 3. open the profiles found by search and rank everything ---------------------------------------------
    for c in cands.values():
        score(c, first, last, cc, city)
    todo = []
    for plat, n in VERIFY.items():
        pool_ = sorted((c for c in cands.values() if c["platform"] == plat and "data" not in c), key=lambda c: -c["pts"])
        todo += pool_[:n]
    if todo:
        job.log(f"[*] opening {len(todo)} candidate profiles", "head")

        def open_(c):
            return c, None if job.cancel.is_set() else profiles.extract(c["platform"], c["handle"])

        with ThreadPoolExecutor(6) as pool:
            for c, res in pool.map(open_, todo):
                if not res:
                    continue
                c["data"] = res
                c["display"] = res.get("name") or c["display"]
                c["bio"] = res.get("bio") or c["bio"]
                c["region"] = (res.get("extra") or {}).get("region")
    for c in cands.values():
        score(c, first, last, cc, city)

    ranked = sorted(cands.values(), key=lambda c: (-c["pts"], c["platform"] != "TikTok"))
    shown = [c for c in ranked if c["pts"] >= 2][:60]
    if not shown:
        job.log("[-] no candidate account carries this name", "dim")
        return []
    job.log("[i] the ranking orders leads by how many hints they share with the name. A high score is not an "
            "identification: open the profiles and decide yourself.", "dim")
    job.results("Candidate accounts · ranked leads (not identifications)", [{
        "title": f"{c['pts']:>2} pts  ·  {c['platform']} @{c['handle']}" + (f"  —  {c['display']}" if c["display"] else ""),
        "url": c["url"], "snippet": " · ".join(c["why"]) + (f"   “{c['bio'][:160]}”" if c.get("bio") else ""),
        "engine": c["src"], "query": c.get("query", "")} for c in shown], full)
    # "strong" only means worth a human look first: the ranking orders leads, it identifies nobody
    strong = [c for c in shown if c["has_last"] and c["pts"] >= 5 or c["pts"] >= 8]
    for c in strong:
        job.log(f"[+] {c['pts']:>2} pts  {c['platform']} @{c['handle']}  {c['display']}  ::  {', '.join(c['why'])}", "ok")
        job.hit("account", f"{c['platform']} · @{c['handle']}", c["url"], url=c["url"],
                meta={"host": c["url"].split("/")[2], "name": c["display"], "score": c["pts"],
                      "why": ", ".join(c["why"]), "lead": True, "via": "display name / guess"})
        job.hit("username", c["handle"], pivot="username", meta={"from": c["platform"], "score": c["pts"]})
        job.fact("Possible username (lead)", f"@{c['handle']} ({c['platform']})", c["platform"], c["url"])
        d = c.get("data") or {}
        if d.get("avatar"):
            job.fact("Avatar", d["avatar"], f"{c['platform']} @{c['handle']}", c["url"])
        if c.get("region"):
            job.fact("Country", c["region"], f"{c['platform']} @{c['handle']}", c["url"])
    job.links("Scan the best candidates (all their other accounts)",
              [{"label": f"@{c['handle']}  ·  {c['pts']} pts", "url": f"#pivot:username:{c['handle']}"} for c in shown[:8]])
    job.log(f"[=] {len(cands)} candidates, {len(strong)} strong", "head")
    return ranked
