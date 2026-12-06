"""Walled platforms: Instagram, Facebook, Threads, LinkedIn and Reddit show a logged-out visitor the same
empty page (or a 403) whether the account exists or not, so neither a page check nor Sherlock/Maigret can
tell. Their profile pages are in the search engines' index, though: a `site:` search for the username
returns the profile URL with its display name and counters when the account exists (or existed at the
last crawl).

Each lookup answers one of three things, and never mixes them up:
  found      the profile URL is in the index (with what the result shows: name, followers, bio)
  absent     the search ran and the index has no profile for this name (it may still exist: new and
             private accounts are often not indexed)
  unchecked  the search could not run (no API key and the engines refused, quota, network)"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

from .. import net

# platform -> (site: filter, profile-path regex with {u}, profile URL template)
PLATFORMS: Dict[str, Tuple[str, str, str]] = {
    "Instagram": ("instagram.com", r"/{u}/?", "https://www.instagram.com/{u}/"),
    "Facebook": ("facebook.com", r"/{u}/?", "https://www.facebook.com/{u}"),
    "Threads": ("threads.com", r"/@{u}/?", "https://www.threads.com/@{u}"),
    "LinkedIn": ("linkedin.com/in", r"/in/{u}/?", "https://www.linkedin.com/in/{u}"),
    "Reddit": ("reddit.com", r"/(?:user|u)/{u}/?", "https://www.reddit.com/user/{u}"),
}
HOSTS = {"Instagram": ("instagram.com",), "Facebook": ("facebook.com",), "Threads": ("threads.com", "threads.net"),
         "LinkedIn": ("linkedin.com",), "Reddit": ("reddit.com",)}
# a post or story of the account also proves it exists: instagram.com/<u>/p/..., /stories/<u>/, /<u>/reel/...
CONTENT_PATHS = {"Instagram": r"/(?:stories/)?{u}/(?:p|reel|reels|tagged)?/?.*",
                 "Threads": r"/@{u}/post/.*"}


def walled_host(url: str) -> Optional[str]:
    """The walled platform a URL belongs to, or None."""
    host = (urlsplit(url).hostname or "").lower()
    for name, hosts in HOSTS.items():
        if any(host == h or host.endswith("." + h) for h in hosts):
            return name
    return None


def queries(platform: str, u: str) -> List[str]:
    """Google does not return the same page twice: a `site:` query can miss a profile that a plain
    '<name> <platform>' query shows. The second one only runs when the first found nothing."""
    return [f'site:{PLATFORMS[platform][0]} "{u}"', f"{u} {platform.lower()}"]


def raw_search(query: str) -> Tuple[Optional[List[dict]], str]:
    """(results, engine). results is None when no engine could answer: an empty list from an API key is a
    real 'nothing indexed', an empty list from a blocked free engine is not."""
    cfg = net.config()
    for name, key, fn in (("Brave", "brave_key", net.search_brave), ("Google", "serper_key", net.search_serper)):
        if cfg.get(key):
            try:
                return fn(query, cfg[key], 20), name
            except Exception:
                continue
    got = net.search(query)                           # free engines: only a non-empty answer means something
    return (got, "web search") if got else (None, "")


_NUM = r"([\d.,]+\s*[KkMmBb]?)"


def _counter(text: str, word: str) -> Optional[str]:
    m = re.search(_NUM + r"\s*" + word, text, re.I)
    return m.group(1).replace(" ", "") if m else None


def parse(platform: str, u: str, r: dict) -> dict:
    """What a search result shows about the profile: display name, counters, a short bio."""
    title, snip = r.get("title") or "", r.get("snippet") or ""
    name = None
    m = re.match(r"\s*(.+?)\s*\(@" + re.escape(u) + r"\)", title, re.I)        # Instagram, Threads
    if m:
        name = m.group(1)
    elif platform == "Facebook":
        name = re.split(r"\s+[|\-–]\s+Facebook", title)[0].strip() or None
    elif platform == "LinkedIn":
        name = re.split(r"\s+[|\-–]\s+", title)[0].strip() or None
    if name and (name.lower().lstrip("@") == u.lower() or name.lower() in ("instagram", "facebook", "threads",
                                                                              "linkedin", "reddit", "log in")):
        name = None
    extra = {k: v for k, v in (("followers", _counter(snip + " " + title, "followers")),
                               ("following", _counter(snip, "following")),
                               ("posts", _counter(snip, "posts"))) if v}
    bio = None
    if platform in ("Instagram", "Threads"):
        b = re.split(r"(?:posts|following|followers)\s*[-–·•.]\s*", snip, flags=re.I)[-1].strip()
        b = re.sub(r"^See Instagram photos and videos from .*?\)\s*", "", b)
        b = re.sub(r"^[\d.,]+\s*[KkMmBb]?\s+Threads\s*•\s*", "", b)
        b = re.sub(r"\.\s*See\s*$", "", b)
        if b and len(b) > 3 and b != snip.strip():
            bio = b[:240]
    return {"name": name, "bio": bio, "extra": extra}


def match(platform: str, u: str, results: List[dict]) -> Optional[dict]:
    """The result that is this account's profile (or, failing that, one of its posts)."""
    exact = re.compile(PLATFORMS[platform][1].format(u=re.escape(u)) + r"$", re.I)
    content = re.compile(CONTENT_PATHS[platform].format(u=re.escape(u)) + r"$", re.I) if platform in CONTENT_PATHS else None
    hosts = HOSTS[platform]
    best = None
    for r in results:
        p = urlsplit(r.get("url") or "")
        host = (p.hostname or "").lower()
        if not any(host == h or host.endswith("." + h) for h in hosts):
            continue
        path = unquote(p.path)
        if exact.match(path):
            return {**r, "kind": "profile"}
        if best is None and content and content.match(path):
            best = {**r, "kind": "post"}
    return best


# ------------------------------------------------------------------------------ the page, as a browser shows it
# The logged-out HTML that a script gets is an empty shell, but a real browser (headless, empty profile) runs
# the page's scripts and gets the profile: title, counters, bio, picture. Only clear answers are used.
RENDER = {
    "Instagram": (r"^\s*(.*?)\s*\(@{u}\)\s*•\s*Instagram", r"Profile isn.t available|Page Not Found"),
    "Threads": (r"^\s*(.*?)\s*\(@{u}\)\s*•\s*Threads", None),
    "Facebook": (r"^\s*(.*?)\s*\|\s*Facebook\s*$", None),
}


def from_render(platform: str, u: str, page: str) -> dict:
    """{'status': found|absent|unchecked, ...} from the rendered page of the profile URL."""
    import html as _html
    from . import profiles
    if not page:
        return {"status": "unchecked", "platform": platform}
    m = profiles.meta(page)
    title = (m.get("title") if platform == "Facebook" else m.get("og:title") or m.get("title")) or ""
    found_re, absent_re = RENDER[platform]
    hit = re.search(found_re.format(u=re.escape(u)), _html.unescape(title), re.I)
    if hit and title.lower().strip() not in ("log into facebook", "facebook"):
        info = parse(platform, u, {"title": title, "snippet": m.get("og:description") or m.get("description") or ""})
        info["name"] = info["name"] or (hit.group(1).strip() or None)
        if platform == "Facebook" and info["name"] and info["name"].lower().startswith(("log in", "facebook")):
            return {"status": "unchecked", "platform": platform}
        avatar = m.get("og:image") or ""
        return {"status": "found", "platform": platform, "engine": "your browser", "kind": "profile",
                "url": PLATFORMS[platform][2].format(u=u), "evidence": PLATFORMS[platform][2].format(u=u),
                "title": title, "avatar": avatar if avatar.startswith("https://") else None, **info}
    if absent_re and re.search(absent_re, title, re.I):
        return {"status": "absent", "platform": platform, "engine": "your browser"}
    return {"status": "unchecked", "platform": platform}


def render_profile(platform: str, u: str) -> dict:
    from .. import capture
    if platform not in RENDER:
        return {"status": "unchecked", "platform": platform}
    return from_render(platform, u, capture.rendered_html(PLATFORMS[platform][2].format(u=u)) or "")


def lookup(platform: str, u: str, search: Callable[[str], Tuple[Optional[List[dict]], str]] = raw_search,
           render: Optional[Callable[[str, str], dict]] = None) -> dict:
    """{'status': found|absent|unchecked, 'url', 'engine', 'name', 'bio', 'extra', 'evidence'}
    The search index first (fast, shows what was indexed); when it has nothing, the page itself, rendered by
    the local browser (render), which also sees accounts too new or too small to be indexed."""
    res = _index_lookup(platform, u, search)
    if res["status"] == "found" or render is None or platform not in RENDER:
        return res
    page = render(platform, u)
    if page["status"] == "found":
        return page
    if page["status"] == "absent":
        return {**page, "engine": f"your browser{' and the ' + res['engine'] + ' index' if res.get('engine') else ''}"}
    return res


def _index_lookup(platform: str, u: str, search) -> dict:
    hit, engines = None, []
    for q in queries(platform, u):
        results, engine = search(q)
        if results is None:
            continue
        engines.append(engine)
        found = match(platform, u, results)
        if found and (not hit or found["kind"] == "profile"):
            hit = found
        if hit and hit["kind"] == "profile":
            break
    if not engines:
        return {"status": "unchecked", "platform": platform}
    engine = engines[0]
    if not hit:
        return {"status": "absent", "platform": platform, "engine": engine}
    info = parse(platform, u, hit) if hit["kind"] == "profile" else {"name": None, "bio": None, "extra": {}}
    return {"status": "found", "platform": platform, "engine": engine,
            "url": PLATFORMS[platform][2].format(u=u), "evidence": hit["url"], "kind": hit["kind"],
            "title": hit.get("title"), **info}
