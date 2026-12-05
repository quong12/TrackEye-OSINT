"""Profile extractors: what a username's public profile says about the person behind it.
Each returns a dict (name, bio, location, created, avatar, links, emails, usernames, extra, url) or None
when the profile does not exist. Only public, logged-out data."""
from __future__ import annotations

import datetime as dt
import html
import json
import re
import time
from typing import Callable, Dict, Optional

import requests

from .. import net

H = {"User-Agent": net.BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"}
CONSENT = {"CONSENT": "YES+1", "SOCS": "CAI"}


def _get(url: str, **kw) -> requests.Response:
    kw.setdefault("timeout", 12)
    kw.setdefault("headers", H)
    r = requests.get(url, **kw)
    if "html" in r.headers.get("Content-Type", "") or "xml" in r.headers.get("Content-Type", ""):
        r.encoding = "utf-8"
    return r


def _ts(v) -> Optional[str]:
    try:
        if isinstance(v, (int, float)) or (isinstance(v, str) and v.isdigit()):
            v = float(v)
            return dt.datetime.fromtimestamp(v / 1000 if v > 1e11 else v, dt.timezone.utc).strftime("%Y-%m-%d")
        return str(v)[:10] if v else None
    except (ValueError, OSError):
        return None


def meta(text: str) -> dict:
    """og:/twitter:/description meta tags, whatever the attribute order."""
    out = {}
    for tag in re.findall(r"<meta\b[^>]*>", text, re.I):
        key = re.search(r'(?:property|name)\s*=\s*"([^"]+)"', tag, re.I)
        val = re.search(r'content\s*=\s*"([^"]*)"', tag, re.I)
        if key and val:
            out.setdefault(key.group(1).lower(), html.unescape(val.group(1)).strip())
    t = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if t:
        out.setdefault("title", html.unescape(t.group(1)).strip())
    return out


# ------------------------------------------------------------------------------ APIs
def github(u: str):
    r = _get(f"https://api.github.com/users/{u}", headers={**H, "Accept": "application/vnd.github+json"})
    if r.status_code != 200:
        return None
    d = r.json()
    emails = set()
    try:                                                   # emails left in public commit metadata
        for ev in _get(f"https://api.github.com/users/{u}/events/public?per_page=100").json():
            for c in (ev.get("payload") or {}).get("commits", []) or []:
                e = (c.get("author") or {}).get("email", "")
                if e and "noreply" not in e:
                    emails.add(e.lower())
    except Exception:
        pass
    if d.get("email"):
        emails.add(d["email"].lower())
    links = [x for x in (d.get("blog"),) if x]
    if d.get("twitter_username"):
        links.append(f"https://x.com/{d['twitter_username']}")
    return {"name": d.get("name"), "bio": d.get("bio"), "location": d.get("location"), "created": _ts(d.get("created_at")),
            "avatar": d.get("avatar_url"), "links": links, "emails": sorted(emails), "url": d.get("html_url"),
            "extra": {"company": d.get("company"), "repos": d.get("public_repos"), "followers": d.get("followers")}}


def gitlab(u: str):
    r = _get(f"https://gitlab.com/api/v4/users?username={u}")
    if r.status_code != 200 or not r.json():
        return None
    d = r.json()[0]
    full = _get(f"https://gitlab.com/api/v4/users/{d['id']}").json()
    return {"name": d.get("name"), "avatar": d.get("avatar_url"), "url": d.get("web_url"), "bio": full.get("bio"),
            "location": full.get("location"), "created": _ts(full.get("created_at")),
            "links": [x for x in (full.get("website_url"), full.get("twitter") and f"https://x.com/{full['twitter']}",
                                  full.get("linkedin") and f"https://linkedin.com/in/{full['linkedin']}") if x]}


def bluesky(u: str):
    actor = u if "." in u else f"{u}.bsky.social"
    r = _get("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile", params={"actor": actor})
    if r.status_code != 200:
        return None
    d = r.json()
    return {"name": d.get("displayName"), "bio": d.get("description"), "avatar": d.get("avatar"),
            "created": _ts(d.get("createdAt")), "url": f"https://bsky.app/profile/{d.get('handle')}",
            "extra": {"followers": d.get("followersCount"), "posts": d.get("postsCount")}}


def mastodon(u: str):
    r = _get("https://mastodon.social/api/v1/accounts/lookup", params={"acct": u})
    if r.status_code != 200:
        return None
    d = r.json()
    links = [re.sub(r"<[^>]+>", "", f.get("value", "")) for f in d.get("fields", [])]
    return {"name": d.get("display_name"), "bio": re.sub(r"<[^>]+>", " ", d.get("note", "")).strip(),
            "avatar": d.get("avatar"), "created": _ts(d.get("created_at")), "url": d.get("url"),
            "links": [x for x in links if x.startswith("http")]}


def keybase(u: str):
    d = _get("https://keybase.io/_/api/1.0/user/lookup.json", params={"usernames": u}).json()
    them = (d.get("them") or [None])[0]
    if not them:
        return None
    prof = them.get("profile") or {}
    proofs = (them.get("proofs_summary") or {}).get("all", [])
    return {"name": prof.get("full_name"), "bio": prof.get("bio"), "location": prof.get("location"),
            "url": f"https://keybase.io/{u}",
            "links": [p.get("service_url") for p in proofs if p.get("service_url")],
            "usernames": [f"{p.get('nametag')} ({p.get('proof_type')})" for p in proofs if p.get("nametag")]}


def gravatar(u: str):
    r = _get(f"https://en.gravatar.com/{u}.json")
    if r.status_code != 200:
        return None
    e = r.json()["entry"][0]
    return {"name": e.get("displayName") or (e.get("name") or {}).get("formatted"), "bio": e.get("aboutMe"),
            "location": e.get("currentLocation"), "avatar": e.get("thumbnailUrl"), "url": e.get("profileUrl"),
            "links": [a.get("url") for a in e.get("accounts", []) if a.get("url")] + [x.get("value") for x in e.get("urls", [])]}


def duolingo(u: str):
    users = _get("https://www.duolingo.com/2017-06-30/users", params={"username": u}).json().get("users", [])
    if not users:
        return None
    d = users[0]
    langs = sorted({c.get("title") for c in d.get("courses", []) if c.get("title")})
    pic = d.get("picture")
    return {"name": d.get("name"), "created": _ts(d.get("creationDate")), "url": f"https://www.duolingo.com/profile/{u}",
            "avatar": f"https:{pic}/xlarge" if pic and pic.startswith("//") else None,
            "extra": {"learning": ", ".join(langs[:6]), "speaks (UI language)": d.get("fromLanguage"),
                      "streak": d.get("streak"), "has Facebook": d.get("hasFacebookId"), "has Google": d.get("hasGoogleId")}}


def chess(u: str):
    r = _get(f"https://api.chess.com/pub/player/{u.lower()}")
    if r.status_code != 200:
        return None
    d = r.json()
    return {"name": d.get("name"), "location": d.get("location"), "avatar": d.get("avatar"), "url": d.get("url"),
            "created": _ts(d.get("joined")),
            "extra": {"country": (d.get("country") or "").rsplit("/", 1)[-1], "last online": _ts(d.get("last_online"))}}


def lichess(u: str):
    r = _get(f"https://lichess.org/api/user/{u}")
    if r.status_code != 200:
        return None
    d = r.json()
    p = d.get("profile") or {}
    return {"name": p.get("realName") or " ".join(x for x in (p.get("firstName"), p.get("lastName")) if x) or None,
            "bio": p.get("bio"), "location": p.get("location"), "created": _ts(d.get("createdAt")), "url": d.get("url"),
            "links": [x for x in (p.get("links") or "").split() if x.startswith("http")],
            "extra": {"country": p.get("flag") or p.get("country"), "last seen": _ts(d.get("seenAt"))}}


def steam(u: str):
    r = _get(f"https://steamcommunity.com/id/{u}/?xml=1")
    if r.status_code != 200 or "<steamID64>" not in r.text:
        return None
    g = lambda k: (re.search(rf"<{k}>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</{k}>", r.text, re.S) or [None, None])[1]
    return {"name": g("realname"), "location": g("location"), "created": g("memberSince"), "avatar": g("avatarFull"),
            "bio": re.sub(r"<[^>]+>", " ", g("summary") or "").strip() or None,
            "url": f"https://steamcommunity.com/id/{u}", "extra": {"steamID64": g("steamID64"), "nickname": g("steamID")}}


def hackernews(u: str):
    d = _get(f"https://hacker-news.firebaseio.com/v0/user/{u}.json").json()
    if not d:
        return None
    return {"bio": re.sub(r"<[^>]+>", " ", html.unescape(d.get("about", ""))).strip() or None,
            "created": _ts(d.get("created")), "url": f"https://news.ycombinator.com/user?id={u}",
            "extra": {"karma": d.get("karma")}}


def roblox(u: str):
    r = requests.post("https://users.roblox.com/v1/usernames/users", json={"usernames": [u], "excludeBannedUsers": False},
                      headers=H, timeout=12)
    data = r.json().get("data") if r.status_code == 200 else None
    if not data:
        return None
    uid = data[0]["id"]
    d = _get(f"https://users.roblox.com/v1/users/{uid}").json()
    return {"name": d.get("displayName"), "bio": d.get("description") or None, "created": _ts(d.get("created")),
            "url": f"https://www.roblox.com/users/{uid}/profile", "extra": {"banned": d.get("isBanned"), "id": uid}}


BLOCKED: Dict[str, float] = {}          # platform -> when it started answering with an anti-bot page
BLOCK_TTL = 900                         # forget a block after 15 minutes


def blocked(platform: str) -> bool:
    t = BLOCKED.get(platform)
    if t and time.time() - t > BLOCK_TTL:
        BLOCKED.pop(platform, None)
        return False
    return bool(t)


def tiktok(u: str):
    r = _get(f"https://www.tiktok.com/@{u}")
    m = re.search(r'<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)</script>', r.text, re.S)
    if not m:
        if r.status_code == 200 and len(r.text) < 5000:      # the challenge page, not "no such user"
            BLOCKED["TikTok"] = time.time()
        return None
    BLOCKED.pop("TikTok", None)
    info = json.loads(m.group(1)).get("__DEFAULT_SCOPE__", {}).get("webapp.user-detail", {}).get("userInfo")
    if not info or not info.get("user", {}).get("uniqueId"):
        return None
    us, stt = info["user"], info.get("stats", {})
    bio_link = (us.get("bioLink") or {}).get("link")
    return {"name": us.get("nickname"), "bio": us.get("signature"), "avatar": us.get("avatarLarger"),
            "created": _ts(us.get("createTime")) if us.get("createTime") else None, "url": f"https://www.tiktok.com/@{u}",
            "links": [bio_link] if bio_link else [],
            "extra": {"region": us.get("region"), "language": us.get("language"), "id": us.get("id"),
                      "followers": stt.get("followerCount"), "following": stt.get("followingCount"),
                      "videos": stt.get("videoCount"), "private": us.get("privateAccount"),
                      "username changed": _ts(us.get("uniqueIdModifyTime")) if us.get("uniqueIdModifyTime") else None,
                      "nickname changed": _ts(us.get("nickNameModifyTime")) if us.get("nickNameModifyTime") else None}}


def linktree(u: str):
    r = _get(f"https://linktr.ee/{u}")
    m = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', r.text, re.S)
    if r.status_code != 200 or not m:
        return None
    acc = json.loads(m.group(1)).get("props", {}).get("pageProps", {}).get("account")
    if not acc:
        return None
    links = [x.get("url") for x in acc.get("links", []) if x.get("url")] + \
            [x.get("url") for x in acc.get("socialLinks", []) if x.get("url")]
    return {"name": acc.get("pageTitle"), "bio": acc.get("description"), "avatar": acc.get("profilePictureUrl"),
            "url": f"https://linktr.ee/{u}", "links": links}


def telegram(u: str):
    r = _get(f"https://t.me/{u}")
    if "tgme_page_title" not in r.text:
        return None
    m = meta(r.text)
    kind = "channel/group" if "tgme_page_extra" in r.text and ("subscribers" in r.text or "members" in r.text) else "user"
    extra = re.search(r'<div class="tgme_page_extra">(.*?)</div>', r.text, re.S)
    return {"name": m.get("og:title"), "bio": m.get("og:description") or None, "avatar": m.get("og:image"),
            "url": f"https://t.me/{u}", "extra": {"type": kind, "info": re.sub(r"<[^>]+>", "", extra.group(1)).strip() if extra else None}}


def _og_profile(url: str, must: Callable[[dict, str], bool], **kw):
    r = _get(url, **kw)
    if r.status_code != 200:
        return None
    m = meta(r.text)
    if not must(m, r.text):
        return None
    return {"name": m.get("og:title") or m.get("title"), "bio": m.get("og:description") or m.get("description"),
            "avatar": m.get("og:image"), "url": url}


def x_twitter(u: str):
    p = _og_profile(f"https://x.com/{u}", lambda m, t: f"(@{u.lower()})" in (m.get("og:title") or "").lower())
    if p and p["name"]:
        p["name"] = re.sub(r"\s*\(@[^)]+\) on X\s*$", "", p["name"])
    return p


def youtube(u: str):
    return _og_profile(f"https://www.youtube.com/@{u}", lambda m, t: bool(m.get("og:title")) and "og:url" in t, cookies=CONSENT)


def snapchat(u: str):
    p = _og_profile(f"https://www.snapchat.com/add/{u}", lambda m, t: "on Snapchat" in (m.get("og:title") or ""))
    if p:
        p["name"] = (p["name"] or "").replace(" on Snapchat", "")
    return p


def twitch(u: str):
    p = _og_profile(f"https://www.twitch.tv/{u}", lambda m, t: f"twitch.tv/{u.lower()}" in t.lower() and "content=\"" in t
                       and bool(m.get("og:description")) and "streams live" in (m.get("og:description") or ""))
    if p:
        p["name"] = (p["name"] or "").replace(" - Twitch", "")
    return p


def soundcloud(u: str):
    return _og_profile(f"https://soundcloud.com/{u}", lambda m, t: bool(m.get("og:title")) and f'soundcloud.com/{u.lower()}"' in t.lower())


def pinterest(u: str):
    p = _og_profile(f"https://www.pinterest.com/{u}/", lambda m, t: "- Profile | Pinterest" in (m.get("title") or ""))
    if p:
        p["name"] = re.sub(r"\s*\([^)]*\)\s*- Profile \| Pinterest$", "", p["name"] or "")
        if "default_open" in (p.get("avatar") or ""):
            p["avatar"] = None
    return p


EXTRACTORS: Dict[str, Callable] = {
    "GitHub": github, "GitLab": gitlab, "TikTok": tiktok, "X / Twitter": x_twitter, "YouTube": youtube,
    "Telegram": telegram, "Snapchat": snapchat, "Twitch": twitch, "SoundCloud": soundcloud, "Pinterest": pinterest,
    "Bluesky": bluesky, "Mastodon": mastodon, "Keybase": keybase, "Gravatar": gravatar, "Linktree": linktree,
    "Duolingo": duolingo, "Chess.com": chess, "Lichess": lichess, "Steam": steam, "Roblox": roblox,
    "Hacker News": hackernews,
}


def extract(platform: str, username: str):
    try:
        return EXTRACTORS[platform](username)
    except Exception:
        return None
