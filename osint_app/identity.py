"""Identity correlation: which of the accounts found are probably run by the same person, and why.

Accounts are linked by named clues, each with a weight that is shown to the investigator:
  links to the other account (bio, website field)      +5   the owner wrote it
  same profile picture (perceptual hash)               +4
  same display name (not just the username)            +2
  very similar bio                                     +2
  same location                                        +1
  same username                                        +1   (weak: that is how most were found)
Two accounts are joined when their clues add up to LINK_AT or more; groups are the connected components.
Inside a group, values that cannot both be true (two names, two cities) are listed as conflicts.
Nothing here is an identification: it is a ranked hypothesis with its evidence."""
from __future__ import annotations

import io
import re
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

LINK_AT = 3
AVATAR_MAX_DIST = 5
W = {"link": 5, "avatar": 4, "name": 2, "bio": 2, "location": 1, "handle": 1}


# ------------------------------------------------------------------------------------------ helpers
def norm_text(s: str) -> str:
    s = unicodedata.normalize("NFKD", s or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def norm_url(u: str) -> str:
    p = urlsplit((u or "").strip().lower())
    host = re.sub(r"^(www|m|mobile|fr|en|de|es)\.", "", p.hostname or "")
    host = {"twitter.com": "x.com", "threads.net": "threads.com"}.get(host, host)
    return host + p.path.rstrip("/").replace("/@", "/")


def handle_of(url: str) -> str:
    path = [x for x in urlsplit(url or "").path.split("/") if x]
    for seg in reversed(path):
        seg = seg.lstrip("@")
        if seg and seg.lower() not in ("user", "users", "u", "in", "add", "profile", "id", "member", "channel", "c"):
            return seg.lower()
    return ""


def dhash(data: bytes) -> Optional[int]:
    """64-bit difference hash of an image; None for unreadable or near-flat images (default avatars)."""
    try:
        from PIL import Image, ImageStat
        img = Image.open(io.BytesIO(data)).convert("L")
        if ImageStat.Stat(img).stddev[0] < 12:
            return None
        small = img.resize((9, 8))
        px = list(small.getdata())
    except Exception:
        return None
    bits = 0
    for row in range(8):
        for col in range(8):
            bits = (bits << 1) | (px[row * 9 + col] > px[row * 9 + col + 1])
    return bits


def hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


def fetch_avatar_hashes(accounts: Iterable[dict], get, limit: int = 40) -> None:
    """Fills acc['ahash'] for accounts with an avatar URL. get(url) -> bytes."""
    todo = [a for a in accounts if a.get("avatar", "").startswith("https://")][:limit]

    def one(a):
        try:
            data = get(a["avatar"])
            return a, dhash(data) if data else None
        except Exception:
            return a, None

    with ThreadPoolExecutor(8) as pool:
        for a, hsh in pool.map(one, todo):
            if hsh is not None:
                a["ahash"] = hsh


# ------------------------------------------------------------------------------------------ pairs
def _words(s: str) -> set:
    return {w for w in norm_text(s).split() if len(w) > 2}


def clues(a: dict, b: dict) -> List[Tuple[str, int, str]]:
    """[(kind, weight, why)] between two accounts."""
    out = []
    la = {norm_url(x) for x in a.get("links", [])}
    lb = {norm_url(x) for x in b.get("links", [])}
    if norm_url(b["url"]) in la:
        out.append(("link", W["link"], f"{a['site']} links to {b['site']}"))
    elif norm_url(a["url"]) in lb:
        out.append(("link", W["link"], f"{b['site']} links to {a['site']}"))
    # one site's default picture is shared by many of its accounts: a same-site match proves nothing
    if a.get("ahash") is not None and b.get("ahash") is not None and a["site"] != b["site"]             and hamming(a["ahash"], b["ahash"]) <= AVATAR_MAX_DIST:
        out.append(("avatar", W["avatar"], f"same profile picture on {a['site']} and {b['site']}"))
    na, nb = norm_text(a.get("name", "")), norm_text(b.get("name", ""))
    if na and na == nb and len(na) >= 5 and na.replace(" ", "") not in (a.get("handle", ""), b.get("handle", "")):
        out.append(("name", W["name"], f"same display name «{a['name']}»"))
    wa, wb = _words(a.get("bio", "")), _words(b.get("bio", ""))
    if len(wa) >= 4 and len(wb) >= 4 and len(wa & wb) / len(wa | wb) >= 0.6:
        out.append(("bio", W["bio"], f"nearly the same bio on {a['site']} and {b['site']}"))
    pa, pb = norm_text(a.get("location", "")), norm_text(b.get("location", ""))
    if pa and pa == pb:
        out.append(("location", W["location"], f"same location «{a['location']}»"))
    if a.get("handle") and a.get("handle") == b.get("handle"):
        out.append(("handle", W["handle"], f"same username «{a['handle']}»"))
    return out


# ------------------------------------------------------------------------------------------ groups
def _conflicts(members: List[dict], field: str, label: str) -> List[str]:
    vals: Dict[str, List[str]] = {}
    shown: Dict[str, str] = {}
    for m in members:
        v = norm_text(m.get(field, ""))
        if v and v.replace(" ", "") != m.get("handle", ""):
            vals.setdefault(v, []).append(m["site"])
            shown.setdefault(v, m[field])
    keys = list(vals)
    out = []
    for i, x in enumerate(keys):
        for y in keys[i + 1:]:
            if not (set(x.split()) & set(y.split())):          # "Jean Doe" vs "Jean" is not a conflict
                out.append(f"{label}: «{shown[x]}» ({', '.join(vals[x])}) vs «{shown[y]}» ({', '.join(vals[y])})")
    return out


def build(accounts: List[dict]) -> dict:
    """accounts: [{site, url, handle, name, bio, location, created, links, avatar, ahash, depth}]
    -> {'identities': [...], 'unlinked': [...], 'timeline': [...]}"""
    n = len(accounts)
    parent = list(range(n))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    edges = []
    for i in range(n):
        for j in range(i + 1, n):
            c = clues(accounts[i], accounts[j])
            score = sum(w for _, w, _ in c)
            if score >= LINK_AT:
                edges.append((i, j, score, c))
                parent[find(i)] = find(j)
    groups: Dict[int, List[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)

    identities, unlinked = [], []
    for root, idx in groups.items():
        members = [accounts[i] for i in idx]
        if len(idx) < 2:
            unlinked.append(members[0])
            continue
        mine = [e for e in edges if find(e[0]) == root]
        why, seen = [], set()
        for _, _, _, c in sorted(mine, key=lambda e: -e[2]):
            for kind, w, text in c:
                if text not in seen:
                    seen.add(text)
                    why.append({"kind": kind, "weight": w, "text": text})
        attrs: Dict[str, Dict[str, List[str]]] = {}
        for m in members:
            for field, label in (("name", "Name"), ("location", "Location"), ("created", "Created")):
                if m.get(field):
                    attrs.setdefault(label, {}).setdefault(str(m[field]), []).append(m["site"])
        conflicts = _conflicts(members, "name", "Names") + _conflicts(members, "location", "Locations")
        strong = sum(1 for w in why if w["kind"] in ("link", "avatar"))
        identities.append({
            "score": sum(e[2] for e in mine), "strong": strong,
            "confidence": "high" if strong >= 2 else "medium" if strong == 1 else "low",
            "accounts": [{k: m.get(k) for k in ("site", "url", "handle", "name", "depth")} for m in members],
            "attributes": {k: sorted(([v, s] for v, s in d.items()), key=lambda x: -len(x[1])) for k, d in attrs.items()},
            "evidence": why, "conflicts": conflicts,
            "avatar": next((m["avatar"] for m in members if m.get("ahash") is not None and m.get("avatar")),
                           next((m["avatar"] for m in members if m.get("avatar")), None)),
        })
    identities.sort(key=lambda d: (-d["strong"], -d["score"], -len(d["accounts"])))
    timeline = sorted(({"date": a["created"], "site": a["site"], "url": a["url"], "how": a.get("created_how", "read")}
                       for a in accounts if re.match(r"\d{4}-\d{2}-\d{2}", str(a.get("created") or ""))),
                      key=lambda t: t["date"])
    return {"identities": identities, "unlinked": unlinked, "timeline": timeline}
