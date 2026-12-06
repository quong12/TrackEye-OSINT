"""Shared HTTP helpers: one requests session, DNS over HTTPS (no extra DNS library, same on every OS)."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from typing import List, Optional

import requests

UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
API_UA = "TrackEye-OSINT/1.0 (local research tool)"     # for APIs that ask clients to identify (Nominatim)

session = requests.Session()
# scans run dozens of threads against the same hosts: a bigger pool than requests' 10
_adapter = requests.adapters.HTTPAdapter(pool_connections=32, pool_maxsize=64)
session.mount("https://", _adapter)
session.mount("http://", _adapter)
session.headers.update({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.8,fr;q=0.6"})

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")


def get(url: str, timeout: float = 12, **kw) -> requests.Response:
    return session.get(url, timeout=timeout, **kw)


def get_json(url: str, timeout: float = 12, **kw):
    r = session.get(url, timeout=timeout, **kw)
    r.raise_for_status()
    return r.json()


# ------------------------------------------------------------------------- reading public websites
class Refused(Exception):
    """A destination the policy does not allow (not http(s), or a private / local address)."""


def is_public_host(host: str) -> bool:
    """True only if every address the name resolves to is a public internet address."""
    host = (host or "").strip("[]").lower()
    if not host or host in ("localhost",) or host.endswith((".localhost", ".local", ".internal", ".lan", ".home")):
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            return False
    return bool(infos)


def check_public_url(url: str) -> str:
    from urllib.parse import urlsplit
    u = urlsplit(url or "")
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        raise Refused(f"refused: {url[:80]}")
    if u.port not in (None, 80, 443, 8080, 8443):
        raise Refused(f"refused port: {u.port}")
    if not is_public_host(u.hostname):
        raise Refused(f"refused non-public host: {u.hostname}")
    return url


def public_get(url: str, timeout: float = 10, max_bytes: int = 3_000_000, max_redirects: int = 5) -> requests.Response:
    """GET a page of a public website: every hop is checked, size and time are capped."""
    import time as _t
    deadline = _t.monotonic() + timeout * 2
    for _ in range(max_redirects + 1):
        check_public_url(url)
        r = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
        if r.is_redirect or r.status_code in (301, 302, 303, 307, 308):
            loc = r.headers.get("Location", "")
            r.close()
            from urllib.parse import urljoin
            url = urljoin(url, loc)
            continue
        body = b""
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) > max_bytes or _t.monotonic() > deadline:
                break
        r._content = body[:max_bytes]
        r._content_consumed = True
        r.close()
        return r
    raise Refused("too many redirects")


DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def doh(name: str, rtype: str = "A") -> List[str]:
    """DNS lookup over HTTPS (Cloudflare, then Google). Returns the record data strings."""
    for url in ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"):
        try:
            data = session.get(url, params={"name": name, "type": rtype},
                               headers={"Accept": "application/dns-json"}, timeout=8).json()
        except (requests.RequestException, ValueError):
            continue
        want = DNS_TYPES.get(rtype)
        return [a["data"].strip('"') if rtype == "TXT" else a["data"].rstrip(".")
                for a in data.get("Answer", []) if a.get("type") == want]
    return []


def resolve(host: str) -> List[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except socket.gaierror:
        return doh(host, "A")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def clean_domain(value: str) -> Optional[str]:
    v = value.strip().lower()
    v = re.sub(r"^[a-z]+://", "", v).split("/")[0].split("?")[0].split("@")[-1].split(":")[0]
    v = v[4:] if v.startswith("www.") else v
    return v if DOMAIN_RE.match(v) else None


def reverse_dns(ip: str, timeout: float = 4.0) -> Optional[str]:
    out: list = []

    def work() -> None:
        try:
            out.append(socket.gethostbyaddr(ip)[0])
        except OSError:
            pass

    import threading
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    return out[0] if out else None


def geo_ip(ip: str = "") -> Optional[dict]:
    """IP geolocation over HTTPS only (ipwho.is, then ipapi.co). Empty ip = your own public address.
    The position is the provider's estimate for the network, usually a city, never a home."""
    try:
        d = get_json(f"https://ipwho.is/{ip}", timeout=8)
        if d.get("success"):
            conn = d.get("connection", {})
            return {"query": d.get("ip"), "country": d.get("country"), "countryCode": d.get("country_code"),
                    "regionName": d.get("region"), "city": d.get("city"), "zip": d.get("postal"),
                    "lat": d.get("latitude"), "lon": d.get("longitude"),
                    "timezone": (d.get("timezone") or {}).get("id"), "isp": conn.get("isp"),
                    "org": conn.get("org"), "as": f"AS{conn.get('asn')}" if conn.get("asn") else None}
    except (requests.RequestException, ValueError):
        pass
    try:
        d = get_json(f"https://ipapi.co/{ip + '/' if ip else ''}json/", timeout=8)
        if d.get("error"):
            return None
        return {"query": d.get("ip"), "country": d.get("country_name"), "countryCode": d.get("country_code"),
                "regionName": d.get("region"), "city": d.get("city"), "zip": d.get("postal"),
                "lat": d.get("latitude"), "lon": d.get("longitude"), "timezone": d.get("timezone"),
                "isp": d.get("org"), "org": d.get("org"), "as": d.get("asn")}
    except (requests.RequestException, ValueError):
        return None


# ------------------------------------------------------------------------- search engines
import base64
import html as _html
import random
import threading as _threading
import time as _time
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

_search_lock = _threading.Lock()
_last_search = {"ddg": 0.0, "bing": 0.0}
_search_cache: dict = {}
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0.0.0 Safari/537.36")


def _strip(s: str) -> str:
    return _html.unescape(re.sub(r"<[^>]+>", "", s or "")).strip()


def _pace(engine: str, gap: float) -> None:
    """Keeps a polite gap between two queries to the same engine (avoids being blocked)."""
    with _search_lock:
        wait = _last_search[engine] + gap - _time.monotonic()
        _last_search[engine] = max(_time.monotonic(), _last_search[engine] + gap)
    if wait > 0:
        _time.sleep(wait + random.uniform(0, 0.4))


def search_ddg(query: str, limit: int = 20) -> List[dict]:
    _pace("ddg", 1.6)
    r = requests.get("https://html.duckduckgo.com/html/", params={"q": query, "kl": "wt-wt"},
                     headers={"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"}, timeout=15)
    out = []
    for href, title, snippet in re.findall(
            r'class="result__a" href="([^"]+)"[^>]*>(.*?)</a>.*?class="result__snippet"[^>]*>(.*?)</a>', r.text, re.S):
        href = _html.unescape(href)
        url = parse_qs(urlparse(href).query).get("uddg", [href])[0]
        if url.startswith("//"):
            url = "https:" + url
        if "duckduckgo.com/y.js" in url:                 # ads
            continue
        out.append({"title": _strip(title), "url": url, "snippet": _strip(snippet), "engine": "DuckDuckGo"})
        if len(out) >= limit:
            break
    return out


def _bing_url(href: str) -> str:
    href = _html.unescape(href)
    if "bing.com/ck/a" in href:
        u = parse_qs(urlparse(href).query).get("u", [""])[0]
        if u.startswith("a1"):
            try:
                raw = u[2:] + "=" * (-len(u[2:]) % 4)
                return base64.urlsafe_b64decode(raw).decode("utf-8", "ignore")
            except Exception:
                pass
    return href


def search_bing(query: str, limit: int = 20) -> List[dict]:
    _pace("bing", 1.2)
    r = requests.get("https://www.bing.com/search", params={"q": query, "setlang": "en", "form": "QBLH"},
                     headers={"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"}, timeout=15)
    out = []
    for item in re.findall(r'<li class="b_algo"(.*?)</li>', r.text, re.S):
        m = re.search(r'<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', item, re.S)
        if not m:
            continue
        p = re.search(r'<p[^>]*>(.*?)</p>', item, re.S) or re.search(r'class="b_caption"[^>]*>(.*?)</div>', item, re.S)
        out.append({"title": _strip(m.group(2)), "url": _bing_url(m.group(1)), "snippet": _strip(p.group(1)) if p else "",
                    "engine": "Bing"})
        if len(out) >= limit:
            break
    return out


CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".trackeye-osint", "config.json")


def config() -> dict:
    try:
        with open(CONFIG_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_config(values: dict) -> dict:
    """Atomic write; on Linux / macOS the file is readable by its owner only (it holds API keys)."""
    cfg = config()
    cfg.update(values)
    folder = os.path.dirname(CONFIG_PATH)
    os.makedirs(folder, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    os.replace(tmp, CONFIG_PATH)
    if os.name != "nt":
        os.chmod(CONFIG_PATH, 0o600)
    _search_cache.clear()
    return cfg


def sensitive_enabled() -> bool:
    """Breach / infostealer indexes and Holehe account probes: off unless the user turned them on."""
    return bool(config().get("sensitive_sources"))


def search_brave(query: str, key: str, limit: int = 20) -> List[dict]:
    r = session.get("https://api.search.brave.com/res/v1/web/search", params={"q": query, "count": min(limit, 20)},
                    headers={"X-Subscription-Token": key, "Accept": "application/json"}, timeout=15)
    r.raise_for_status()
    return [{"title": _strip(x.get("title")), "url": x.get("url", ""), "snippet": _strip(x.get("description")),
             "engine": "Brave"} for x in r.json().get("web", {}).get("results", [])]


def search_serper(query: str, key: str, limit: int = 20) -> List[dict]:
    # free Serper accounts refuse num > 10 ("Query pattern not allowed"): ask 10 per page, fetch page 2 if needed
    out: List[dict] = []
    for page in (1, 2) if limit > 10 else (1,):
        r = session.post("https://google.serper.dev/search", json={"q": query, "num": 10, "page": page},
                         headers={"X-API-KEY": key, "Content-Type": "application/json"}, timeout=15)
        if page > 1 and not r.ok:
            break
        r.raise_for_status()
        got = r.json().get("organic", [])
        out += [{"title": x.get("title", ""), "url": x.get("link", ""), "snippet": x.get("snippet", ""), "engine": "Google"}
                for x in got]
        if len(got) < 10:
            break
    return out[:limit]


def _relevant(query: str, r: dict) -> bool:
    """Engines answer bots with filler: keep a result only if it contains the quoted words of the query."""
    blob = f"{r['title']} {r['snippet']} {unquote(r['url'])}".lower()
    terms = re.findall(r'"([^"]+)"', query) or [w for w in re.sub(r"\w+:\S+", "", query).split() if len(w) > 2][:2]
    for t in terms:
        t = t.lower()
        squash = re.sub(r"[\s._-]", "", t)
        if t not in blob and squash not in re.sub(r"[\s._-]", "", blob):
            return False
    sites = re.findall(r"site:([^\s)]+)", query)
    if sites:
        from urllib.parse import urlsplit
        u = urlsplit(r["url"])
        host, path = (u.hostname or "").lower(), u.path
        ok = False
        for st in sites:
            dom, _, pre = st.lower().partition("/")
            dom = dom.removeprefix("www.")
            if (host == dom or host.endswith("." + dom)) and path.lower().startswith("/" + pre if pre else "/"):
                ok = True
        if not ok:
            return False
    return True


def search(query: str, limit: int = 20) -> List[dict]:
    """Web search. With an API key (Brave Search or Serper.dev, both have free plans) results are
    reliable; without one, DuckDuckGo then Bing are read directly and filtered for relevance."""
    if query in _search_cache:
        return _search_cache[query]
    cfg = config()
    found: List[dict] = []
    tried = []
    for name, fn in (("brave", lambda: search_brave(query, cfg["brave_key"], limit) if cfg.get("brave_key") else None),
                     ("serper", lambda: search_serper(query, cfg["serper_key"], limit) if cfg.get("serper_key") else None),
                     ("ddg", lambda: search_ddg(query, limit)), ("bing", lambda: search_bing(query, limit))):
        try:
            got = fn()
        except Exception:
            got = []
        if got is None:
            continue
        tried.append(name)
        found += [r for r in got if r["url"].startswith("http") and _relevant(query, r)]
        if len(found) >= 5 or (name in ("brave", "serper") and got):
            break
    merged, seen = [], set()
    for r in found:
        from urllib.parse import urlsplit
        u = urlsplit(r["url"].split("#")[0])
        norm = f"{(u.hostname or '').lower().removeprefix('www.')}{u.path.rstrip('/')}?{u.query}"
        if norm not in seen:
            seen.add(norm)
            merged.append(r)
    _search_cache[query] = merged
    return merged


def has_search_key() -> bool:
    cfg = config()
    return bool(cfg.get("brave_key") or cfg.get("serper_key"))


# ------------------------------------------------------------------------- clue extraction
PHONE_RE = re.compile(r"(?<![\w/])(\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4})(?![\w/])")
CRYPTO_RES = {
    "BTC": re.compile(r"\b(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "ETH": re.compile(r"\b(0x[a-fA-F0-9]{40})\b"),
    "TRX": re.compile(r"\b(T[1-9A-HJ-NP-Za-km-z]{33})\b"),
    "LTC": re.compile(r"\b(ltc1[a-z0-9]{25,62}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33})\b"),
}
SOCIAL_RE = re.compile(
    r"https?://(?:www\.|m\.)?(instagram\.com|tiktok\.com/@|x\.com|twitter\.com|facebook\.com|t\.me|youtube\.com/@|"
    r"snapchat\.com/add|linkedin\.com/in|github\.com|discord\.gg|wa\.me|linktr\.ee|vk\.com|threads\.net/@|reddit\.com/u(?:ser)?)"
    r"/?([A-Za-z0-9_.\-]{2,60})", re.I)
TRACKER_RES = {
    "Google Analytics": re.compile(r"\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12})\b"),
    "Google Tag Manager": re.compile(r"\b(GTM-[A-Z0-9]{5,9})\b"),
    "Google AdSense": re.compile(r"\b(ca-pub-\d{10,20}|pub-\d{10,20})\b"),
    "Facebook Pixel": re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]"),
    "Yandex Metrica": re.compile(r"ym\(\s*(\d{6,10})\s*,\s*['\"]init"),
}
SKIP_SOCIAL = {"sharer", "share", "intent", "home", "login", "signup", "privacy", "help", "about", "explore",
               "watch", "hashtag", "search", "policies", "legal", "terms", "settings", "p", "reel", "tr", "dialog",
               "plugins", "embed", "i", "status", "pages", "groups", "events"}


def clues(text: str) -> dict:
    """Emails, phone numbers, crypto wallets, social profiles and tracker ids in a page."""
    text = _html.unescape(text)
    emails = {e.lower() for e in EMAIL_RE.findall(text)
              if not e.lower().endswith((".png", ".jpg", ".svg", ".webp", ".gif", ".css", ".js"))
              and not any(x in e.lower() for x in ("example", "sentry", "wixpress", "@2x", "u003e"))}
    phones = {re.sub(r"[^\d+]", "", p) for p in PHONE_RE.findall(text)}
    phones = {p for p in phones if 9 <= len(p.lstrip("+")) <= 15}
    wallets = {}
    for coin, rx in CRYPTO_RES.items():
        for a in rx.findall(text):
            if coin == "BTC" and not (a.startswith("bc1") or re.search(r"\d", a)):
                continue
            wallets[a] = coin
    socials = set()
    for site, handle in SOCIAL_RE.findall(text):
        if handle.lower().strip(".") not in SKIP_SOCIAL and not handle.endswith((".php", ".js", ".png")):
            socials.add(f"https://{site.lower().rstrip('/@')}/{'@' if site.endswith('@') else ''}{handle}")
    trackers = {}
    for name, rx in TRACKER_RES.items():
        for t in rx.findall(text):
            trackers[t] = name
    return {"emails": sorted(emails), "phones": sorted(phones), "wallets": wallets, "socials": sorted(socials),
            "trackers": trackers}


def wayback(url_prefix: str, limit: int = 8) -> List[dict]:
    """Archived captures of a URL (Wayback Machine), oldest first: shows deleted profiles and pages."""
    try:
        rows = get_json("https://web.archive.org/cdx/search/cdx",
                        params={"url": url_prefix, "output": "json", "limit": limit, "filter": "statuscode:200",
                                "collapse": "timestamp:6", "fl": "timestamp,original"}, timeout=20)
    except Exception:
        return []
    return [{"date": f"{t[:4]}-{t[4:6]}-{t[6:8]}", "url": f"https://web.archive.org/web/{t}/{o}", "original": o}
            for t, o in rows[1:]]
