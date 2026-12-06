"""WhatsMyName: the OSINT community's maintained list of username checks (github.com/WebBreacher/WhatsMyName,
CC BY-SA 4.0, Micah Hoffman and contributors). Each site says how to tell an account from a missing one with
two markers (status code AND a string in the page), which keeps false positives low.

The list is downloaded from its official repository and kept in ~/.trackeye-osint/wmn-data.json (refreshed
once a day, the last good copy is used offline). It is not shipped with TrackEye.

Sites the list marks as protected by an anti-bot service are not probed: they refuse scripts, and getting
around that is not something TrackEye does. They are reported as 'not checked'."""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Optional
from urllib.parse import quote

from .. import net

URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
CACHE = os.path.join(os.path.expanduser("~"), ".trackeye-osint", "wmn-data.json")
MAX_AGE = 24 * 3600
_lock = threading.Lock()
_data: Optional[dict] = None


def _valid(d) -> bool:
    return isinstance(d, dict) and isinstance(d.get("sites"), list) and len(d["sites"]) > 50


def load(path: str = CACHE, fetch: bool = True) -> Optional[dict]:
    """The site list: the cached copy if fresh, else a new download, else the last good copy."""
    global _data
    with _lock:
        if _data is not None:
            return _data
        cached = None
        try:
            with open(path, encoding="utf-8") as fh:
                cached = json.load(fh)
        except (OSError, ValueError):
            pass
        fresh = cached and _valid(cached) and time.time() - os.path.getmtime(path) < MAX_AGE
        if not fresh and fetch:
            try:
                r = net.get(URL, timeout=20)
                d = r.json() if r.status_code == 200 else None
                if _valid(d):
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    tmp = path + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as fh:
                        json.dump(d, fh)
                    os.replace(tmp, path)
                    cached = d
            except Exception:
                pass
        _data = cached if _valid(cached) else None
        return _data


def sites(data: dict, nsfw: bool = False) -> tuple:
    """(to check, skipped because of an anti-bot service)"""
    out, walled = [], []
    for s in data.get("sites", []):
        if not isinstance(s, dict) or s.get("valid") is False or not str(s.get("uri_check", "")).startswith("https://"):
            continue
        if not nsfw and "nsfw" in str(s.get("cat", "")).lower():
            continue
        (walled if s.get("protection") else out).append(s)
    return out, walled


def account_name(site: dict, u: str) -> str:
    for ch in str(site.get("strip_bad_char") or ""):
        u = u.replace(ch, "")
    return u


def judge(site: dict, status: int, body: str) -> str:
    """found | missing | unknown, with the site's two markers (code and text)."""
    if status == site.get("e_code") and site.get("e_string") and site["e_string"] in body:
        return "found"
    if status == site.get("m_code") and (not site.get("m_string") or site["m_string"] in body):
        return "missing"
    return "unknown"


def check(site: dict, u: str) -> tuple:
    """(verdict, profile url)"""
    acc = account_name(site, u)
    url = site["uri_check"].replace("{account}", quote(acc, safe=""))
    pretty = (site.get("uri_pretty") or site["uri_check"]).replace("{account}", quote(acc, safe=""))
    try:
        net.check_public_url(url)
        headers = {"User-Agent": net.BROWSER_UA, **{str(k): str(v) for k, v in (site.get("headers") or {}).items()}}
        if site.get("post_body"):
            r = net.session.post(url, data=site["post_body"].replace("{account}", acc).encode(), headers=headers,
                                 timeout=10, allow_redirects=False, stream=True)
        else:
            r = net.session.get(url, headers=headers, timeout=10, allow_redirects=False, stream=True)
        body = b""
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) > 1_500_000:
                break
        r.close()
        return judge(site, r.status_code, body.decode(r.encoding or "utf-8", "ignore")), pretty
    except Exception:
        return "unknown", pretty
