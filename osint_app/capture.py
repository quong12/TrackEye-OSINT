"""Evidence capture: a screenshot of a public page taken by the local browser in headless mode, kept in the
case as an original file (SHA-256), with the time and the URL. When the profile is deleted later, the
case still shows what it said.

The browser runs with a throw-away profile (no cookies, no sign-in, no history of the user's own browser),
so it sees exactly what a logged-out visitor sees. The site sees the user's IP address, as with any scan."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
from typing import List, Optional

from .browser import find_browser

PNG = b"\x89PNG\r\n\x1a\n"
SLOTS = threading.BoundedSemaphore(3)          # headless browsers running at once (each one is heavy)


def available() -> bool:
    return bool(find_browser())


def _args(browser: str, tmp: str, width: int, height: int) -> List[str]:
    return [browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--mute-audio", "--no-first-run",
            "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--incognito",
            f"--user-data-dir={os.path.join(tmp, 'profile')}", f"--window-size={width},{height}",
            "--virtual-time-budget=9000"]


def screenshot(url: str, timeout: int = 45, width: int = 1280, height: int = 1800) -> Optional[bytes]:
    """PNG bytes of the page, or None. Only http(s) URLs."""
    if not url.lower().startswith(("https://", "http://")):
        return None
    browser = find_browser()
    if not browser:
        return None
    tmp = tempfile.mkdtemp(prefix="trackeye-capture-")
    out = os.path.join(tmp, "shot.png")
    try:
        with SLOTS:
            subprocess.run(_args(browser, tmp, width, height) + [f"--screenshot={out}", url], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if os.path.isfile(out):
            with open(out, "rb") as fh:
                data = fh.read()
            return data if data.startswith(PNG) else None
    except (subprocess.TimeoutExpired, OSError):
        return None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return None


def rendered_html(url: str, timeout: int = 45) -> Optional[str]:
    """The page as the browser shows it after running its scripts (what a logged-out visitor sees)."""
    if not url.lower().startswith(("https://", "http://")):
        return None
    browser = find_browser()
    if not browser:
        return None
    tmp = tempfile.mkdtemp(prefix="trackeye-render-")
    try:
        with SLOTS:
            r = subprocess.run(_args(browser, tmp, 1280, 1800) + ["--dump-dom", url], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=timeout,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.stdout.decode("utf-8", "ignore") or None
    except (subprocess.TimeoutExpired, OSError):
        return None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
