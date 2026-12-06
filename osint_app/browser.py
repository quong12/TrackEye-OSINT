"""Finds an installed Chromium-based browser (Edge, Chrome, Brave, Chromium). Used for the app window and
for evidence captures (headless screenshots). Standard library only."""
from __future__ import annotations

import os
import platform
import shutil
from typing import Optional


def find_browser() -> Optional[str]:
    system = platform.system()
    if system == "Windows":
        roots = [os.environ.get(v, "") for v in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA")]
        rels = [r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe",
                r"BraveSoftware\Brave-Browser\Application\brave.exe", r"Chromium\Application\chrome.exe"]
        for rel in rels:
            for root in roots:
                path = os.path.join(root, rel)
                if root and os.path.isfile(path):
                    return path
    elif system == "Darwin":
        for app in ("Google Chrome", "Microsoft Edge", "Brave Browser", "Chromium"):
            path = f"/Applications/{app}.app/Contents/MacOS/{app}"
            if os.path.isfile(path):
                return path
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge",
                 "microsoft-edge-stable", "brave-browser", "brave", "vivaldi"):
        path = shutil.which(name)
        if path:
            return path
    return None
