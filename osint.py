"""TrackEye OSINT: a local open-source-intelligence workstation, black and white, with TrackEye's eye
watching your mouse from the corner.

Run:   python osint.py                 (Windows or Linux, Python 3.10+; or start.bat / start.sh)
       python osint.py --fullscreen    the window opens full screen (F11 toggles it anyway)
       python osint.py --browser       open in your normal browser instead of an app window
       python osint.py --no-eye        without the eye (no pygame needed)

Install once:   pip install -r requirements.txt

It starts a small server on 127.0.0.1 (nothing is reachable from outside your computer) and opens
the interface in a borderless Chrome / Edge / Chromium window. Closing the window stops everything.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import urllib.request
import webbrowser

PORT = 47213                                   # fixed, so the case saved in the window survives restarts
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

GREY, WHITE, GREEN, RED, RESET = "\x1b[90m", "\x1b[97m", "\x1b[92m", "\x1b[91m", "\x1b[0m"


def ansi() -> None:
    if os.name == "nt":                        # lets the Windows console show colours
        os.system("")


def say(tag: str, text: str, color: str = GREY) -> None:
    print(f"{color}[{tag}]{RESET} {text}", flush=True)


def check_requirements() -> bool:
    missing = []
    for module, package in (("requests", "requests"), ("PIL", "pillow"), ("sherlock_project", "sherlock-project"),
                            ("holehe", "holehe"), ("user_scanner", "user-scanner"), ("maigret", "maigret"), ("phonenumbers", "phonenumbers"), ("numpy", "numpy"),
                            ("pygame", "pygame")):
        try:
            __import__(module)
        except ImportError:
            missing.append(package)
    if missing:
        say("SETUP", f"missing packages: {', '.join(missing)}", RED)
        say("SETUP", f"install them with:  {sys.executable} -m pip install -r requirements.txt", RED)
    return "requests" not in missing and "pillow" not in missing


def running_build(url: str):
    """The build of the TrackEye server answering at url, "" if it is too old to say, None if none runs."""
    try:
        with urllib.request.urlopen(url + "api/health", timeout=1.5) as r:
            d = json.load(r)
            return d.get("build", "") if d.get("app") == "TrackEye OSINT" else None
    except Exception:
        return None


def stop_outdated(url: str) -> bool:
    """Asks the server started before an update to quit (token from ~/.trackeye-osint/server.json)."""
    import time
    try:
        with open(os.path.join(os.path.expanduser("~"), ".trackeye-osint", "server.json"), encoding="utf-8") as fh:
            token = json.load(fh).get("token", "")
        req = urllib.request.Request(url + "api/shutdown", data=b"", method="POST",
                                     headers={"X-Shutdown-Token": token})
        urllib.request.urlopen(req, timeout=3).close()
    except Exception:
        return False
    for _ in range(30):
        time.sleep(0.2)
        if running_build(url) is None:
            return True
    return False


from osint_app.browser import find_browser            # noqa: E402  (shared with evidence captures)


def open_window(url: str, fullscreen: bool, plain: bool) -> bool:
    browser = None if plain else find_browser()
    if not browser:
        webbrowser.open(url)
        say("WINDOW", "opened in your default browser")
        return False
    args = [browser, f"--app={url}", "--window-size=1500,920", "--no-first-run", "--no-default-browser-check",
            "--disable-features=Translate,MediaRouter", "--autoplay-policy=no-user-gesture-required"]
    if "/snap/" not in browser:                # snap browsers cannot use a profile in a hidden folder
        profile = os.path.join(os.path.expanduser("~"), ".trackeye-osint", "window")
        os.makedirs(profile, exist_ok=True)
        args.append(f"--user-data-dir={profile}")
    if fullscreen:
        args.append("--start-fullscreen")
    kw = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if os.name != "nt":
        kw["start_new_session"] = True
    subprocess.Popen(args, **kw)
    say("WINDOW", f"app window :: {os.path.basename(browser)}")
    return True


def main() -> None:
    ap = argparse.ArgumentParser(description="TrackEye OSINT")
    ap.add_argument("--fullscreen", action="store_true", help="open the window full screen")
    ap.add_argument("--browser", action="store_true", help="use the default browser instead of an app window")
    ap.add_argument("--no-eye", action="store_true", help="do not render the eye")
    ap.add_argument("--no-window", action="store_true", help="only start the server and print the address")
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    ansi()

    print(f"\n{WHITE}  T R A C K E Y E   //   O S I N T{RESET}")
    print(f"{GREY}  open-source intelligence workstation  ::  {platform.system()}  ::  Python {platform.python_version()}{RESET}\n")
    if not check_requirements():
        sys.exit(1)

    from osint_app import server

    url = f"http://127.0.0.1:{args.port}/"
    from osint_app import build_id
    running = running_build(url)
    if running is not None and running == build_id():
        say("SERVER", "already running, opening a new window")
        open_window(url, args.fullscreen, args.browser)
        return
    if running is not None:
        say("SERVER", "an older TrackEye (from before an update) is still running: replacing it")
        if not stop_outdated(url):
            say("SERVER", "could not stop it: close its window (or its terminal). Starting on another port.", RED)
    try:
        httpd = server.serve(args.port, with_eye=not args.no_eye)
    except OSError:
        httpd = server.serve(0, with_eye=not args.no_eye)        # port taken by something else
        url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    say("SERVER", f"listening on {url}  (local only)", GREEN)
    say("ENGINE", "Maigret, Sherlock, Holehe, profile extractors, breaches, blockchains, EXIF, DNS, RDAP, crt.sh")
    say("EYE", "off" if args.no_eye else "TrackEye ASCII eye :: streaming to the window")

    if args.no_window:
        say("READY", f"open {url} in a browser  -  Ctrl+C to quit", WHITE)
        try:
            server.watch_window(httpd, grace=10 ** 9)
        except KeyboardInterrupt:
            pass
        return
    open_window(url, args.fullscreen, args.browser)
    say("READY", "close the window (or Ctrl+C here) to quit", WHITE)
    try:
        server.watch_window(httpd)
        say("EXIT", "window closed")
    except KeyboardInterrupt:
        say("EXIT", "stopped")
    httpd.shutdown()


if __name__ == "__main__":
    main()
