"""Local HTTP server (127.0.0.1 only): the web UI, the JSON API, the event stream and the eye stream.

Access policy, applied to every route:
- the Host header must be this server's own address (127.0.0.1 / localhost / [::1] + the real port):
  this defeats DNS-rebinding pages that would otherwise talk to us under their own name;
- everything except the page itself and its static files needs the launch session, a random cookie
  (HttpOnly, SameSite=Strict) handed out with the page: other websites cannot send it, and it never
  appears in a URL;
- requests that change something must also be same-origin (Origin / Sec-Fetch-Site) and carry the
  expected content type;
- bodies are size-capped per route, sockets time out, static files are confined to web/.
"""
from __future__ import annotations

import hmac
import json
import mimetypes
import os
import platform
import re
import secrets
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from . import APP_NAME, __version__, build_id, jobs, report, store
from .eye import EyeStream

WEB = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "web"))
REPORTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports")
COOKIE = "te_session"
SESSION = secrets.token_urlsafe(32)                     # new for every launch
BUILD = build_id()                                      # the code this process runs
SHUTDOWN_TOKEN = secrets.token_urlsafe(32)              # only the launcher can read it (file in the user's folder)
RUNFILE = os.path.join(os.path.expanduser("~"), ".trackeye-osint", "server.json")
LIMITS = {"/api/photo": 40 * 1024 * 1024, "/api/report": 16 * 1024 * 1024}
DEFAULT_LIMIT = 64 * 1024
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon",
                ".woff2": "font/woff2"}
PAGE_CSP = ("default-src 'self'; script-src 'self' https://unpkg.com; style-src 'self' 'unsafe-inline' https://unpkg.com; "
            "img-src 'self' data: blob: https:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'; object-src 'none'")

EYE: EyeStream | None = None
PORT = 0
_status_cache: dict = {}


class HttpError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


def status() -> dict:
    if not _status_cache:
        from .scans import email, username
        try:
            sites = len(username.load_sites())
        except Exception:
            sites = 0
        _status_cache.update({
            "app": APP_NAME, "version": __version__,
            "os": f"{platform.system()} {platform.release()}", "python": platform.python_version(),
            "sherlock": username.sherlock_version(), "sherlock_sites": sites,
            "holehe_sites": email.holehe_count(), "userscanner_sites": email.userscanner_count(),
            "maigret": username.maigret_version(), "maigret_sites": username.maigret_count(),
        })
    from . import net
    return {**_status_cache, "eye": bool(EYE and EYE.ready), "eye_error": EYE.error if EYE else "off",
            "search_key": net.has_search_key(), "sensitive_sources": net.sensitive_enabled()}


def _mask(v: str) -> str:
    return (v[:4] + "…" + v[-3:]) if v and len(v) > 10 else ("set" if v else "")


def _allowed_hosts() -> set:
    return {f"127.0.0.1:{PORT}", f"localhost:{PORT}", f"[::1]:{PORT}"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "TrackEye"
    timeout = 60                                         # slow or stuck clients are dropped

    def log_message(self, fmt, *args) -> None:          # quiet console, and no case data in logs
        pass

    # -- helpers ------------------------------------------------------------------------------
    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, data, code: int = 200) -> None:
        self._send(code, json.dumps(data).encode(), "application/json")

    def _error(self, code: int, message: str) -> None:
        self.close_connection = True
        self._json({"error": message}, code)

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "").lower() in _allowed_hosts()

    def _session_ok(self) -> bool:
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE and hmac.compare_digest(v.encode(), SESSION.encode()):
                return True
        return False

    def _same_origin(self) -> bool:
        site = self.headers.get("Sec-Fetch-Site")
        if site and site not in ("same-origin", "none"):
            return False
        origin = self.headers.get("Origin")
        return not origin or urlparse(origin).netloc.lower() in _allowed_hosts()

    def _limit(self, path: str) -> int:
        if re.fullmatch(r"/api/cases/c_[0-9a-f]{12}/files", path):
            return store.MAX_FILE
        if path == "/api/cases/import-archive":
            return 512 * 1024 * 1024
        if path in ("/api/cases/import", "/api/cases/import-legacy") or re.fullmatch(r"/api/cases/c_[0-9a-f]{12}/export", path):
            return 16 * 1024 * 1024
        return LIMITS.get(path, DEFAULT_LIMIT)

    def _body(self, path: str) -> bytes:
        raw = self.headers.get("Content-Length")
        if self.headers.get("Transfer-Encoding"):
            raise HttpError(400, "chunked bodies are not accepted")
        try:
            n = int(raw or 0)
        except ValueError:
            raise HttpError(400, "bad Content-Length")
        if n < 0:
            raise HttpError(400, "bad Content-Length")
        if n > self._limit(path):
            if n <= self._limit(path) + 1024 * 1024:     # read a small excess so the client sees the 413
                self.rfile.read(n)                      # instead of a reset connection
            raise HttpError(413, "request too large")
        return self.rfile.read(n) if n else b""

    def _json_body(self, path: str) -> dict:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise HttpError(415, "expected application/json")
        try:
            d = json.loads(self._body(path) or b"{}")
        except (ValueError, UnicodeDecodeError):
            raise HttpError(400, "invalid JSON")
        if not isinstance(d, dict):
            raise HttpError(400, "expected a JSON object")
        return d

    # -- routes ---------------------------------------------------------------------------------
    def do_HEAD(self) -> None:
        if not self._host_ok():
            return self._error(403, "forbidden")
        path = urlparse(self.path).path
        if path.startswith("/api/") or path == "/eye.mjpg" or path.startswith("/media/"):
            return self._send(405, b"", "text/plain", {"Allow": "GET, POST"})
        return self._static(path)

    def do_GET(self) -> None:
        url = urlparse(self.path)
        path = url.path
        try:
            if not self._host_ok():
                raise HttpError(403, "forbidden")
            if path == "/api/health":                        # for the launcher: no case data
                return self._json({"app": APP_NAME, "build": BUILD})
            if path.startswith("/api/") or path == "/eye.mjpg" or path.startswith("/media/"):
                if not self._session_ok():
                    raise HttpError(403, "no session: reload the page")
            if path == "/api/status":
                return self._json(status())
            if path == "/api/events":
                since = int(parse_qs(url.query).get("since", ["-1"])[0] or -1)
                last_id = self.headers.get("Last-Event-ID")          # automatic reconnect: resume there
                if last_id and last_id.isdigit():
                    since = int(last_id)
                    if since > jobs.BUS.next_seq - 1:              # an id from before a restart: replay everything
                        since = 0
                elif since < 0:                                      # a fresh page: only what happens next
                    since = jobs.BUS.next_seq - 1
                return self._events(since)
            if path == "/api/config":
                from . import net
                c = net.config()
                return self._json({**{k: _mask(c.get(k, "")) for k in ("brave_key", "serper_key")},
                                   "sensitive_sources": bool(c.get("sensitive_sources"))})
            if path == "/eye.mjpg":
                return self._eye()
            if path.startswith("/media/"):
                from .scans.photo import MEDIA
                item = MEDIA.get(path.rsplit("/", 1)[-1])
                if not item:
                    raise HttpError(404, "not found")
                return self._send(200, item[0], item[1], {"Content-Security-Policy": "default-src 'none'; sandbox"})
            if path.startswith("/api/cases"):
                return self._cases_get(path, parse_qs(url.query))
            if path.startswith("/api/"):
                raise HttpError(404, "not found")
            return self._static(path)
        except HttpError as e:
            self._error(e.code, e.message)
        except store.NotFound as e:
            self._error(404, str(e))
        except ValueError:
            self._error(400, "bad request")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            pass
        except Exception as error:
            print(f"[server] {type(error).__name__} on GET {path}", file=sys.stderr)
            self._error(500, "internal error")

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            if path == "/api/shutdown":                       # the launcher replacing an outdated server
                if not self._host_ok() or not secrets.compare_digest(self.headers.get("X-Shutdown-Token", ""),
                                                                     SHUTDOWN_TOKEN):
                    raise HttpError(403, "forbidden")
                self._send(204, b"", "text/plain")
                threading.Thread(target=_stop, args=(self.server,), daemon=True).start()
                return
            if not self._host_ok() or not self._same_origin():
                raise HttpError(403, "forbidden")
            if not self._session_ok():
                raise HttpError(403, "no session: reload the page")
            if path == "/api/gaze":
                d = self._json_body(path)
                if EYE:
                    EYE.set_gaze(float(d.get("x", 0)), float(d.get("y", 0)), float(d.get("w", 0)),
                                 float(d.get("h", 0)), bool(d.get("held")))
                return self._send(204, b"", "text/plain")
            if path == "/api/blink":
                self._body(path)
                if EYE:
                    EYE.request_blink()
                return self._send(204, b"", "text/plain")
            if path == "/api/scan":
                from .scans import MODULES
                d = self._json_body(path)
                module, target, opts = d.get("module"), str(d.get("target", ""))[:300], d.get("options") or {}
                if module not in MODULES:
                    raise HttpError(400, "unknown module")
                if not isinstance(opts, dict):
                    raise HttpError(400, "options must be an object")
                opts = {str(k)[:40]: v for k, v in opts.items() if isinstance(v, (str, int, float, bool))}
                case_id = self._case_id(d.get("case_id"))
                fn = MODULES[module]
                job = jobs.start(module, target, lambda job: fn(job, target, opts), case_id)
                return self._json({"id": job.id, "case_id": case_id})
            if path == "/api/config":
                from . import net
                d = self._json_body(path)
                vals = {k: str(d[k]).strip()[:200] for k in ("brave_key", "serper_key")
                        if k in d and "…" not in str(d[k]) and str(d[k]).strip() != "set"}
                if "sensitive_sources" in d:
                    vals["sensitive_sources"] = bool(d["sensitive_sources"])
                net.save_config(vals)
                return self._json({"ok": True, "search_key": net.has_search_key(),
                                   "sensitive_sources": net.sensitive_enabled()})
            if path == "/api/photo":
                from .scans import photo
                name = unquote(self.headers.get("X-Filename", "photo"))[:200]
                data = self._body(path)
                try:
                    mime = photo.check_image(data)
                except photo.BadImage as e:
                    raise HttpError(415, str(e))
                key = photo.store(data, mime)
                case_id = self._case_id(self.headers.get("X-Case"))
                if case_id:                                  # the original is kept in the case, by hash
                    store.get().add_file(case_id, data, name, mime, "scan")
                job = jobs.start("photo", name, lambda job: photo.run(job, key, name, {}), case_id)
                return self._json({"id": job.id, "case_id": case_id})
            m = re.fullmatch(r"/api/jobs/(j\d+)/cancel", path)
            if m:
                self._body(path)
                job = jobs.JOBS.get(m.group(1))
                if job:
                    job.cancel.set()
                return self._json({"ok": bool(job)})
            if path == "/api/open":
                from . import net
                link = str(self._json_body(path).get("url", ""))
                try:
                    net.check_public_url(link)
                except net.Refused:
                    raise HttpError(400, "only links to public websites can be opened")
                webbrowser.open(link)
                return self._json({"ok": True, "host": urlparse(link).hostname})
            if path == "/api/report":
                d = self._json_body(path)
                try:
                    name = report.save(REPORTS, d.get("case"), d.get("kinds"), d.get("snapshot"))
                except ValueError as e:
                    raise HttpError(400, str(e))
                return self._json({"ok": True, "name": name, "folder": REPORTS})
            if path == "/api/report/open":
                name = str(self._json_body(path).get("name", ""))
                if not re.fullmatch(r"case_[\w-]{10,60}", name):
                    raise HttpError(400, "bad report name")
                full = os.path.join(REPORTS, name + ".html")
                if not os.path.isfile(full):
                    raise HttpError(404, "report not found")
                webbrowser.open("file://" + os.path.abspath(full).replace("\\", "/"))
                return self._json({"ok": True})
            if path.startswith("/api/cases"):
                return self._cases_post(path)
            raise HttpError(404, "not found")
        except HttpError as e:
            self._error(e.code, e.message)
        except store.NotFound as e:
            self._error(404, str(e))
        except ValueError as e:
            self._error(400, str(e)[:200] or "bad request")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            pass
        except Exception as error:
            print(f"[server] {type(error).__name__} on POST {path}", file=sys.stderr)
            self._error(500, "internal error")

    # -- case files (dossiers) --------------------------------------------------------------------
    @staticmethod
    def _case_id(v) -> str:
        """A case id sent by the page, checked; "" when none was sent."""
        v = str(v or "")
        if not v:
            return ""
        if not store.CASE_ID_RE.fullmatch(v) or not store.get().exists(v):
            raise HttpError(404, "no such case")
        return v

    def _cases_get(self, path: str, query: dict) -> None:
        st = store.get()
        m = re.fullmatch(r"/api/cases/(c_[0-9a-f]{12})/preview", path)
        if m:                                            # exactly what the export will contain, shown in a frame
            redact = [x for x in (query.get("redact", [""])[0]).split(",") if x]
            body = report.render_dossier(st.dossier(m.group(1)), redact, "", "preview").encode()
            return self._send(200, body, "text/html; charset=utf-8",
                              {"Content-Security-Policy": f"sandbox; {report.CSP}; frame-ancestors 'self'"})
        if path == "/api/cases":
            return self._json({"cases": st.list_cases()})
        m = re.fullmatch(r"/api/cases/(c_[0-9a-f]{12})", path)
        if m:
            return self._json(st.dossier(m.group(1)))
        m = re.fullmatch(r"/api/cases/(c_[0-9a-f]{12})/files/([0-9a-f]{64})", path)
        if m:
            data, name, _mime = st.read_file(m.group(1), m.group(2))
            safe = re.sub(r"[^\w.-]", "_", name)[:100] or "file"
            # always a download, never rendered: an attachment can be anything a scammer sent
            return self._send(200, data, "application/octet-stream",
                              {"Content-Disposition": f'attachment; filename="{safe}"',
                               "Content-Security-Policy": "default-src 'none'; sandbox"})
        raise HttpError(404, "not found")

    def _cases_post(self, path: str) -> None:
        st = store.get()
        if path == "/api/cases":
            return self._json({"id": st.create_case(str(self._json_body(path).get("name", "")))})
        if path == "/api/cases/import":
            d = self._json_body(path)
            return self._json({"id": st.import_dossier(d.get("dossier"), str(d.get("name", "")))})
        if path == "/api/cases/import-archive":
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/octet-stream":
                raise HttpError(415, "expected application/octet-stream")
            return self._json({"id": st.import_archive(self._body(path))})
        if path == "/api/cases/import-legacy":
            d = self._json_body(path)
            old = d.get("case")
            return self._json({"id": st.import_legacy(old, json.dumps(old, ensure_ascii=False).encode())})
        m = re.fullmatch(r"/api/cases/(c_[0-9a-f]{12})/([\w-]+)(?:/([0-9a-f]{64}|\d+))?", path)
        if not m:
            raise HttpError(404, "not found")
        cid, action, arg = m.groups()
        if action == "files" and not arg:
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/octet-stream":
                raise HttpError(415, "expected application/octet-stream")
            name = unquote(self.headers.get("X-Filename", "file"))[:200]
            mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
            return self._json(st.add_file(cid, self._body(path), name, mime))
        d = self._json_body(path)
        if action == "files" and arg:
            if d.get("action") != "remove":
                raise HttpError(400, "unknown action")
            st.remove_file(cid, arg)
        elif action == "rename":
            st.rename_case(cid, str(d.get("name", "")))
        elif action == "delete":
            if d.get("confirm") is not True:
                raise HttpError(400, "deleting a case needs confirm: true")
            st.delete_case(cid)
        elif action == "notes":
            st.add_note(cid, str(d.get("text", "")), str(d.get("object") or ""), int(d.get("relation") or 0))
        elif action == "relations" and arg:
            st.decide(cid, int(arg), str(d.get("status", "")), str(d.get("reason", "")))
        elif action == "link":
            st.link(cid, str(d.get("src", "")), str(d.get("dst", "")), str(d.get("type", "")), str(d.get("reason", "")))
        elif action == "remove":
            st.remove_object(cid, str(d.get("key", "")))
        elif action == "export":
            redact = d.get("redact") if isinstance(d.get("redact"), list) else []
            redact = [str(x) for x in redact]
            name = report.save_dossier(REPORTS, st.dossier(cid), redact, d.get("snapshot"),
                                       archive=lambda p: st.write_archive(cid, p))
            full = not report.Redactor(redact).on
            return self._json({"ok": True, "name": name, "folder": REPORTS, "archive": f"{name}.zip" if full else ""})
        else:
            raise HttpError(404, "not found")
        return self._json({"ok": True})

    # -- streams --------------------------------------------------------------------------------
    def _events(self, since: int) -> None:
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        bus = jobs.BUS
        with bus.cond:
            bus.listeners += 1
            bus.ever_listened = True
        try:
            seq = since
            self.wfile.write(b"retry: 1000\n\n")
            while True:
                batch = bus.since(seq, 15.0)
                if not batch:
                    self.wfile.write(b": keepalive\n\n")
                else:
                    chunk = "".join(f"id: {e['seq']}\ndata: {json.dumps(e)}\n\n" for e in batch)
                    self.wfile.write(chunk.encode())
                    seq = batch[-1]["seq"]
                self.wfile.flush()
        finally:
            with bus.cond:
                bus.listeners -= 1
                bus.last_listener_seen = time.monotonic()

    def _eye(self) -> None:
        self.close_connection = True
        if not EYE or EYE.error:
            raise HttpError(404, "eye off")
        self.send_response(200)
        self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        EYE.clients += 1
        try:
            last = -1
            while True:
                fid, jpeg = EYE.wait_frame(last)
                if fid == last or not jpeg:
                    continue
                last = fid
                self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: "
                                 + str(len(jpeg)).encode() + b"\r\n\r\n" + jpeg + b"\r\n")
                self.wfile.flush()
        finally:
            EYE.clients -= 1

    def _static(self, path: str) -> None:
        rel = "index.html" if path in ("", "/") else unquote(path).lstrip("/")
        if "\x00" in rel or "\\" in rel or any(p in ("..", "") for p in rel.split("/")) or ":" in rel:
            return self._error(404, "not found")
        full = os.path.realpath(os.path.join(WEB, rel))
        ext = os.path.splitext(full)[1].lower()
        try:
            inside = os.path.commonpath([full, WEB]) == WEB
        except ValueError:                               # another drive on Windows
            inside = False
        if not inside or not os.path.isfile(full) or ext not in STATIC_TYPES:
            return self._error(404, "not found")
        with open(full, "rb") as fh:
            body = fh.read()
        extra = {}
        if ext == ".html":                              # the page hands out the launch session
            extra = {"Set-Cookie": f"{COOKIE}={SESSION}; Path=/; HttpOnly; SameSite=Strict",
                     "Content-Security-Policy": PAGE_CSP, "X-Frame-Options": "DENY"}
        self._send(200, body, STATIC_TYPES[ext], extra)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def _stop(httpd) -> None:
    time.sleep(0.3)
    httpd.shutdown()
    httpd.server_close()
    os._exit(0)                                          # the window loop of the old launcher ends with it


def _write_runfile() -> None:
    try:
        os.makedirs(os.path.dirname(RUNFILE), exist_ok=True)
        tmp = RUNFILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"port": PORT, "build": BUILD, "token": SHUTDOWN_TOKEN, "pid": os.getpid()}, fh)
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        os.replace(tmp, RUNFILE)
    except OSError:
        pass


def serve(port: int, with_eye: bool = True) -> Server:
    global EYE, PORT
    httpd = Server(("127.0.0.1", port), Handler)
    PORT = httpd.server_address[1]
    _write_runfile()
    if with_eye:
        EYE = EyeStream()
    threading.Thread(target=httpd.serve_forever, name="http", daemon=True).start()
    threading.Thread(target=status, name="warmup", daemon=True).start()     # loads Sherlock's site list early
    return httpd


def watch_window(httpd: Server, grace: float = 12.0) -> None:
    """Blocks until the page has been closed for `grace` seconds (its event stream dropped)."""
    bus = jobs.BUS
    while True:
        time.sleep(1.0)
        if bus.ever_listened and bus.listeners == 0 and time.monotonic() - bus.last_listener_seen > grace:
            return
