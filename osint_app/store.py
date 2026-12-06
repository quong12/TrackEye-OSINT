"""Case files ("dossiers") kept in SQLite, with the provenance of every element.

One database per user (~/.trackeye-osint/cases.db). Everything a scan reports is written as it arrives:

- objects       one per thing (username, email, wallet, account...), unique per case by its normalised key
- observations  every time something was seen: what, where (source + URL), by which scan, when, and how
                much to trust it: observed (read from a source), lead (a scored guess), input (typed by the
                user), legacy (imported from the old browser case, provenance incomplete)
- relations     directed and typed (target -> finding), with the observations that support them and a
                status the investigator decides: open, confirmed, rejected (a reason is always recorded)
- notes, files (original kept, identified by SHA-256), events (the chronology), extracts (tables and
  search results as they were shown)

Cases are isolated: every row carries its case id, and file contents are shared by hash but only deleted
when no case refers to them any more.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import zipfile
from typing import Iterator, Optional

HOME = os.path.join(os.path.expanduser("~"), ".trackeye-osint")
SCHEMA_VERSION = 1
FORMAT = "trackeye-dossier/1"
OBS_STATUS = ("observed", "lead", "input", "legacy")
REL_STATUS = ("open", "confirmed", "rejected")
MODULE_KIND = {"username": "username", "email": "email", "domain": "domain", "ip": "ip", "phone": "phone",
               "photo": "file", "person": "person", "crypto": "wallet", "dorks": "person"}
CASE_ID_RE = re.compile(r"c_[0-9a-f]{12}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
MAX_FILE = 40 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS cases(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'app',
  created_utc TEXT NOT NULL, updated_utc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS objects(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  key TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL, value TEXT NOT NULL, url TEXT NOT NULL DEFAULT '',
  meta TEXT NOT NULL DEFAULT '{}', target INTEGER NOT NULL DEFAULT 0, created_utc TEXT NOT NULL,
  UNIQUE(case_id, key));
CREATE TABLE IF NOT EXISTS observations(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  object_id INTEGER NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
  field TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL, url TEXT NOT NULL DEFAULT '',
  module TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, observed_utc TEXT NOT NULL, job TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS obs_case ON observations(case_id, object_id);
CREATE TABLE IF NOT EXISTS relations(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  src INTEGER NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
  dst INTEGER NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
  type TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', created_utc TEXT NOT NULL,
  UNIQUE(case_id, src, dst, type));
CREATE TABLE IF NOT EXISTS relation_evidence(
  relation_id INTEGER NOT NULL REFERENCES relations(id) ON DELETE CASCADE,
  observation_id INTEGER NOT NULL REFERENCES observations(id) ON DELETE CASCADE,
  PRIMARY KEY(relation_id, observation_id));
CREATE TABLE IF NOT EXISTS notes(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  object_id INTEGER REFERENCES objects(id) ON DELETE SET NULL,
  relation_id INTEGER REFERENCES relations(id) ON DELETE SET NULL,
  text TEXT NOT NULL, utc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL, size INTEGER NOT NULL, name TEXT NOT NULL, mime TEXT NOT NULL,
  imported_utc TEXT NOT NULL, origin TEXT NOT NULL DEFAULT 'import', UNIQUE(case_id, sha256));
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  utc TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL, job TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS ev_case ON events(case_id, id);
CREATE TABLE IF NOT EXISTS extracts(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  job TEXT NOT NULL, module TEXT NOT NULL, type TEXT NOT NULL, title TEXT NOT NULL, data TEXT NOT NULL,
  utc TEXT NOT NULL);
"""


class NotFound(LookupError):
    pass


def utc() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1000):03d}Z"


def node_key(kind: str, value) -> str:
    """Same rule as the page's Case.nodeId: one key per real thing, whatever spelling a source used."""
    v = str(value or "").strip()
    if not (kind == "wallet" and not re.search(r":0x|^0x", v, re.I)):   # base58 wallets are case-sensitive
        v = v.lower()
    if kind == "phone":
        v = re.sub(r"[^\d*]", "", v)
    if kind == "subdomain":
        kind = "domain"
    return f"{kind}:{v}"


def _s(v, n: int) -> str:
    return ("" if v is None else str(v))[:n]


def _meta(m) -> dict:
    if not isinstance(m, dict):
        return {}
    return {_s(k, 60): v for k, v in list(m.items())[:40] if isinstance(v, (str, int, float, bool)) and v != ""}


class Store:
    def __init__(self, root: str = HOME) -> None:
        self.root = root
        self.blobs = os.path.join(root, "files")
        os.makedirs(self.blobs, exist_ok=True)
        self.path = os.path.join(root, "cases.db")
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self._migrate()

    # -- plumbing ------------------------------------------------------------------------------------
    def _migrate(self) -> None:
        with self.lock:
            self.db.executescript(SCHEMA)                    # idempotent: CREATE ... IF NOT EXISTS
            row = self.db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            if row is None:
                self.db.execute("INSERT INTO meta VALUES('schema_version', ?)", (str(SCHEMA_VERSION),))
            elif int(row[0]) > SCHEMA_VERSION:
                raise RuntimeError("cases.db was written by a newer TrackEye version")

    @contextlib.contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """One transaction: everything inside is written, or nothing is."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def _case(self, c, case_id: str) -> sqlite3.Row:
        row = c.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
        if not row:
            raise NotFound("no such case")
        return row

    def _touch(self, c, case_id: str) -> None:
        c.execute("UPDATE cases SET updated_utc=? WHERE id=?", (utc(), case_id))

    def _event(self, c, case_id: str, kind: str, text: str, job: str = "") -> None:
        c.execute("INSERT INTO events(case_id, utc, kind, text, job) VALUES(?,?,?,?,?)",
                  (case_id, utc(), kind, _s(text, 600), job))

    def _object(self, c, case_id: str, kind: str, label, value, url="", meta=None, target=False) -> int:
        kind = _s(kind, 30) or "link"
        value = _s(value or label, 1000)
        key = _s(node_key(kind, value), 1100)
        row = c.execute("SELECT id, url, meta, target FROM objects WHERE case_id=? AND key=?", (case_id, key)).fetchone()
        if row:
            merged = {**json.loads(row["meta"]), **_meta(meta)}
            c.execute("UPDATE objects SET url=?, meta=?, target=? WHERE id=?",
                      (row["url"] or _s(url, 2000), json.dumps(merged, ensure_ascii=False),
                       1 if (target or row["target"]) else 0, row["id"]))
            return row["id"]
        cur = c.execute("INSERT INTO objects(case_id, key, kind, label, value, url, meta, target, created_utc) "
                        "VALUES(?,?,?,?,?,?,?,?,?)",
                        (case_id, key, kind, _s(label, 500) or value, value, _s(url, 2000),
                         json.dumps(_meta(meta), ensure_ascii=False), 1 if target else 0, utc()))
        return cur.lastrowid

    def _obs(self, c, case_id, object_id, field, value, source, url, module, status, job="", when="") -> int:
        if status not in OBS_STATUS:
            raise ValueError("bad observation status")
        cur = c.execute("INSERT INTO observations(case_id, object_id, field, value, source, url, module, status, "
                        "observed_utc, job) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (case_id, object_id, _s(field, 80), _s(value, 1000), _s(source, 200) or "unknown",
                         _s(url, 2000), _s(module, 30), status, when or utc(), _s(job, 20)))
        return cur.lastrowid

    def _relation(self, c, case_id, src, dst, type_, evidence=None, status="open") -> Optional[int]:
        if src == dst:
            return None
        row = c.execute("SELECT id FROM relations WHERE case_id=? AND src=? AND dst=? AND type=?",
                        (case_id, src, dst, type_)).fetchone()
        rid = row["id"] if row else c.execute(
            "INSERT INTO relations(case_id, src, dst, type, status, created_utc) VALUES(?,?,?,?,?,?)",
            (case_id, src, dst, _s(type_, 80), status if status in REL_STATUS else "open", utc())).lastrowid
        if evidence:
            c.execute("INSERT OR IGNORE INTO relation_evidence VALUES(?,?)", (rid, evidence))
        return rid

    # -- cases ---------------------------------------------------------------------------------------
    def create_case(self, name: str, origin: str = "app") -> str:
        cid = "c_" + secrets.token_hex(6)
        now = utc()
        with self.tx() as c:
            c.execute("INSERT INTO cases VALUES(?,?,?,?,?)", (cid, _s(name, 120).strip() or "Untitled case",
                                                              _s(origin, 20), now, now))
            self._event(c, cid, "case", "case opened")
        return cid

    def list_cases(self) -> list:
        with self.lock:
            rows = self.db.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM objects o WHERE o.case_id=c.id) AS objects, "
                "(SELECT COUNT(*) FROM files f WHERE f.case_id=c.id) AS files "
                "FROM cases c ORDER BY updated_utc DESC").fetchall()
        return [dict(r) for r in rows]

    def rename_case(self, case_id: str, name: str) -> None:
        name = _s(name, 120).strip()
        if not name:
            raise ValueError("the name is empty")
        with self.tx() as c:
            old = self._case(c, case_id)["name"]
            c.execute("UPDATE cases SET name=? WHERE id=?", (name, case_id))
            self._event(c, case_id, "case", f"renamed from “{old}” to “{name}”")
            self._touch(c, case_id)

    def delete_case(self, case_id: str) -> None:
        with self.tx() as c:
            self._case(c, case_id)
            shas = [r[0] for r in c.execute("SELECT sha256 FROM files WHERE case_id=?", (case_id,))]
            c.execute("DELETE FROM cases WHERE id=?", (case_id,))
        self._gc_blobs(shas)

    def exists(self, case_id: str) -> bool:
        with self.lock:
            return bool(self.db.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone())

    # -- what scans report ---------------------------------------------------------------------------
    def ingest(self, case_id: str, module: str, target: str, job_id: str, ev: dict) -> None:
        """Writes one scan event into the case. Events that carry no evidence (progress...) are ignored."""
        t = ev.get("type")
        if t not in ("start", "hit", "fact", "results", "table", "links", "log", "end", "verify", "identity", "capture"):
            return
        if t == "log" and ev.get("level") not in ("warn", "err"):
            return
        tkind = ("email" if "@" in str(target) else "username") if module == "deep" else MODULE_KIND.get(module, "username")
        with self.tx() as c:
            if not c.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone():
                return                                       # the case was deleted while the scan ran
            if t == "start":
                oid = self._object(c, case_id, tkind, target, target, target=True)
                self._obs(c, case_id, oid, "scan target", target, "your input", "", module, "input", job_id)
                self._event(c, case_id, "scan", f"{module} scan started on {target}", job_id)
            elif t == "hit":
                meta = _meta(ev.get("meta"))
                tid = self._object(c, case_id, tkind, target, target, target=True)
                oid = self._object(c, case_id, ev.get("kind", "link"), ev.get("label"), ev.get("value"),
                                   ev.get("url", ""), meta)
                status = "lead" if meta.get("lead") else "observed"
                source = _s(meta.get("from") or meta.get("engine") or meta.get("source") or module, 200)
                obs = self._obs(c, case_id, oid, f"found by {module} scan", ev.get("label"), source,
                                ev.get("url", ""), module, status, job_id)
                self._relation(c, case_id, tid, oid, "lead (unconfirmed)" if status == "lead" else f"found by {module} scan",
                               obs)
            elif t == "fact":
                tid = self._object(c, case_id, tkind, target, target, target=True)
                src = _s(ev.get("source"), 200)
                status = "input" if src == "your input" else ("lead" if "lead" in str(ev.get("field", "")).lower()
                                                              else "observed")
                self._obs(c, case_id, tid, ev.get("field"), ev.get("value"), src, ev.get("url", ""), module, status,
                          job_id)
            elif t in ("results", "table", "links", "identity", "capture"):
                if t == "identity":
                    data = {k: ev.get(k) for k in ("n", "score", "confidence", "accounts", "attributes", "evidence",
                                                   "conflicts") if ev.get(k) is not None}
                    ev = {**ev, "title": f"Probable identity {ev.get('n')} ({ev.get('confidence')} confidence)"}
                elif t == "capture":
                    data = {k: ev.get(k) for k in ("site", "url", "sha", "utc")}
                    ev = {**ev, "title": f"Capture of {_s(ev.get('url'), 200)}"}
                else:
                    data = {k: ev.get(k) for k in ("items", "rows", "query", "key") if ev.get(k) is not None}
                c.execute("INSERT INTO extracts(case_id, job, module, type, title, data, utc) VALUES(?,?,?,?,?,?,?)",
                          (case_id, job_id, module, t, _s(ev.get("title"), 300),
                           json.dumps(data, ensure_ascii=False)[:500_000], utc()))
            elif t == "verify":
                self._event(c, case_id, "check", f"{_s(ev.get('url'), 300)}: " + (
                    "the name is on the page" if ev.get("ok") else "name not on the page (probably a false positive)"),
                    job_id)
            elif t == "log":
                self._event(c, case_id, ev["level"], _s(ev.get("text"), 600), job_id)
            elif t == "end":
                self._event(c, case_id, "scan", f"{module} scan on {target}: {ev.get('status')}, "
                                                f"{ev.get('hits', 0)} findings, {ev.get('seconds', 0)} s", job_id)
            self._touch(c, case_id)

    # -- what the investigator does ------------------------------------------------------------------
    def _object_id(self, c, case_id: str, key: str) -> int:
        row = c.execute("SELECT id FROM objects WHERE case_id=? AND key=?", (case_id, key)).fetchone()
        if not row:
            raise NotFound("no such element in this case")
        return row["id"]

    def add_note(self, case_id: str, text: str, object_key: str = "", relation_id: int = 0) -> int:
        text = _s(text, 4000).strip()
        if not text:
            raise ValueError("the note is empty")
        with self.tx() as c:
            self._case(c, case_id)
            oid = self._object_id(c, case_id, object_key) if object_key else None
            rid = None
            if relation_id:
                if not c.execute("SELECT 1 FROM relations WHERE id=? AND case_id=?", (relation_id, case_id)).fetchone():
                    raise NotFound("no such relation in this case")
                rid = relation_id
            nid = c.execute("INSERT INTO notes(case_id, object_id, relation_id, text, utc) VALUES(?,?,?,?,?)",
                            (case_id, oid, rid, text, utc())).lastrowid
            self._event(c, case_id, "note", text[:200])
            self._touch(c, case_id)
        return nid

    def decide(self, case_id: str, relation_id: int, status: str, reason: str) -> None:
        """Confirm, reject or reopen a relation. A decision without a reason is refused."""
        reason = _s(reason, 2000).strip()
        if status not in REL_STATUS:
            raise ValueError("status must be open, confirmed or rejected")
        if not reason:
            raise ValueError("a decision needs a reason")
        with self.tx() as c:
            row = c.execute("SELECT r.status, a.label AS a, b.label AS b FROM relations r JOIN objects a ON a.id=r.src "
                            "JOIN objects b ON b.id=r.dst WHERE r.id=? AND r.case_id=?",
                            (relation_id, case_id)).fetchone()
            if not row:
                raise NotFound("no such relation in this case")
            c.execute("UPDATE relations SET status=? WHERE id=?", (status, relation_id))
            c.execute("INSERT INTO notes(case_id, relation_id, text, utc) VALUES(?,?,?,?)",
                      (case_id, relation_id, f"[{row['status']} → {status}] {reason}", utc()))
            self._event(c, case_id, "decision", f"{row['a']} → {row['b']}: {row['status']} → {status} ({reason[:200]})")
            self._touch(c, case_id)

    def link(self, case_id: str, src_key: str, dst_key: str, type_: str, reason: str) -> int:
        """A relation the investigator draws by hand (e.g. "same person as"): kept open until decided."""
        type_ = _s(type_, 80).strip()
        reason = _s(reason, 2000).strip()
        if not type_ or not reason:
            raise ValueError("a relation needs a type and a reason")
        with self.tx() as c:
            a, b = self._object_id(c, case_id, src_key), self._object_id(c, case_id, dst_key)
            rid = self._relation(c, case_id, a, b, type_)
            if rid is None:
                raise ValueError("an element cannot be linked to itself")
            c.execute("INSERT INTO notes(case_id, relation_id, text, utc) VALUES(?,?,?,?)", (case_id, rid, reason, utc()))
            self._event(c, case_id, "decision", f"relation added: {src_key} —{type_}→ {dst_key} ({reason[:200]})")
            self._touch(c, case_id)
        return rid

    def remove_object(self, case_id: str, key: str) -> None:
        with self.tx() as c:
            oid = self._object_id(c, case_id, key)
            c.execute("DELETE FROM objects WHERE id=?", (oid,))       # observations and relations follow
            self._event(c, case_id, "removed", f"element removed from the case: {key}")
            self._touch(c, case_id)

    # -- files ---------------------------------------------------------------------------------------
    def blob_path(self, sha: str) -> str:
        if not SHA_RE.fullmatch(sha):
            raise ValueError("bad hash")
        return os.path.join(self.blobs, sha[:2], sha)

    def add_file(self, case_id: str, data: bytes, name: str, mime: str = "application/octet-stream",
                 origin: str = "import") -> dict:
        if not data:
            raise ValueError("the file is empty")
        if len(data) > MAX_FILE:
            raise ValueError("file too large")
        sha = hashlib.sha256(data).hexdigest()
        self._put_blob(sha, data)
        name = os.path.basename(_s(name, 200).replace("\\", "/")) or "file"
        mime = _s(mime, 100) if re.fullmatch(r"[\w.+-]+/[\w.+-]+", _s(mime, 100)) else "application/octet-stream"
        with self.tx() as c:
            self._case(c, case_id)
            row = c.execute("SELECT * FROM files WHERE case_id=? AND sha256=?", (case_id, sha)).fetchone()
            if row:
                return {**dict(row), "duplicate": True}
            c.execute("INSERT INTO files(case_id, sha256, size, name, mime, imported_utc, origin) VALUES(?,?,?,?,?,?,?)",
                      (case_id, sha, len(data), name, mime, utc(), _s(origin, 20)))
            oid = self._object(c, case_id, "file", name, sha, meta={"sha256": sha, "size": len(data)})
            self._obs(c, case_id, oid, "file added", f"{name} · {len(data)} bytes · sha256 {sha}", "your input", "",
                      "", "input")
            self._event(c, case_id, "file", f"file added: {name} (sha256 {sha[:16]}…, {len(data)} bytes)")
            self._touch(c, case_id)
            row = c.execute("SELECT * FROM files WHERE case_id=? AND sha256=?", (case_id, sha)).fetchone()
        return {**dict(row), "duplicate": False}

    def read_file(self, case_id: str, sha: str) -> tuple:
        with self.lock:
            row = self.db.execute("SELECT name, mime FROM files WHERE case_id=? AND sha256=?", (case_id, sha)).fetchone()
        if not row:
            raise NotFound("no such file in this case")
        with open(self.blob_path(sha), "rb") as fh:
            return fh.read(), row["name"], row["mime"]

    def remove_file(self, case_id: str, sha: str) -> None:
        with self.tx() as c:
            row = c.execute("SELECT name FROM files WHERE case_id=? AND sha256=?", (case_id, sha)).fetchone()
            if not row:
                raise NotFound("no such file in this case")
            c.execute("DELETE FROM files WHERE case_id=? AND sha256=?", (case_id, sha))
            self._event(c, case_id, "removed", f"file removed: {row['name']} (sha256 {sha[:16]}…)")
            self._touch(c, case_id)
        self._gc_blobs([sha])

    def _gc_blobs(self, shas) -> None:
        """Deletes stored contents no case refers to any more."""
        for sha in set(shas):
            with self.lock:
                used = self.db.execute("SELECT 1 FROM files WHERE sha256=?", (sha,)).fetchone()
            if not used:
                with contextlib.suppress(OSError, ValueError):
                    os.remove(self.blob_path(sha))

    # -- reading a case ------------------------------------------------------------------------------
    def dossier(self, case_id: str) -> dict:
        """The whole case, as plain data: what the page shows, what reports and exports are built from."""
        with self.lock:
            c = self.db
            case = dict(self._case(c, case_id))
            objects = [dict(r) for r in c.execute("SELECT * FROM objects WHERE case_id=? ORDER BY id", (case_id,))]
            keys = {o["id"]: o["key"] for o in objects}
            for o in objects:
                o["meta"] = json.loads(o["meta"])
                o["target"] = bool(o["target"])
            obs = [dict(r) for r in c.execute("SELECT * FROM observations WHERE case_id=? ORDER BY id", (case_id,))]
            for o in obs:
                o["object"] = keys.get(o.pop("object_id"))
            ev: dict = {}
            for r in c.execute("SELECT e.relation_id, e.observation_id FROM relation_evidence e JOIN relations r "
                               "ON r.id=e.relation_id WHERE r.case_id=?", (case_id,)):
                ev.setdefault(r[0], []).append(r[1])
            rels = [dict(r) for r in c.execute("SELECT * FROM relations WHERE case_id=? ORDER BY id", (case_id,))]
            for r in rels:
                r["src"], r["dst"] = keys.get(r["src"]), keys.get(r["dst"])
                r["evidence"] = sorted(ev.get(r["id"], []))
            notes = [dict(r) for r in c.execute("SELECT * FROM notes WHERE case_id=? ORDER BY id", (case_id,))]
            for n in notes:
                n["object"] = keys.get(n.pop("object_id"))
            files = [dict(r) for r in c.execute("SELECT sha256, size, name, mime, imported_utc, origin FROM files "
                                                "WHERE case_id=? ORDER BY id", (case_id,))]
            events = [dict(r) for r in c.execute("SELECT id, utc, kind, text, job FROM events WHERE case_id=? ORDER BY id",
                                                 (case_id,))]
            extracts = [dict(r) for r in c.execute("SELECT id, job, module, type, title, data, utc FROM extracts "
                                                   "WHERE case_id=? ORDER BY id", (case_id,))]
            for x in extracts:
                x["data"] = json.loads(x["data"])
        for o in objects:
            del o["id"], o["case_id"]
        for x in obs + rels + notes:
            x.pop("case_id", None)
        return {"format": FORMAT, "schema": SCHEMA_VERSION, "case": case, "objects": objects, "observations": obs,
                "relations": rels, "notes": notes, "files": files, "events": events, "extracts": extracts}

    # -- archives: the case and its original files, to move it to another computer ------------------
    def write_archive(self, case_id: str, path: str) -> None:
        """A zip with dossier.json and files/<sha256> for every attachment. The hash of each file is in the
        dossier, so the receiver can check nothing was changed."""
        d = self.dossier(case_id)
        tmp = f"{path}.{secrets.token_hex(4)}.tmp"
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("dossier.json", json.dumps(d, indent=2, ensure_ascii=False))
            missing = []
            for f in d["files"]:
                blob = self.blob_path(f["sha256"])
                if os.path.isfile(blob):
                    z.write(blob, f"files/{f['sha256']}")
                else:
                    missing.append(f["sha256"])
            z.writestr("README.txt", "TrackEye OSINT case archive.\ndossier.json: the case (every observation with its "
                       "source and date).\nfiles/<sha256>: original attachments, named by their SHA-256.\n"
                       + (f"Missing on the exporting computer: {', '.join(missing)}\n" if missing else ""))
        os.replace(tmp, path)

    def import_archive(self, data: bytes, name: str = "") -> str:
        """Opens an archive made by write_archive into a new case. Every file is checked against its
        SHA-256 before it is kept; sizes are checked before anything is decompressed."""
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            raise ValueError("not a zip archive")
        with z:
            infos = {i.filename: i for i in z.infolist()}
            if "dossier.json" not in infos or infos["dossier.json"].file_size > 64 * 1024 * 1024:
                raise ValueError("not a TrackEye case archive")
            if sum(i.file_size for i in infos.values()) > 2 * 1024 * 1024 * 1024:
                raise ValueError("archive too large once unpacked")
            try:
                d = json.loads(z.read("dossier.json"))
            except ValueError:
                raise ValueError("dossier.json is not valid JSON")
            for fname, info in infos.items():
                m = re.fullmatch(r"files/([0-9a-f]{64})", fname)
                if not m or info.file_size > MAX_FILE:
                    continue
                content = z.read(info)
                if hashlib.sha256(content).hexdigest() != m.group(1):
                    raise ValueError(f"file {m.group(1)[:16]}… does not match its SHA-256: archive altered or damaged")
                self._put_blob(m.group(1), content)
        return self.import_dossier(d, name)

    def _put_blob(self, sha: str, data: bytes) -> None:
        path = self.blob_path(sha)
        if os.path.isfile(path):
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{secrets.token_hex(4)}.tmp"
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    # -- import --------------------------------------------------------------------------------------
    def import_dossier(self, d: dict, name: str = "") -> str:
        """Re-creates an exported dossier as a new case. Ids are re-numbered; keys, provenance, direction,
        statuses, evidence links and dates are kept as they were."""
        if not isinstance(d, dict) or d.get("format") != FORMAT:
            raise ValueError("not a TrackEye dossier export")
        case = d.get("case") if isinstance(d.get("case"), dict) else {}
        cid = self.create_case(name or f"{_s(case.get('name'), 100)} (imported)", "import")
        with self.tx() as c:
            ids = {}
            for o in d.get("objects") or []:
                if not isinstance(o, dict) or not o.get("key"):
                    continue
                kind = _s(o.get("kind"), 30) or "link"
                cur = c.execute("INSERT OR IGNORE INTO objects(case_id, key, kind, label, value, url, meta, target, "
                                "created_utc) VALUES(?,?,?,?,?,?,?,?,?)",
                                (cid, _s(o["key"], 1100), kind, _s(o.get("label"), 500), _s(o.get("value"), 1000),
                                 _s(o.get("url"), 2000), json.dumps(_meta(o.get("meta")), ensure_ascii=False),
                                 1 if o.get("target") else 0, _s(o.get("created_utc"), 40) or utc()))
                ids[o["key"]] = cur.lastrowid or self._object_id(c, cid, _s(o["key"], 1100))
            obs_ids = {}
            for o in d.get("observations") or []:
                if not isinstance(o, dict) or o.get("object") not in ids:
                    continue
                status = o.get("status") if o.get("status") in OBS_STATUS else "legacy"
                obs_ids[o.get("id")] = self._obs(c, cid, ids[o["object"]], o.get("field"), o.get("value"),
                                                 o.get("source"), o.get("url"), o.get("module"), status,
                                                 o.get("job", ""), _s(o.get("observed_utc"), 40))
            rel_ids = {}
            for r in d.get("relations") or []:
                if not isinstance(r, dict) or r.get("src") not in ids or r.get("dst") not in ids:
                    continue
                rid = self._relation(c, cid, ids[r["src"]], ids[r["dst"]], _s(r.get("type"), 80) or "related",
                                     status=r.get("status", "open"))
                if rid is None:
                    continue
                rel_ids[r.get("id")] = rid
                for e in r.get("evidence") or []:
                    if e in obs_ids:
                        c.execute("INSERT OR IGNORE INTO relation_evidence VALUES(?,?)", (rid, obs_ids[e]))
            for n in d.get("notes") or []:
                if isinstance(n, dict) and n.get("text"):
                    c.execute("INSERT INTO notes(case_id, object_id, relation_id, text, utc) VALUES(?,?,?,?,?)",
                              (cid, ids.get(n.get("object")), rel_ids.get(n.get("relation_id")), _s(n["text"], 4000),
                               _s(n.get("utc"), 40) or utc()))
            for f in d.get("files") or []:
                if isinstance(f, dict) and SHA_RE.fullmatch(str(f.get("sha256", ""))):
                    c.execute("INSERT OR IGNORE INTO files(case_id, sha256, size, name, mime, imported_utc, origin) "
                              "VALUES(?,?,?,?,?,?,?)", (cid, f["sha256"], int(f.get("size") or 0), _s(f.get("name"), 200),
                                                         _s(f.get("mime"), 100) or "application/octet-stream",
                                                         _s(f.get("imported_utc"), 40) or utc(), _s(f.get("origin"), 20)))
            for e in d.get("events") or []:
                if isinstance(e, dict):
                    c.execute("INSERT INTO events(case_id, utc, kind, text, job) VALUES(?,?,?,?,?)",
                              (cid, _s(e.get("utc"), 40) or utc(), _s(e.get("kind"), 20) or "event",
                               _s(e.get("text"), 600), _s(e.get("job"), 20)))
            for x in d.get("extracts") or []:
                if isinstance(x, dict):
                    c.execute("INSERT INTO extracts(case_id, job, module, type, title, data, utc) VALUES(?,?,?,?,?,?,?)",
                              (cid, _s(x.get("job"), 20), _s(x.get("module"), 30), _s(x.get("type"), 20),
                               _s(x.get("title"), 300), json.dumps(x.get("data"), ensure_ascii=False)[:500_000],
                               _s(x.get("utc"), 40) or utc()))
            missing = sum(1 for f in d.get("files") or [] if isinstance(f, dict)
                          and SHA_RE.fullmatch(str(f.get("sha256", ""))) and not os.path.isfile(self.blob_path(f["sha256"])))
            self._event(c, cid, "import", f"imported from a dossier export ({len(ids)} elements"
                                          + (f", {missing} file contents not on this computer" if missing else "") + ")")
        return cid

    def import_legacy(self, old: dict, raw: bytes) -> str:
        """The case the page used to keep in the browser (nodes + undirected edges). Its provenance was
        never recorded, so everything comes in as 'legacy'; the original JSON is kept as a file."""
        if not isinstance(old, dict) or not isinstance(old.get("nodes"), list) or not isinstance(old.get("edges"), list):
            raise ValueError("not an old browser case")
        cid = self.create_case("Old browser case", "legacy")
        with self.tx() as c:
            ids = {}
            for n in old["nodes"][:5000]:
                if not isinstance(n, dict):
                    continue
                kind = _s(n.get("kind"), 30) or "link"
                oid = self._object(c, cid, kind, n.get("label"), n.get("value") or n.get("label"), n.get("url", ""),
                                   n.get("meta"), bool(n.get("target")))
                ids[str(n.get("id"))] = oid
                srcs = [s for s in (n.get("sources") or []) if isinstance(s, str)] if isinstance(n.get("sources"), list) else []
                self._obs(c, cid, oid, "in the old case", n.get("label") or n.get("value"),
                          "legacy (incomplete provenance)" + (f": {', '.join(srcs)[:120]}" if srcs else ""),
                          n.get("url", ""), srcs[0] if srcs else "", "legacy")
            for e in old["edges"][:20000]:
                a, b = (e.split("|", 1) if isinstance(e, str) else (e if isinstance(e, list) and len(e) == 2 else (None, None)))
                if str(a) in ids and str(b) in ids:
                    self._relation(c, cid, ids[str(a)], ids[str(b)], "linked in the old case (direction unknown)")
            self._event(c, cid, "import", f"imported from the old browser case ({len(ids)} elements, provenance incomplete)")
        self.add_file(cid, raw, "old-browser-case.json", "application/json", "legacy")
        return cid


_STORE: Optional[Store] = None
_store_lock = threading.Lock()


def get() -> Store:
    global _STORE
    with _store_lock:
        if _STORE is None:
            _STORE = Store(os.environ.get("TRACKEYE_HOME") or HOME)
        return _STORE


def use(root: str) -> Store:
    """Tests: point the app at another folder."""
    global _STORE
    with _store_lock:
        if _STORE is not None:
            _STORE.close()
        _STORE = Store(root)
        return _STORE
