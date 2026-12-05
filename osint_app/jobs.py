"""Scans run as jobs in background threads. Every job writes into one shared event bus that the
page reads through a single Server-Sent Events connection (browsers allow only ~6 connections
per host, so one stream for everything)."""
from __future__ import annotations

import itertools
import threading
import time
import traceback
from typing import Any, Callable, Dict, List, Optional

BUS_LIMIT = 40_000                          # events kept in memory (older ones are dropped)


class Cancelled(Exception):
    """Raised inside a scan when the user pressed stop."""


class EventBus:
    def __init__(self) -> None:
        self.events: List[dict] = []
        self.first_seq = 1                     # seq of events[0]
        self.next_seq = 1
        self.cond = threading.Condition()
        self.listeners = 0
        self.last_listener_seen = time.monotonic()
        self.ever_listened = False

    def push(self, event: dict) -> None:
        with self.cond:
            event["seq"] = self.next_seq
            self.next_seq += 1
            self.events.append(event)
            if len(self.events) > BUS_LIMIT:
                drop = len(self.events) - BUS_LIMIT
                del self.events[:drop]
                self.first_seq += drop
            self.cond.notify_all()

    def since(self, seq: int, timeout: float) -> List[dict]:
        """Events with seq > seq, waiting up to timeout for at least one."""
        with self.cond:
            if self.next_seq - 1 <= seq:
                self.cond.wait(timeout)
            start = max(0, seq + 1 - self.first_seq)
            return self.events[start:]


BUS = EventBus()
_ids = itertools.count(1)


class Job:
    def __init__(self, module: str, target: str) -> None:
        self.id = f"j{next(_ids)}"
        self.module = module
        self.target = target
        self.cancel = threading.Event()
        self.started = time.time()
        self.hits = 0
        self.case_id = ""                       # the dossier this scan writes into ("" = not kept)

    # -- what scans call ------------------------------------------------------------------
    def emit(self, type_: str, **data: Any) -> None:
        event = {"job": self.id, "type": type_, **data}
        if self.case_id:
            try:                                # keeping the evidence must never stop a scan
                from . import store
                store.get().ingest(self.case_id, self.module, self.target, self.id, event)
            except Exception as error:
                print(f"[case] not saved: {type(error).__name__}: {error}")
        BUS.push(event)

    def log(self, text: str, level: str = "info") -> None:
        """level: info | ok | dim | warn | err | head"""
        self.emit("log", text=text, level=level)

    def progress(self, done: int, total: int, label: str = "") -> None:
        self.emit("progress", done=done, total=total, label=label)

    def hit(self, kind: str, label: str, value: str = "", url: str = "", meta: Optional[dict] = None,
            pivot: Optional[str] = None) -> None:
        """A finding: lands in the results list and on the case graph.
        kind: account, email, username, domain, subdomain, ip, location, phone, person, org, file, link
        pivot: the module the finding can be re-scanned with (username, email, domain, ip, phone)."""
        self.hits += 1
        self.emit("hit", kind=kind, label=label, value=value or label, url=url, meta=meta or {}, pivot=pivot)

    def fact(self, field: str, value, source: str, url: str = "") -> None:
        """A piece of identity (Name, Location, Created, Email, Link, Bio...) and where it was read."""
        if value in (None, "", [], {}):
            return
        self.emit("fact", field=field, value=str(value)[:400], source=source, url=url or "")

    def results(self, title: str, items: List[dict], query: str = "") -> None:
        """Web search results: [{title, url, snippet, engine}]."""
        self.emit("results", title=title, items=items, query=query)

    def table(self, title: str, rows: List[list], key: str = "") -> None:
        rows = [[str(k), "" if v is None else str(v)] for k, v in rows if v not in (None, "", [], {})]
        if rows:
            self.emit("table", title=title, rows=rows, key=key or title)

    def links(self, title: str, items: List[dict]) -> None:
        self.emit("links", title=title, items=items)

    def map(self, lat: float, lon: float, label: str, precision: str = "point") -> None:
        self.emit("map", lat=lat, lon=lon, label=label, precision=precision)

    def image(self, title: str, src: str, caption: str = "") -> None:
        self.emit("image", title=title, src=src, caption=caption)

    def check(self) -> None:
        if self.cancel.is_set():
            raise Cancelled()


JOBS: Dict[str, Job] = {}


def start(module: str, target: str, fn: Callable[[Job], None], case_id: str = "") -> Job:
    job = Job(module, target)
    job.case_id = case_id
    JOBS[job.id] = job
    job.emit("start", module=module, target=target)

    def run() -> None:
        status = "done"
        try:
            fn(job)
        except Cancelled:
            status = "cancelled"
            job.log("[x] scan stopped by the operator", "warn")
        except Exception as error:                       # a scan never takes the app down
            status = "error"
            job.log(f"[!] {type(error).__name__}: {error}", "err")
            traceback.print_exc()
        job.emit("end", status=status, hits=job.hits, seconds=round(time.time() - job.started, 1))

    threading.Thread(target=run, name=f"job-{job.id}", daemon=True).start()
    return job
