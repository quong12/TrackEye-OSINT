"""Case report: built on the server from the structured case, never from HTML sent by the page.

The file is inert: a Content-Security-Policy forbids scripts and every remote load, links are only kept
when they are http(s), and the graph snapshot is accepted only as a real PNG.
"""
from __future__ import annotations

import base64
import binascii
import html
import json
import os
import re
import secrets
import time

MAX_NODES = 5000
CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}")


def _e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _link(url) -> str:
    u = str(url or "")
    if re.match(r"^https?://[^\s\"'<>]+$", u, re.I):
        return f'<a href="{_e(u)}" rel="noreferrer noopener">{_e(u)}</a>'
    return _e(u)


def _png(data_url) -> str:
    """The graph snapshot, only if it really is a PNG of reasonable size."""
    s = str(data_url or "")
    if not s.startswith("data:image/png;base64,") or len(s) > 12_000_000:
        return ""
    try:
        raw = base64.b64decode(s.split(",", 1)[1], validate=True)
    except (binascii.Error, ValueError):
        return ""
    return s if raw[:8] == b"\x89PNG\r\n\x1a\n" else ""


def validate(case) -> dict:
    if not isinstance(case, dict) or not isinstance(case.get("nodes"), list) or not isinstance(case.get("edges"), list):
        raise ValueError("the case must contain nodes and edges")
    if len(case["nodes"]) > MAX_NODES:
        raise ValueError("too many findings for one report")
    nodes = []
    for n in case["nodes"]:
        if not isinstance(n, dict):
            continue
        meta = n.get("meta") if isinstance(n.get("meta"), dict) else {}
        nodes.append({"id": str(n.get("id", ""))[:300], "kind": str(n.get("kind", ""))[:30],
                      "label": str(n.get("label", ""))[:500], "value": str(n.get("value", ""))[:1000],
                      "url": str(n.get("url", ""))[:2000], "target": bool(n.get("target")),
                      "sources": [str(x)[:60] for x in (n.get("sources") or [])][:20] if isinstance(n.get("sources"), list) else [],
                      "meta": {str(k)[:60]: v for k, v in list(meta.items())[:40]
                               if isinstance(v, (str, int, float, bool)) and v not in ("", None)}})
    edges = [[str(a)[:300], str(b)[:300]] for e in case["edges"] if isinstance(e, (list, tuple)) and len(e) == 2
             for a, b in [e]][:20000]
    return {"nodes": nodes, "edges": edges}


def render(case: dict, kinds: dict, snapshot: str, when: str) -> str:
    kinds = kinds if isinstance(kinds, dict) else {}
    by_kind: dict = {}
    for n in case["nodes"]:
        by_kind.setdefault(n["kind"], []).append(n)
    targets = [n for n in case["nodes"] if n["target"]]
    order = [k for k in kinds if k in by_kind] + [k for k in by_kind if k not in kinds]
    sections = []
    for k in order:
        info = kinds.get(k) if isinstance(kinds.get(k), dict) else {}
        color = info.get("color") if COLOR_RE.fullmatch(str(info.get("color", ""))) else "#ffffff"
        rows = []
        for n in by_kind[k]:
            meta = " · ".join(f"{_e(a)}: {_e(b)}" for a, b in n["meta"].items())
            val = _link(n["url"]) if n["url"] else _e(n["value"] if n["value"] != n["label"] else "")
            rows.append(f"<tr><td>{_e(n['label'])}{' <span class=t>target</span>' if n['target'] else ''}</td>"
                        f"<td>{val}</td><td>{meta}</td><td>{_e(', '.join(n['sources']))}</td></tr>")
        sections.append(f'<section><h2><i style="background:{color}"></i>{_e(info.get("label") or k)} '
                        f'<small>{len(by_kind[k])}</small></h2><table><thead><tr><th>Finding</th><th>Value / link</th>'
                        f'<th>Details</th><th>Source</th></tr></thead><tbody>{"".join(rows)}</tbody></table></section>')
    img = _png(snapshot)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TrackEye case report</title><style>
:root{{color-scheme:dark}}body{{margin:0;background:#000;color:#fff;font-family:"Segoe UI",system-ui,sans-serif}}
.wrap{{max-width:1180px;margin:0 auto;padding:56px 32px 80px}}
.top{{display:flex;justify-content:space-between;font-family:Consolas,monospace;font-size:11px;letter-spacing:.2em;color:#777;text-transform:uppercase}}
h1{{font-weight:300;font-size:88px;letter-spacing:-.03em;margin:28px 0 8px;line-height:1}}
.lead{{color:#aaa;font-weight:300;font-size:19px;margin:0 0 40px}}
.warn{{border:1px solid #444;padding:14px 18px;color:#bbb;font-size:14px;margin-bottom:36px}}
.stats{{display:flex;gap:56px;border-top:1px solid #fff;padding-top:18px;margin-bottom:40px;flex-wrap:wrap}}
.stats b{{display:block;font-size:44px;font-weight:200}}.stats span{{font-family:Consolas,monospace;font-size:10px;letter-spacing:.2em;color:#777;text-transform:uppercase}}
img{{width:100%;border:1px solid #222;display:block;margin-bottom:46px}}
h2{{font-size:18px;font-weight:600;display:flex;align-items:center;gap:12px;border-top:1px solid #333;padding-top:18px}}
h2 i{{width:9px;height:9px;border-radius:50%}}h2 small{{color:#777;font-weight:400;font-family:Consolas,monospace}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin-bottom:34px}}
th{{text-align:left;font-weight:400;color:#777;font-size:11px;letter-spacing:.12em;text-transform:uppercase;padding:8px 10px;border-bottom:1px solid #333}}
td{{padding:8px 10px;border-bottom:1px solid #161616;vertical-align:top;word-break:break-word}}td:nth-child(2),td:nth-child(3){{font-family:Consolas,monospace;font-size:12px;color:#ccc}}
a{{color:#5bd8ff;text-decoration:none}}.t{{font-family:Consolas,monospace;font-size:10px;border:1px solid #fff;border-radius:99px;padding:1px 7px;margin-left:6px}}
.foot{{margin-top:60px;color:#555;font-size:12px;font-family:Consolas,monospace;border-top:1px solid #222;padding-top:16px}}
@media print{{body{{background:#fff;color:#000}}td,th{{color:#000!important}}a{{color:#000}}img{{filter:invert(1) hue-rotate(180deg)}}}}
</style></head><body><div class="wrap">
<div class="top"><span>TrackEye OSINT · case report</span><span>{_e(when)}</span></div>
<h1>Case report.</h1>
<p class="lead">Targets: {", ".join(_e(t["label"]) for t in targets) or "none"}</p>
<div class="warn">Every line is a lead collected automatically from public sources, with the tool that produced it.
Explorer labels, name matches and scores are indications, not identifications. Check each element before drawing a
conclusion, and remove personal details before sharing this file.</div>
<div class="stats"><div><b>{len(case["nodes"])}</b><span>findings</span></div><div><b>{len(case["edges"])}</b><span>links</span></div>
<div><b>{len(targets)}</b><span>targets</span></div><div><b>{len(by_kind.get("account", []))}</b><span>accounts</span></div></div>
{f'<img src="{img}" alt="case graph">' if img else ""}
{"".join(sections) or "<p>No findings.</p>"}
<div class="foot">Generated by TrackEye OSINT on {_e(when)}.</div>
</div></body></html>"""


# ------------------------------------------------------------------------------------- dossier reports
REDACT_OPTIONS = ("contacts", "identities", "urls", "amounts", "files")
EMAIL_RE = re.compile(r"[\w.+-]+@(?:[\w-]+\.)+[\w-]{2,}")
PHONE_RE = re.compile(r"(?<![\w-])\+?\d(?:[ .()-]?\d){8,14}(?![\w-])")
URL_RE = re.compile(r"https?://([^\s/\"'<>?#]+)[^\s\"'<>]*", re.I)
AMOUNT_RE = re.compile(r"(?<![\w.])-?\d[\d,]*(?:\.\d+)?\s*(?:BTC|ETH|USDT|USDC|TRX|POL|MATIC|BNB|DAI|EUR|USD|€|\$)(?!\w)")


class Redactor:
    """Removes what the reader of a shared report does not need. Applied to every string of the report."""

    FREE = "[free text hidden]"

    def __init__(self, opts, file_names=(), people=()) -> None:
        self.on = {o for o in (opts or []) if o in REDACT_OPTIONS}
        # file names also appear inside observations and the chronology
        self.names = sorted({n for n in file_names if n}, key=len, reverse=True) if "files" in self.on else []
        # names of people known to the case, and each of their words, are removed from every line
        words = set()
        if "identities" in self.on:
            for p in people:
                p = str(p or "").strip()
                if len(p) >= 2:
                    words.add(p)
                    words.update(w for w in re.split(r"[\s,;·()]+", p) if len(w) >= 3)
        self.people = (re.compile(r"(?<!\w)(" + "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))
                                  + r")(?!\w)", re.I) if words else None)

    def text(self, v) -> str:
        s = "" if v is None else str(v)
        for n in self.names:
            s = s.replace(n, "[file]")
        if self.people:
            s = self.people.sub("[name]", s)
        if "contacts" in self.on:
            s = PHONE_RE.sub("[phone]", EMAIL_RE.sub("[email]", s))
        if "urls" in self.on:
            s = URL_RE.sub(lambda m: f"[link: {m.group(1).split('@')[-1]}]", s)
        if "amounts" in self.on:
            s = AMOUNT_RE.sub("[amount]", s)
        return s

    def obj(self, o: dict) -> str:
        """How one element is named in the report."""
        kind = o.get("kind", "")
        if "contacts" in self.on and kind in ("email", "phone"):
            return f"[{kind}]"
        if "identities" in self.on and kind == "person":
            return "[name]"
        if "files" in self.on and kind == "file":
            return f"[file sha256 {str(o.get('value', ''))[:12]}…]"
        return self.text(o.get("label") or o.get("value"))

    def field(self, field: str, value) -> str:
        if "identities" in self.on and re.search(r"name|nom", str(field), re.I):
            return "[name]"
        return self.text(value)

    def free(self, v) -> str:
        """Text typed by a person (notes, reasons, case name): any name could be in it and no rule can find
        them all, so it is left out entirely when names are hidden."""
        return self.FREE if "identities" in self.on else self.text(v)

    def link(self, url) -> str:
        return _e(self.text(url)) if "urls" in self.on else _link(url)


def _table(head, rows, empty="Nothing.") -> str:
    if not rows:
        return f"<p class=dim>{empty}</p>"
    th = "".join(f"<th>{_e(h)}</th>" for h in head)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{''.join(rows)}</tbody></table>"


def render_dossier(d: dict, redact=None, snapshot: str = "", when: str = "") -> str:
    """The case report: observed facts, open hypotheses, decisions, attachments and chronology, each with
    where it came from. `redact` lists what to hide (see REDACT_OPTIONS)."""
    people = [o["label"] for o in d["objects"] if o["kind"] == "person"] + [o["value"] for o in d["objects"] if o["kind"] == "person"]
    people += [o["value"] for o in d["observations"] if re.search(r"name|nom", str(o.get("field", "")), re.I)]
    R = Redactor(redact, [f["name"] for f in d["files"]] + [o["label"] for o in d["objects"] if o["kind"] == "file"],
                 people)
    objs ={o["key"]: o for o in d["objects"]}
    name = lambda key: R.obj(objs.get(key, {"label": key}))            # noqa: E731
    obs = d["observations"]
    by_status = {s: [o for o in obs if o["status"] == s] for s in ("observed", "input", "lead", "legacy")}
    notes_for = {}
    for n in d["notes"]:
        if n.get("relation_id"):
            notes_for.setdefault(n["relation_id"], []).append(n)

    def obs_rows(items):
        rows, last = [], None
        for o in sorted(items, key=lambda o: (o["object"] or "", o["id"])):
            head = _e(name(o["object"])) if o["object"] != last else ""
            last = o["object"]
            link = R.link(o["url"]) if o["url"] else ""
            rows.append(f"<tr><td>{head}</td><td>{_e(o['field'])}</td><td>{_e(R.field(o['field'], o['value']))}</td>"
                        f"<td>{_e(R.text(o['source']))}{'<br>' + link if link else ''}</td>"
                        f"<td>{_e(o['module'])}</td><td class=t2>{_e(o['observed_utc'])}</td></tr>")
        return rows

    def rel_rows(items):
        rows = []
        for r in items:
            why = "<br>".join(f"{_e(R.free(n['text']))} <span class=t2>{_e(n['utc'])}</span>" for n in notes_for.get(r["id"], []))
            rows.append(f"<tr><td>{_e(name(r['src']))}</td><td>{_e(R.text(r['type']))} →</td><td>{_e(name(r['dst']))}</td>"
                        f"<td>{len(r['evidence'])}</td><td>{why}</td></tr>")
        return rows

    rels = d["relations"]
    auto = lambda r: r["type"].startswith("found by ")                  # noqa: E731
    confirmed = [r for r in rels if r["status"] == "confirmed"]
    rejected = [r for r in rels if r["status"] == "rejected"]
    open_ = [r for r in rels if r["status"] == "open" and not auto(r)]
    auto_open = sum(1 for r in rels if r["status"] == "open" and auto(r))
    rel_head = ["From", "Relation", "To", "Evidence", "Reason / notes"]
    idents = []
    for x in d.get("extracts") or []:
        if x.get("type") != "identity" or not isinstance(x.get("data"), dict):
            continue
        g = x["data"]
        accs = "<br>".join(f"{_e(R.text(a.get('site')))} · {R.link(a.get('url') or '')}"
                           + (f" · {_e(R.field('Name', a.get('name')))}" if a.get("name") else "")
                           for a in g.get("accounts") or [])
        why = "<br>".join(f"+{int(e.get('weight') or 0)} {_e(R.field('Name', e.get('text')) if e.get('kind') == 'name' else R.text(e.get('text')))}"
                          for e in g.get("evidence") or [])
        conf = "<br>".join(_e(R.field("Name", c) if c.startswith("Names") else R.text(c)) for c in g.get("conflicts") or [])
        idents.append(f"<tr><td>{_e(g.get('n'))}</td><td>{_e(g.get('confidence'))} · {_e(g.get('score'))}</td>"
                      f"<td>{accs}</td><td>{why}</td><td>{conf or '<span class=t2>none</span>'}</td></tr>")
    captures = [f"<tr><td>{_e(R.text(x['data'].get('site')))}</td><td>{R.link(x['data'].get('url') or '')}</td>"
                f"<td class=t2>{_e(x['data'].get('sha'))}</td><td class=t2>{_e(x['data'].get('utc'))}</td></tr>"
                for x in d.get("extracts") or [] if x.get("type") == "capture" and isinstance(x.get("data"), dict)]
    files = [f"<tr><td>{_e('[hidden]' if 'files' in R.on else f['name'])}</td><td>{f['size']:,} bytes</td>"
             f"<td>{_e(f['mime'])}</td><td class=t2>{_e(f['sha256'])}</td><td class=t2>{_e(f['imported_utc'])}</td></tr>"
             for f in d["files"]]
    notes = [f"<tr><td class=t2>{_e(n['utc'])}</td><td>{_e(name(n['object'])) if n.get('object') else ''}</td>"
             f"<td>{_e(R.free(n['text']))}</td></tr>" for n in d["notes"] if not n.get("relation_id")]
    events = [f"<tr><td class=t2>{_e(e['utc'])}</td><td>{_e(e['kind'])}</td><td>{_e(R.free(e['text']) if e['kind'] in ('note', 'decision', 'case') else R.text(e['text']))}</td></tr>"
              for e in d["events"]]
    targets = [o for o in d["objects"] if o["target"]]
    img = _png(snapshot)
    obs_head = ["Element", "What", "Value", "Source", "Scan", "Seen (UTC)"]
    redacted = f"Redacted: {', '.join(sorted(R.on))}." if R.on else "Full report: not redacted."
    sections = [
        ("Observed facts", "Read from a public source by a scan, or entered by you. Observed does not mean true: "
                           "it means this source showed this, at this time.",
         _table(obs_head, obs_rows(by_status["input"] + by_status["observed"]))),
        ("Open hypotheses", "Scored guesses and relations nobody has decided on yet. Not identifications.",
         _table(obs_head, obs_rows(by_status["lead"]), "No scored lead.")
         + _table(rel_head, rel_rows(open_), "No open relation drawn by hand.")
         + (f"<p class=dim>{auto_open} automatic links (target → what a scan found) are kept in the JSON export.</p>"
            if auto_open else "")),
        ("Probable identities", "Accounts grouped by Deep Search because they share named clues (same picture, links "
                                "between them, same name...). Each clue and its weight is listed; conflicts are values "
                                "that cannot both be true. A hypothesis to check, not an identification.",
         _table(["#", "Confidence · score", "Accounts", "Clues", "Conflicts"], idents, "No Deep Search grouping.")),
        ("Evidence captures", "Screenshots of public pages taken by a local browser with an empty profile (what a "
                              "logged-out visitor saw at that time). The file is in Attachments under the same SHA-256.",
         _table(["Site", "Page", "SHA-256", "Captured (UTC)"], captures, "No capture.")),
        ("Decisions", "Relations the investigator confirmed or rejected, with the reason given.",
         _table(rel_head, rel_rows(confirmed), "Nothing confirmed.") + _table(rel_head, rel_rows(rejected), "Nothing rejected.")),
    ]
    if by_status["legacy"]:
        sections.append(("Imported without provenance", "From the old browser case: the source and the date were "
                         "never recorded, so these lines cannot be checked as they are.",
                         _table(obs_head, obs_rows(by_status["legacy"]))))
    sections += [("Notes", "", _table(["When (UTC)", "About", "Note"], notes, "No notes.")),
                 ("Attachments", "Originals are kept unchanged; the SHA-256 lets anyone check a copy is identical.",
                  _table(["File", "Size", "Type", "SHA-256", "Added (UTC)"], files, "No attachments.")),
                 ("Chronology", "Everything that happened in this case, in order.",
                  _table(["When (UTC)", "What", "Detail"], events))]
    body = "".join(f"<section><h2>{_e(t)}</h2>{f'<p class=dim>{_e(sub)}</p>' if sub else ''}{html_}</section>"
                   for t, sub, html_ in sections)
    case = d["case"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TrackEye case report</title><style>
:root{{color-scheme:dark}}body{{margin:0;background:#000;color:#fff;font-family:"Segoe UI",system-ui,sans-serif}}
.wrap{{max-width:1180px;margin:0 auto;padding:56px 32px 80px}}
.top{{display:flex;justify-content:space-between;font-family:Consolas,monospace;font-size:11px;letter-spacing:.2em;color:#777;text-transform:uppercase}}
h1{{font-weight:300;font-size:72px;letter-spacing:-.03em;margin:28px 0 8px;line-height:1}}
.lead{{color:#aaa;font-weight:300;font-size:19px;margin:0 0 30px}}
.warn{{border:1px solid #444;padding:14px 18px;color:#bbb;font-size:14px;margin-bottom:36px}}
.stats{{display:flex;gap:56px;border-top:1px solid #fff;padding-top:18px;margin-bottom:40px;flex-wrap:wrap}}
.stats b{{display:block;font-size:40px;font-weight:200}}.stats span{{font-family:Consolas,monospace;font-size:10px;letter-spacing:.2em;color:#777;text-transform:uppercase}}
img{{width:100%;border:1px solid #222;display:block;margin-bottom:46px}}
h2{{font-size:20px;font-weight:600;border-top:1px solid #333;padding-top:18px;margin:44px 0 6px}}
.dim{{color:#888;font-size:13px;margin:4px 0 14px}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin-bottom:20px}}
th{{text-align:left;font-weight:400;color:#777;font-size:11px;letter-spacing:.12em;text-transform:uppercase;padding:8px 10px;border-bottom:1px solid #333}}
td{{padding:7px 10px;border-bottom:1px solid #161616;vertical-align:top;word-break:break-word}}
.t2{{font-family:Consolas,monospace;font-size:11px;color:#999}}
a{{color:#5bd8ff;text-decoration:none}}
.foot{{margin-top:60px;color:#555;font-size:12px;font-family:Consolas,monospace;border-top:1px solid #222;padding-top:16px}}
@media print{{body{{background:#fff;color:#000}}td,th,.dim{{color:#000!important}}a{{color:#000}}img{{filter:invert(1) hue-rotate(180deg)}}}}
</style></head><body><div class="wrap">
<div class="top"><span>TrackEye OSINT · case report</span><span>{_e(when)}</span></div>
<h1>{_e("Case report" if "identities" in R.on else R.text(case['name']))}</h1>
<p class="lead">Targets: {", ".join(_e(R.obj(t)) for t in targets) or "none"}</p>
<div class="warn">Collected automatically from public sources; each line says where and when it was seen. Scores,
explorer labels and name matches are indications, not identifications. {_e(redacted)}</div>
<div class="stats"><div><b>{len(d["objects"])}</b><span>elements</span></div><div><b>{len(obs)}</b><span>observations</span></div>
<div><b>{len(by_status["lead"])}</b><span>leads</span></div><div><b>{len(confirmed)}</b><span>confirmed</span></div>
<div><b>{len(d["files"])}</b><span>files</span></div></div>
{f'<img src="{img}" alt="case graph">' if img else ""}
{body}
<div class="foot">Case {_e(case['id'])} · opened {_e(case['created_utc'])} · generated by TrackEye OSINT on {_e(when)}.</div>
</div></body></html>"""


def save_dossier(folder: str, d: dict, redact=None, snapshot: str = "", archive=None) -> str:
    """Writes case_<time>_<random>.html and, only when nothing is redacted, the complete case:
    archive(path) writes case_<...>.zip (dossier + original files), else a bare .json is written.
    A redacted copy of the data would look like evidence while missing parts of it."""
    os.makedirs(folder, exist_ok=True)
    name = f"case_{time.strftime('%Y-%m-%d_%H%M%S')}_{secrets.token_hex(3)}"
    when = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    if Redactor(redact).on:
        snapshot = ""                  # the graph picture shows every label unredacted: never in a redacted report
    elif archive:
        archive(os.path.join(folder, name + ".zip"))
    else:
        _atomic_write(os.path.join(folder, name + ".json"), json.dumps(d, indent=2, ensure_ascii=False))
    _atomic_write(os.path.join(folder, name + ".html"), render_dossier(d, redact, snapshot, when))
    return name


def _atomic_write(path: str, text: str) -> None:
    tmp = f"{path}.{secrets.token_hex(4)}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def save(folder: str, case_raw, kinds, snapshot) -> str:
    """Writes case_<time>_<random>.html and .json; returns the base name (no folder, no extension)."""
    case = validate(case_raw)
    os.makedirs(folder, exist_ok=True)
    name = f"case_{time.strftime('%Y-%m-%d_%H%M%S')}_{secrets.token_hex(3)}"
    when = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    _atomic_write(os.path.join(folder, name + ".json"), json.dumps(case, indent=2, ensure_ascii=False))
    _atomic_write(os.path.join(folder, name + ".html"), render(case, kinds, snapshot, when))
    return name
