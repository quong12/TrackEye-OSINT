"""Dorks: search-engine operators run for you, results gathered per category."""
from __future__ import annotations

from urllib.parse import quote_plus

from .. import net
from ..jobs import Job

CATEGORIES = [
    ("Social profiles", ['site:instagram.com Q', 'site:tiktok.com Q', 'site:facebook.com Q',
                         '(site:x.com OR site:twitter.com) Q', 'site:linkedin.com/in Q']),
    ("Mentions & forums", ['Q', 'site:reddit.com Q', 'Q (forum OR thread OR topic)']),
    ("Scam reports", ['Q (scam OR scammer OR fraud OR arnaque OR svindel OR svindler OR betrug)',
                      'site:trustpilot.com Q', 'site:scamadviser.com Q']),
    ("Documents", ['Q (filetype:pdf OR filetype:doc OR filetype:docx)', 'Q (filetype:xls OR filetype:xlsx OR filetype:csv)']),
    ("Contact details", ['Q ("@gmail.com" OR "@hotmail.com" OR "@outlook.com")', 'Q (phone OR tel OR whatsapp OR telegram)']),
    ("Paste & code", ['(site:pastebin.com OR site:ghostbin.co OR site:rentry.co) Q', '(site:github.com OR site:gitlab.com) Q']),
]


def queries_for(term: str) -> list:
    quoted = f'"{term.replace(chr(34), "")}"'
    return [(cat, q.replace("Q", quoted)) for cat, qs in CATEGORIES for q in qs]


def run(job: Job, target: str, opts: dict) -> None:
    term = target.strip()
    if len(term) < 2:
        job.log("[!] type a name, a username, a phone number or an email", "err")
        return
    qs = queries_for(term)
    job.log(f"[*] {len(qs)} dorks for {term}", "head")
    if not net.has_search_key():
        job.log("[i] without an API key the engines often refuse automated searches. A free Brave Search key "
                "(Settings) makes this reliable. Every query below also opens in your browser.", "warn")
    job.progress(0, len(qs), "queries")
    by_cat: dict = {}
    total = 0
    for i, (cat, q) in enumerate(qs):
        job.check()
        res = net.search(q)
        total += len(res)
        job.log(f"[{'+' if res else '-'}] {len(res):>3}  {q}", "ok" if res else "dim")
        by_cat.setdefault(cat, []).extend(dict(r, query=q) for r in res)
        job.progress(i + 1, len(qs), "queries")
        for r in res:
            for s in net.clues(r["url"] + " " + r["snippet"])["socials"]:
                job.hit("link", s, url=s, meta={"from": q})
    for cat, items in by_cat.items():
        if items:
            job.results(cat, items[:40], cat)
    for cat, _ in CATEGORIES:
        job.links(f"Open in Google · {cat}", [{"label": q, "url": "https://www.google.com/search?q=" + quote_plus(q)}
                                               for c, q in qs if c == cat])
    job.log(f"[=] {total} results", "head")
