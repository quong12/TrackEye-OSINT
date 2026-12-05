"""Domain (a light theHarvester: DNS, WHOIS/RDAP, certificate transparency subdomains, emails on the
site) and IP (geolocation, reverse DNS, network owner)."""
from __future__ import annotations

import html
import re
from concurrent.futures import ThreadPoolExecutor

from .. import net
from ..jobs import Job

MAX_SUBDOMAIN_NODES = 40


def _rdap_entity(data: dict, role: str):
    for ent in data.get("entities", []) or []:
        if role in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item[0] == "fn" and item[3]:
                    return item[3]
        for sub in ent.get("entities", []) or []:
            if role in (sub.get("roles") or []):
                for item in (sub.get("vcardArray") or [None, []])[1]:
                    if item[0] == "fn" and item[3]:
                        return item[3]
    return None


def _event(data: dict, action: str):
    for ev in data.get("events", []) or []:
        if ev.get("eventAction") == action:
            return (ev.get("eventDate") or "")[:10]
    return None


# --------------------------------------------------------------------------------------- domain
def run_domain(job: Job, target: str, opts: dict) -> None:
    domain = net.clean_domain(target)
    if not domain:
        job.log("[!] give a domain, like example.com", "err")
        return
    job.log(f"[*] target  {domain}", "head")

    # DNS
    job.log("[*] DNS records (DNS over HTTPS)", "info")
    records = {}
    with ThreadPoolExecutor(6) as pool:
        for rtype, values in zip(("A", "AAAA", "MX", "NS", "TXT", "CNAME"),
                                 pool.map(lambda t: net.doh(domain, t), ("A", "AAAA", "MX", "NS", "TXT", "CNAME"))):
            records[rtype] = values
            for v in values:
                job.log(f"[+] {rtype:<5} {v}", "ok")
    dmarc = [t for t in net.doh(f"_dmarc.{domain}", "TXT") if "dmarc" in t.lower()]
    job.table("DNS", [[k, "\n".join(v)] for k, v in records.items()] + [["DMARC", "\n".join(dmarc)]])
    for ip in records.get("A", [])[:4]:
        job.hit("ip", ip, pivot="ip", meta={"from": domain})
    job.check()

    # WHOIS (RDAP, the modern JSON whois)
    job.log("[*] WHOIS / RDAP", "info")
    try:
        rdap = net.get_json(f"https://rdap.org/domain/{domain}", timeout=12)
        registrar = _rdap_entity(rdap, "registrar")
        registrant = _rdap_entity(rdap, "registrant")
        job.table("WHOIS", [
            ["Registrar", registrar], ["Registrant", registrant],
            ["Created", _event(rdap, "registration")], ["Updated", _event(rdap, "last changed")],
            ["Expires", _event(rdap, "expiration")], ["Status", ", ".join(rdap.get("status", []))],
            ["Name servers", ", ".join(n.get("ldhName", "").lower() for n in rdap.get("nameservers", []))],
        ])
        job.log(f"[+] registrar {registrar or '?'}  ::  created {_event(rdap, 'registration') or '?'}", "ok")
        created = _event(rdap, "registration")
        if created:
            import datetime as _dt
            age = (_dt.date.today() - _dt.date.fromisoformat(created)).days
            job.fact("Domain age", f"{age} days (registered {created})", "RDAP")
            if age < 365:
                job.log(f"[!] RED FLAG: domain registered only {age} days ago - typical of scam sites", "err")
        if any("redact" in str(x).lower() or "privacy" in str(x).lower() for x in (registrant, registrar)):
            job.log("[i] owner hidden behind a privacy service", "warn")
        if registrar:
            job.hit("org", registrar, meta={"role": "registrar"})
        if registrant and "redacted" not in registrant.lower():
            job.hit("person", registrant, meta={"role": "registrant"})
    except Exception as error:
        job.log(f"[~] RDAP: {error}", "warn")
    job.check()

    # Certificate transparency
    if opts.get("subdomains", True):
        job.log("[*] subdomains from certificate transparency logs (crt.sh)", "info")
        subs = set()
        try:
            for row in net.get_json("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=30):
                for name in str(row.get("name_value", "")).split("\n"):
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith(domain) and name != domain:
                        subs.add(name)
        except Exception as error:
            job.log(f"[~] crt.sh did not answer ({type(error).__name__}), it is often slow - try again", "warn")
        for i, sub in enumerate(sorted(subs)):
            job.log(f"[+] {sub}", "ok")
            if i < MAX_SUBDOMAIN_NODES:
                job.hit("subdomain", sub, url=f"https://{sub}", pivot="domain", meta={"parent": domain})
        if subs:
            job.table("Subdomains", [[str(i + 1), s] for i, s in enumerate(sorted(subs))])
        job.log(f"[=] {len(subs)} subdomains", "head")
    job.check()

    # Website: title, server, emails
    visit = bool(opts.get("visit"))
    if visit:
        job.log(f"[*] visiting https://{domain}  (the site sees your IP address)", "info")
    else:
        job.log("[i] the website itself was not visited (passive mode). Tick 'visit the site' to read its pages "
                "(contacts, wallets, trackers): the site will then see your IP address.", "dim")
    emails, pages = set(), 0
    first = None
    texts = []
    for path in ("", "/contact", "/about", "/mentions-legales", "/legal", "/impressum") if visit else ():
        try:
            r = net.public_get(f"https://{domain}{path}", timeout=8)
        except Exception:
            if not path:
                job.log("[~] the website did not answer", "warn")
                break
            continue
        if r.status_code >= 400:
            continue
        pages += 1
        first = first or r
        texts.append(r.text)
        for e in net.EMAIL_RE.findall(html.unescape(r.text)):
            e = e.lower()
            if not e.endswith((".png", ".jpg", ".svg", ".webp", ".gif")) and "example" not in e:
                emails.add(e)
    if first is not None:
        title = re.search(r"<title[^>]*>(.*?)</title>", first.text, re.I | re.S)
        job.table("Website", [
            ["URL", first.url], ["Status", first.status_code],
            ["Title", html.unescape(title.group(1).strip())[:140] if title else None],
            ["Server", first.headers.get("Server")], ["Powered by", first.headers.get("X-Powered-By")],
            ["HSTS", "yes" if "Strict-Transport-Security" in first.headers else "no"],
            ["Pages read", pages],
        ])
    for e in sorted(emails):
        job.log(f"[+] email  {e}", "ok")
        job.hit("email", e, pivot="email", meta={"from": domain})
    if not emails:
        job.log("[-] no email address published on the site", "dim")
    job.check()

    # Clues left in the pages: phones, wallets, social accounts, tracking ids (shared ids link scam sites)
    c = net.clues("\n".join(texts))
    for ph in c["phones"]:
        job.log(f"[+] phone  {ph}", "ok")
        job.hit("phone", ph, pivot="phone", meta={"from": domain})
    for w, coin in c["wallets"].items():
        job.log(f"[!] {coin} wallet on the site  {w}", "warn")
        job.hit("wallet", w, pivot="crypto", meta={"coin": coin, "from": domain})
    for soc in c["socials"]:
        job.hit("link", soc, url=soc, meta={"from": domain})
    if c["socials"]:
        job.log(f"[+] {len(c['socials'])} social links on the site", "ok")
    if c["trackers"]:
        job.table("Tracking ids (the same id on two sites = same owner)", [[t, n] for t, n in c["trackers"].items()])
        job.links("Find other sites with the same tracking ids",
                  [{"label": t, "url": f"https://publicwww.com/websites/%22{t}%22/"} for t in c["trackers"]]
                  + [{"label": f"{t} (BuiltWith)", "url": f"https://builtwith.com/relationships/tag/{t}"} for t in c["trackers"]])
    job.check()

    # History: first archive, scans by others, other sites on the same server
    caps = net.wayback(domain, limit=1)
    if caps:
        job.log(f"[+] first archived by the Wayback Machine on {caps[0]['date']}", "ok")
        job.fact("First seen online", caps[0]["date"], "Wayback", caps[0]["url"])
    else:
        job.log("[!] never archived by the Wayback Machine: a very new or very hidden site", "warn")
    try:
        us = net.get_json("https://urlscan.io/api/v1/search/", params={"q": f"domain:{domain}", "size": 10}, timeout=15)
        rows = []
        for res in us.get("results", [])[:10]:
            pg = res.get("page", {})
            rows.append([(res.get("task", {}).get("time") or "")[:10],
                         f"{pg.get('url', '')[:70]}  ·  {pg.get('ip', '')}  ·  {pg.get('country', '')}  ·  {pg.get('server', '')}"])
        if rows:
            job.table("Scans by others (urlscan.io)", rows)
            shot = (us["results"][0].get("screenshot") or "")
            if shot:
                job.image("Last screenshot (urlscan.io)", shot, (us["results"][0].get("task", {}).get("time") or "")[:10])
    except Exception:
        pass
    if records.get("A"):
        try:
            txt = net.get(f"https://api.hackertarget.com/reverseiplookup/?q={records['A'][0]}", timeout=15).text
            neighbours = [h.strip() for h in txt.splitlines() if h.strip() and "error" not in h.lower()
                          and "API count" not in h and h.strip() != domain]
            if neighbours:
                job.log(f"[+] {len(neighbours)} other domains on the same server ({records['A'][0]})", "ok")
                job.table(f"Same server ({records['A'][0]})", [[str(i + 1), h] for i, h in enumerate(neighbours[:60])])
                if len(neighbours) <= 25:                     # shared hosting has thousands: only small sets are a lead
                    for h in neighbours[:25]:
                        job.hit("domain", h, pivot="domain", meta={"from": f"same IP as {domain}"})
        except Exception:
            pass
    job.check()

    # Where it is hosted
    if records.get("A"):
        geo = net.geo_ip(records["A"][0])
        if geo and geo.get("lat") is not None:
            job.map(geo["lat"], geo["lon"], f"{domain} :: {geo.get('city') or ''} {geo.get('country') or ''} ({geo.get('isp') or ''})",
                    precision="city")
            job.table("Hosting", [["IP", geo.get("query")], ["ISP", geo.get("isp")], ["Org", geo.get("org")],
                                  ["AS", geo.get("as")], ["City", geo.get("city")], ["Country", geo.get("country")]])
    job.links("Go further", [
        {"label": "Wayback Machine", "url": f"https://web.archive.org/web/*/{domain}"},
        {"label": "Shodan", "url": f"https://www.shodan.io/search?query=hostname%3A{domain}"},
        {"label": "Hunter.io", "url": f"https://hunter.io/search/{domain}"},
        {"label": "VirusTotal", "url": f"https://www.virustotal.com/gui/domain/{domain}"},
        {"label": "DNSDumpster", "url": "https://dnsdumpster.com/"},
        {"label": "BuiltWith", "url": f"https://builtwith.com/{domain}"},
        {"label": "Google dork", "url": f"https://www.google.com/search?q=site%3A{domain}+filetype%3Apdf"},
    ])
    job.links("Is it a scam?", [
        {"label": "ScamAdviser", "url": f"https://www.scamadviser.com/check-website/{domain}"},
        {"label": "Scam Detector", "url": f"https://www.scam-detector.com/validator/{domain.replace('.', '-')}-review/"},
        {"label": "Trustpilot", "url": f"https://www.trustpilot.com/review/{domain}"},
        {"label": "Google: reviews", "url": f'https://www.google.com/search?q="{domain}"+scam+OR+svindel+OR+arnaque+OR+review'},
    ])


# ----------------------------------------------------------------------------------------- IP
def run_ip(job: Job, target: str, opts: dict) -> None:
    target = target.strip()
    ip = target
    if target and not net.is_ip(target):
        host = net.clean_domain(target) or target
        ips = net.resolve(host)
        if not ips:
            job.log(f"[!] cannot resolve {target}", "err")
            return
        ip = ips[0]
        job.log(f"[*] {host} resolves to {', '.join(ips[:4])}", "info")
    job.log(f"[*] target  {ip or 'your own public IP'}", "head")
    geo = net.geo_ip(ip)
    if not geo:
        job.log("[!] geolocation service did not answer", "err")
        return
    ip = geo.get("query") or ip
    job.log(f"[+] {ip}  ::  {geo.get('city')}, {geo.get('country')}  ::  {geo.get('isp')}", "ok")
    rdns = net.reverse_dns(ip) or geo.get("reverse")
    if rdns:
        job.log(f"[+] reverse DNS  {rdns}", "ok")
    flags = [name for name, on in (("mobile network", geo.get("mobile")), ("proxy / VPN / Tor", geo.get("proxy")),
                                   ("datacenter", geo.get("hosting"))) if on]
    job.table("Geolocation", [
        ["IP", ip], ["Reverse DNS", rdns], ["City", geo.get("city")], ["Region", geo.get("regionName")],
        ["Postcode", geo.get("zip")], ["Country", f"{geo.get('country')} ({geo.get('countryCode')})"],
        ["Timezone", geo.get("timezone")], ["Coordinates", f"{geo.get('lat')}, {geo.get('lon')}"],
        ["Flags", ", ".join(flags) or "residential / none"],
    ])
    job.table("Network", [["ISP", geo.get("isp")], ["Organisation", geo.get("org")], ["AS", geo.get("as")],
                          ["AS name", geo.get("asname")]])
    job.hit("ip", ip, meta={"city": geo.get("city"), "country": geo.get("country"), "isp": geo.get("isp")})
    if geo.get("lat") is not None:
        job.map(geo["lat"], geo["lon"], f"{ip} :: {geo.get('city')}, {geo.get('country')}", precision="city")
        job.hit("location", f"{geo.get('city')}, {geo.get('country')}", f"{geo['lat']},{geo['lon']}",
                meta={"lat": geo["lat"], "lon": geo["lon"], "approx": True})
    if geo.get("isp"):
        job.hit("org", geo["isp"], meta={"role": "ISP"})
    if rdns:
        job.hit("domain", rdns, pivot="domain")
    try:
        rdap = net.get_json(f"https://rdap.org/ip/{ip}", timeout=10)
        job.table("Owner (RDAP)", [["Network", rdap.get("name")], ["Handle", rdap.get("handle")],
                                   ["Range", f"{rdap.get('startAddress')} - {rdap.get('endAddress')}"],
                                   ["Country", rdap.get("country")], ["Registrant", _rdap_entity(rdap, "registrant")],
                                   ["Abuse", _rdap_entity(rdap, "abuse")]])
    except Exception:
        pass
    job.log("[i] IP geolocation gives the provider's location, usually a city - not a home", "dim")
    job.links("Go further", [
        {"label": "Shodan", "url": f"https://www.shodan.io/host/{ip}"},
        {"label": "AbuseIPDB", "url": f"https://www.abuseipdb.com/check/{ip}"},
        {"label": "GreyNoise", "url": f"https://viz.greynoise.io/ip/{ip}"},
        {"label": "VirusTotal", "url": f"https://www.virustotal.com/gui/ip-address/{ip}"},
        {"label": "Censys", "url": f"https://search.censys.io/hosts/{ip}"},
    ])
