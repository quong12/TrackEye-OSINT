"""Phone: offline analysis with Google's libphonenumber (country, line type, carrier, timezone)."""
from __future__ import annotations

from ..jobs import Job

TYPES = {0: "fixed line", 1: "mobile", 2: "fixed line or mobile", 3: "toll free", 4: "premium rate",
         5: "shared cost", 6: "VoIP", 7: "personal number", 8: "pager", 9: "UAN", 10: "voicemail", 99: "unknown"}


def run(job: Job, target: str, opts: dict) -> None:
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone
    except ImportError:
        job.log("[!] phonenumbers is not installed:  pip install phonenumbers", "err")
        return
    region = (opts.get("region") or "FR").upper()
    job.log(f"[*] target  {target}   (default country {region})", "head")
    try:
        num = phonenumbers.parse(target, region)
    except phonenumbers.NumberParseException as error:
        job.log(f"[!] {error}", "err")
        return
    valid = phonenumbers.is_valid_number(num)
    e164 = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
    kind = TYPES.get(phonenumbers.number_type(num), "unknown")
    where = geocoder.description_for_number(num, "en") or phonenumbers.region_code_for_number(num)
    op = carrier.name_for_number(num, "en")
    zones = ", ".join(timezone.time_zones_for_number(num))
    job.log(f"[{'+' if valid else '-'}] {e164}  ::  {'valid' if valid else 'NOT a valid number'}", "ok" if valid else "warn")
    job.log(f"[+] {kind}  ::  {where}{'  ::  ' + op if op else ''}", "ok")
    job.table("Number", [
        ["E.164", e164], ["International", phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)],
        ["National", phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)],
        ["Valid", "yes" if valid else "no"], ["Possible", "yes" if phonenumbers.is_possible_number(num) else "no"],
        ["Line type", kind], ["Country / area", where], ["Region code", phonenumbers.region_code_for_number(num)],
        ["Original carrier", op or "unknown (numbers can be ported)"], ["Timezone", zones],
    ])
    job.hit("phone", e164, meta={"type": kind, "where": where, "carrier": op})
    if where:
        job.hit("location", where, meta={"approx": True, "from": e164})
    digits = e164.lstrip("+")
    national = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)
    intl = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    nsn = str(num.national_number)
    rc = (phonenumbers.region_code_for_number(num) or "").upper()

    # every way people write the number: scam reports and ads use any of them
    from .. import net
    forms = list(dict.fromkeys([e164, intl, national, nsn, national.replace(" ", "")]))
    items, seen = [], set()
    for q in [" OR ".join(f'"{f}"' for f in forms[:3]), f'"{nsn}" (scam OR svindel OR arnaque OR fraud OR spam)']:
        job.log(f"[*] web  {q}", "info")
        for r in net.search(q):
            if r["url"] not in seen:
                seen.add(r["url"])
                items.append(r)
                for e in net.clues(r["snippet"])["emails"]:
                    job.hit("email", e, pivot="email", meta={"from": r["url"]})
    if items:
        job.log(f"[+] {len(items)} pages mention this number", "ok")
        job.results("Web mentions & reports", items[:40], forms[0])
    else:
        job.log("[-] no web mention found" + ("" if net.has_search_key() else "  (add a free search API key in Settings)"), "dim")

    directories = {
        "NO": [{"label": "1881.no (owner)", "url": f"https://www.1881.no/?query={nsn}"},
               {"label": "Gule Sider (owner)", "url": f"https://www.gulesider.no/{nsn}/personer"},
               {"label": "Hvem ringte (reports)", "url": f"https://www.hvemringte.no/nummer/{nsn}"}],
        "FR": [{"label": "Pages Jaunes inversé", "url": f"https://www.pagesjaunes.fr/annuaireinverse/recherche?quoiqui={nsn}"},
               {"label": "Tellows FR", "url": f"https://www.tellows.fr/num/{national.replace(' ', '')}"}],
        "SE": [{"label": "Hitta.se", "url": f"https://www.hitta.se/s%C3%B6k?vad={nsn}"},
               {"label": "Eniro", "url": f"https://www.eniro.se/{nsn}/personer"}],
        "DK": [{"label": "Krak.dk", "url": f"https://www.krak.dk/{nsn}/personer"}],
        "GB": [{"label": "Who Called Me", "url": f"https://who-called.co.uk/Number/0{nsn}"}],
        "US": [{"label": "TrueCaller", "url": f"https://www.truecaller.com/search/us/{nsn}"}],
    }
    if rc in directories:
        job.links(f"Reverse lookup · {rc}", directories[rc])
    job.links("Scam reports", [
        {"label": "Tellows", "url": f"https://www.tellows.com/num/{digits}"},
        {"label": "Should I Answer", "url": f"https://www.shouldianswer.com/phone-number/{digits}"},
        {"label": "Google: scam reports", "url": f'https://www.google.com/search?q="{nsn}"+scam+OR+svindel+OR+arnaque'},
    ])
    job.links("Go further", [
        {"label": "WhatsApp", "url": f"https://wa.me/{digits}"},
        {"label": "Telegram", "url": f"https://t.me/+{digits}"},
        {"label": "Google (all formats)",
         "url": f'https://www.google.com/search?q="{e164}" OR "{national}" OR "{digits}"'},
        {"label": "Sync.me", "url": f"https://sync.me/search/?number={digits}"},
        {"label": "Truecaller", "url": f"https://www.truecaller.com/search/{(phonenumbers.region_code_for_number(num) or 'fr').lower()}/{digits}"},
    ])
