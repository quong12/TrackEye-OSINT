"""Crypto wallet: balance, activity, who sent and who received the money, and whether it ends at an
exchange (exchanges know their customers: that is where police requests go)."""
from __future__ import annotations

import collections
import datetime as dt
import re

from .. import net
from ..jobs import Job

EVM_CHAINS = {"Ethereum": "https://eth.blockscout.com", "Base": "https://base.blockscout.com",
              "Polygon": "https://polygon.blockscout.com", "Arbitrum": "https://arbitrum.blockscout.com"}
TOP = 15
KYC = ("exchange", "binance", "coinbase", "kraken", "okx", "bybit", "kucoin", "mexc", "bitfinex", "huobi", "htx",
       "gate.io", "gateio", "bitget", "crypto.com", "bitstamp", "gemini", "upbit", "bithumb", "revolut", "firi",
       "nbx", "bitpanda", "bitvavo", "paybis", "moonpay", "changenow", "whitebit", "poloniex", "bingx", "lbank")


def _j(url: str, params=None, tries: int = 3, timeout: float = 25):
    """Explorers are sometimes slow: a few patient attempts."""
    import time
    last = None
    for i in range(tries):
        try:
            return net.get_json(url, params=params, timeout=timeout)
        except Exception as error:
            last = error
            resp = getattr(error, "response", None)
            if resp is not None and resp.status_code == 429:          # rate limited: wait as asked (max 8 s)
                try:
                    wait = float(resp.headers.get("Retry-After") or 2 * (i + 1))
                except ValueError:
                    wait = 2 * (i + 1)
                time.sleep(min(wait, 8))
            elif resp is not None and resp.status_code in (400, 401, 403, 404):
                break                                                 # retrying will not help
    raise last


def detect(addr: str) -> str | None:
    if re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        return "EVM"
    if re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", addr):
        return "TRX"
    if re.fullmatch(r"(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})", addr):
        return "BTC"
    if re.fullmatch(r"(ltc1[a-z0-9]{25,62}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33})", addr):
        return "LTC"
    if re.fullmatch(r"r[1-9A-HJ-NP-Za-km-z]{24,34}", addr):
        return "XRP"
    if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", addr):
        return "SOL"
    return None


def _day(ts) -> str:
    try:
        ts = float(ts)
        return dt.datetime.fromtimestamp(ts / 1000 if ts > 1e11 else ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return str(ts or "")[:16].replace("T", " ")


NATIVE = {"Ethereum": "ETH", "Base": "ETH", "Arbitrum": "ETH", "Polygon": "POL"}


def fmt(raw: int, decimals: int) -> str:
    """Exact amount from integer base units (no float rounding), trailing zeros trimmed."""
    raw, decimals = int(raw), max(int(decimals), 0)
    if decimals == 0:
        return f"{raw:,}"
    sign, raw = ("-" if raw < 0 else ""), abs(raw)
    whole, frac = divmod(raw, 10 ** decimals)
    frac_s = str(frac).rjust(decimals, "0").rstrip("0")
    return f"{sign}{whole:,}" + (f".{frac_s}" if frac_s else "")


def token_name(symbol, contract: str) -> str:
    """Display only: symbol + both ends of the contract address."""
    c = contract or "?"
    return f"{symbol or '?'} ({c[:6]}…{c[-4:]})" if len(c) > 12 else f"{symbol or '?'} ({c})"


class Flows:
    """Counterparties of one wallet on one chain. Amounts are kept per asset, in integer base units:
    2 USDT and 1 ETH are never added together."""

    def __init__(self) -> None:
        self.p: dict = {}

    def add(self, other: str, direction: str, raw: int, asset: str, decimals: int, label: str = "", tx: str = "",
            display: str = "") -> None:
        """asset is the identity used for sums (chain + full contract address for tokens); display is only
        how it is shown. Two tokens with the same symbol and a similar address are never added together."""
        if not other:
            return
        c = self.p.setdefault(other, {"in": 0, "out": 0, "assets": {}, "label": "", "txs": []})
        c[direction] += 1
        a = c["assets"].setdefault(asset, {"in": 0, "out": 0, "dec": int(decimals), "name": display or asset})
        a[direction] += int(raw)
        c["label"] = c["label"] or label
        if tx and len(c["txs"]) < 5:
            c["txs"].append(tx)

    def report(self, job: Job, coin: str, me: str) -> None:
        """coin is also the table key, so each chain keeps its own table."""
        if not self.p:
            return
        ranked = sorted(self.p.items(), key=lambda kv: -(kv[1]["in"] + kv[1]["out"]))
        rows, labelled = [], []
        names: dict = {}
        for c in self.p.values():
            for key, v in c["assets"].items():
                names.setdefault(v["name"], set()).add(key)
        # a short name shared by two different assets is not enough: show the full identity then
        shown = lambda key, v: v["name"] if len(names[v["name"]]) == 1 else f"{v['name']} [{key}]"   # noqa: E731
        for addr, c in ranked[:40]:
            arrow = "←" if c["in"] and not c["out"] else "→" if c["out"] and not c["in"] else "⇄"
            sums = "  ·  ".join(
                " ".join(x for x in (f"in {fmt(v['in'], v['dec'])}" if v["in"] else "",
                                     f"out {fmt(v['out'], v['dec'])}" if v["out"] else "") if x) + f" {shown(asset, v)}"
                for asset, v in c["assets"].items() if v["in"] or v["out"])
            rows.append([f"{arrow} {addr}", f"{c['in']} in / {c['out']} out  ·  {sums or 'no value moved'}"
                                            + (f"  ·  explorer label: {c['label']}" if c["label"] else "")])
            if c["label"] and any(k in c["label"].lower() for k in KYC):
                labelled.append((c, addr, arrow))
        job.table(f"Counterparties · {coin}  (← sent to this wallet, → received from it)", rows, key=f"cp{coin}")
        for addr, c in ranked[:TOP]:
            job.hit("wallet", addr, f"{coin}:{addr}", pivot="crypto",
                    meta={"chain": coin, "explorer_label": c["label"], "in": c["in"], "out": c["out"], "from": me,
                          "example_tx": c["txs"][0] if c["txs"] else ""})
        for c, addr, arrow in labelled[:10]:
            job.log(f"[!] {arrow} explorer label '{c['label']}'  {addr}", "warn")
            job.fact("Service label in the money trail",
                     f"{c['label']} ({'sent to the wallet' if arrow == '←' else 'received from it' if arrow == '→' else 'both ways'})"
                     f" · {addr}", f"{coin} explorer label", "")
            job.hit("org", f"{c['label']} (explorer label)", f"label:{coin}:{c['label']}",
                    meta={"role": "label shown by the blockchain explorer, not a verified owner", "wallet": addr,
                          "chain": coin, "example_tx": c["txs"][0] if c["txs"] else ""})
        if labelled:
            job.log("[i] These labels come from the explorer, they are not proof of who owns the address. If one is a "
                    "regulated exchange, the police can ask it who its customer is: give them the full addresses and "
                    "transaction ids.", "head")


# ----------------------------------------------------------------------------------------------- chains
def btc(job: Job, a: str) -> None:
    d = _j(f"https://blockstream.info/api/address/{a}", timeout=15)
    cs, ms = d["chain_stats"], d["mempool_stats"]
    bal = fmt(cs["funded_txo_sum"] - cs["spent_txo_sum"], 8)
    txs = _j(f"https://blockstream.info/api/address/{a}/txs", timeout=15)
    times = [t["status"].get("block_time") for t in txs if t["status"].get("block_time")]
    job.table("Wallet", [["Chain", "Bitcoin"], ["Address", a], ["Balance", f"{bal} BTC"],
                         ["Received total", f"{fmt(cs['funded_txo_sum'], 8)} BTC"], ["Sent total", f"{fmt(cs['spent_txo_sum'], 8)} BTC"],
                         ["Transactions", cs["tx_count"]], ["Pending", ms["tx_count"]],
                         ["Latest activity", _day(max(times)) if times else None]])
    job.log(f"[+] {cs['tx_count']} transactions  ::  balance {bal} BTC", "ok")
    flows = Flows()
    rows = []
    for t in txs[:25]:
        ins = {v.get("prevout", {}).get("scriptpubkey_address") for v in t["vin"]} - {None}
        mine_in = a in ins
        sats_out: dict = {}
        for o in t["vout"]:
            sats_out[o.get("scriptpubkey_address")] = sats_out.get(o.get("scriptpubkey_address"), 0) + o.get("value", 0)
        delta_sats = sum(o.get("value", 0) for o in t["vout"] if o.get("scriptpubkey_address") == a) - \
            sum(v.get("prevout", {}).get("value", 0) for v in t["vin"] if v.get("prevout", {}).get("scriptpubkey_address") == a)
        if mine_in:
            for ad, v in sats_out.items():
                if ad and ad != a:
                    flows.add(ad, "out", v, "BTC", 8, tx=t["txid"])
        else:                                   # several inputs: who paid what is not knowable, count only
            for ad in ins:
                flows.add(ad, "in", 0, "BTC", 8, tx=t["txid"])
        rows.append([_day(t["status"].get("block_time")) + " UTC", f"{'+' if delta_sats >= 0 else ''}{fmt(delta_sats, 8)} BTC  ·  "
                     f"{len(t['vin'])} in / {len(t['vout'])} out  ·  tx {t['txid']}"])
    job.table(f"Latest transactions (newest {len(rows)} of {cs['tx_count']})", rows, key="txBTC")
    job.log("[i] Bitcoin: transactions with several inputs or outputs (change, batching) cannot be split per person; "
            "incoming amounts are therefore not attributed to a sender.", "dim")
    flows.report(job, "BTC", a)
    job.links("Explore", [{"label": "Blockstream", "url": f"https://blockstream.info/address/{a}"},
                          {"label": "OXT (graph)", "url": f"https://oxt.me/address/{a}"},
                          {"label": "Arkham", "url": f"https://intel.arkm.com/explorer/address/{a}"},
                          {"label": "Breadcrumbs", "url": f"https://www.breadcrumbs.app/reports/{a}"}])


def evm(job: Job, a: str) -> None:
    found_any = False
    for chain, base in EVM_CHAINS.items():
        job.check()
        try:
            d = _j(f"{base}/api/v2/addresses/{a}", timeout=15)
        except Exception:
            continue
        cnt = {}
        try:
            cnt = _j(f"{base}/api/v2/addresses/{a}/counters", timeout=15)
        except Exception as error:
            job.log(f"[~] {chain}: part of the history could not be read ({type(error).__name__}: {str(error)[:80]}): "
                    f"results below are INCOMPLETE", "warn")
        txn = int(cnt.get("transactions_count") or 0)
        tok = int(cnt.get("token_transfers_count") or 0)
        if not txn and not tok and chain != "Ethereum":
            continue
        found_any = True
        tags = [t.get("name") for t in ((d.get("metadata") or {}).get("tags") or []) if t.get("name")]
        native = NATIVE[chain]
        job.table(f"Wallet · {chain}", [["Address", a], ["Balance", f"{fmt(int(d.get('coin_balance') or 0), 18)} {native}"],
                                        ["Transactions", txn], ["Token transfers", tok],
                                        ["Contract", "yes" if d.get("is_contract") else "no"],
                                        ["Name / labels", ", ".join(filter(None, [d.get("name")] + tags))],
                                        ["Flagged as scam", "YES" if d.get("is_scam") else None]], key=f"w{chain}")
        job.log(f"[+] {chain}: {txn} transactions, {tok} token transfers{'  ::  ' + ', '.join(tags) if tags else ''}", "ok")
        if d.get("is_scam"):
            job.log(f"[!] {chain} explorer flags this address as a scam", "err")
        flows = Flows()
        rows = []

        def lab(x):
            return ", ".join(t.get("name") for t in ((x.get("metadata") or {}).get("tags") or []) if t.get("name")) \
                or x.get("name") or ""
        try:
            tr = _j(f"{base}/api/v2/addresses/{a}/token-transfers", params={"type": "ERC-20"}, timeout=20)
            for it in tr.get("items", [])[:50]:
                tokn = it.get("token") or {}
                total = it.get("total") or {}
                dec = int(total.get("decimals") if total.get("decimals") is not None else tokn.get("decimals") or 0)
                raw = int(total.get("value") or 0)
                contract = tokn.get("address_hash") or tokn.get("address") or ""
                key, asset = f"{chain}:{contract.lower()}", token_name(tokn.get("symbol"), contract)
                frm, to = it.get("from") or {}, it.get("to") or {}
                txh = it.get("transaction_hash") or it.get("tx_hash") or ""
                out = (frm.get("hash") or "").lower() == a.lower()
                other = to if out else frm
                flows.add(other.get("hash"), "out" if out else "in", raw, key, dec, lab(other), txh, asset)
                rows.append([_day(it.get("timestamp")) + " UTC", f"{'→' if out else '←'} {fmt(raw, dec)} {asset}  "
                             f"{'to' if out else 'from'} {other.get('hash', '')}  ·  tx {txh}"])
        except Exception as error:
            job.log(f"[~] {chain}: part of the history could not be read ({type(error).__name__}: {str(error)[:80]}): "
                    f"results below are INCOMPLETE", "warn")
        try:
            txs = _j(f"{base}/api/v2/addresses/{a}/transactions", timeout=20)
            for t in txs.get("items", [])[:50]:
                raw = int(t.get("value") or 0)
                frm, to = t.get("from") or {}, t.get("to") or {}
                out = (frm.get("hash") or "").lower() == a.lower()
                other = to if out else frm
                if (to.get("hash") or "").lower() != a.lower() and not out:
                    continue                    # an event that does not involve this address directly
                flows.add(other.get("hash"), "out" if out else "in", raw, native, 18, lab(other), t.get("hash") or "")
                if raw:
                    rows.append([_day(t.get("timestamp")) + " UTC", f"{'→' if out else '←'} {fmt(raw, 18)} {native}  "
                                 f"{'to' if out else 'from'} {other.get('hash', '')}  ·  tx {t.get('hash') or ''}"])
        except Exception as error:
            job.log(f"[~] {chain}: part of the history could not be read ({type(error).__name__}: {str(error)[:80]}): "
                    f"results below are INCOMPLETE", "warn")
        if rows:
            job.table(f"Latest transfers · {chain} (preview: newest 50 token + 50 native, not the full history)",
                      sorted(rows, reverse=True)[:60], key=f"t{chain}")
        flows.report(job, chain, a)
    if not found_any:
        job.log("[-] no activity on Ethereum, Base, Polygon or Arbitrum", "dim")
    job.links("Explore", [{"label": "Etherscan", "url": f"https://etherscan.io/address/{a}"},
                          {"label": "BscScan (BNB chain)", "url": f"https://bscscan.com/address/{a}"},
                          {"label": "Arkham", "url": f"https://intel.arkm.com/explorer/address/{a}"},
                          {"label": "MetaSleuth (flow graph)", "url": f"https://metasleuth.io/result/eth/{a}"},
                          {"label": "Breadcrumbs", "url": f"https://www.breadcrumbs.app/reports/{a}"}])


def trx(job: Job, a: str) -> None:
    d = _j(f"https://api.trongrid.io/v1/accounts/{a}", timeout=15).get("data") or []
    acc = d[0] if d else {}
    usdt = 0
    for t in acc.get("trc20", []) or []:
        for k, v in t.items():
            if k == "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t":
                usdt = int(v)
    job.table("Wallet", [["Chain", "TRON"], ["Address", a], ["TRX balance", f"{fmt(int(acc.get('balance') or 0), 6)} TRX"],
                         ["USDT balance", f"{fmt(usdt, 6)} USDT"], ["Created", _day(acc.get("create_time")) if acc else "never used"],
                         ["Latest activity", _day(acc.get("latest_opration_time")) if acc.get("latest_opration_time") else None]])
    job.log(f"[+] TRON  ::  {fmt(usdt, 6)} USDT  ::  created {_day(acc.get('create_time')) if acc else 'never'}", "ok")
    flows, rows = Flows(), []
    try:
        tr = _j(f"https://api.trongrid.io/v1/accounts/{a}/transactions/trc20", params={"limit": 100}, timeout=20)
        if not tr.get("success", True) or "data" not in tr:
            raise RuntimeError(str(tr.get("error") or "unexpected answer (rate limit?)"))
        for it in tr.get("data", []):
            info = it.get("token_info") or {}
            dec = int(info.get("decimals") if info.get("decimals") is not None else 0)
            raw = int(it.get("value") or 0)
            contract = info.get("address") or ""
            key, asset = f"TRON:{contract}", token_name(info.get("symbol"), contract)
            out = it.get("from") == a
            other = it.get("to") if out else it.get("from")
            flows.add(other, "out" if out else "in", raw, key, dec, tx=it.get("transaction_id") or "", display=asset)
            rows.append([_day(it.get("block_timestamp")) + " UTC", f"{'→' if out else '←'} {fmt(raw, dec)} {asset}  "
                         f"{'to' if out else 'from'} {other}  ·  tx {it.get('transaction_id') or ''}"])
    except Exception as error:
        job.log(f"[~] TRON: token history could not be read ({type(error).__name__}: {str(error)[:80]}): "
                f"results below are INCOMPLETE", "warn")
    if rows:
        job.table(f"Latest token transfers (preview: newest {len(rows)}, not the full history)", rows[:100], key="tTRX")
    flows.report(job, "TRX", a)
    job.links("Explore", [{"label": "Tronscan", "url": f"https://tronscan.org/#/address/{a}"},
                          {"label": "Arkham", "url": f"https://intel.arkm.com/explorer/address/{a}"},
                          {"label": "MetaSleuth (flow graph)", "url": f"https://metasleuth.io/result/tron/{a}"},
                          {"label": "Breadcrumbs", "url": f"https://www.breadcrumbs.app/reports/{a}"}])


def run(job: Job, target: str, opts: dict) -> None:
    a = target.strip()
    if ":" in a:                                       # "Polygon:0xabc…" from a graph pivot
        a = a.split(":", 1)[1].strip()
    kind = detect(a)
    if not kind:
        job.log("[!] not a wallet address I know (BTC, ETH / EVM, TRON, LTC, XRP, SOL)", "err")
        return
    job.log(f"[*] {kind} address  {a}", "head")
    job.hit("wallet", a, a, meta={"chain": kind})          # same id as the case target
    if kind == "BTC":
        btc(job, a)
    elif kind == "EVM":
        evm(job, a)
    elif kind == "TRX":
        trx(job, a)
    else:
        job.log(f"[i] {kind}: no free API without a key, use the explorers below", "warn")
        explorers = {"LTC": f"https://blockchair.com/litecoin/address/{a}", "XRP": f"https://xrpscan.com/account/{a}",
                     "SOL": f"https://solscan.io/account/{a}"}
        job.links("Explore", [{"label": "Explorer", "url": explorers[kind]},
                              {"label": "Arkham", "url": f"https://intel.arkm.com/explorer/address/{a}"}])
    res = net.search(f'"{a}"')
    if res:
        job.results("Where this address appears on the web", res[:30], a)
    job.links("Scam reports & reporting", [
        {"label": "Chainabuse (reports)", "url": f"https://www.chainabuse.com/address/{a}"},
        {"label": "Report it on Chainabuse", "url": "https://www.chainabuse.com/report"},
        {"label": "Google", "url": f'https://www.google.com/search?q="{a}"'},
    ])
