# TrackEye OSINT

An OSINT (open-source intelligence) workstation that runs locally, in black and white, with the TrackEye ASCII eye following the mouse from the corner of the screen.

Runs on **Windows** and **Linux** (and macOS), with Python 3.10 or newer.

## Installation

```
pip install -r requirements.txt
```

## Launch

| System | Command |
|---|---|
| Windows | double-click `start.bat`, or `python osint.py` |
| Linux / macOS | `chmod +x start.sh` then `./start.sh`, or `python3 osint.py` |

The interface opens in a window without an address bar (Edge, Chrome, Chromium or Brave, whichever is installed). Without a Chromium browser, it opens in the default browser. **F11** toggles full screen. Closing the window stops the application.

Options:

```
python osint.py --fullscreen   open straight in full screen
python osint.py --browser      open in your usual browser
python osint.py --no-eye       without the eye (pygame is then no longer needed)
python osint.py --no-window    server only, the address is printed in the terminal
```

## Modules

| Module | What it does | Sources |
|---|---|---|
| **Deep Search** | **the entry point**: give it a username or an email and TrackEye runs the investigation. A full scan of the starting point, then **automatic pivots**: every username and email **read on a profile** (never a guessed lead) is scanned in turn, wave after wave (1 to 3 levels, limited budget). Then **identity correlation**: accounts that share clues are grouped into *probable identities*, each clue shown with its weight (a link from one to the other +5, same profile picture compared by perceptual hash +4, same display name +2, near-identical bio +2, same location +1, same username +1). **Conflicts** (two names, two cities in one group) are flagged. **Account timeline** (dates read from the profiles, or computed from Discord, X and TikTok IDs). **Evidence captures**: screenshots of the main profiles taken by your browser (no session, empty profile), stored in the case with their SHA-256 | all the modules below, your browser in headless mode |
| **Username** | searches the username on thousands of sites, **reads the profiles it finds** (name, city, country, language, creation date, bio, avatar, links, other usernames), double-checks doubtful accounts, finds **Instagram, Facebook, Threads, LinkedIn and Reddit** through Google's index and, when the index does not know them, by **rendering the page in your browser** (headless, empty profile): the raw page is the same whether the account exists or not, the rendered page is not. Shows a **Major platforms** table (found / absent / could not be checked, never "absent" when the check could not run), searches archives and infostealer logs, suggests variants of the username. Adjustable depth: quick (500 sites), deep (1500), full (all) | **Maigret**, **Sherlock**, **WhatsMyName**, Google index (Serper) or Brave, 21 profile extractors (GitHub, TikTok, Instagram via Linktree, Telegram, X, YouTube, Snapchat, Twitch, Steam, Roblox, Duolingo…), Wayback Machine, Hudson Rock |
| **Person** | from a **first and last name**, plus if possible the **country**, the city and some **numbers** (birth year, age, area code…), finds even the usernames that do not look like the name (`jean_jcq22` for Jean Jacques): searches display names ("Jean Jacques", or "Jean" + 🇫🇷 / "France" on TikTok and Instagram), tries abbreviations on TikTok (`jcq`, `jacq`, `jj`… + numbers), then ranks every account found (display name, abbreviation in the username, flag, TikTok account country, city in the bio). Also tests likely email addresses and GitHub, and opens the directories | search engines, TikTok, profiles, Gravatar, GitHub, directories |
| **Email** | mail servers, Gravatar, GitHub accounts linked to commits, web mentions. With *sensitive sources* turned on: data breaches (breach names only), infostealer logs and the sites the address is registered on (without sending any email). **Holehe** and **user-scanner** can each be ticked on or off | DNS, Gravatar, GitHub, LeakCheck, Hudson Rock, **Holehe**, **user-scanner** |
| **Phone** | country, line type, carrier, web mentions in every format, reverse directories by country (Norway, France, Sweden…), scam reports | libphonenumber, 1881, Tellows… |
| **Wallet** | traces a crypto wallet: balance, history, counterparties, and above all the **exchanges** along the money trail (they are the ones the police can subpoena) | Bitcoin, Ethereum, Base, Polygon, Arbitrum, TRON (USDT) |
| **Photo** | EXIF metadata, GPS position on a map, ELA analysis of edits, links to reverse image search and to **PimEyes** face search (you upload the photo on their site) | Pillow, Nominatim, PimEyes |
| **Domain** | domain age (**warning if under a year old**), owner, certificates, tracking IDs shared with other sites, wallets and contacts published on the page, Wayback history, urlscan captures, other sites on the same server | DNS-over-HTTPS, RDAP, crt.sh, urlscan, HackerTarget |
| **IP** | geolocation, provider, network owner, reverse DNS | ip-api.com, RDAP |
| **Dorks** | runs every advanced query (profiles, scam reports, documents, contacts, pastebins) and sorts the results by category | search engine (see below) |
| **Framework** | a tree of OSINT tools, including a **Report a scam** branch (Norwegian police, Økokrim, Pharos, IC3, Action Fraud, Chainabuse) | — |
| **Case** | graph of the current case (clicking a node shows where it came from or runs a new search), a **Dossier** list view, and a **Brain** checkbox: the case as a 3D brain (targets in the middle, one lobe per kind of finding, rotate it with the mouse) | — |
| **Graphs** | charts of the current case from a side menu: countries, sources, kinds of finding, platforms, scans over time, trust, fields, decisions. Several forms: towers, stream, wheel, ribbon, hollow candles | the current case |

The **Identity** card at the top of the results groups everything found, field by field. A value seen on several sites is highlighted (×2, ×3…): it is the most reliable one.

The home page field recognises what you type on its own (username, first + last name, email, phone, wallet, domain, IP) and starts the right module. A username or an email starts a **Deep Search**.

## Case files

Every scan is saved as it runs into the **current case** (picker in the **Case** view, *+ New case* button to open another one). Cases are kept in a SQLite database, `~/.trackeye-osint/cases.db`, and survive closing the application.

- **Provenance of every item**: what was seen, where (source + link), by which scan, at what time (UTC), and with what status: *observed* (read on a source), *lead* (computed lead), *input* (typed by you), *legacy* (imported from the old browser-side case, without provenance).
- **Directed relations** (target → finding), with the observations that support them. In **Dossier** they can be confirmed or rejected: a reason is always required and stays in the timeline.
- **Attachments**: *Attach a file* keeps the original untouched, identified by its SHA-256 (two files with the same name stay distinct). Analysed photos are added automatically.
- **Notes** and the case's full **timeline**.
- **Export report**: an HTML report (observed facts, open hypotheses, decisions, attachments, timeline) + a **`.zip` archive** of the case with the original files. On another computer, *Import a case export* rebuilds the case and checks every file against its SHA-256 (an altered archive is refused).
- **Redacted version**: hides, as chosen, emails/phones, names, links, amounts and file names. It never contains the graph image (its labels are not redacted) nor the archive. With "hide names", the notes, the reasons for decisions and the case name are removed entirely: a freely typed name cannot be detected reliably. The **Preview** button shows exactly what will be exported.
- The old case kept in the browser is offered for import once, into a separate case marked *legacy*.

## Community sources

- **WhatsMyName** (https://github.com/WebBreacher/WhatsMyName, © Micah Hoffman and contributors, CC BY-SA 4.0 license): about 580 sites, each checked with two markers (response code **and** page text), so very few false positives (zero on a made-up username in our tests). The list is downloaded from its official repository and kept in `~/.trackeye-osint/wmn-data.json` (updated once a day); it is not shipped with TrackEye. Sites the list flags as behind an anti-bot service are not probed: they are offered as links to check by hand.
- **Holehe**: probes go out 8 at a time; only real "too many requests" answers are retried, more slowly. Sites behind an anti-bot wall, with no answer, or whose probe no longer works are counted separately, never as "not registered", and the first ones are offered as links to check by hand.
- **user-scanner**: Holehe is no longer maintained (last release in 2023) and many of its probes no longer understand the sites. [user-scanner](https://github.com/kaifcodec/user-scanner), which is maintained, tests the address on ~170 more sites (sign-up or login forms), 25 at a time and alongside Holehe (the scan takes as long as the slower of the two, not the sum), 20 s max per site, each site in its own thread (a stuck module no longer makes the others time out), with the same second pass for "too many requests". Its "loud" modules (those that would make the site email the target) are never run. A site found by both tools is counted once.

TrackEye does not get around any protection (no IP rotation, no browser impersonation to fool an anti-bot, no captcha solving): a site that refuses scripts is reported as not checked.

## Web search key (free, strongly recommended)

Google, Bing and DuckDuckGo block automated searches. Without a key, the "web" parts (mentions, dorks, person search) often come back empty and open in the browser instead. With a free key, the results arrive directly in the application.

In the application: **Settings** button at the top, then paste one of these two keys:

- **Brave Search API**: https://api-dashboard.search.brave.com/register (2,000 free requests per month)
- **Serper.dev** (Google results): https://serper.dev/signup (2,500 free requests)

Without a key, Instagram, Facebook, Threads, LinkedIn and Reddit are marked "could not be checked". With a key, a username costs at most 10 requests (2 per network, the second only if the first finds nothing).

The keys stay on the computer, in `~/.trackeye-osint/config.json`.

## Scammed?

1. Keep every piece of evidence: screenshots, usernames, numbers, wallet addresses, transaction IDs.
2. In **Wallet**, enter the address the money went to: if an exchange (Binance, Coinbase, Kraken…) shows up along the trail, it knows its customer's identity.
3. File a police report (the *Report a scam* branch of the Framework) with these details: only the police can obtain the identity from the exchange or the carrier.

## Security, privacy and reliability

- **Locked-down local server**: it only listens on 127.0.0.1, refuses any foreign host name (protection against DNS rebinding) and requires a session cookie drawn at random at every launch for all data routes. Other websites therefore cannot query it, and write requests coming from another origin are refused.
- **Sensitive sources off by default** (Settings): breach and infostealer indexes, Holehe and user-scanner probes, testing guessed email addresses. Turn them on only with a legitimate reason. Even when on, the app never displays a password.
- **What goes out to the Internet is visible and chosen**: the Domain module only visits the site if *visit the site* is ticked (the site then sees your IP). Avatars, captures and maps stay as buttons until you load them, unless set otherwise. Photos are not sent to a geocoding service. No fonts or icons are loaded from Google. The map library (Leaflet) is only loaded when a map is shown: from `osint_app/web/vendor/leaflet/` if you put `leaflet.js` and `leaflet.css` there (fully local), otherwise from unpkg, checked against its hash.
- **Honest results**: "✓" means the profile page was read, not that we know who runs the account. Two engines finding the same page do not count as a confirmation (same address, same test): only the username read on the page confirms it. Person candidates are ranked **leads**, not identifications. A value only counts as seen twice if two different sites show it. A blocked or rate-limited source is reported as "INCOMPLETE" instead of passing for an empty result.
- **Exact crypto**: amounts as integers per asset, a token being identified by its network and the full address of its contract (two tokens with the same symbol are never added together), full transaction IDs, explorer labels shown as labels and not as the owner.
- **Probable identities, not identifications**: a group of accounts from Deep Search is a hypothesis with its clues and conflicts, presented as such in the interface and in the report (*Probable identities* section). Evidence captures have their own section (*Evidence captures*) and are in the attachments with the same SHA-256.
- **Inert reports**: generated by the server from the case data, with no script and no remote loading, unique names. They only open when you ask.

Tests (offline, standard library):

```
python -m unittest discover -s tests -v
```

## How it is built

```
osint.py              launcher: checks dependencies, starts the server, opens the window
trackEye.py           the ASCII eye (copy of the TrackEye project)
osint_app/
  server.py           local HTTP server (127.0.0.1 only) + JSON API
  jobs.py             each scan runs in a thread, results stream live (Server-Sent Events)
  store.py            case files: SQLite database, provenance, attachments, archives
  report.py           HTML reports, full or redacted
  eye.py              computes the eye and streams it to the page as MJPEG (30 frames/s)
  identity.py         identity correlation: weighted clues, profile picture hashes, groups, conflicts, timeline
  idtime.py           creation dates computed from Discord, X and TikTok IDs
  capture.py          local headless browser (empty profile): evidence captures and rendered pages
  browser.py          finds Edge, Chrome, Brave or Chromium
  net.py              HTTP requests, DNS-over-HTTPS, web search (Brave / Serper), clue extraction
  scans/              deep (Deep Search: pivots + correlation + captures), indexed (Instagram, Facebook, Threads,
                      LinkedIn, Reddit), username (Maigret + Sherlock + WhatsMyName), profiles (extractors), person,
                      email (Holehe + user-scanner), phone, crypto, dorks, photo, network (domain + IP)
  web/                the interface: index.html, style.css, app.js, graph.js, framework.js, fx.js
```

The interface is a web page served locally. Nothing is reachable from another computer. It needs the Internet to query the sites, and to load the map.

## Use

Public sources only, and only on targets you have the right to look into (yourself, an exercise, a consenting target). What the tool finds are leads, not proof: an account with the same username does not necessarily belong to the same person.

## License

[MIT](LICENSE).
