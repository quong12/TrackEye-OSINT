/* TrackEye OSINT :: the page. Routing, the event stream, the modules, the eye, the boot sequence. */
"use strict";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const h = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
let STATUS = {};

/* ======================================================================== modules */
const MODS = {
  deep: { n: "00", title: "Deep Search", color: "var(--c-deep)", ph: "a username or an email address", btn: "Investigate",
    a: "One identifier in. An investigation out.", b: "Full scan, then every username and email read on a profile is scanned in turn. Accounts are grouped into probable identities, with the clues.",
    note: () => "Recursive pivots · identity correlation (same picture, cross-links, names, bios) · account timeline · conflicts · evidence screenshots kept in the case",
    path: "deep", foundL: "findings", doneL: "checks" },
  username: { n: "01", title: "Username", color: "var(--c-username)", ph: "username, e.g. torvalds", btn: "Investigate",
    a: "One pseudonym, thousands of websites.", b: "Maigret + Sherlock, profile extraction, archives, leaks and web mentions.",
    note: () => `Maigret ${STATUS.maigret_sites || "3000"} sites · Sherlock ${STATUS.sherlock_sites || 400} · WhatsMyName ~580 · 21 profile extractors · Wayback · infostealer logs`,
    path: "maigret", foundL: "findings", doneL: "checks" },
  person: { n: "02", title: "Person", color: "var(--c-person)", ph: "", btn: "Search",
    a: "A real name, turned into usernames, emails and records.", b: "Username and email guesses checked live, name-matched profiles, directories, web.",
    note: () => "Finds usernames that do not spell the name (jean_jcq22): display-name search, the country's flag, abbreviations, numbers.", path: "people", foundL: "findings", doneL: "checks" },
  email: { n: "03", title: "Email", color: "var(--c-email)", ph: "name@example.com", btn: "Investigate",
    a: "An address opens more doors than it should.", b: "Breaches, infostealer logs, GitHub commits, Gravatar, then Holehe and user-scanner on every site.",
    note: () => `LeakCheck · Hudson Rock · Gravatar · Holehe ${STATUS.holehe_sites || 100} + user-scanner ${STATUS.userscanner_sites || 170} sites · no email is sent`, path: "email", foundL: "findings", doneL: "websites" },
  phone: { n: "04", title: "Phone", color: "var(--c-phone)", ph: "+47 912 34 567", btn: "Investigate",
    a: "A number carries its country, its line type and its carrier.", b: "libphonenumber, web mentions in every format, reverse directories, scam reports.",
    note: () => "Without a + prefix the number is read as French.", path: "phoneinfo", foundL: "findings", doneL: "checks" },
  crypto: { n: "05", title: "Wallet", color: "var(--c-wallet)", ph: "BTC, ETH, USDT (TRC20) address …", btn: "Trace",
    a: "Money leaves a trail. Exchanges know their customers.", b: "Balance, history, counterparties and labelled exchange wallets on 6 chains.",
    note: () => "Bitcoin · Ethereum · Base · Polygon · Arbitrum · TRON (USDT). The exchange in the trail is who police can ask.", path: "chain", foundL: "findings", doneL: "checks" },
  photo: { n: "06", title: "Photo", color: "var(--c-photo)", ph: "", btn: "Choose a photo",
    a: "A picture can say where and when it was taken.", b: "EXIF metadata, GPS position, camera, retouch detection.",
    note: () => "JPEG straight from a camera or phone works best. Social networks strip metadata.", path: "exif", foundL: "findings", doneL: "checks" },
  domain: { n: "07", title: "Domain", color: "var(--c-domain)", ph: "example.com", btn: "Investigate",
    a: "Every website leaves records behind.", b: "Age, owner, certificates, trackers shared with other sites, archives, scam signals.",
    note: () => "DNS over HTTPS · RDAP · crt.sh · urlscan · Wayback · reverse IP · page clues", path: "harvester", foundL: "findings", doneL: "checks" },
  ip: { n: "08", title: "IP address", color: "var(--c-ip)", ph: "8.8.8.8  (empty = your own IP)", btn: "Locate",
    a: "An address says who carries the traffic.", b: "Provider, city, network owner and reverse DNS.",
    note: () => "Geolocation is the provider's location, usually a city, never a home.", path: "geoip", foundL: "findings", doneL: "checks" },
  dorks: { n: "09", title: "Dorks", color: "var(--c-username)", ph: "a name, a nickname, a number, an email", btn: "Search all",
    a: "Search engines index far more than they show.", b: "Every dork runs for you, results sorted by category.",
    note: () => STATUS.search_key ? "Search API key set · results come back here" : "No search API key yet: add a free one in Settings for reliable results.",
    path: "dorks", foundL: "results", doneL: "queries" },
};
const STATE = {};
const JOB_MOD = {};

function buildModule(name) {
  const m = MODS[name], view = $(`#view-${name}`), st = (STATE[name] = { name, view, found: 0, done: 0, total: 0, blocks: {} });
  view.style.setProperty("--mc", m.color);
  view.appendChild($("#tpl-module").content.cloneNode(true));
  $(".mod-index", view).innerHTML = `${m.n} / <b>${m.path.toUpperCase()}</b>`;
  $(".mod-title", view).innerHTML = `<span class="tt">${m.title}</span><span class="dot">.</span>`;
  $(".sub-a", view).textContent = m.a;
  $(".sub-b", view).textContent = m.b;
  $(".run-note", view).textContent = m.note();
  $(".st-found-l", view).textContent = m.foundL;
  $(".st-done-l", view).textContent = m.doneL;
  $(".term-path", view).innerHTML = `~/trackeye/<b>${m.path}</b> $`;
  const input = $("input", view), btn = $(".run-btn", view);
  input.placeholder = m.ph;
  btn.textContent = m.btn;
  st.input = input; st.btn = btn;
  st.term = $(".term-body", view); st.results = $(".results", view); st.bar = $(".bar", view);
  if (name === "photo") buildPhoto(st);
  if (name === "person") buildPerson(st);
  if (name === "username") {
    st.depth = h("select", "depth");
    st.depth.innerHTML = `<option value="quick">quick · 500</option><option value="deep">deep · 1500</option><option value="full">full · all</option>`;
    st.depth.title = "How many Maigret sites to check";
    btn.before(st.depth);
  }
  if (name === "deep") {
    st.depth = h("select", "depth");
    st.depth.innerHTML = `<option value="1">pivots · 1 level</option><option value="2" selected>pivots · 2 levels</option><option value="3">pivots · 3 levels</option><option value="0">no pivot</option>`;
    st.depth.title = "How far to follow what is found: 1 = the usernames and emails read on the first profiles, 2 = and those found from them...";
    btn.before(st.depth);
    const lab = h("label", "opt");
    lab.innerHTML = `<input type="checkbox" checked> capture evidence`;
    lab.title = "Screenshots of the main profiles by your browser (headless, empty profile), kept in the case with their SHA-256. The sites see your IP address, as with any scan.";
    st.capture = $("input", lab);
    btn.before(lab);
  }
  if (name === "domain") {
    const lab = h("label", "opt");
    lab.innerHTML = `<input type="checkbox"> visit the site`;
    lab.title = "Reads the site's pages (contacts, wallets, trackers). The site will see your IP address.";
    st.visit = $("input", lab);
    btn.before(lab);
  }
  if (name === "email") {
    st.tools = {};
    for (const [key, label, tip] of [
      ["holehe", "holehe", "Holehe: 'forgot password' probes on about 120 sites. No longer maintained, many probes are out of date."],
      ["userscanner", "user-scanner", "user-scanner: sign-up / login checks on about 170 more sites. Maintained."]]) {
      const lab = h("label", "opt");
      lab.innerHTML = `<input type="checkbox"> ${label}`;
      lab.title = tip + " Needs the sensitive sources (Settings). No email is sent to the address.";
      const box = $("input", lab);
      box.checked = localStorage.getItem("trackeye.email." + key) !== "0";
      box.addEventListener("change", () => localStorage.setItem("trackeye.email." + key, box.checked ? "1" : "0"));
      st.tools[key] = box;
      btn.before(lab);
    }
  }
  if (name === "dorks") {
    st.dorkList = h("div", "dork-list");
    view.appendChild(st.dorkList);
  }
  $(".run-form", view).addEventListener("submit", (e) => {
    e.preventDefault();
    if (st.running) return stop(name);
    if (name === "photo") return st.file.click();
    run(name, input.value, name === "person" ? { fromForm: true } : {});
  });
}

const COUNTRIES = [["FR", "France"], ["BE", "Belgique"], ["CH", "Suisse"], ["CA", "Canada"], ["LU", "Luxembourg"],
  ["MA", "Maroc"], ["DZ", "Algérie"], ["TN", "Tunisie"], ["SN", "Sénégal"], ["CI", "Côte d'Ivoire"], ["NO", "Norge"],
  ["SE", "Sverige"], ["DK", "Danmark"], ["FI", "Suomi"], ["GB", "UK"], ["IE", "Ireland"], ["US", "USA"],
  ["DE", "Deutschland"], ["NL", "Nederland"], ["ES", "España"], ["PT", "Portugal"], ["IT", "Italia"], ["PL", "Polska"],
  ["RO", "România"], ["TR", "Türkiye"]];
function buildPerson(st) {
  const field = $(".field", st.view);
  st.input.placeholder = "First name";
  st.input.classList.add("f-first");
  st.last = h("input", "f-last"); st.last.placeholder = "Last name";
  st.city = h("input", "f-city"); st.city.placeholder = "City / country (optional)";
  [st.last, st.city].forEach((i) => { i.autocomplete = "off"; i.spellcheck = false; });
  st.born = h("input", "f-born"); st.born.placeholder = "Numbers";
  st.born.title = "Birth year, age, département or any number they might put in a username (e.g. 2002, 22)";
  st.country = h("select", "depth country");
  st.country.title = "Country: looks for its flag and its name next to the first name, and ranks accounts registered there";
  st.country.innerHTML = `<option value="">country</option>` + COUNTRIES.map(([c, n]) =>
    `<option value="${c}">${String.fromCodePoint(...[...c].map((x) => 0x1f1e6 + x.charCodeAt(0) - 65))} ${n}</option>`).join("");
  [st.last, st.city, st.born].forEach((i) => { i.autocomplete = "off"; i.spellcheck = false; });
  st.input.after(st.last, st.city, st.born);
  st.btn.before(st.country);
  field.classList.add("multi");
}

function buildPhoto(st) {
  const form = $(".run-form", st.view);
  $("input", form).remove();
  const field = $(".field", form);
  field.style.justifyContent = "space-between";
  field.prepend(h("span", "detect", "jpg · png · heic · tiff"));
  st.file = h("input"); st.file.type = "file"; st.file.accept = "image/*"; st.file.hidden = true;
  form.appendChild(st.file);
  const drop = h("div", "drop");
  drop.innerHTML = `<div class="drop-msg"><b>Drop a photo here</b><span>or click to choose a file</span></div><div class="scan"></div><div class="reticle"></div>`;
  $(".mod-hero", st.view).after(drop);
  drop.style.marginBottom = "3vh";
  st.drop = drop;
  drop.addEventListener("click", () => !st.running && st.file.click());
  st.file.addEventListener("change", () => st.file.files[0] && uploadPhoto(st.file.files[0]));
  ["dragenter", "dragover"].forEach((t) => st.view.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((t) => st.view.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  st.view.addEventListener("drop", (e) => { const f = e.dataTransfer.files[0]; if (f) uploadPhoto(f); });
}

/* ======================================================================== running a scan */
function resetModule(st, target) {
  st.found = st.done = st.total = 0;
  st.blocks = {};
  st.accounts = null; st.map = null; st.leads = null; st.blockN = 0;
  st.facts = null; st.accByUrl = {}; st.children = {};
  st.term.innerHTML = "";
  st.results.innerHTML = "";
  st.bar.style.width = "0%";
  st.target = target;
  st.t0 = performance.now();
  setRunning(st, true);
  updateStats(st);
  clearInterval(st.timer);
  st.timer = setInterval(() => updateStats(st), 100);
}

function setRunning(st, on) {
  st.running = on;
  st.view.classList.toggle("running", on);
  $(`#nav a[data-go="${st.name}"]`).classList.toggle("busy", on);
  st.btn.textContent = on ? "Stop" : MODS[st.name].btn;
  st.btn.classList.toggle("stop", on);
  $(".st-state-t", st.view).textContent = on ? "scanning" : st.endText || "idle";
}

function updateStats(st) {
  $(".st-found", st.view).textContent = st.found;
  $(".st-done", st.view).textContent = st.total ? `${st.done}/${st.total}` : st.done;
  const secs = st.running ? (performance.now() - st.t0) / 1000 : st.seconds || 0;
  $(".st-time", st.view).textContent = secs.toFixed(1);
}

async function run(name, target, opts = {}) {
  target = target.trim();
  const st = STATE[name];
  const options = { ...opts };
  if (name === "person") {
    if (opts.fromForm) {
      options.first = st.input.value.trim(); options.last = st.last.value.trim(); options.city = st.city.value.trim();
      options.country = st.country.value; options.born = st.born.value.trim();
    } else {                                       // a pivot or the home box: "First Last"
      const parts = target.split(/\s+/);
      options.first = parts.length > 1 ? parts.slice(0, -1).join(" ") : parts[0] || "";
      options.last = parts.length > 1 ? parts[parts.length - 1] : "";
      options.city = ""; options.country = st.country.value; options.born = "";
    }
    delete options.fromForm;
    st.input.value = options.first; st.last.value = options.last; st.city.value = options.city; st.born.value = options.born;
    target = [options.first, options.last].filter(Boolean).join(" ");
  }
  if (name === "username") options.depth = st.depth.value;
  if (name === "deep") { options.pivots_depth = +st.depth.value; options.capture = st.capture.checked; options.depth = "quick"; }
  if (name === "domain") options.visit = st.visit.checked;
  if (name === "email") { options.holehe = st.tools.holehe.checked; options.userscanner = st.tools.userscanner.checked; }
  if (!target && name !== "ip") { FX.toast("Type a target first"); st.input.focus(); return; }
  if (st.running) return;
  if (name !== "person") st.input.value = target;
  if (name === "dorks") renderDorks(st, target);
  resetModule(st, target || "my IP");
  st.endText = "";
  termLine(st, `$ ${MODS[name].path} ${target}`, "head");
  try {
    const r = await post("/api/scan", { module: name, target, options, case_id: Cases.id });
    if (r.error) throw new Error(r.error);
    st.job = r.id;
    st.caseId = r.case_id;
    st.rootId = Case.addTarget(name, target || "my IP");
    adopt(r.id, name);
  } catch (e) {
    termLine(st, `[!] ${e.message}`, "err");
    setRunning(st, false);
  }
}

async function uploadPhoto(file) {
  const st = STATE.photo;
  if (st.running) return;
  go("photo");
  resetModule(st, file.name);
  st.endText = "";
  const url = URL.createObjectURL(file);
  st.drop.innerHTML = `<img class="preview" src="${url}"><div class="scan"></div><div class="reticle"></div>`;
  termLine(st, `$ exif ${file.name}`, "head");
  try {
    const r = await fetch("/api/photo", { method: "POST", body: file,
      headers: { "Content-Type": file.type || "application/octet-stream", "X-Filename": encodeURIComponent(file.name),
                 "X-Case": Cases.id } }).then((x) => x.json());
    if (r.error) throw new Error(r.error);
    st.job = r.id;
    st.caseId = r.case_id;
    st.rootId = Case.addTarget("photo", file.name);
    adopt(r.id, "photo");
  } catch (e) {
    termLine(st, `[!] ${e.message}`, "err");
    setRunning(st, false);
  }
}

function stop(name) {
  const st = STATE[name];
  if (st.job) post(`/api/jobs/${st.job}/cancel`, {});
  termLine(st, "[x] stopping ...", "warn");
}

/* ======================================================================== the event stream */
const ORPHANS = {};                               // events that arrive before the page knows the job
function adopt(id, name) {
  JOB_MOD[id] = name;
  (ORPHANS[id] || []).forEach((ev) => handle(STATE[name], ev));
  delete ORPHANS[id];
}
function connect() {
  const es = new EventSource("/api/events?since=-1");
  es.onmessage = (msg) => {
    const ev = JSON.parse(msg.data);
    const name = JOB_MOD[ev.job];
    if (name) handle(STATE[name], ev);
    else (ORPHANS[ev.job] = ORPHANS[ev.job] || []).push(ev);
  };
}

const pending = new Map();                         // log lines are written once per frame
function termLine(st, text, level = "info") {
  if (!pending.has(st)) pending.set(st, []);
  pending.get(st).push([text, level]);
}
function flushTerm() {
  pending.forEach((lines, st) => {
    const frag = document.createDocumentFragment();
    for (const [text, level] of lines.slice(-400)) frag.appendChild(h("div", `l-${level}`, text));
    const stick = st.term.scrollHeight - st.term.scrollTop - st.term.clientHeight < 60;
    st.term.appendChild(frag);
    while (st.term.childElementCount > 700) st.term.firstElementChild.remove();
    if (stick) st.term.scrollTop = st.term.scrollHeight;
  });
  pending.clear();
  requestAnimationFrame(flushTerm);
}
requestAnimationFrame(flushTerm);

function handle(st, ev) {
  if (st.name === "deep" && ev.job !== st.job) return handleChild(st, ev);
  switch (ev.type) {
    case "child": st.children[ev.child] = ev; adopt(ev.child, "deep"); break;
    case "identity": addIdentity(st, ev); break;
    case "capture": addCapture(st, ev); break;
    case "log":
      termLine(st, ev.text, ev.level);
      if (!st.total) st.done++;                    // modules without a progress bar count their checks
      break;
    case "progress":
      st.done = ev.done; st.total = ev.total;
      st.bar.style.width = `${(100 * ev.done / Math.max(1, ev.total)).toFixed(1)}%`;
      break;
    case "hit": addHit(st, ev); break;
    case "table": addTable(st, ev); break;
    case "links": addLinks(st, ev.title, ev.items); break;
    case "map": addMap(st, ev); break;
    case "image": addImage(st, ev); break;
    case "fact": addFact(st, ev); break;
    case "results": addResults(st, ev); break;
    case "verify": verifyAccount(st, ev); break;
    case "end":
      st.seconds = ev.seconds;
      st.endText = ev.status === "done" ? `done · ${ev.hits} findings` : ev.status;
      setRunning(st, false);
      st.bar.style.width = "100%";
      updateStats(st);
      clearInterval(st.timer);
      if (ev.status === "done") FX.toast(`${MODS[st.name].title}: ${st.found} found in ${ev.seconds}s`);
      if (st.blocks.leads) st.results.appendChild(st.blocks.leads);   // evidence first, pivots after
      $$(".block-h i", st.results).forEach((i, n) => (i.textContent = String(n + 1).padStart(2, "0")));
      if (!st.results.children.length) st.results.appendChild(h("div", "empty", "Nothing found."));
      if (st.caseId === Cases.id) Cases.reload();        // the saved case is the reference: re-read it
      break;
  }
}

/* Deep Search: the child scans (the start and every pivot) speak through the Deep view. Only what helps
   following the investigation is shown; everything is in the case anyway. */
function handleChild(st, ev) {
  const c = st.children[ev.job];
  if (!c) return;
  const tag = c.depth ? `[${c.target}] ` : "";
  switch (ev.type) {
    case "log":
      if (ev.level !== "dim" || !c.depth) termLine(st, (c.depth ? "    " : "") + tag + ev.text, ev.level);
      st.done++;
      break;
    case "hit":
      if (ev.kind === "account") addHit(st, { ...ev, meta: { ...ev.meta, via: c.depth ? `pivot ${c.target}` : ev.meta.via } });
      else st.found++;
      break;
    case "fact": if (!c.depth) addFact(st, ev); break;
    case "table": if (ev.title === "Major platforms") addTable(st, { ...ev, key: `mp:${c.target}`, title: `Major platforms · ${c.target}` }); break;
    case "image": if (!c.depth) addImage(st, ev); break;
  }
}

function addIdentity(st, ev) {
  const b = block(st, "identities", "Probable identities", "hypotheses, with their clues");
  if (!st.idents) { st.idents = h("div", "idents"); b.appendChild(st.idents); b.parentNode.insertBefore(b, b.parentNode.firstChild); }
  const card = h("div", `ident ${ev.confidence}`);
  const pic = h("div", "pic");
  if (ev.avatar) pic.appendChild(remoteImg(ev.avatar, "", "profile picture")); else pic.textContent = "no picture";
  const head = h("h4");
  head.append(h("span", "", `Identity ${ev.n}`), h("span", `conf ${ev.confidence}`, `${ev.confidence} confidence`),
    h("em", "", `score ${ev.score} · ${ev.accounts.length} accounts`));
  const accs = h("div", "accs");
  for (const a of ev.accounts) {
    const l = h("a");
    l.append(document.createTextNode(a.site + " "), h("i", "", a.handle ? "@" + a.handle : ""));
    l.title = a.url + (a.name ? `\n${a.name}` : "") + (a.depth ? `\nfound by a pivot (level ${a.depth})` : "");
    l.addEventListener("click", () => openExternal(a.url));
    accs.appendChild(l);
  }
  const dl = h("dl", "kv");
  for (const [field, vals] of Object.entries(ev.attributes || {})) {
    dl.appendChild(h("dt", "", field));
    dl.appendChild(h("dd", "", vals.map(([v, sites]) => `${v}  (${sites.join(", ")})`).join("\n")));
  }
  const why = h("ul");
  for (const e of ev.evidence) { const li = h("li"); li.append(h("b", "", `+${e.weight}`), document.createTextNode(" " + e.text)); why.appendChild(li); }
  card.append(pic, head, accs, why);
  if (ev.conflicts && ev.conflicts.length) {
    const cf = h("ul", "conf");
    ev.conflicts.forEach((t) => cf.appendChild(h("li", "", t)));
    card.appendChild(cf);
  }
  if (dl.childElementCount) card.appendChild(dl);
  card.title = "A hypothesis: these accounts share the clues listed. It is not an identification.";
  st.idents.appendChild(card);
}

function addCapture(st, ev) {
  const b = block(st, "captures", "Evidence captures", "saved in the case · click to download");
  if (!st.caps) { st.caps = h("div", "caps"); b.appendChild(st.caps); }
  const a = h("a", "", `${ev.site}  ·  sha256 ${String(ev.sha).slice(0, 12)}…`);
  a.href = `/api/cases/${encodeURIComponent(ev.case)}/files/${encodeURIComponent(ev.sha)}`;
  a.title = `${ev.url}\ncaptured ${ev.utc} UTC by your browser (headless, empty profile)\nsha256 ${ev.sha}`;
  st.caps.appendChild(a);
}

function block(st, key, title, extra = "") {
  if (st.blocks[key]) return st.blocks[key];
  $(".empty", st.results)?.remove();
  const b = h("div", "block");
  st.blockN = (st.blockN || 0) + 1;
  b.innerHTML = `<div class="block-h"><i>${String(st.blockN).padStart(2, "0")}</i><h3></h3><em>${extra}</em></div>`;
  $("h3", b).textContent = title;
  st.results.appendChild(b);
  st.blocks[key] = b;
  return b;
}

/* remote content (avatars, screenshots, map tiles) is only fetched when the user allows it: loading it
   tells the third-party server what is being looked at. */
const Remote = {
  get on() { try { return localStorage.getItem("trackeye.remote") === "1"; } catch (e) { return false; } },
  set on(v) { try { localStorage.setItem("trackeye.remote", v ? "1" : "0"); } catch (e) { /* fine */ } },
};
function hostOf(u) { try { return new URL(u).hostname.replace(/^www\./, ""); } catch (e) { return ""; } }
function remoteImg(src, cls, alt) {
  const safe = /^https:\/\//i.test(src) || /^\/media\/m\d+$/.test(src) || /^data:image\/png;base64,/.test(src);
  if (!safe) return h("span", "caption", "(image not shown: unexpected address)");
  if (src.startsWith("/") || src.startsWith("data:") || Remote.on) {
    const img = h("img", cls); img.src = src; img.alt = alt || ""; img.loading = "lazy"; img.referrerPolicy = "no-referrer";
    return img;
  }
  const b = h("button", "chip remote-load", `load image from ${hostOf(src)}  ↓`);
  b.title = "The image stays on the remote server until you ask for it (loading it tells that server what you look at).";
  b.addEventListener("click", (e) => { e.stopPropagation(); const img = h("img", cls); img.src = src; img.referrerPolicy = "no-referrer"; b.replaceWith(img); });
  return b;
}

function addHit(st, ev) {
  st.found++;
  if (st.caseId === Cases.id) Case.addHit(st.rootId,{ kind: ev.kind, label: ev.label, value: ev.value, url: ev.url, meta: ev.meta, pivot: ev.pivot }, st.name);
  if (ev.kind === "account") {
    const b = block(st, "accounts", "Accounts", "");
    if (!st.accounts) { st.accounts = h("div", "accounts"); b.appendChild(st.accounts); }
    const a = h("a", "acc");
    const host = ev.meta.host || (() => { try { return new URL(ev.url).hostname; } catch (e) { return ""; } })();
    a.innerHTML = `<i class="mono"></i><div><b></b><span></span></div><em></em>`;
    $(".mono", a).textContent = (host.replace(/^www\./, "")[0] || "?").toUpperCase();
    $("b", a).textContent = ev.label;
    $("span", a).textContent = ev.meta.recovery || ev.meta.phone ? [ev.meta.recovery, ev.meta.phone].filter(Boolean).join(" · ") : ev.url.replace(/^https?:\/\//, "");
    if (ev.meta.recovery || ev.meta.phone) $("span", a).classList.add("rec");
    $("em", a).textContent = ev.meta.lead ? `lead ${ev.meta.score ?? ""}` : ev.meta.verified ? "✓" : ev.meta.indexed ? "✓ index" : ev.meta.via ? String(ev.meta.via).split(/[ ,]/)[0] : "";
    if ((ev.meta.verified || ev.meta.indexed) && !ev.meta.lead) a.classList.add("ok");
    a.title = `${ev.url}${ev.meta.via ? "\nfound by " + ev.meta.via : ""}` +
      (ev.meta.lead ? `\nLEAD, not an identification: ${ev.meta.why || ""}`
        : ev.meta.verified ? "\n✓ = the profile page was read (the account exists). It says nothing about who runs it."
        : ev.meta.indexed ? `\n✓ index = ${ev.meta.engine || "the search engine"} has this profile in its index (it existed at the last crawl; the page itself is walled when logged out). Seen at: ${ev.meta.evidence || ev.url}. It says nothing about who runs it.` : "");
    st.accByUrl[ev.url] = a;
    a.addEventListener("click", () => openExternal(ev.url));
    st.accounts.appendChild(a);
    $("em", b).textContent = `${st.accounts.childElementCount}`;
  } else {
    const b = block(st, "leads", "Leads", "click to pivot");
    if (!st.leads) { st.leads = h("div", "chips"); b.appendChild(st.leads); }
    const c = chip(ev.label, ev.kind, ev.pivot);
    c.addEventListener("click", () => ev.pivot ? pivot(ev.pivot, ev.value) : ev.url ? openExternal(ev.url) : go("case"));
    st.leads.appendChild(c);
  }
}

function verifyAccount(st, ev) {
  const a = st.accByUrl && st.accByUrl[ev.url];
  if (!a) return;
  a.classList.toggle("ok", ev.ok);
  a.classList.toggle("fp", !ev.ok);
  $("em", a).textContent = ev.ok ? "✓" : "?";
  if (ev.ok) a.title += "\n✓ = a profile page answered for this name (the account exists). It says nothing about who runs it.";
  else { a.title += "\nunclear: the page does not look like a profile for this name (possible false positive)"; st.accounts.appendChild(a); }
}

/* observed details: every attribute read somewhere, grouped by field, with where it was seen.
   A value counts as seen twice only when two different websites show it (not two tools reading one page). */
const FACT_ORDER = ["Name", "Location", "Country", "Language", "Email", "Phone", "Other username", "Link", "Created",
  "Domain age", "First seen online", "Bio", "Crypto wallet", "Exchange in the money trail", "Breach", "Infostealer",
  "Archived profile", "Avatar"];
function addFact(st, ev) {
  const b = block(st, "facts", "Observed details", "");
  if (!st.facts) {
    st.facts = { box: h("div", "facts"), rows: {}, n: 0 };
    b.appendChild(st.facts.box);
    b.parentNode.insertBefore(b, b.parentNode.firstChild);          // the identity sheet always on top
  }
  const F = st.facts;
  let row = F.rows[ev.field];
  if (!row) {
    row = F.rows[ev.field] = { el: h("div", "fact"), vals: {} };
    row.el.innerHTML = `<dt></dt><dd></dd>`;
    $("dt", row.el).textContent = ev.field;
    row.el.dataset.o = FACT_ORDER.indexOf(ev.field) < 0 ? 99 : FACT_ORDER.indexOf(ev.field);
    const after = [...F.box.children].find((x) => +x.dataset.o > +row.el.dataset.o);
    F.box.insertBefore(row.el, after || null);
  }
  const key = ev.value.toLowerCase().trim();
  let v = row.vals[key];
  if (!v) {
    if (ev.field === "Avatar") {
      v = row.vals[key] = { el: remoteImg(ev.value, "fact-av"), src: new Set(), origins: new Set() };
      if (v.el.tagName === "IMG") { v.el.onerror = () => v.el.remove(); v.el.addEventListener("click", () => openExternal(ev.url || ev.value)); }
    } else {
      v = row.vals[key] = { el: h("span", "fv"), src: new Set(), origins: new Set() };
      v.el.innerHTML = `<b></b><i></i>`;
      $("b", v.el).textContent = ev.value;
      if (ev.url) { v.el.classList.add("link"); v.el.addEventListener("click", () => openExternal(ev.url)); }
    }
    $("dd", row.el).appendChild(v.el);
    F.n++;
    $("em", b).textContent = `${F.n} attributes`;
  }
  const mine = ev.source === "input";
  v.src.add(mine ? "your input" : ev.source);
  if (!mine) v.origins.add(hostOf(ev.url) || String(ev.source).split(/[ @·(]/)[0].toLowerCase());
  const n = v.origins.size;
  if (v.el.tagName !== "SPAN") v.el.title = [...v.src].join(", ");
  else {
    $("i", v.el).textContent = mine && !n ? "your input" : n > 1 ? `${n} sites` : [...v.src].filter((x) => x !== "your input")[0] || "";
    v.el.title = "seen on: " + [...v.src].join(", ") + "\nSeveral sites showing the same value make it consistent, not proven.";
    v.el.classList.toggle("strong", n > 1);
    v.el.classList.toggle("mine", mine && !n);
  }
  v.el.dataset.n = n;
  if (n > 1) {                                     // values shown by several sites first
    const dd = $("dd", row.el);
    const before = [...dd.children].find((x) => x !== v.el && +(x.dataset.n || 1) < n);
    if (before && before.compareDocumentPosition(v.el) & Node.DOCUMENT_POSITION_FOLLOWING) dd.insertBefore(v.el, before);
  }
}

function addResults(st, ev) {
  const b = block(st, "r:" + ev.title, ev.title, `${ev.items.length} results`);
  const list = h("div", "serp");
  for (const it of ev.items) {
    const r = h("a", "serp-i");
    r.innerHTML = `<small></small><b></b><p></p>`;
    let host = "";
    try { host = new URL(it.url).hostname.replace(/^www\./, ""); } catch (e) { /* fine */ }
    $("small", r).textContent = host + (it.query && it.query !== ev.query ? "  ·  " + it.query : "") + (it.engine ? "  ·  " + it.engine : "");
    $("b", r).textContent = it.title || it.url;
    $("p", r).textContent = it.snippet || "";
    r.title = it.url;
    r.addEventListener("click", () => openExternal(it.url));
    list.appendChild(r);
  }
  b.appendChild(list);
}

function chip(label, kind, isPivot) {
  const c = h("button", `chip${isPivot ? " pivot" : ""}`);
  c.style.setProperty("--kc", (KINDS[kind] || KINDS.account).color);
  c.innerHTML = `<span class="k"></span><span></span>`;
  c.lastChild.textContent = label + (isPivot ? "  →" : "");
  c.title = `${kind}${isPivot ? " · scan it" : ""}`;
  return c;
}

function addTable(st, ev) {
  let b = st.blocks["t:" + ev.key];
  let dl;
  if (!b) {
    b = block(st, "t:" + ev.key, ev.title, ev.rows.length > 14 ? `${ev.rows.length}` : "");
    dl = h("dl", `kv${ev.rows.length > 14 ? " long" : ""}`);
    b.appendChild(dl);
  } else dl = $("dl", b);
  for (const [k, v] of ev.rows) { dl.appendChild(h("dt", "", k)); dl.appendChild(h("dd", "", v)); }
}

function addLinks(st, title, items) {
  const b = block(st, "l:" + title, title, items.every((i) => i.url.startsWith("#")) ? "click to scan" : "opens in your browser");
  const box = h("div", "chips");
  for (const it of items) {
    const internal = it.url.startsWith("#");
    const c = h("button", `chip${internal ? " pivot" : ""}`, it.label + (internal ? "  →" : "  ↗"));
    c.addEventListener("click", () => openExternal(it.url));
    box.appendChild(c);
  }
  b.appendChild(box);
}

/* The map library is only fetched when a map is actually shown (nothing remote at start-up), from a local
   copy in web/vendor/leaflet/ if there is one, else from unpkg pinned by its hash (SRI). */
let leafletReady;
function loadLeaflet() {
  if (window.L) return Promise.resolve();
  if (leafletReady) return leafletReady;
  const add = (base) => new Promise((ok, ko) => {
    const css = Object.assign(document.createElement("link"), { rel: "stylesheet", href: base + "leaflet.css" });
    const js = Object.assign(document.createElement("script"), { src: base + "leaflet.js" });
    if (base.startsWith("https:")) {
      css.integrity = "sha256-p4NxAoJBhIIN+hmNHrzRCf9tD/miZyoHS5obTRR9BMY="; css.crossOrigin = "";
      js.integrity = "sha256-20nQCchB9co0qIjJZRGuk2/Z9VM+kNiyxNV1lvTlZBo="; js.crossOrigin = "";
    }
    js.onload = ok; js.onerror = () => { css.remove(); js.remove(); ko(); };
    document.head.append(css, js);
  });
  leafletReady = add("vendor/leaflet/").catch(() => add("https://unpkg.com/leaflet@1.9.4/dist/"))
    .catch(() => { leafletReady = null; throw new Error("map library unavailable"); });
  return leafletReady;
}

function addMap(st, ev) {
  const b = block(st, "map", "Map", ev.precision === "city" ? "provider estimate (city level)" : "coordinates from the file");
  (st.mapQueue = st.mapQueue || []).push(ev);
  const show = () => {
    const q = st.mapQueue; st.mapQueue = [];
    loadLeaflet().then(() => q.forEach((e) => drawMap(st, b, e)))
      .catch(() => q.forEach((e) => b.appendChild(h("div", "caption", `${e.lat}, ${e.lon} — ${e.label} (map library could not be loaded)`))));
  };
  if (!st.map && !Remote.on) {
    if (!st.mapBtn) {
      st.mapBtn = h("button", "chip remote-load", "show the map  ↓  (loads the map library and Esri tiles: they see the area)");
      st.mapBtn.addEventListener("click", () => { st.mapBtn.remove(); st.mapBtn = null; st.mapForced = true; show(); });
      b.appendChild(st.mapBtn);
      b.appendChild(h("div", "caption", `${ev.lat.toFixed(5)}, ${ev.lon.toFixed(5)}  —  ${ev.label}`));
    }
    return;
  }
  show();
}
function drawMap(st, b, ev) {
  if (!st.map) {
    const box = h("div", "map");
    b.appendChild(box);
    st.map = L.map(box, { zoomControl: true, attributionControl: true, worldCopyJump: true }).setView([ev.lat, ev.lon], 3);
    const esri = "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/";
    L.tileLayer(esri + "World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}",
      { attribution: "Esri, HERE, Garmin, © OpenStreetMap", maxNativeZoom: 16, maxZoom: 19 }).addTo(st.map);
    L.tileLayer(esri + "World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}",
      { maxNativeZoom: 16, maxZoom: 19, opacity: .85 }).addTo(st.map);
    st.mapPoints = [];
  }
  const pin = h("div", "pin");
  pin.style.setProperty("--pc", getComputedStyle(st.view).getPropertyValue("--mc") || "#fff");
  const icon = L.divIcon({ className: "", html: pin, iconSize: [16, 16], iconAnchor: [8, 8] });
  L.marker([ev.lat, ev.lon], { icon }).addTo(st.map).bindPopup(h("span", "", ev.label));   // text node, never HTML
  if (ev.precision === "city") L.circle([ev.lat, ev.lon], { radius: 9000, color: "#fff", weight: 1, opacity: .4, fillOpacity: .04 }).addTo(st.map);
  st.mapPoints.push([ev.lat, ev.lon]);
  st.mapFocus = [[ev.lat, ev.lon], ev.precision === "city" ? 10 : 16];
  setTimeout(() => focusMap(st, true), 200);
}
function focusMap(st, animate) {
  if (!st.map || !st.mapFocus || !st.view.classList.contains("on")) return;   // hidden: done when shown
  st.map.invalidateSize();
  if (animate) st.map.flyTo(...st.mapFocus, { duration: 2.4 });
  else st.map.setView(...st.mapFocus);
}

function addImage(st, ev) {
  const b = block(st, "i:" + ev.title, ev.title);
  const img = remoteImg(ev.src, "shot", ev.title);
  if (img.tagName === "IMG") img.onerror = () => img.replaceWith(h("div", "caption", "(image unavailable)"));
  b.appendChild(img);
  if (ev.caption) b.appendChild(h("div", "caption", ev.caption));
}

/* ======================================================================== pivots, links, api */
/* pivot = open the module with the value filled in. The scan itself starts only when the user presses the
   button (or the home box, which is already an explicit request). */
function pivot(module, value, now = false) {
  if (!MODS[module]) return;
  go(module);
  const st = STATE[module];
  if (st.running) { FX.toast(`${MODS[module].title} is already scanning`); return; }
  if (now) return setTimeout(() => run(module, value), 350);
  if (module === "person") {
    const parts = String(value).trim().split(/\s+/);
    st.input.value = parts.length > 1 ? parts.slice(0, -1).join(" ") : parts[0] || "";
    st.last.value = parts.length > 1 ? parts[parts.length - 1] : "";
  } else st.input.value = value;
  setTimeout(() => st.btn.focus(), 80);
  FX.toast(`Ready: press ${MODS[module].btn} to scan`);
}
function openExternal(url) {
  if (!url) return;
  if (url.startsWith("#pivot:")) { const [, mod, ...v] = url.split(":"); return pivot(mod, decodeURIComponent(v.join(":"))); }
  if (url.startsWith("#")) return go(url.slice(1));
  post("/api/open", { url }).then((r) => FX.toast(r.ok ? `Opened ${r.host} in your browser` : r.error || "Not opened"));
}
function post(url, body) {
  return fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })
    .then((r) => r.status === 204 ? {} : r.json());
}

/* ======================================================================== routing */
const VIEWS = ["home", ...Object.keys(MODS), "framework", "graphs", "case"];
function go(name) {
  if (!VIEWS.includes(name)) name = "home";
  if (location.hash !== "#" + name) history.replaceState(null, "", "#" + name);
  $$(".view").forEach((v) => v.classList.toggle("on", v.id === `view-${name}`));
  $$("#nav a").forEach((a) => a.classList.toggle("on", a.dataset.go === name));
  GraphView.show(name === "case");
  if (name === "framework") Framework.render();
  if (MODS[name]) {
    FX.scramble($(".tt", $(`#view-${name}`)), MODS[name].title, 650);
    const st = STATE[name];
    if (st.map) setTimeout(() => focusMap(st, false), 50);
    if (name !== "photo") setTimeout(() => st.input.focus(), 60);
  }
  if (name === "case") FX.scramble($(".case-title"), "Case.", 600);
  if (name === "graphs") Graphs.render();
  scrollTo({ top: 0 });
}
document.addEventListener("click", (e) => {
  const x = e.target.closest("[data-ext]");
  if (x) { e.preventDefault(); return openExternal(x.dataset.ext); }
  const a = e.target.closest("[data-go]");
  if (a) { e.preventDefault(); go(a.dataset.go); }
});
addEventListener("hashchange", () => go(location.hash.slice(1)));

/* ======================================================================== omnibox */
function detect(v) {
  v = v.trim();
  if (!v) return null;
  if (/^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(v)) return "email";
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (/^[0-9a-f:]+$/i.test(v) && v.split(":").length > 2)) return "ip";
  if (/^\+?[\d\s().-]{8,}$/.test(v) && v.replace(/\D/g, "").length >= 8) return "phone";
  if (/^(0x[a-f0-9]{40}|T[1-9A-HJ-NP-Za-km-z]{33}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/i.test(v)) return "crypto";
  if (/^(https?:\/\/)?(www\.)?([a-z0-9-]+\.)+[a-z]{2,}(\/\S*)?$/i.test(v)) return "domain";
  if (/^@?[\w.-]{1,64}$/.test(v)) return "username";
  if (/^[\p{L}'-]{2,}( [\p{L}'-]{2,}){1,3}$/u.test(v)) return "person";
  return null;
}
function initOmni() {
  const input = $("#omni-input"), tag = $("#omni-detect");
  input.addEventListener("input", () => {
    const k = detect(input.value);
    tag.textContent = k ? (k === "username" || k === "email" ? `→ deep search (${k})` : `→ ${k}`) : "";
    tag.style.color = k ? MODS[k].color : "";
  });
  $("#omni").addEventListener("submit", (e) => {
    e.preventDefault();
    const k = detect(input.value);
    if (!k) return FX.toast("Not sure what that is. Pick a module in the menu.");
    pivot(k === "username" || k === "email" ? "deep" : k, input.value.trim(), true);
  });
}

/* ======================================================================== dorks (open-it-yourself list) */
const DORKS = [
  ["Profiles", [`site:linkedin.com/in Q`, `site:facebook.com Q`, `site:instagram.com Q`, `(site:x.com OR site:twitter.com) Q`, `site:tiktok.com Q`, `site:vk.com Q`]],
  ["Scam reports", [`Q (scam OR scammer OR fraud OR arnaque OR svindel OR betrug)`, `site:trustpilot.com Q`, `site:reddit.com Q scam`, `site:scamwarners.com Q`]],
  ["Documents", [`Q filetype:pdf`, `Q (filetype:doc OR filetype:docx)`, `Q (filetype:xls OR filetype:xlsx OR filetype:csv)`]],
  ["Contact details", [`Q ("@gmail.com" OR "@outlook.com" OR "@yahoo.com")`, `Q (phone OR tel OR whatsapp OR telegram)`, `Q ("CV" OR "resume")`]],
  ["Mentions", [`Q -site:linkedin.com -site:facebook.com -site:instagram.com`, `Q (inurl:forum OR inurl:thread OR inurl:topic)`, `(site:pastebin.com OR site:rentry.co) Q`]],
  ["Media & code", [`site:youtube.com Q`, `(site:flickr.com OR site:imgur.com OR site:pinterest.com) Q`, `(site:github.com OR site:gitlab.com) Q`]],
];
const ENGINES = { Google: "https://www.google.com/search?q=", Bing: "https://www.bing.com/search?q=",
  DuckDuckGo: "https://duckduckgo.com/?q=", Yandex: "https://yandex.com/search/?text=" };
let engine = "Google";
function renderDorks(st, q) {
  const list = st.dorkList;
  list.innerHTML = "";
  q = (q || "").trim();
  if (!q) return;
  const quoted = `"${q.replace(/"/g, "")}"`;
  const head = h("div", "dork-head");
  head.innerHTML = `<h2>Open them yourself</h2>`;
  const bar = h("div", "chips");
  Object.keys(ENGINES).forEach((name) => {
    const c = h("button", "chip" + (name === engine ? " sel" : ""), name);
    c.addEventListener("click", () => { engine = name; renderDorks(st, q); });
    bar.appendChild(c);
  });
  head.appendChild(bar);
  list.appendChild(head);
  DORKS.forEach(([cat, items], i) => {
    const box = h("div", "dork-cat");
    box.innerHTML = `<h3><i>${String(i + 1).padStart(2, "0")}</i>${cat}</h3>`;
    items.forEach((tpl) => {
      const query = tpl.replace("Q", quoted);
      const row = h("div", "dork");
      const span = h("span");
      tpl.split("Q").forEach((part, j) => {
        if (j) span.appendChild(h("b", "", quoted));
        span.appendChild(document.createTextNode(part));
      });
      row.appendChild(span);
      row.appendChild(h("em", "", "↗"));
      row.addEventListener("click", () => openExternal(ENGINES[engine] + encodeURIComponent(query)));
      box.appendChild(row);
    });
    list.appendChild(box);
  });
}

/* ======================================================================== case view */
function legend() {
  const counts = {};
  Case.nodes.forEach((n) => (counts[n.kind] = (counts[n.kind] || 0) + 1));
  const box = $("#legend");
  box.innerHTML = "";
  Object.keys(KINDS).filter((k) => counts[k]).forEach((k) => {
    const d = h("div", GraphView.isHidden(k) ? "off" : "");
    d.innerHTML = `<i style="background:${KINDS[k].color};color:${KINDS[k].color}"></i>${KINDS[k].label}<b>${counts[k]}</b>`;
    d.addEventListener("click", () => d.classList.toggle("off", !GraphView.toggleKind(k)));
    box.appendChild(d);
  });
  const n = Case.nodes.size, targets = [...Case.nodes.values()].filter((x) => x.target).length;
  $("#case-count").textContent = n;
  $("#case-sub").textContent = n ? `${n} findings around ${targets} target${targets > 1 ? "s" : ""}. Drag, zoom, click a node to inspect or pivot.`
                                 : "Nothing yet. Run a scan, every finding lands here.";
}
let legendTimer;
Case.on(() => { clearTimeout(legendTimer); legendTimer = setTimeout(legend, 120); });

function inspect(n) {
  const box = $("#inspector");
  if (!n) { box.classList.remove("on"); return; }
  const k = KINDS[n.kind] || KINDS.account;
  box.innerHTML = "";
  const kind = h("div", "kind", n.kind + (n.target ? " · target" : ""));
  kind.style.color = k.color;
  box.append(kind, h("h2", "", n.label));
  const dl = h("dl", "kv");
  const rows = [["value", n.value !== n.label ? n.value : ""], ["link", n.url], ["found by", (n.sources || []).join(", ")],
    ...Object.entries(n.meta || {}).filter(([, v]) => v !== null && v !== "" && typeof v !== "object")];
  rows.filter(([, v]) => v).forEach(([a, b]) => { dl.appendChild(h("dt", "", a)); dl.appendChild(h("dd", "", String(b))); });
  box.appendChild(dl);
  const seen = ((Cases.data || {}).observations || []).filter((o) => o.object === n.id);
  if (seen.length) {                                   // provenance: who showed this, when, how much to trust it
    box.appendChild(h("div", "kind", `seen ${seen.length}×`));
    const ul = h("ul", "prov");
    seen.slice(-12).forEach((o) => {
      const li = h("li");
      li.append(h("span", `st st-${o.status}`, o.status), h("span", "", `${o.field}: ${o.value}`),
                h("small", "", `${o.source} · ${o.observed_utc.replace("T", " ").slice(0, 19)} UTC`));
      ul.appendChild(li);
    });
    box.appendChild(ul);
  }
  const acts = h("div", "chips");
  if (n.pivot && MODS[n.pivot]) {
    const c = chip(`Scan with ${MODS[n.pivot].title}`, n.kind, true);
    c.addEventListener("click", () => pivot(n.pivot, n.value));
    acts.appendChild(c);
  }
  if (n.url) { const c = h("button", "chip", "Open link  ↗"); c.onclick = () => openExternal(n.url); acts.appendChild(c); }
  if (n.meta && n.meta.lat != null) {
    const c = h("button", "chip", "Google Maps  ↗");
    c.onclick = () => openExternal(`https://www.google.com/maps?q=${n.meta.lat},${n.meta.lon}`);
    acts.appendChild(c);
  }
  const g = h("button", "chip", "Google it  ↗");
  g.onclick = () => openExternal(`https://www.google.com/search?q=${encodeURIComponent('"' + n.value + '"')}`);
  acts.appendChild(g);
  const note = h("button", "chip", "Add a note");
  note.onclick = async () => {
    const text = prompt(`Note about “${n.label}”:`);
    if (text && text.trim()) { await Cases.act("notes", { text, object: n.id }); FX.toast("Note saved in the case"); }
  };
  acts.appendChild(note);
  const rm = h("button", "chip", "Remove");
  rm.onclick = async () => {
    if (!confirm(`Remove “${n.label}” from the case, with everything observed about it?`)) return;
    const r = await Cases.act("remove", { key: n.id });
    if (r.ok) { Case.remove(n.id); inspect(null); }
  };
  acts.appendChild(rm);
  box.appendChild(acts);
  $("#dossier").classList.remove("on");
  box.classList.add("on");
}

/* ======================================================================== the case file (dossier)
   Kept by the server in SQLite (osint_app/store.py). The page only holds the current case id. */
const Cases = (() => {
  const KEY = "trackeye.case.current";
  let list = [], reloadTimer;
  const api = {
    id: "", data: null,
    async init() {
      list = (await fetch("/api/cases").then((r) => r.json()).catch(() => ({ cases: [] }))).cases || [];
      let want = "";
      try { want = localStorage.getItem(KEY) || ""; } catch (e) { /* fine */ }
      if (!list.some((c) => c.id === want)) want = list.length ? list[0].id : (await post("/api/cases", { name: "Case 1" })).id;
      await api.open(want);
    },
    async open(id) {
      api.id = id;
      try { localStorage.setItem(KEY, id); } catch (e) { /* fine */ }
      inspect(null);
      Case.replace({}, false);                          // another case: a clean graph
      await api.reload(true);
      GraphView.fit();
    },
    async reload(now) {
      clearTimeout(reloadTimer);
      if (!now) { reloadTimer = setTimeout(() => api.reload(true), 300); return; }
      const d = await fetch(`/api/cases/${api.id}`).then((r) => r.json()).catch(() => null);
      if (!d || d.error) return;
      api.data = d;
      Case.replace(d, true);
      list = (await fetch("/api/cases").then((r) => r.json()).catch(() => ({ cases: list }))).cases || list;
      renderPicker();
      if ($("#dossier").classList.contains("on")) renderDossier();
      if ($("#view-graphs").classList.contains("on")) Graphs.render();
    },
    async act(action, body) {
      const r = await post(`/api/cases/${api.id}/${action}`, body);
      if (r.error) FX.toast(r.error);
      else await api.reload(true);
      return r;
    },
    async create() {
      const name = prompt("Name of the new case:", `Case ${list.length + 1}`);
      if (!name || !name.trim()) return;
      const r = await post("/api/cases", { name });
      if (r.id) { await api.open(r.id); FX.toast(`New case: ${name}`); }
    },
    current: () => list.find((c) => c.id === api.id) || { name: "" },
  };
  function renderPicker() {
    const sel = $("#case-select");
    sel.innerHTML = "";
    list.forEach((c) => {
      const o = h("option", "", `${c.name}  ·  ${c.objects}`);
      o.value = c.id;
      sel.appendChild(o);
    });
    sel.value = api.id;
    $(".nav-case").title = `Current case: ${api.current().name}`;
  }
  $("#case-select").addEventListener("change", (e) => api.open(e.target.value));
  $("#case-new").addEventListener("click", () => api.create());
  return api;
})();

const fmtUtc = (s) => (s || "").replace("T", " ").slice(0, 19);

function renderDossier() {
  const box = $("#dossier"), d = Cases.data;
  if (!d) return;
  box.innerHTML = "";
  const objs = new Map(d.objects.map((o) => [o.key, o]));
  const nameOf = (k) => (objs.get(k) || { label: k }).label;
  const head = h("div", "dz-head");
  head.append(h("div", "mod-index", `CASE FILE · ${d.case.origin === "app" ? "opened" : d.case.origin} ${fmtUtc(d.case.created_utc)} UTC`),
              h("h2", "", d.case.name));
  const tools = h("div", "chips");
  const btn = (label, fn) => { const b = h("button", "chip", label); b.onclick = fn; tools.appendChild(b); };
  btn("Rename", async () => { const n = prompt("New name:", d.case.name); if (n && n.trim()) await Cases.act("rename", { name: n }); });
  btn("Add a note", async () => { const t = prompt("Note for the case:"); if (t && t.trim()) await Cases.act("notes", { text: t }); });
  btn("Attach a file", () => fileInput.click());
  btn("Import a case export", () => importInput.click());
  btn("Delete this case", async () => {
    if (!confirm(`Delete the case “${d.case.name}” and everything in it? This cannot be undone.`)) return;
    const r = await Cases.act("delete", { confirm: true });
    if (r.ok) { try { localStorage.removeItem("trackeye.case.current"); } catch (e) { /* fine */ } await Cases.init(); renderDossier(); }
  });
  head.appendChild(tools);
  box.appendChild(head);

  const legacy = Case.legacy();
  if (legacy) {
    const b = h("div", "dz-banner");
    b.append(h("span", "", `An older case is still stored in this browser (${legacy.nodes.length} elements, saved before case files existed: sources and dates were not recorded).`));
    const imp = h("button", "chip", "Import it as a separate case");
    imp.onclick = async () => {
      const r = await post("/api/cases/import-legacy", { case: legacy });
      if (r.error) return FX.toast(r.error);
      Case.legacyDone();
      await Cases.open(r.id);
      renderDossier();
      FX.toast("Old case imported, marked “legacy”");
    };
    const no = h("button", "chip", "Not now");
    no.onclick = () => b.remove();
    b.append(imp, no);
    box.appendChild(b);
  }

  const section = (title, sub, n) => {
    const s = h("section", "dz-sec");
    const t = h("h3", "", title);
    if (n != null) t.appendChild(h("b", "", String(n)));
    s.appendChild(t);
    if (sub) s.appendChild(h("p", "dim", sub));
    box.appendChild(s);
    return s;
  };

  // hypotheses and decisions: relations a person has to judge
  const judge = d.relations.filter((r) => !r.type.startsWith("found by ") || r.status !== "open");
  const notesFor = {};
  d.notes.forEach((n) => { if (n.relation_id) (notesFor[n.relation_id] = notesFor[n.relation_id] || []).push(n); });
  const rs = section("Hypotheses & decisions", "Leads and links nobody has decided on yet, and the ones you confirmed or rejected. A decision always needs a reason.", judge.length);
  if (!judge.length) rs.appendChild(h("p", "dim", "None yet. Leads from person and username scans show up here."));
  judge.forEach((r) => {
    const row = h("div", `dz-rel st-${r.status}`);
    row.append(h("span", "st", r.status), h("span", "", `${nameOf(r.src)}  →  ${r.type}  →  ${nameOf(r.dst)}`),
               h("small", "", `${r.evidence.length} observation${r.evidence.length === 1 ? "" : "s"}`));
    (notesFor[r.id] || []).forEach((n) => row.appendChild(h("small", "why", `${fmtUtc(n.utc)} · ${n.text}`)));
    const acts = h("div", "chips");
    [["confirmed", "Confirm"], ["rejected", "Reject"], ["open", "Reopen"]].filter(([s]) => s !== r.status).forEach(([s, label]) => {
      const b = h("button", "chip", label);
      b.onclick = async () => {
        const reason = prompt(`${label}: ${nameOf(r.src)} → ${nameOf(r.dst)}\nWhy? (kept in the case and in the report)`);
        if (reason && reason.trim()) await Cases.act(`relations/${r.id}`, { status: s, reason });
      };
      acts.appendChild(b);
    });
    row.appendChild(acts);
    rs.appendChild(row);
  });

  // observations grouped by element
  const os = section("Observations", "Everything seen, element by element: the value, where it was read, by which scan, when.", d.observations.length);
  const by = new Map();
  d.observations.forEach((o) => { if (!by.has(o.object)) by.set(o.object, []); by.get(o.object).push(o); });
  [...by.entries()].sort((a, b) => ((objs.get(b[0]) || {}).target ? 1 : 0) - ((objs.get(a[0]) || {}).target ? 1 : 0)).forEach(([key, items]) => {
    const det = h("details", "dz-obj");
    const o = objs.get(key) || { kind: "", label: key };
    const sum = h("summary");
    const dot = h("i");
    dot.style.background = (KINDS[o.kind] || KINDS.account).color;
    sum.append(dot, h("span", "", o.label), h("small", "", `${o.kind}${o.target ? " · target" : ""} · ${items.length}`));
    det.appendChild(sum);
    const tbl = h("table");
    items.forEach((x) => {
      const tr = h("tr");
      tr.append(h("td", `st st-${x.status}`, x.status), h("td", "", x.field), h("td", "", x.value),
                h("td", "", x.source + (x.url ? `  ↗` : "")), h("td", "t2", fmtUtc(x.observed_utc)));
      if (x.url) { tr.lastChild.previousSibling.classList.add("ln"); tr.lastChild.previousSibling.onclick = () => openExternal(x.url); }
      tbl.appendChild(tr);
    });
    det.appendChild(tbl);
    os.appendChild(det);
  });

  // notes
  const ns = section("Notes", "", d.notes.filter((n) => !n.relation_id).length);
  d.notes.filter((n) => !n.relation_id).forEach((n) =>
    ns.appendChild(h("div", "dz-line", `${fmtUtc(n.utc)}  ·  ${n.object ? nameOf(n.object) + " · " : ""}${n.text}`)));

  // files
  const fs = section("Attachments", "Originals kept unchanged on this computer, identified by their SHA-256.", d.files.length);
  d.files.forEach((f) => {
    const row = h("div", "dz-file");
    const a = h("a", "", f.name);
    a.href = `/api/cases/${Cases.id}/files/${f.sha256}`;
    a.setAttribute("download", f.name);
    const rm = h("button", "chip", "Remove");
    rm.onclick = async () => { if (confirm(`Remove ${f.name} from the case?`)) await Cases.act(`files/${f.sha256}`, { action: "remove" }); };
    row.append(a, h("small", "", `${f.size.toLocaleString()} bytes · ${f.mime} · ${fmtUtc(f.imported_utc)} UTC`), h("code", "", f.sha256), rm);
    fs.appendChild(row);
  });

  // chronology
  const cs = section("Chronology", "", d.events.length);
  d.events.slice().reverse().slice(0, 400).forEach((e) => {
    const l = h("div", `dz-line ev-${e.kind}`);
    l.append(h("span", "t2", fmtUtc(e.utc)), h("b", "", e.kind), h("span", "", e.text));
    cs.appendChild(l);
  });
  if (d.events.length > 400) cs.appendChild(h("p", "dim", `${d.events.length - 400} older events are in the export.`));
}

const fileInput = Object.assign(document.createElement("input"), { type: "file", multiple: true });
fileInput.addEventListener("change", async () => {
  for (const f of fileInput.files) {
    const r = await fetch(`/api/cases/${Cases.id}/files`, { method: "POST", body: f,
      headers: { "Content-Type": "application/octet-stream", "X-Filename": encodeURIComponent(f.name) } }).then((x) => x.json());
    FX.toast(r.error ? `${f.name}: ${r.error}` : r.duplicate ? `${f.name}: already in the case` : `${f.name} attached`);
  }
  fileInput.value = "";
  await Cases.reload(true);
});
const importInput = Object.assign(document.createElement("input"), { type: "file", accept: ".zip,.json" });
importInput.addEventListener("change", async () => {
  const f = importInput.files[0];
  importInput.value = "";
  if (!f) return;
  let r;
  if (/\.zip$/i.test(f.name)) {                         // case + original files, each checked by its SHA-256
    r = await fetch("/api/cases/import-archive", { method: "POST", body: f,
      headers: { "Content-Type": "application/octet-stream" } }).then((x) => x.json());
  } else {
    let dossier;
    try { dossier = JSON.parse(await f.text()); } catch (e) { return FX.toast("Not a JSON file"); }
    r = await post("/api/cases/import", { dossier });
  }
  if (r.error) return FX.toast(r.error);
  await Cases.open(r.id);
  renderDossier();
  FX.toast("Case imported as a new case");
});

function toggleDossier(on) {
  const box = $("#dossier");
  on = on ?? !box.classList.contains("on");
  box.classList.toggle("on", on);
  $("#case-dossier").textContent = on ? "Graph" : "Dossier";
  if (on) { inspect(null); renderDossier(); }
}

function exportReport() {
  if (!Cases.data) return;
  $("#export").classList.add("on");
}
function initExport() {
  const m = $("#export"), form = $("#export-form");
  m.addEventListener("click", (e) => { if (e.target === m || e.target.closest(".x")) m.classList.remove("on", "wide"); });
  addEventListener("keydown", (e) => { if (e.key === "Escape") m.classList.remove("on", "wide"); });
  const picked = () => $$("input[name=redact]:checked", form).map((x) => x.value);
  const frame = $("#export-preview");
  const preview = async () => {                       // the exact report, in a sandboxed frame (no script runs)
    m.classList.add("wide");
    const r = await fetch(`/api/cases/${Cases.id}/preview?redact=${encodeURIComponent(picked().join(","))}`);
    frame.srcdoc = r.ok ? await r.text() : "<p style='color:#fff'>Preview unavailable</p>";
  };
  $("#export-preview-btn").addEventListener("click", preview);
  form.addEventListener("change", () => {
    $("#export-note").textContent = picked().length
      ? "Redacted report: HTML only, without the graph picture (it shows every label) and without the archive (it would look complete while it is not)."
      : "Nothing ticked: full report with the graph + an archive of the case with its original files (re-importable).";
    if (m.classList.contains("wide")) preview();
  });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const redact = picked();
    const r = await post(`/api/cases/${Cases.id}/export`, { redact, snapshot: redact.length ? "" : GraphView.snapshot() });
    if (!r.ok) return FX.toast(`Export failed: ${r.error}`);
    m.classList.remove("on", "wide");
    frame.removeAttribute("srcdoc");
    // the HTML is built by the server from the saved case, works offline and runs no script
    if (confirm(`Report saved:\n${r.folder}\n${r.name}.html${r.archive ? `\n${r.archive}` : ""}\n\nOpen it now?`)) post("/api/report/open", { name: r.name });
  });
}

/* ======================================================================== graphs
   The current case drawn as dense fields of points: every observation is one dot, so a case with a
   hundred thousand lines still reads at a glance. Forms: towers, stream, wheel, ribbon, candles. */
const Graphs = (() => {
  const COUNTRY = /country|pays|location|region|where|city/i;
  const host = (u) => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch (e) { return ""; } };
  const T = (s) => Date.parse(s) || 0;
  const obs = (d, f) => d.observations.map((o) => ({ k: f(o), t: T(o.observed_utc) })).filter((x) => x.k);
  const CHARTS = [
    { id: "countries", label: "Countries", q: "Where in the world do the results point?", color: "#ff8a5b",
      items: (d) => [...d.observations.filter((o) => COUNTRY.test(o.field)).map((o) => ({ k: String(o.value).split(/[,·]/).pop().trim().slice(0, 30), t: T(o.observed_utc) })),
                     ...d.objects.flatMap((o) => [o.meta.country, o.meta.region].filter(Boolean).map((v) => ({ k: String(v).slice(0, 30), t: T(o.created_utc) })))] },
    { id: "sources", label: "Provenance", q: "Which sources does the case rest on?", color: "#5bd8ff", items: (d) => obs(d, (o) => o.source.split(":")[0].slice(0, 30)) },
    { id: "kinds", label: "Kinds", q: "What kind of things were found?", color: "#7cffb2", byKind: true,
      items: (d) => d.objects.map((o) => ({ k: o.kind, t: T(o.created_utc) })) },
    { id: "platforms", label: "Platforms", q: "On which websites does the target show up?", color: "#7cffb2",
      items: (d) => d.objects.filter((o) => o.url).map((o) => ({ k: host(o.url), t: T(o.created_utc) })).filter((x) => x.k) },
    { id: "scans", label: "Scans", q: "Which modules brought the most?", color: "#b18cff", items: (d) => obs(d, (o) => o.module || "manual") },
    { id: "trust", label: "Trust", q: "How much of it is observed, and how much is a guess?", color: "#ffd36e",
      items: (d) => obs(d, (o) => o.status), palette: { observed: "#7cffb2", lead: "#ffd36e", input: "#ffffff", legacy: "#6b6b6b" } },
    { id: "fields", label: "Fields", q: "What was read most often?", color: "#e6e6e6", items: (d) => obs(d, (o) => o.field.slice(0, 30)) },
    { id: "decisions", label: "Decisions", q: "What is still a hypothesis?", color: "#ffd36e",
      items: (d) => d.relations.map((r) => ({ k: r.status, t: T(r.created_utc) })), palette: { open: "#ffd36e", confirmed: "#7cffb2", rejected: "#ff5c5c" } },
  ];
  const FORMS = ["Towers", "Stream", "Wheel", "Ribbon", "Candles"];
  let current = "sources", form = "Towers", cv, raf;

  function rng(seed) { return () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed / 4294967296; }; }
  function prep(c, d) {
    const items = d ? c.items(d) : [];
    const m = new Map();
    items.forEach((x) => m.set(x.k, (m.get(x.k) || 0) + 1));
    const cats = [...m].sort((a, b) => b[1] - a[1]).slice(0, 16);
    const keep = new Set(cats.map((x) => x[0]));
    const its = items.filter((x) => keep.has(x.k));
    let t0 = Math.min(...its.map((x) => x.t)), t1 = Math.max(...its.map((x) => x.t));
    its.sort((a, b) => a.t - b.t);
    // all in the same minute, or most of it crammed in a corner of the period: spread by order instead
    const early = its.filter((x) => x.t - t0 < (t1 - t0) * 0.1).length;
    const byRank = !(t1 - t0 > 60000) || early > its.length * 0.6;
    its.forEach((x, i) => { x.u = byRank ? i / Math.max(1, its.length - 1) : (x.t - t0) / (t1 - t0); });
    const col = (k) => (c.palette && c.palette[k]) || (c.byKind && (KINDS[k] || {}).color) || c.color;
    return { cats, its, col, total: items.length, t0, t1, byRank };
  }
  const shade = (hex, i) => i % 2 ? hex : hex;           // one accent per chart, alternate rows by alpha

  function setup() {
    const box = $("#gx-chart");
    box.className = "gx-chart canvas";
    box.innerHTML = "";
    cv = h("canvas", "gx-canvas");
    box.appendChild(cv);
    const dpr = Math.min(2, devicePixelRatio || 1), W = box.clientWidth, H = Math.max(320, Math.round(innerHeight * 0.62));
    cv.width = W * dpr; cv.height = H * dpr; cv.style.height = H + "px";
    const g = cv.getContext("2d");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { g, W, H };
  }
  function label(g, text, x, y, align = "left", alpha = 0.55) {
    g.font = '10px "JetBrains Mono", Consolas, monospace'; g.textAlign = align; g.textBaseline = "middle";
    g.fillStyle = `rgba(255,255,255,${alpha})`; g.fillText(text, x, y);
  }
  function dot(g, x, y, col, a, s = 1.3) { g.globalAlpha = a; g.fillStyle = col; g.fillRect(x, y, s, s); }

  /* every form draws progressively, so a big case "grows" on screen */
  function towers(g, W, H, P) {
    const n = P.cats.length, gap = 18, base = H - 42, top = 30;
    const cw = Math.min(70, (W - 40 - gap * (n - 1)) / n), x0 = (W - (cw * n + gap * (n - 1))) / 2;
    const max = P.cats[0][1], per = Math.max(1, Math.ceil(max / ((base - top) / 3 * Math.floor(cw / 3))));
    g.strokeStyle = "rgba(255,255,255,.12)"; g.beginPath(); g.moveTo(20, base + 6); g.lineTo(W - 20, base + 6); g.stroke();
    const jobs = [];
    P.cats.forEach(([k, v], i) => {
      const x = x0 + i * (cw + gap), cols = Math.floor(cw / 3), dots = Math.ceil(v / per), col = P.col(k);
      for (let j = 0; j < dots; j++) jobs.push([x + (j % cols) * 3, base - Math.floor(j / cols) * 3, col]);
      label(g, k.length > 11 ? k.slice(0, 10) + "…" : k, x + cw / 2, base + 20, "center");
      label(g, String(v), x + cw / 2, base - Math.ceil(dots / cols) * 3 - 10, "center", 0.8);
    });
    return jobs.map(([x, y, col]) => () => dot(g, x, y, col, 0.75, 2));
  }
  function stream(g, W, H, P) {
    const B = 160, mid = H / 2 - 10, x0 = 40, x1 = W - 170, n = P.cats.length;
    const grid = P.cats.map(() => new Array(B).fill(0)), idx = new Map(P.cats.map((c, i) => [c[0], i]));
    P.its.forEach((x) => grid[idx.get(x.k)][Math.min(B - 1, Math.floor(x.u * B))]++);
    // smooth each band so it flows like a wave
    const sm = grid.map((row) => row.map((_, i) => { let s = 0, w = 0; for (let j = -4; j <= 4; j++) { const v = row[i + j]; if (v != null) { const k = 5 - Math.abs(j); s += v * k; w += k; } } return s / w; }));
    const tot = new Array(B).fill(0).map((_, i) => sm.reduce((a, r) => a + r[i], 0)), max = Math.max(...tot, 1);
    const sc = (H * 0.42) / max, r = rng(7), jobs = [];
    g.strokeStyle = "rgba(255,255,255,.35)"; g.beginPath(); g.moveTo(x0 - 30, mid); g.lineTo(x0, mid); g.stroke();
    for (let i = 0; i < B; i++) {
      let off = -tot[i] * sc / 2;
      const x = x0 + (i / (B - 1)) * (x1 - x0);
      sm.forEach((row, c) => {
        const hgt = row[i] * sc, col = P.col(P.cats[c][0]), cnt = Math.ceil(hgt * 1.6);
        for (let j = 0; j < cnt; j++) { const yy = mid + off + r() * hgt, xx = x + (r() - 0.5) * ((x1 - x0) / B) * 1.2; jobs.push(() => dot(g, xx, yy, col, 0.35 + 0.35 * (c % 2))); }
        off += hgt;
      });
    }
    P.cats.forEach(([k, v], c) => label(g, `${k}  ${v}`, x1 + 26, mid - (n * 13) / 2 + c * 13, "left", 0.5));
    for (let i = 0; i < 70; i++) label(g, "/", x0 + i * ((x1 - x0) / 70), H - 30, "center", 0.18);
    return jobs;
  }
  function wheel(g, W, H, P) {
    const cx = W / 2 - 60, cy = H / 2, R = Math.min(W, H) * 0.46, r0 = R * 0.22, S = 72, n = P.cats.length, ring = (R - r0) / n;
    g.strokeStyle = "rgba(255,255,255,.14)"; g.lineWidth = 1;
    for (let i = 0; i <= n; i++) { g.beginPath(); g.arc(cx, cy, r0 + i * ring, 0, 7); g.stroke(); }
    g.strokeStyle = "rgba(255,255,255,.06)";
    for (let s = 0; s < S; s++) { const a = (s / S) * Math.PI * 2 - Math.PI / 2; g.beginPath(); g.moveTo(cx + Math.cos(a) * r0, cy + Math.sin(a) * r0); g.lineTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R); g.stroke(); }
    const grid = P.cats.map(() => new Array(S).fill(0)), idx = new Map(P.cats.map((c, i) => [c[0], i]));
    P.its.forEach((x) => grid[idx.get(x.k)][Math.min(S - 1, Math.floor(x.u * S))]++);
    const max = Math.max(1, ...grid.flat()), r = rng(3), jobs = [];
    grid.forEach((row, c) => row.forEach((v, s) => {
      if (!v) return;
      const col = P.col(P.cats[c][0]), cnt = Math.ceil((v / max) * ring * 6) + 2;
      for (let j = 0; j < cnt; j++) {
        const a = ((s + r()) / S) * Math.PI * 2 - Math.PI / 2, rr = r0 + (c + r()) * ring;
        jobs.push(() => dot(g, cx + Math.cos(a) * rr, cy + Math.sin(a) * rr, col, 0.3 + 0.6 * (v / max)));
      }
    }));
    P.cats.forEach(([k, v], c) => label(g, `${c + 1}  ${k}  ${v}`, cx + R + 40, cy - (n * 13) / 2 + c * 13, "left", 0.5));
    return jobs;
  }
  function ribbon(g, W, H, P) {
    const B = 90, n = P.cats.length, x0 = 150, x1 = W - 20, y0 = 20, rh = (H - 60) / n;
    const grid = P.cats.map(() => new Array(B).fill(0)), idx = new Map(P.cats.map((c, i) => [c[0], i]));
    P.its.forEach((x) => grid[idx.get(x.k)][Math.min(B - 1, Math.floor(x.u * B))]++);
    const max = Math.max(1, ...grid.flat()), cw = (x1 - x0) / B, r = rng(5), jobs = [];
    g.strokeStyle = "rgba(255,255,255,.07)";
    for (let c = 0; c <= n; c++) { g.beginPath(); g.moveTo(x0, y0 + c * rh); g.lineTo(x1, y0 + c * rh); g.stroke(); }
    grid.forEach((row, c) => {
      label(g, P.cats[c][0].slice(0, 20), x0 - 12, y0 + c * rh + rh / 2, "right");
      row.forEach((v, b) => {
        if (!v) return;
        const col = P.col(P.cats[c][0]), cnt = Math.ceil((v / max) * cw * rh * 0.35) + 1;
        for (let j = 0; j < cnt; j++) jobs.push(() => dot(g, x0 + (b + r()) * cw, y0 + (c + 0.08 + r() * 0.84) * rh, col, 0.25 + 0.6 * (v / max), 1.2));
      });
    });
    for (let i = 0; i < 60; i++) label(g, "/", x0 + i * ((x1 - x0) / 60), H - 22, "center", 0.18);
    return jobs;
  }
  function candles(P) {                                  // the hollow-candle bars, as before
    const box = $("#gx-chart");
    box.className = "gx-chart h";
    box.innerHTML = "";
    const max = P.cats.length ? P.cats[0][1] : 1;
    P.cats.forEach(([k, n], i) => {
      const row = h("div", "gx-row"), bar = h("div", "gx-bar");
      bar.style.setProperty("--c", P.col(k));
      bar.style.setProperty("--p", `${Math.max(2, (100 * n) / max)}%`);
      bar.style.animationDelay = `${i * 35}ms`;
      bar.appendChild(h("b", "", n));
      row.append(h("span", "gx-k", k), bar);
      box.appendChild(row);
    });
  }

  function menu() {
    const m = $("#gx-menu");
    m.innerHTML = "";
    m.appendChild(h("div", "gx-cap", "FORM"));
    const forms = h("div", "gx-forms");
    FORMS.forEach((f) => { const b = h("button", f === form ? "on" : "", f); b.onclick = () => { form = f; render(); }; forms.appendChild(b); });
    m.appendChild(forms);
    m.appendChild(h("div", "gx-cap", "ANSWERS"));
    CHARTS.forEach((c, i) => {
      const a = h("a", c.id === current ? "on" : "");
      a.append(h("i", "", String(i + 1).padStart(2, "0")), h("span", "", c.label));
      a.addEventListener("click", () => { current = c.id; render(); });
      m.appendChild(a);
    });
  }
  function render() {
    clearTimeout(raf);
    menu();
    const c = CHARTS.find((x) => x.id === current), P = prep(c, Cases.data);
    $("#gx-title").textContent = c.label + ".";
    $("#gx-sub").textContent = P.total
      ? `${c.q}  ${P.total.toLocaleString()} in all, over ${P.cats.length} values, the most in one ${P.cats[0][1].toLocaleString()} (${P.cats[0][0]}).  ·  ${Cases.current().name || ""}`
      : `${c.q}  Nothing to count yet in this case.`;
    if (!P.total) { $("#gx-chart").className = "gx-chart"; $("#gx-chart").innerHTML = ""; $("#gx-chart").appendChild(h("div", "empty", "Run a scan in this case.")); return; }
    if (form === "Candles") return candles(P);
    const { g, W, H } = setup();
    const jobs = { Towers: towers, Stream: stream, Wheel: wheel, Ribbon: ribbon }[form](g, W, H, P);
    let i = 0;
    const step = () => {                               // draw a slice per frame: the chart grows in
      const end = document.hidden ? jobs.length : Math.min(jobs.length, i + Math.max(400, Math.ceil(jobs.length / 10)));
      for (; i < end; i++) jobs[i]();
      g.globalAlpha = 1;
      if (i < jobs.length) raf = setTimeout(step, 16);
    };
    step();
  }
  return { render };
})();

/* ======================================================================== settings (search API keys) */
async function openSettings() {
  const m = $("#settings");
  const cfg = await fetch("/api/config").then((r) => r.json()).catch(() => ({}));
  $("#k-brave").value = cfg.brave_key || "";
  $("#k-serper").value = cfg.serper_key || "";
  $("#k-sensitive").checked = !!cfg.sensitive_sources;
  $("#k-remote").checked = Remote.on;
  m.classList.add("on");
}
function initSettings() {
  const m = $("#settings");
  $("#settings-btn").addEventListener("click", openSettings);
  m.addEventListener("click", (e) => { if (e.target === m || e.target.closest(".x")) m.classList.remove("on"); });
  addEventListener("keydown", (e) => { if (e.key === "Escape") m.classList.remove("on"); });
  $("#settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await post("/api/config", { brave_key: $("#k-brave").value, serper_key: $("#k-serper").value,
                                          sensitive_sources: $("#k-sensitive").checked });
    Remote.on = $("#k-remote").checked;
    STATUS.search_key = r.search_key;
    STATUS.sensitive_sources = r.sensitive_sources;
    $("#settings-btn").classList.toggle("warn", !r.search_key);
    Object.keys(MODS).forEach((n) => ($(".run-note", STATE[n].view).textContent = MODS[n].note()));
    m.classList.remove("on");
    FX.toast(r.search_key ? "Saved. Web searches now go through the API." : "Saved (no key set)");
  });
}

/* ======================================================================== the eye */
const Eye = (() => {
  let active = null, last = 0, pendingMove = null, held = false, ok = false;
  const imgs = () => $$(".eye-img");
  function setSource(which) {
    if (!ok) return;
    imgs().forEach((img) => {
      const want = which && img.closest(which);
      if (want && !img.getAttribute("src")) { img.src = "/eye.mjpg?t=" + Date.now(); img.onload = () => img.classList.add("live"); }
      if (!want && img.getAttribute("src")) img.removeAttribute("src");
    });
    active = which ? $(`${which} .eye-img`) : null;
  }
  function send(e) {
    if (!active) return;
    const r = active.getBoundingClientRect();
    if (!r.width) return;
    post("/api/gaze", { x: e.clientX - r.left, y: e.clientY - r.top, w: r.width, h: r.height, held });
  }
  addEventListener("mousemove", (e) => {
    pendingMove = e;
    const now = performance.now();
    if (now - last > 33) { last = now; send(e); pendingMove = null; }
  });
  setInterval(() => { if (pendingMove) { send(pendingMove); pendingMove = null; } }, 60);
  document.addEventListener("mousedown", (e) => {
    if (e.target.closest(".corner-eye, .boot-eye")) { held = true; post("/api/blink", {}); send(e); }
  });
  addEventListener("mouseup", (e) => { if (held) { held = false; send(e); } });
  document.addEventListener("visibilitychange", () => setSource(document.hidden ? null : current));
  let current = null;
  return {
    enable(v) { ok = v; if (!v) $$(".corner-eye, .boot-eye").forEach((e) => (e.style.visibility = "hidden")); },
    show(which) { current = which; setSource(which); },
  };
})();

/* ======================================================================== boot */
async function boot() {
  const bootEl = $("#boot"), log = $("#boot-log");
  try { STATUS = await fetch("/api/status").then((r) => r.json()); } catch (e) { STATUS = {}; }
  Eye.enable(!!STATUS.eye || !STATUS.eye_error);
  $$("[data-stat]").forEach((el) => {
    const k = el.dataset.stat;
    if (k === "engine") el.textContent = `Maigret ${STATUS.maigret || "?"} · Sherlock ${STATUS.sherlock || "?"} · ${STATUS.os || ""} · Python ${STATUS.python || ""}`;
    else if (STATUS[k]) el.textContent = k === "version" ? "v" + STATUS[k] : STATUS[k];
  });
  Object.keys(MODS).forEach((n) => ($(".run-note", STATE[n].view).textContent = MODS[n].note()));
  $("#settings-btn").classList.toggle("warn", !STATUS.search_key);

  const finish = () => {
    if (bootEl.classList.contains("leaving")) return;
    bootEl.classList.add("leaving");
    try { sessionStorage.setItem("booted", "1"); } catch (e) { /* fine */ }
    Eye.show("#top");
    setTimeout(() => bootEl.classList.add("gone"), 950);
  };
  let skipped = false;
  try { skipped = sessionStorage.getItem("booted") === "1"; } catch (e) { /* fine */ }
  if (skipped) { bootEl.classList.add("gone"); Eye.show("#top"); return; }

  Eye.show("#boot");
  const dots = (a, b, w = 46) => a + " " + ".".repeat(Math.max(2, w - a.length - String(b).length)) + " " + b;
  const lines = [
    ["w", `TRACKEYE OSINT ${STATUS.version ? "v" + STATUS.version : ""}  ::  ${STATUS.os || "local"}  ::  python ${STATUS.python || ""}`],
    ["d", "──────────────────────────────────────────────────────────────"],
    ["ok", dots("[ OK ] ascii eye renderer", STATUS.eye ? "12,432 glyphs" : "offline")],
    ["ok", dots("[ OK ] maigret " + (STATUS.maigret || ""), (STATUS.maigret_sites || "?") + " websites")],
    ["ok", dots("[ OK ] sherlock " + (STATUS.sherlock || ""), (STATUS.sherlock_sites || "?") + " websites")],
    ["ok", dots("[ OK ] profile extractors", "21 platforms")],
    ["ok", dots("[ OK ] holehe", (STATUS.holehe_sites || "?") + " websites")],
    ["ok", dots("[ OK ] user-scanner", (STATUS.userscanner_sites || "?") + " websites")],
    ["ok", dots("[ OK ] exif · gps · error level analysis", "ready")],
    ["ok", dots("[ OK ] dns-over-https · rdap · crt.sh", "ready")],
    ["ok", dots("[ OK ] libphonenumber · reverse directories", "ready")],
    ["ok", dots("[ OK ] breach · infostealer indexes", "online")],
    ["ok", dots("[ OK ] chain tracer  btc · eth · base · polygon · arb · tron", "ready")],
    [STATUS.search_key ? "ok" : "d", dots(`[${STATUS.search_key ? " OK " : "WARN"}] web search api`, STATUS.search_key ? "key set" : "none · see Settings")],
    ["ok", dots("[ OK ] case file " + (Cases.current().name || ""), Case.nodes.size + " elements")],
    ["w", "> ACCESS GRANTED"],
  ];
  bootEl.addEventListener("click", finish);
  addEventListener("keydown", function onKey(e) { if (!bootEl.classList.contains("gone")) { finish(); removeEventListener("keydown", onKey); } });
  await new Promise((r) => setTimeout(r, 700));
  for (const [cls, text] of lines) {
    if (bootEl.classList.contains("leaving")) return;
    const span = h("span", cls);
    log.appendChild(span);
    log.appendChild(document.createTextNode("\n"));
    for (let i = 0; i <= text.length; i += 3) { span.textContent = text.slice(0, i); await new Promise((r) => setTimeout(r, 9)); }
    span.textContent = text;
    await new Promise((r) => setTimeout(r, 90));
  }
  $("#boot-enter").classList.add("on");
}

/* ======================================================================== start */
Object.keys(MODS).forEach(buildModule);
initOmni();
initSettings();
initExport();
$("#export-btn").addEventListener("click", exportReport);
$("#case-fit").addEventListener("click", () => GraphView.fit());
$("#case-dossier").addEventListener("click", () => toggleDossier());
{
  const box = $("#case-brain");
  try { box.checked = localStorage.getItem("trackeye.brain") === "1"; } catch (e) { /* fine */ }
  GraphView.brain(box.checked);
  box.addEventListener("change", () => {
    GraphView.brain(box.checked);
    try { localStorage.setItem("trackeye.brain", box.checked ? "1" : "0"); } catch (e) { /* fine */ }
    if (box.checked) { toggleDossier(false); FX.toast("Brain: drag to turn it, scroll to zoom, click a node"); }
  });
}
GraphView.init($("#graph"), inspect);
Framework.init($("#fw"), openExternal);
FX.cloud($("#cloud"));
legend();
connect();
go(location.hash.slice(1) || "home");
Cases.init().catch(() => FX.toast("The case file could not be opened")).finally(boot);
