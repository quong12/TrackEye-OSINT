/* The toolbox: a collapsible tree of OSINT techniques and tools, drawn in SVG. */
"use strict";

const FRAMEWORK = [
  { name: "Usernames", tools: [
    ["Maigret + Sherlock", "#username", true], ["WhatsMyName", "https://whatsmyname.app/"], ["Namechk", "https://namechk.com/"],
    ["Instant Username", "https://instantusername.com/"] ] },
  { name: "Emails", tools: [
    ["Holehe · breaches", "#email", true], ["Have I Been Pwned", "https://haveibeenpwned.com/"], ["Epieos", "https://epieos.com/"],
    ["Hunter.io", "https://hunter.io/"], ["EmailRep", "https://emailrep.io/"] ] },
  { name: "People", tools: [
    ["Name search", "#person", true], ["1881.no", "https://www.1881.no/"], ["Gule Sider", "https://www.gulesider.no/"],
    ["Proff.no", "https://www.proff.no/"], ["Pappers (FR)", "https://www.pappers.fr/"], ["OpenCorporates", "https://opencorporates.com/"],
    ["Webmii", "https://webmii.com/"] ] },
  { name: "Crypto", tools: [
    ["Wallet tracer", "#crypto", true], ["Arkham", "https://intel.arkm.com/"], ["MetaSleuth", "https://metasleuth.io/"],
    ["Breadcrumbs", "https://www.breadcrumbs.app/"], ["Chainabuse", "https://www.chainabuse.com/"],
    ["Tronscan", "https://tronscan.org/"], ["Etherscan", "https://etherscan.io/"] ] },
  { name: "Report a scam", tools: [
    ["Politiet (NO)", "https://www.politiet.no/anmeld/"], ["Økokrim tips (NO)", "https://www.okokrim.no/tips"],
    ["Pharos (FR)", "https://www.internet-signalement.gouv.fr/"], ["Cybermalveillance (FR)", "https://www.cybermalveillance.gouv.fr/"],
    ["IC3 / FBI (US)", "https://www.ic3.gov/"], ["Action Fraud (UK)", "https://www.actionfraud.police.uk/"],
    ["Chainabuse (crypto)", "https://www.chainabuse.com/report"] ] },
  { name: "Faces & images", tools: [
    ["EXIF / GPS / ELA", "#photo", true], ["PimEyes", "https://pimeyes.com/en"], ["FaceCheck.ID", "https://facecheck.id/"],
    ["Google Lens", "https://lens.google.com/"], ["Yandex Images", "https://yandex.com/images/"], ["TinEye", "https://tineye.com/"],
    ["FotoForensics", "https://fotoforensics.com/"] ] },
  { name: "Geolocation", tools: [
    ["GeoSpy (AI)", "https://geospy.ai/"], ["Google Earth", "https://earth.google.com/web/"], ["Mapillary", "https://www.mapillary.com/app"],
    ["SunCalc (shadows)", "https://www.suncalc.org/"], ["Overpass Turbo", "https://overpass-turbo.eu/"], ["PeakVisor", "https://peakvisor.com/"] ] },
  { name: "Domains & IPs", tools: [
    ["DNS · RDAP · crt.sh", "#domain", true], ["IP geolocation", "#ip", true], ["Shodan", "https://www.shodan.io/"],
    ["Censys", "https://search.censys.io/"], ["DNSDumpster", "https://dnsdumpster.com/"], ["urlscan.io", "https://urlscan.io/"],
    ["SecurityTrails", "https://securitytrails.com/"], ["theHarvester", "https://github.com/laramies/theHarvester"] ] },
  { name: "Phones", tools: [
    ["libphonenumber", "#phone", true], ["PhoneInfoga", "https://github.com/sundowndev/phoneinfoga"], ["Truecaller", "https://www.truecaller.com/"],
    ["Sync.me", "https://sync.me/"] ] },
  { name: "Social networks", tools: [
    ["X advanced search", "https://x.com/search-advanced"], ["Reddit search", "https://www.reddit.com/search/"],
    ["Social Searcher", "https://www.social-searcher.com/"], ["TGStat (Telegram)", "https://tgstat.com/"],
    ["Instagram (Picuki)", "https://www.picuki.com/"] ] },
  { name: "Archives", tools: [
    ["Wayback Machine", "https://web.archive.org/"], ["archive.today", "https://archive.ph/"], ["Intelligence X", "https://intelx.io/"],
    ["Google dorks", "#dorks", true] ] },
  { name: "Transport", tools: [
    ["Flightradar24", "https://www.flightradar24.com/"], ["ADS-B Exchange", "https://globe.adsbexchange.com/"],
    ["MarineTraffic", "https://www.marinetraffic.com/"] ] },
  { name: "Frameworks", tools: [
    ["SpiderFoot", "https://github.com/smicallef/spiderfoot"], ["Maltego", "https://www.maltego.com/"], ["Recon-ng", "https://github.com/lanmaster53/recon-ng"],
    ["OSINT Framework", "https://osintframework.com/"] ] },
];

const Framework = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const open = new Set(["Usernames", "People", "Crypto", "Report a scam"]);
  let svg, onOpen;
  const el = (tag, attrs, parent) => {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  };

  function render() {
    svg.innerHTML = "";
    const W = Math.max(1100, svg.parentElement.clientWidth);
    const rowH = 30, catGap = 18;
    // vertical layout: categories stacked, open ones take room for their tools
    let y = 20;
    const cats = FRAMEWORK.map((c) => {
      const isOpen = open.has(c.name);
      const h = isOpen ? Math.max(rowH, c.tools.length * rowH) : rowH;
      const cy = y + h / 2;
      const out = { ...c, isOpen, y: cy, top: y };
      y += h + catGap;
      return out;
    });
    const H = y + 10;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("height", H);
    const rootX = 70, catX = W * 0.32, toolX = W * 0.62, rootY = H / 2;
    const links = el("g", {}, svg);
    const nodes = el("g", {}, svg);
    const curve = (x1, y1, x2, y2) => `M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`;
    const draw = (path, delay) => {
      const p = el("path", { d: path, class: "lnk" }, links);
      const len = p.getTotalLength();
      p.style.strokeDasharray = len; p.style.strokeDashoffset = len;
      p.animate([{ strokeDashoffset: len }, { strokeDashoffset: 0 }], { duration: 700, delay, fill: "forwards", easing: "cubic-bezier(.2,.7,.2,1)" });
    };
    const root = el("g", { class: "node root", transform: `translate(${rootX},${rootY})` }, nodes);
    el("circle", { r: 7 }, root);
    el("text", { x: -14, y: -20 }, root).textContent = "OSINT";

    cats.forEach((c, i) => {
      draw(curve(rootX, rootY, catX, c.y), i * 40);
      const g = el("g", { class: `node cat ${c.isOpen ? "" : "closed"}`, transform: `translate(${catX},${c.y})` }, nodes);
      el("circle", { r: 5 }, g);
      const t = el("text", { x: 14, y: 5 }, g);
      t.textContent = `${c.name}  ·  ${c.tools.length}`;
      g.addEventListener("click", () => { open.has(c.name) ? open.delete(c.name) : open.add(c.name); render(); });
      if (!c.isOpen) return;
      c.tools.forEach(([name, url, builtin], j) => {
        const ty = c.top + rowH / 2 + j * rowH;
        draw(curve(catX + 6, c.y, toolX, ty), 200 + j * 50);
        const tg = el("g", { class: `node tool ${builtin ? "builtin" : ""}`, transform: `translate(${toolX},${ty})` }, nodes);
        el("circle", { r: 4 }, tg);
        const tt = el("text", { x: 14, y: 4.5 }, tg);
        tt.textContent = name + (builtin ? "   — built in" : "");
        tg.style.opacity = 0;
        tg.animate([{ opacity: 0, transform: `translate(${toolX - 10}px,${ty}px)` }, { opacity: 1, transform: `translate(${toolX}px,${ty}px)` }],
          { duration: 450, delay: 260 + j * 50, fill: "forwards" });
        tg.addEventListener("click", () => onOpen(url));
      });
    });
  }

  return {
    init(svgEl, openCb) { svg = svgEl; onOpen = openCb; addEventListener("resize", () => svg.closest(".view.on") && render()); },
    render,
  };
})();
