/* The case: every target and finding as a node, drawn as a live force graph. Also builds the report. */
"use strict";

const KINDS = {
  username:  { color: "#7cffb2", label: "Usernames", pivot: "username" },
  email:     { color: "#5bd8ff", label: "Emails", pivot: "email" },
  domain:    { color: "#b18cff", label: "Domains", pivot: "domain" },
  subdomain: { color: "#8f74d8", label: "Subdomains", pivot: "domain" },
  ip:        { color: "#ff6fb5", label: "IP addresses", pivot: "ip" },
  phone:     { color: "#ffd36e", label: "Phones", pivot: "phone" },
  location:  { color: "#ff8a5b", label: "Locations" },
  account:   { color: "#ffffff", label: "Accounts" },
  person:    { color: "#e6e6e6", label: "People" },
  org:       { color: "#9aa0a6", label: "Organisations" },
  device:    { color: "#c8c8c8", label: "Devices" },
  file:      { color: "#9ef0ff", label: "Files" },
  wallet:    { color: "#ffb02e", label: "Wallets", pivot: "crypto" },
  link:      { color: "#a8b4c0", label: "Links" },
};
const MODULE_KIND = { username: "username", email: "email", domain: "domain", ip: "ip", phone: "phone", photo: "file",
                      person: "person", crypto: "wallet", dorks: "person" };

/* ======================================================================== model
   The graph mirrors the current dossier kept by the server (osint_app/store.py): live scan events add
   nodes as they arrive, and replace() re-reads the whole case from the server. The old browser-only
   case (localStorage) is only read for the one-time import. */
const Case = (() => {
  const LEGACY_KEY = "trackeye.case.v1";
  const nodes = new Map();
  let edges = new Set();
  const subs = [];

  function nodeId(kind, value, label) {
    let v = String(value || label).trim();          // files: the SHA-256, so two photos with one name stay apart
    // base58 addresses (BTC legacy, TRON) are case-sensitive; everything else compares without case
    if (!(kind === "wallet" && !/:0x/i.test(v) && !/^0x/i.test(v))) v = v.toLowerCase();
    if (kind === "phone") v = v.replace(/[^\d*]/g, "");
    if (kind === "subdomain") kind = "domain";
    return `${kind}:${v}`;
  }
  function changed(what) { subs.forEach((f) => f(what)); }
  function upsert(n) {
    const id = nodeId(n.kind, n.value, n.label);
    let node = nodes.get(id);
    if (!node) {
      node = { id, kind: n.kind, label: n.label, value: n.value || n.label, url: n.url || "", meta: n.meta || {},
               pivot: n.pivot || (KINDS[n.kind] || {}).pivot || null, target: !!n.target, born: performance.now(),
               sources: [] };
      nodes.set(id, node);
    } else {
      if (n.target) node.target = true;
      if (n.url && !node.url) node.url = n.url;
      Object.assign(node.meta, n.meta || {});
    }
    if (n.source && !node.sources.includes(n.source)) node.sources.push(n.source);
    return node;
  }
  function link(a, b) {
    if (a === b) return;
    const k = a < b ? `${a}|${b}` : `${b}|${a}`;
    edges.add(k);
  }
  function addTarget(module, target) {
    const kind = MODULE_KIND[module] || "username";
    const node = upsert({ kind, label: target, value: target, target: true, source: module });
    changed("node");
    return node.id;
  }
  function addHit(parentId, hit, source) {
    const node = upsert({ ...hit, source });
    if (parentId) link(parentId, node.id);
    changed("node");
    return node.id;
  }
  function remove(id) {
    nodes.delete(id);
    edges = new Set([...edges].filter((e) => !e.split("|").includes(id)));
    changed("remove");
  }
  /* the whole case from the server; nodes already on screen keep their position */
  function replace(d, animate) {
    const old = new Map(nodes);
    nodes.clear();
    edges = new Set();
    const srcs = {};
    (d.observations || []).forEach((o) => { if (o.module) (srcs[o.object] = srcs[o.object] || new Set()).add(o.module); });
    (d.objects || []).forEach((o) => {
      const prev = old.get(o.key);
      nodes.set(o.key, { id: o.key, kind: o.kind, label: o.label, value: o.value, url: o.url, meta: o.meta || {},
                         pivot: (KINDS[o.kind] || {}).pivot || null, target: o.target, sources: [...(srcs[o.key] || [])],
                         born: prev ? prev.born : (animate ? performance.now() : -1e9),
                         ...(prev ? { x: prev.x, y: prev.y, vx: prev.vx, vy: prev.vy } : {}) });
    });
    (d.relations || []).forEach((r) => { if (nodes.has(r.src) && nodes.has(r.dst)) link(r.src, r.dst); });
    changed("replace");
  }
  function legacy() {
    try {
      const d = JSON.parse(localStorage.getItem(LEGACY_KEY) || "null");
      return d && Array.isArray(d.nodes) && d.nodes.length && localStorage.getItem(LEGACY_KEY + ".imported") !== "1" ? d : null;
    } catch (e) { return null; }
  }
  function legacyDone() { try { localStorage.setItem(LEGACY_KEY + ".imported", "1"); } catch (e) { /* fine */ } }
  function neighbours(id) {
    const out = [];
    edges.forEach((e) => { const [a, b] = e.split("|"); if (a === id) out.push(b); else if (b === id) out.push(a); });
    return out;
  }
  function toJSON() {
    return { generated: new Date().toISOString(), tool: "TrackEye OSINT",
             nodes: [...nodes.values()].map(({ x, y, vx, vy, born, fx, fy, ...n }) => n),
             edges: [...edges].map((e) => e.split("|")) };
  }
  return { nodes, get edges() { return edges; }, addTarget, addHit, remove, replace, legacy, legacyDone, neighbours,
           toJSON, on: (f) => subs.push(f), nodeId };
})();

/* ======================================================================== view */
const GraphView = (() => {
  let canvas, ctx, w = 0, h = 0, dpr = 1;
  const cam = { x: 0, y: 0, k: 1 };
  let alpha = 1, hover = null, selected = null, drag = null, pan = null, onSelect = () => {};
  const hidden = new Set();
  let visible = false;

  const radius = (n) => n.target ? 10 : n.kind === "account" ? 3.6 : n.pivot ? 6 : 5;

  function ensurePositions() {
    for (const n of Case.nodes.values()) {
      if (n.x === undefined || Number.isNaN(n.x)) {
        const nb = Case.neighbours(n.id).map((id) => Case.nodes.get(id)).find((m) => m && m.x !== undefined);
        const a = Math.random() * Math.PI * 2, r = nb ? 40 + Math.random() * 40 : 120 * Math.random();
        n.x = (nb ? nb.x : 0) + Math.cos(a) * r;
        n.y = (nb ? nb.y : 0) + Math.sin(a) * r;
      }
      n.vx = n.vx || 0; n.vy = n.vy || 0;
    }
  }

  function tick() {
    const list = [...Case.nodes.values()].filter((n) => !hidden.has(n.kind));
    if (!list.length || alpha < 0.004) return;
    for (let i = 0; i < list.length; i++) {
      const a = list[i];
      for (let j = i + 1; j < list.length; j++) {
        const b = list[j];
        let dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy + 0.01;
        if (d2 > 250000) continue;
        const f = (a.target || b.target ? 2200 : 700) / d2 * alpha;
        const d = Math.sqrt(d2);
        dx /= d; dy /= d;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      }
    }
    for (const e of Case.edges) {
      const [ia, ib] = e.split("|");
      const a = Case.nodes.get(ia), b = Case.nodes.get(ib);
      if (!a || !b || hidden.has(a.kind) || hidden.has(b.kind)) continue;
      const rest = a.target && b.target ? 180 : (a.kind === "account" || b.kind === "account") ? 70 : 110;
      let dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = (d - rest) * 0.025 * alpha;
      dx /= d; dy /= d;
      a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
    }
    for (const n of list) {
      n.vx -= n.x * 0.0025 * alpha; n.vy -= n.y * 0.0025 * alpha;
      if (drag && drag.node === n) { n.vx = n.vy = 0; continue; }
      n.vx *= 0.82; n.vy *= 0.82;
      n.x += n.vx; n.y += n.vy;
    }
    alpha *= 0.994;
  }

  function draw(c, W, H, camera, t, opts = {}) {
    c.fillStyle = "#000";
    c.fillRect(0, 0, W, H);
    // faint grid, like graph paper in the dark
    c.save();
    c.translate(W / 2 + camera.x * camera.k, H / 2 + camera.y * camera.k);
    c.scale(camera.k, camera.k);
    const step = 80, x0 = (-W / 2 / camera.k - camera.x), y0 = (-H / 2 / camera.k - camera.y);
    c.strokeStyle = "rgba(255,255,255,0.035)";
    c.lineWidth = 1 / camera.k;
    c.beginPath();
    for (let x = Math.floor(x0 / step) * step; x < x0 + W / camera.k; x += step) { c.moveTo(x, y0); c.lineTo(x, y0 + H / camera.k); }
    for (let y = Math.floor(y0 / step) * step; y < y0 + H / camera.k; y += step) { c.moveTo(x0, y); c.lineTo(x0 + W / camera.k, y); }
    c.stroke();

    const focus = opts.focus || null;
    const near = focus ? new Set([focus.id, ...Case.neighbours(focus.id)]) : null;
    // edges
    c.lineWidth = 1 / camera.k;
    for (const e of Case.edges) {
      const [ia, ib] = e.split("|");
      const a = Case.nodes.get(ia), b = Case.nodes.get(ib);
      if (!a || !b || hidden.has(a.kind) || hidden.has(b.kind)) continue;
      const lit = near && near.has(a.id) && near.has(b.id);
      c.strokeStyle = lit ? "rgba(255,255,255,0.55)" : near ? "rgba(255,255,255,0.04)" : "rgba(255,255,255,0.13)";
      c.beginPath(); c.moveTo(a.x, a.y); c.lineTo(b.x, b.y); c.stroke();
    }
    // nodes
    c.globalCompositeOperation = "lighter";
    for (const n of Case.nodes.values()) {
      if (hidden.has(n.kind)) continue;
      const col = (KINDS[n.kind] || KINDS.account).color;
      const r = radius(n);
      const dim = near && !near.has(n.id);
      c.globalAlpha = dim ? 0.15 : 1;
      if (n.target || n.pivot) {
        const g = c.createRadialGradient(n.x, n.y, 0, n.x, n.y, r * 4);
        g.addColorStop(0, col + "66"); g.addColorStop(1, col + "00");
        c.fillStyle = g; c.beginPath(); c.arc(n.x, n.y, r * 4, 0, 7); c.fill();
      }
      c.fillStyle = col;
      c.beginPath(); c.arc(n.x, n.y, r, 0, 7); c.fill();
      if (n.target) { c.strokeStyle = "#fff"; c.lineWidth = 1.2 / camera.k; c.beginPath(); c.arc(n.x, n.y, r + 5, 0, 7); c.stroke(); }
      const age = (t - n.born) / 1000;                 // a ring spreads out when a node is born
      if (age < 1.6) {
        c.strokeStyle = col; c.globalAlpha = (1 - age / 1.6) * 0.9; c.lineWidth = 1.5 / camera.k;
        c.beginPath(); c.arc(n.x, n.y, r + age * 34, 0, 7); c.stroke();
      }
    }
    c.globalAlpha = 1;
    c.globalCompositeOperation = "source-over";
    // labels
    c.textBaseline = "middle";
    for (const n of Case.nodes.values()) {
      if (hidden.has(n.kind)) continue;
      const show = n.target || n === hover || n === selected || (near && near.has(n.id)) ||
                   (camera.k > 1.25) || (n.pivot && camera.k > 0.75) || opts.allLabels;
      if (!show || (near && !near.has(n.id) && !n.target)) continue;
      const fs = (n.target ? 15 : n.kind === "account" ? 10.5 : 12) / Math.min(camera.k, 1.6) * (opts.labelScale || 1);
      c.font = `${n.target ? 400 : 300} ${fs}px "Segoe UI", Inter, sans-serif`;
      c.fillStyle = n.target ? "#fff" : n.kind === "account" ? "rgba(255,255,255,0.55)" : "rgba(255,255,255,0.85)";
      const label = n.label.length > 34 ? n.label.slice(0, 33) + "…" : n.label;
      c.fillText(label, n.x + radius(n) + 6 / camera.k + (n.target ? 5 : 0), n.y);
    }
    c.restore();
  }


  /* ------------------------------------------------------------------ brain mode
     The same case drawn as a 3D brain: a point-cloud cortex that turns slowly, targets glowing at the
     core, each kind of finding in its own lobe, links as arcs through the inside with signals running
     along them. Drag to turn it, wheel to zoom, click a node as usual. */
  const B = { on: false, yaw: 1.1, pitch: -0.28, zoom: 1, pts: null, slot: new Map(), used: new Set(), turn: null, idle: 0 };
  const LOBE = { username: [0, .55, .75], account: [0, .3, .92], link: [0, .95, .25], email: [0, .92, -.12],
    domain: [0, .78, -.5], subdomain: [0, .78, -.5], ip: [0, .55, -.72], phone: [1, -.05, .4], person: [1, .1, .7],
    location: [1, -.3, .05], org: [1, -.2, -.35], wallet: [0, .12, -1], file: [0, -.15, -1], device: [0, -.3, -.9] };
  // frontal yellow, parietal coral, occipital green, temporal cyan; cerebellum violet, brainstem lilac
  const BRAIN_COLORS = { 10: "#ffd84d", 11: "#ff7a7a", 12: "#7dffa8", 13: "#4fe3ff", 1: "#a98bff", 2: "#d9a8ff" };
  function rng(seed) { return () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed / 4294967296; }; }
  function hash(str) { let x = 2166136261; for (let i = 0; i < str.length; i++) { x ^= str.charCodeAt(i); x = Math.imul(x, 16777619); } return x >>> 0; }
  function buildBrain() {
    const r = rng(11), P = [];
    const dir = () => { const z = r() * 2 - 1, a = r() * Math.PI * 2, q = Math.sqrt(1 - z * z); return [q * Math.cos(a), z, q * Math.sin(a)]; };
    for (const side of [-1, 1]) {                       // two hemispheres, flat inside, folded surface
      for (let i = 0; i < 2600; i++) {
        let [ux, uy, uz] = dir();
        if (ux * side < -0.3) ux = -0.3 * side + (ux + 0.3 * side) * 0.12;
        const fold = 1 + 0.07 * (Math.abs(Math.sin(7 * uy + 5 * uz + side * 0.7) * Math.sin(6 * ux + 4 * uz)) - 0.35);
        let x = side * 0.36 + ux * 0.42 * fold, y = 0.16 + uy * 0.62 * fold, z = uz * 0.95 * fold;
        if (uy < 0 && uz > -0.3) y -= 0.12 * Math.sin(Math.PI * Math.min(1, (uz + 0.3) / 1.1)) * -uy;   // temporal lobe
        if (y < -0.2 && z < -0.25) y = -0.2 + (y + 0.2) * 0.3;              // room for the cerebellum
        const lobe = y < -0.12 && z > -0.55 ? 3 : z > 0.3 ? 0 : z < -0.5 ? 2 : 1;
        P.push(x, y, z, 10 + lobe);
      }
    }
    for (let i = 0; i < 900; i++) {                     // cerebellum, finely striped
      const [ux, uy, uz] = dir(), f = 1 + 0.05 * Math.sin(40 * uy);
      P.push(ux * 0.52 * f, -0.48 + uy * 0.2 * f, -0.62 + uz * 0.3 * f, 1);
    }
    for (let i = 0; i < 260; i++) {                     // brainstem
      const t = r(), a = r() * Math.PI * 2;
      P.push(Math.cos(a) * 0.11, -0.3 - t * 0.7, -0.28 - t * 0.14 + Math.sin(a) * 0.11, 2);
    }
    const pts = [];
    for (let i = 0; i < P.length; i += 4) pts.push(P.slice(i, i + 4));
    // cortex first (slots use the first 5200 points), each part grouped by colour
    pts.sort((a, b) => (a[3] >= 10 ? 0 : 1) - (b[3] >= 10 ? 0 : 1));
    B.pts = new Float32Array(pts.flat());
  }
  function slot(n) {                                   // where a node sits in the brain, stable for its id
    if (B.slot.has(n.id)) return B.slot.get(n.id);
    let pos;
    if (n.target) {
      const k = [...B.slot.values()].filter((p) => p.core).length;
      pos = { x: Math.cos(k * 2.4) * 0.12 * Math.min(k, 1), y: 0.08 + 0.05 * Math.sin(k), z: 0.05 + Math.sin(k * 2.4) * 0.12 * Math.min(k, 1), core: true };
    } else {
      const h0 = hash(n.id), L = LOBE[n.kind] || [0, 1, 0];
      let dx = L[0] ? (h0 & 1 ? 1 : -1) : 0, dy = L[1], dz = L[2];
      const len = Math.hypot(dx, dy, dz) || 1; dx /= len; dy /= len; dz /= len;
      const P = B.pts, N = 5200;   // cortex points only                         // cortex points only
      for (const need of [0.9, 0.8, 0.65, 0.4, -2]) {
        for (let j = 0; j < N && !pos; j++) {
          const i = (h0 + j * 7919) % N;
          if (B.used.has(i)) continue;
          const x = P[i * 4], y = P[i * 4 + 1] - 0.14, z = P[i * 4 + 2], l = Math.hypot(x, y, z) || 1;
          if ((x * dx + y * dy + z * dz) / l >= need) { B.used.add(i); pos = { x: P[i * 4] * 1.03, y: P[i * 4 + 1] * 1.03, z: P[i * 4 + 2] * 1.03 }; }
        }
        if (pos) break;
      }
      pos = pos || { x: 0, y: 0.6, z: 0 };
    }
    B.slot.set(n.id, pos);
    return pos;
  }
  function proj(x, y, z, W, H) {
    const cy = Math.cos(B.yaw), sy = Math.sin(B.yaw), cp = Math.cos(B.pitch), sp = Math.sin(B.pitch);
    const X = x * cy + z * sy, Z0 = -x * sy + z * cy;
    const Y = y * cp - Z0 * sp, Z = y * sp + Z0 * cp;
    const S = Math.min(W, H) * 0.4 * B.zoom, k = 3.2 / (3.2 + Z), side = Math.min(380, W * 0.25) / 2;
    return [W / 2 + side + X * S * k, H / 2 - Y * S * k, Z, k];
  }
  function drawBrain(c, W, H, t, opts = {}) {
    if (!B.pts) buildBrain();
    if (!B.turn && t - B.idle > 1500) B.yaw += 0.0022;
    c.fillStyle = "#000";
    c.fillRect(0, 0, W, H);
    const P = B.pts;
    c.globalCompositeOperation = "lighter";
    for (let i = 0; i < P.length; i += 4) {           // a glowing cortex, one colour per lobe, nearer = brighter
      const [sx, sy, z, k] = proj(P[i], P[i + 1], P[i + 2], W, H);
      c.fillStyle = BRAIN_COLORS[P[i + 3]] || "#fff";
      c.globalAlpha = Math.max(0.05, Math.min(0.55, 0.3 - z * 0.32));
      const d = 2.4 * k;
      c.fillRect(sx - d / 2, sy - d / 2, d, d);
    }
    c.globalCompositeOperation = "source-over";
    c.globalAlpha = 1;
    const list = [...Case.nodes.values()].filter((n) => !hidden.has(n.kind));
    list.forEach((n) => { const p = slot(n); const [x, y, z, k] = proj(p.x, p.y, p.z, W, H); n._b = { x, y, z, k }; });
    const focus = opts.focus || null;
    const near = focus ? new Set([focus.id, ...Case.neighbours(focus.id)]) : null;
    // links: arcs through the inside, a signal running along each
    c.lineWidth = 1;
    let pulses = 0;
    for (const e of Case.edges) {
      const [ia, ib] = e.split("|");
      const a = Case.nodes.get(ia), b = Case.nodes.get(ib);
      if (!a || !b || !a._b || !b._b || hidden.has(a.kind) || hidden.has(b.kind)) continue;
      const pa = slot(a), pb = slot(b);
      const [cx, cy] = proj((pa.x + pb.x) * 0.3, (pa.y + pb.y) * 0.3 + 0.05, (pa.z + pb.z) * 0.3, W, H);
      const lit = near && near.has(a.id) && near.has(b.id);
      const col = (KINDS[b.kind] || KINDS.account).color;
      c.strokeStyle = lit ? "rgba(255,255,255,0.7)" : near ? "rgba(255,255,255,0.03)" : col + "30";
      c.beginPath(); c.moveTo(a._b.x, a._b.y); c.quadraticCurveTo(cx, cy, b._b.x, b._b.y); c.stroke();
      if (pulses++ < 400 && (!near || lit)) {
        const u = ((t * 0.00035 + (hash(e) % 1000) / 1000) % 1), v = 1 - u;
        const px = v * v * a._b.x + 2 * v * u * cx + u * u * b._b.x, py = v * v * a._b.y + 2 * v * u * cy + u * u * b._b.y;
        c.fillStyle = col; c.globalAlpha = 0.9 * Math.sin(u * Math.PI);
        c.beginPath(); c.arc(px, py, 1.6, 0, 7); c.fill(); c.globalAlpha = 1;
      }
    }
    // nodes, far to near
    c.globalCompositeOperation = "lighter";
    list.sort((p, q) => q._b.z - p._b.z);
    for (const n of list) {
      const col = (KINDS[n.kind] || KINDS.account).color, r = radius(n) * n._b.k * Math.sqrt(B.zoom) * 1.15, { x, y } = n._b;
      c.globalAlpha = (near && !near.has(n.id) ? 0.12 : 1) * Math.max(0.35, Math.min(1, 0.85 - n._b.z * 0.4));
      const g = c.createRadialGradient(x, y, 0, x, y, r * (n.target ? 6 : 3.5));
      g.addColorStop(0, col + (n.target ? "aa" : "55")); g.addColorStop(1, col + "00");
      c.fillStyle = g; c.beginPath(); c.arc(x, y, r * (n.target ? 6 : 3.5), 0, 7); c.fill();
      c.fillStyle = col; c.beginPath(); c.arc(x, y, r, 0, 7); c.fill();
      const age = (t - n.born) / 1000;
      if (age < 1.6) { c.strokeStyle = col; c.globalAlpha = (1 - age / 1.6) * 0.9; c.beginPath(); c.arc(x, y, r + age * 30, 0, 7); c.stroke(); }
    }
    c.globalAlpha = 1;
    c.globalCompositeOperation = "source-over";
    c.textBaseline = "middle";
    for (const n of list) {
      const show = n.target || n === hover || n === selected || (near && near.has(n.id)) || (!near && list.length < 40 && n.pivot);
      if (!show) continue;
      c.font = `${n.target ? 400 : 300} ${n.target ? 15 : 12}px "Segoe UI", Inter, sans-serif`;
      c.fillStyle = n.target ? "#fff" : "rgba(255,255,255,0.85)";
      const label = n.label.length > 34 ? n.label.slice(0, 33) + "…" : n.label;
      c.fillText(label, n._b.x + radius(n) * n._b.k + 8, n._b.y);
    }
  }

  function frame(t) {
    if (visible) {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (B.on) drawBrain(ctx, w, h, t, { focus: hover || selected });
      else { tick(); draw(ctx, w, h, cam, t, { focus: hover || selected }); }
    }
    requestAnimationFrame(frame);
  }

  function toWorld(px, py) { return { x: (px - w / 2) / cam.k - cam.x, y: (py - h / 2) / cam.k - cam.y }; }
  function pick(px, py) {
    if (B.on) {                                         // the nearest node under the pointer, front first
      let best = null, bz = Infinity;
      for (const n of Case.nodes.values()) {
        if (hidden.has(n.kind) || !n._b) continue;
        if (Math.hypot(n._b.x - px, n._b.y - py) < radius(n) * n._b.k + 9 && n._b.z < bz) { best = n; bz = n._b.z; }
      }
      return best;
    }
    const p = toWorld(px, py);
    let best = null, bd = Infinity;
    for (const n of Case.nodes.values()) {
      if (hidden.has(n.kind)) continue;
      const d = Math.hypot(n.x - p.x, n.y - p.y);
      const r = radius(n) + 8 / cam.k;
      if (d < r && d < bd) { best = n; bd = d; }
    }
    return best;
  }

  function resize() {
    dpr = Math.min(2, devicePixelRatio || 1);
    w = canvas.clientWidth; h = canvas.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
  }

  function bounds() {
    const list = [...Case.nodes.values()].filter((n) => !hidden.has(n.kind));
    if (!list.length) return null;
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    list.forEach((n) => { x0 = Math.min(x0, n.x); y0 = Math.min(y0, n.y); x1 = Math.max(x1, n.x); y1 = Math.max(y1, n.y); });
    return { x0, y0, x1, y1 };
  }
  function fitCam(W, H, pad = 120) {
    const b = bounds();
    if (!b) return { x: 0, y: 0, k: 1 };
    const k = Math.min(2, Math.max(0.15, Math.min((W - pad * 2) / (b.x1 - b.x0 + 1), (H - pad * 2) / (b.y1 - b.y0 + 1))));
    return { x: -(b.x0 + b.x1) / 2, y: -(b.y0 + b.y1) / 2, k };
  }
  function fit() {                                   // centred in the space right of the title column
    const side = Math.min(380, w * 0.25);
    Object.assign(cam, fitCam(w - side, h));
    cam.x += side / 2 / cam.k;
  }

  function init(el, selectCb) {
    canvas = el; ctx = el.getContext("2d"); onSelect = selectCb;
    addEventListener("resize", () => visible && resize());
    el.addEventListener("mousemove", (e) => {
      const r = el.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
      if (B.turn) {
        B.yaw = B.turn.yaw + (e.clientX - B.turn.x) * 0.006;
        B.pitch = Math.max(-1.3, Math.min(1.3, B.turn.pitch + (e.clientY - B.turn.y) * 0.006));
        B.turn.moved = B.turn.moved || Math.hypot(e.clientX - B.turn.x, e.clientY - B.turn.y) > 4;
      } else if (drag && B.on) {
        drag.moved = drag.moved || Math.hypot(e.clientX - drag.x, e.clientY - drag.y) > 4;
      } else if (drag) {
        const p = toWorld(px, py);
        drag.node.x = p.x; drag.node.y = p.y; drag.moved = true; alpha = Math.max(alpha, 0.3);
      } else if (pan) {
        cam.x = pan.cx + (e.clientX - pan.x) / cam.k; cam.y = pan.cy + (e.clientY - pan.y) / cam.k;
      } else {
        hover = pick(px, py);
        el.style.cursor = hover ? "pointer" : "grab";
      }
    });
    el.addEventListener("mousedown", (e) => {
      const r = el.getBoundingClientRect();
      const n = pick(e.clientX - r.left, e.clientY - r.top);
      if (n) drag = { node: n, moved: false, x: e.clientX, y: e.clientY };
      else if (B.on) B.turn = { x: e.clientX, y: e.clientY, yaw: B.yaw, pitch: B.pitch, moved: false };
      else pan = { x: e.clientX, y: e.clientY, cx: cam.x, cy: cam.y, moved: false };
      el.classList.add("drag");
    });
    addEventListener("mouseup", (e) => {
      if (B.turn) { if (!B.turn.moved) { selected = null; onSelect(null); } B.turn = null; B.idle = performance.now(); }
      if (drag && !drag.moved) { selected = drag.node; onSelect(selected); }
      else if (pan && Math.hypot(e.clientX - pan.x, e.clientY - pan.y) < 4) { selected = null; onSelect(null); }
      drag = pan = null;
      canvas.classList.remove("drag");
    });
    el.addEventListener("wheel", (e) => {
      e.preventDefault();
      if (B.on) { B.zoom = Math.min(3.5, Math.max(0.4, B.zoom * Math.exp(-e.deltaY * 0.0012))); return; }
      const r = el.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
      const before = toWorld(px, py);
      cam.k = Math.min(4, Math.max(0.12, cam.k * Math.exp(-e.deltaY * 0.0012)));
      const after = toWorld(px, py);
      cam.x += after.x - before.x; cam.y += after.y - before.y;
    }, { passive: false });
    Case.on((what) => {
      ensurePositions(); alpha = Math.max(alpha, 0.7);
      if (what === "replace" || what === "remove") {     // another case or fewer nodes: free the brain's slots
        const keep = new Set(Case.nodes.keys());
        if ([...B.slot.keys()].some((k) => !keep.has(k))) { B.slot.clear(); B.used.clear(); }
      }
    });
    ensurePositions();
    requestAnimationFrame(frame);
  }

  function show(on) {
    visible = on;
    if (on) { resize(); if (cam.k === 1 && cam.x === 0) fit(); alpha = Math.max(alpha, 0.4); }
  }

  /* a still picture of the whole case, for the report */
  function snapshot(W = 1600, H = 1000) {
    const c = document.createElement("canvas");
    c.width = W; c.height = H;
    ensurePositions();
    for (let i = 0; i < 60; i++) { alpha = Math.max(alpha, 0.3); tick(); }
    draw(c.getContext("2d"), W, H, fitCam(W, H, 90), performance.now() + 1e6, { allLabels: Case.nodes.size < 140, labelScale: 1 });
    return c.toDataURL("image/png");
  }

  return {
    init, show, fit, snapshot,
    brain(on) { B.on = !!on; hover = null; if (on) { B.zoom = 1; B.idle = 0; } },
    get brainOn() { return B.on; },
    select(n) { selected = n; },
    toggleKind(k) { hidden.has(k) ? hidden.delete(k) : hidden.add(k); alpha = 0.5; return !hidden.has(k); },
    isHidden: (k) => hidden.has(k),
  };
})();

/* ======================================================================== report */
/* the report itself is built by the server (osint_app/report.py) from Case.toJSON(): see exportReport() */
