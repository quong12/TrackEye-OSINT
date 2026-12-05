/* Visual effects: text scramble, the rotating point cloud on the home page, toasts. */
"use strict";

const FX = (() => {
  const GLYPHS = "!<>-_\\/[]{}=+*^?#$%&@01ABCDEFGHIJKLMNOPQRSTUVWXYZ";

  /* letters shuffle through random glyphs, then lock into place from left to right */
  function scramble(el, text, ms = 700) {
    if (!el) return;
    const from = el.textContent, len = Math.max(from.length, text.length), t0 = performance.now();
    const order = Array.from({ length: len }, (_, i) => (i / len) * 0.75 + Math.random() * 0.25);
    cancelAnimationFrame(el._scr);
    const step = (now) => {
      const p = Math.min(1, (now - t0) / ms);
      let out = "";
      for (let i = 0; i < len; i++) {
        if (p >= order[i]) out += text[i] || "";
        else if (text[i] === " " || text[i] === "\n") out += text[i];
        else out += GLYPHS[(Math.random() * GLYPHS.length) | 0];
      }
      el.textContent = out;
      if (p < 1) el._scr = requestAnimationFrame(step);
      else el.textContent = text;
    };
    el._scr = requestAnimationFrame(step);
  }

  let toastTimer;
  function toast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.add("on");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("on"), 2600);
  }

  /* ---------------------------------------------------------------- point cloud (a brain of data) */
  function cloud(canvas) {
    const ctx = canvas.getContext("2d");
    const N = 1900, P = [];
    const pal = [[124, 255, 178], [91, 216, 255], [177, 140, 255], [255, 111, 181], [255, 211, 110]];
    const rnd = (a, b) => a + Math.random() * (b - a);
    for (let i = 0; i < N; i++) {
      // a point on a lumpy two-lobed ellipsoid, some inside
      let u = rnd(0, Math.PI * 2), v = Math.acos(rnd(-1, 1));
      let r = Math.random() < 0.82 ? 1 : rnd(0.35, 0.95);
      const gyri = 1 + 0.07 * Math.sin(u * 9 + v * 4) * Math.sin(v * 11 - u * 3);
      let x = Math.sin(v) * Math.cos(u), y = Math.cos(v), z = Math.sin(v) * Math.sin(u);
      x *= 1.32 * r * gyri; y *= 0.86 * r * gyri; z *= 1.02 * r * gyri;
      if (y < -0.45) y = -0.45 + (y + 0.45) * 0.35;           // flatter underside
      z += Math.sign(z) * 0.06;                               // the gap between the hemispheres
      const region = (Math.atan2(z, x) / (Math.PI * 2) + 1) % 1;
      const ci = Math.floor(region * pal.length * 1.0001) % pal.length;
      const colored = Math.random() < 0.22;
      P.push({ x, y, z, c: colored ? pal[ci] : null, s: rnd(0.5, 1.6), tw: rnd(0, 6.28) });
    }
    const E = [];                                             // a few links between close points
    for (let i = 0; i < N; i += 3) {
      let best = [], bd = [];
      for (let j = 0; j < N; j++) {
        if (i === j) continue;
        const d = (P[i].x - P[j].x) ** 2 + (P[i].y - P[j].y) ** 2 + (P[i].z - P[j].z) ** 2;
        if (d < 0.03) { best.push(j); bd.push(d); if (best.length > 2) break; }
      }
      best.forEach((j) => E.push([i, j]));
    }
    let rot = 0, tilt = 0.25, mx = 0, w = 0, h = 0, dpr = 1, on = true;
    function size() {
      dpr = Math.min(2, devicePixelRatio || 1);
      w = canvas.clientWidth; h = canvas.clientHeight;
      canvas.width = w * dpr; canvas.height = h * dpr;
    }
    addEventListener("resize", size);
    addEventListener("mousemove", (e) => { mx = e.clientX / innerWidth - 0.5; });
    size();
    const proj = new Float32Array(N * 3);
    function frame(t) {
      if (on && canvas.offsetParent) {
        if (!w) size();
        rot += 0.0018 + mx * 0.004;
        const cr = Math.cos(rot), sr = Math.sin(rot), ct = Math.cos(tilt), st = Math.sin(tilt);
        const S = Math.min(w * 0.33, h * 0.9), cx = w / 2, cy = h * 0.72;
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, w, h);
        ctx.globalCompositeOperation = "lighter";
        for (let i = 0; i < N; i++) {
          const p = P[i];
          let x = p.x * cr - p.z * sr, z = p.x * sr + p.z * cr, y = p.y;
          const y2 = y * ct - z * st, z2 = y * st + z * ct;
          const k = 3.2 / (3.2 + z2);
          proj[i * 3] = cx + x * S * k; proj[i * 3 + 1] = cy - y2 * S * k; proj[i * 3 + 2] = z2;
        }
        ctx.lineWidth = 0.5;
        ctx.strokeStyle = "rgba(255,255,255,0.05)";
        ctx.beginPath();
        for (const [a, b] of E) {
          ctx.moveTo(proj[a * 3], proj[a * 3 + 1]);
          ctx.lineTo(proj[b * 3], proj[b * 3 + 1]);
        }
        ctx.stroke();
        for (let i = 0; i < N; i++) {
          const p = P[i], z = proj[i * 3 + 2];
          const depth = 0.25 + 0.75 * (1 - (z + 1.3) / 2.6);
          const tw = 0.75 + 0.25 * Math.sin(t * 0.002 + p.tw);
          const a = Math.max(0.04, depth * tw);
          ctx.fillStyle = p.c ? `rgba(${p.c[0]},${p.c[1]},${p.c[2]},${a})` : `rgba(255,255,255,${a * 0.75})`;
          const s = p.s * (p.c ? 2 : 1);
          ctx.fillRect(proj[i * 3] - s / 2, proj[i * 3 + 1] - s / 2, s, s);
        }
        ctx.globalCompositeOperation = "source-over";
      }
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
    return { pause: (v) => { on = !v; } };
  }

  return { scramble, toast, cloud };
})();
