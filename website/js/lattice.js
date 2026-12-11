// The conceptual animation in the Technology section: two pictures of "hard problems".
//   curve:   points hopping along an elliptic curve (k·P), the idea behind X25519.
//   lattice: a 2-D lattice with one point hidden by a small error, the idea behind ML-KEM.
// Both are drawings of an idea only; nothing here computes ML-KEM, ML-DSA or X25519.

const TAU = Math.PI * 2;

// y² = x³ + A·x + B, drawn over the real numbers.
const A = -2;
const B = 2;
const curveY2 = (x) => x * x * x + A * x + B;

function add(p, q) {
  if (!p) return q;
  if (!q) return p;
  let l;
  if (Math.abs(p.x - q.x) < 1e-9) {
    if (Math.abs(p.y + q.y) < 1e-9) return null;
    l = (3 * p.x * p.x + A) / (2 * p.y);
  } else {
    l = (q.y - p.y) / (q.x - p.x);
  }
  const x = l * l - p.x - q.x;
  return { x, y: l * (p.x - x) - p.y };
}

/** Multiples of P that land inside the drawing, with the step k at which each appears. */
function multiples(view) {
  const P = { x: -1, y: Math.sqrt(curveY2(-1)) };
  const out = [];
  let Q = null;
  for (let k = 1; k <= 60 && out.length < 14; k++) {
    Q = add(Q, P);
    if (!Q) break;
    if (k > 1 && Q.x > view.x0 && Q.x < view.x1 && Q.y > view.y0 && Q.y < view.y1) out.push({ k, x: Q.x, y: Q.y });
  }
  return { P, list: out };
}

export function startLattice(figure) {
  const canvas = figure.querySelector("canvas");
  const ctx = canvas && canvas.getContext("2d");
  if (!ctx) return;
  const buttons = [...figure.querySelectorAll(".seg")];
  const motion = window.matchMedia("(prefers-reduced-motion: reduce)");

  let w = 1;
  let h = 1;
  let dpr = 1;
  let mode = "curve";
  let previous = null;
  let switchedAt = 0;
  let t = 0;
  let last = 0;
  let frame = 0;
  let running = false;
  let visible = false;

  const view = { x0: -2.6, x1: 3.4, y0: -4.6, y1: 4.6 };
  const hops = multiples(view);

  const toScreen = (x, y) => {
    const pad = 28;
    const sx = pad + ((x - view.x0) / (view.x1 - view.x0)) * (w - pad * 2);
    const sy = pad + (1 - (y - view.y0) / (view.y1 - view.y0)) * (h - pad * 2);
    return [sx, sy];
  };

  function label(text, x, y, color, align = "left") {
    ctx.font = "600 12px system-ui, -apple-system, 'Segoe UI', sans-serif";
    ctx.textAlign = align;
    ctx.fillStyle = color;
    ctx.fillText(text, x, y);
  }

  function dot(x, y, r, color, glow = 0) {
    if (glow) {
      const g = ctx.createRadialGradient(x, y, 0, x, y, r * glow);
      g.addColorStop(0, color);
      g.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = g;
      ctx.beginPath();
      ctx.arc(x, y, r * glow, 0, TAU);
      ctx.fill();
    }
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x, y, r, 0, TAU);
    ctx.fill();
  }

  function drawCurve(alpha, time) {
    ctx.globalAlpha = alpha;
    // Axes.
    ctx.strokeStyle = "rgba(245,245,250,0.08)";
    ctx.lineWidth = 1;
    const [ax0, ay] = toScreen(view.x0, 0);
    const [ax1] = toScreen(view.x1, 0);
    const [ox, oy0] = toScreen(0, view.y1);
    const [, oy1] = toScreen(0, view.y0);
    ctx.beginPath();
    ctx.moveTo(ax0, ay);
    ctx.lineTo(ax1, ay);
    ctx.moveTo(ox, oy0);
    ctx.lineTo(ox, oy1);
    ctx.stroke();

    // The curve: both halves, from its real root outwards.
    let root = -1.769;
    for (let i = 0; i < 30; i++) root -= curveY2(root) / (3 * root * root + A);
    const grad = ctx.createLinearGradient(0, 0, w, h);
    grad.addColorStop(0, "#7536D9");
    grad.addColorStop(0.5, "#9B4DFF");
    grad.addColorStop(1, "#63D9FF");
    ctx.strokeStyle = grad;
    ctx.lineWidth = 2.2;
    for (const sign of [1, -1]) {
      ctx.beginPath();
      for (let i = 0; i <= 240; i++) {
        const x = root + (i / 240) * (view.x1 - root);
        const y = sign * Math.sqrt(Math.max(0, curveY2(x)));
        if (y > view.y1 || y < view.y0) break;
        const [sx, sy] = toScreen(x, y);
        if (i === 0) ctx.moveTo(sx, sy);
        else ctx.lineTo(sx, sy);
      }
      ctx.stroke();
    }

    // Hops: k·P, one after another, with the chord-and-reflect construction for the latest.
    const list = hops.list;
    if (list.length === 0) return;
    const period = 1.25;
    const n = list.length;
    const cycle = time / period;
    const idx = Math.floor(cycle) % n;
    const u = Math.min(1, (cycle - Math.floor(cycle)) * 1.6);
    const [px, py] = toScreen(hops.P.x, hops.P.y);

    for (let j = 0; j < idx; j++) {
      const q = list[j];
      const [qx, qy] = toScreen(q.x, q.y);
      dot(qx, qy, 2.6, `rgba(219,101,216,${0.25 + 0.5 * (j / Math.max(1, idx))})`);
    }

    const cur = list[idx];
    const prev = idx > 0 ? list[idx - 1] : hops.P;
    const [cx, cy] = toScreen(cur.x, cur.y);
    const [qx, qy] = toScreen(prev.x, prev.y);
    const [rx, ry] = toScreen(cur.x, -cur.y);
    ctx.setLineDash([4, 6]);
    ctx.strokeStyle = "rgba(99,217,255,0.55)";
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    const chord = Math.min(1, u * 1.6);
    ctx.moveTo(px, py);
    ctx.lineTo(px + (rx - px) * chord, py + (ry - py) * chord);
    if (u > 0.62) {
      const v = (u - 0.62) / 0.38;
      ctx.moveTo(rx, ry);
      ctx.lineTo(rx, ry + (cy - ry) * v);
    }
    ctx.stroke();
    ctx.setLineDash([]);
    dot(qx, qy, 3, "rgba(219,101,216,0.9)");
    dot(px, py, 5, "#F5F5FA", 4);
    label("P", px - 12, py - 10, "#F5F5FA", "right");
    if (u > 0.95) {
      dot(cx, cy, 5.5, "#F5C97A", 5);
      label(`${cur.k}·P`, cx + 10, cy - 10, "#F5C97A");
    }
    label("Easy: P → k·P.   Hard: k·P → k.", 20, h - 18, "rgba(245,245,250,0.75)");
  }

  function drawLattice(alpha, time) {
    ctx.globalAlpha = alpha;
    const s = Math.min(w, h) / 6.4;
    const rot = 0.06 * Math.sin(time * 0.15);
    const b1 = { x: Math.cos(rot) * s, y: Math.sin(rot) * s + 0.22 * s };
    const b2 = { x: 0.46 * s - Math.sin(rot) * 0.2 * s, y: -s };
    const ox = w * 0.46;
    const oy = h * 0.56;
    const at = (i, j) => [ox + i * b1.x + j * b2.x, oy + i * b1.y + j * b2.y];

    // Grid lines along both basis directions, then the points.
    ctx.strokeStyle = "rgba(155,77,255,0.12)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let k = -8; k <= 8; k++) {
      const [x0, y0] = at(k, -8);
      const [x1, y1] = at(k, 8);
      ctx.moveTo(x0, y0);
      ctx.lineTo(x1, y1);
      const [x2, y2] = at(-8, k);
      const [x3, y3] = at(8, k);
      ctx.moveTo(x2, y2);
      ctx.lineTo(x3, y3);
    }
    ctx.stroke();
    for (let i = -8; i <= 8; i++) {
      for (let j = -8; j <= 8; j++) {
        const [x, y] = at(i, j);
        if (x < -10 || y < -10 || x > w + 10 || y > h + 10) continue;
        dot(x, y, 2.1, "rgba(200,190,255,0.55)");
      }
    }

    // The basis vectors.
    const arrow = (x0, y0, x1, y1, color) => {
      ctx.strokeStyle = color;
      ctx.fillStyle = color;
      ctx.lineWidth = 2.2;
      ctx.beginPath();
      ctx.moveTo(x0, y0);
      ctx.lineTo(x1, y1);
      ctx.stroke();
      const a = Math.atan2(y1 - y0, x1 - x0);
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x1 - 9 * Math.cos(a - 0.4), y1 - 9 * Math.sin(a - 0.4));
      ctx.lineTo(x1 - 9 * Math.cos(a + 0.4), y1 - 9 * Math.sin(a + 0.4));
      ctx.closePath();
      ctx.fill();
    };
    const [e1x, e1y] = at(1, 0);
    const [e2x, e2y] = at(0, 1);
    arrow(ox, oy, e1x, e1y, "#63D9FF");
    arrow(ox, oy, e2x, e2y, "#DB65D8");
    dot(ox, oy, 3.2, "#F5F5FA");
    label("b₁", e1x + 8, e1y + 16, "#63D9FF");
    label("b₂", e2x + 8, e2y - 2, "#DB65D8");

    // A lattice point, and the same point moved by a small error that drifts.
    const [sx, sy] = at(2, 1);
    const r = s * (0.3 + 0.05 * Math.sin(time * 0.9));
    const th = time * 0.55;
    const tx = sx + r * Math.cos(th);
    const ty = sy + r * Math.sin(th) * 0.8;
    ctx.strokeStyle = "rgba(245,201,122,0.6)";
    ctx.setLineDash([3, 5]);
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    ctx.moveTo(sx, sy);
    ctx.lineTo(tx, ty);
    ctx.stroke();
    ctx.setLineDash([]);

    // Neighbouring points light up in turn: which one did it come from?
    const near = [
      [2, 1],
      [3, 1],
      [2, 2],
      [1, 1],
      [3, 2],
      [2, 0],
    ];
    const pick = Math.floor(time * 1.4) % near.length;
    const [nx, ny] = at(near[pick][0], near[pick][1]);
    ctx.strokeStyle = "rgba(99,217,255,0.7)";
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    ctx.arc(nx, ny, 9, 0, TAU);
    ctx.stroke();

    dot(sx, sy, 4, "#9B4DFF", 4);
    dot(tx, ty, 5, "#F5C97A", 5);
    label("point + small error", tx + 10, ty - 8, "#F5C97A");
    label("Which lattice point is nearest? Hard in hundreds of dimensions.", 20, h - 18, "rgba(245,245,250,0.75)");
  }

  function draw() {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const f = previous ? Math.min(1, (performance.now() - switchedAt) / 700) : 1;
    if (previous && f < 1) {
      const fn = previous === "curve" ? drawCurve : drawLattice;
      fn(1 - f, t);
    } else previous = null;
    (mode === "curve" ? drawCurve : drawLattice)(f, t);
    ctx.globalAlpha = 1;
  }

  const animating = () => !motion.matches && visible && !document.hidden;

  function tick(now) {
    if (!running) return;
    frame = requestAnimationFrame(tick);
    const dt = Math.min(100, now - last) / 1000;
    last = now;
    t += dt;
    draw();
  }

  function restart() {
    if (animating()) {
      if (!running) {
        running = true;
        last = performance.now();
        frame = requestAnimationFrame(tick);
      }
    } else {
      running = false;
      cancelAnimationFrame(frame);
      previous = null;
      // A still frame that shows the whole idea.
      if (motion.matches) t = mode === "curve" ? 1.25 * 6 + 1.1 : 2.2;
      draw();
    }
  }

  function resize() {
    const b = canvas.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = Math.max(1, b.width);
    h = Math.max(1, b.height);
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    draw();
  }

  function setMode(next) {
    if (next === mode) return;
    previous = motion.matches ? null : mode;
    switchedAt = performance.now();
    mode = next;
    figure.dataset.mode = mode;
    for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.mode === mode));
    if (!running) restart();
  }

  for (const b of buttons) b.addEventListener("click", () => setMode(b.dataset.mode));
  figure.dataset.mode = mode;
  figure.querySelector(".segmented")?.classList.add("ready");

  new ResizeObserver(resize).observe(canvas);
  new IntersectionObserver((entries) => {
    visible = entries.some((e) => e.isIntersecting);
    restart();
  }).observe(canvas);
  document.addEventListener("visibilitychange", restart);
  motion.addEventListener("change", restart);
}
