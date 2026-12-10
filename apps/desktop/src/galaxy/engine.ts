// A procedurally generated spiral galaxy drawn on a 2D canvas. No dependencies, no network,
// nothing from the page besides the canvas it is given (the app's CSP allows nothing else).
//
// Motion is deliberately slow: the galaxy turns about once every five minutes, particles sway
// a little along their orbits (rigidly, so the arms never wind up), stars twinkle softly and the
// core breathes. Effects play only when asked: a ring for a new connection, light travelling
// along the arms while a transfer runs, and a short sparkle when one completes.

/** Settings for the galaxy. Every field has a default ({@link DEFAULT_GALAXY}). */
export interface GalaxyOptions {
  /** Galaxy particles at full quality. Reduced automatically on slow machines. */
  particleCount: number;
  /** Turns per minute around the core. */
  rotationSpeed: number;
  /** Particle brightness multiplier (about 0.3 to 2). */
  brightness: number;
  /** Colours from the core outwards, as #rrggbb. */
  palette: string[];
  /** Core glow multiplier (0 to 2). */
  coreGlow: number;
  /** Multiplier for every motion: rotation, twinkle, drift, pulse and effects (0 to 3). */
  animationSpeed: number;
  /** How strongly the galaxy follows the pointer; 0 turns parallax and hover off (0 to 2). */
  interactionSensitivity: number;
  /** Number of spiral arms. */
  arms: number;
  /** Position of the core, as fractions of the width and height. */
  centerX: number;
  centerY: number;
  /** Galaxy radius, as a fraction of half the longer side of the canvas. */
  size: number;
  /** Viewing angle: 0 is face-on, 1 is edge-on. */
  tilt: number;
  /** Background stars per 100 000 square pixels. */
  starDensity: number;
}

/** Core to rim: white, lavender, violet and indigo (the Midnight theme), with a cool blue edge; soft rather than neon. */
export const DEFAULT_PALETTE = ["#f7f6ff", "#d9d4ff", "#b5abfa", "#9389f2", "#7770ea", "#6260e2", "#6f8df0"];

export const DEFAULT_GALAXY: GalaxyOptions = {
  particleCount: 5000,
  rotationSpeed: 0.2,
  brightness: 1,
  palette: DEFAULT_PALETTE,
  coreGlow: 1,
  animationSpeed: 1,
  interactionSensitivity: 1,
  arms: 2,
  centerX: 0.5,
  centerY: 0.5,
  size: 0.8,
  tilt: 0.55,
  starDensity: 22,
};

const BUCKETS = 18;
const MAX_FPS = 40;
const TWIST = 3.6; // radians of spiral per unit radius

interface Particle {
  r: number;
  a: number;
  h: number;
  sway: number;
  swaySpeed: number;
  swayPhase: number;
  breathe: number;
  size: number;
  alpha: number;
  twinkle: number;
  twinkleSpeed: number;
  twinklePhase: number;
  bucket: number;
  glow: boolean;
  /** Drawn only while rank < quality, so quality can drop without regenerating. */
  rank: number;
}

interface Star {
  x: number;
  y: number;
  size: number;
  alpha: number;
  twinkle: number;
  twinkleSpeed: number;
  phase: number;
  depth: number;
  tint: number;
}

interface Ring {
  start: number;
}
interface Comet {
  start: number;
  arm: number;
  inward: boolean;
  spread: number;
}
interface Spark {
  start: number;
  angle: number;
  speed: number;
  life: number;
  size: number;
}

/** Small seeded generator, so a galaxy looks the same from one start to the next. */
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function gauss(rand: () => number): number {
  const u = Math.max(rand(), 1e-9);
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * rand());
}

function parseHex(c: string): [number, number, number] {
  const m = /^#?([0-9a-f]{6})$/i.exec(c.trim());
  const n = m ? parseInt(m[1] ?? "ffffff", 16) : 0xffffff;
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

/** `n` colours spread evenly along the palette. */
function ramp(palette: string[], n: number): [number, number, number][] {
  const stops = (palette.length > 0 ? palette : DEFAULT_PALETTE).map(parseHex);
  const out: [number, number, number][] = [];
  for (let i = 0; i < n; i++) {
    const t = (i / (n - 1)) * (stops.length - 1);
    const k = Math.min(Math.floor(t), stops.length - 2);
    const f = stops.length === 1 ? 0 : t - k;
    const a = stops[Math.max(k, 0)] ?? [255, 255, 255];
    const b = stops[Math.min(k + 1, stops.length - 1)] ?? a;
    out.push([a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f]);
  }
  return out;
}

const rgb = (c: [number, number, number], a = 1) =>
  `rgba(${Math.round(c[0])},${Math.round(c[1])},${Math.round(c[2])},${a})`;

function glowSprite(c: [number, number, number]): HTMLCanvasElement {
  const s = document.createElement("canvas");
  s.width = s.height = 32;
  const g = s.getContext("2d");
  if (g) {
    const grad = g.createRadialGradient(16, 16, 0, 16, 16, 16);
    grad.addColorStop(0, "rgba(255,255,255,1)");
    grad.addColorStop(0.18, rgb(c, 0.85));
    grad.addColorStop(0.5, rgb(c, 0.18));
    grad.addColorStop(1, rgb(c, 0));
    g.fillStyle = grad;
    g.fillRect(0, 0, 32, 32);
  }
  return s;
}

/** Draws and animates a galaxy on `canvas` until {@link GalaxyEngine.destroy}. */
export class GalaxyEngine {
  private readonly ctx: CanvasRenderingContext2D | null;
  private o: GalaxyOptions;
  private particles: Particle[][] = []; // by colour bucket
  private stars: Star[] = [];
  private colors: string[] = [];
  private sprites: HTMLCanvasElement[] = [];
  private bucketRgb: [number, number, number][] = [];
  private width = 0;
  private height = 0;
  private dpr = 1;
  private quality = 1;
  private frame = 0;
  private last = 0;
  private time = 0; // animation seconds, scaled by animationSpeed
  private turn = 0; // rotation, radians
  private running = false;
  private visible = true;
  private reducedMotion = false;
  private pointer = { x: 0, y: 0, inside: false };
  private parallax = { x: 0, y: 0 };
  private frameCost: number[] = [];
  private lastCost = 0;
  private streams = { receiving: 0, sending: 0 };
  private nextComet = 0;
  private rings: Ring[] = [];
  private comets: Comet[] = [];
  private sparks: Spark[] = [];
  private readonly cleanup: (() => void)[] = [];

  constructor(
    private readonly canvas: HTMLCanvasElement,
    options: Partial<GalaxyOptions> = {},
  ) {
    this.ctx = canvas.getContext("2d", { alpha: true });
    this.o = { ...DEFAULT_GALAXY, ...options };
    // Start lighter on machines that are likely to be slow; measured cost lowers it further.
    const cores = navigator.hardwareConcurrency || 4;
    const memory = (navigator as Navigator & { deviceMemory?: number }).deviceMemory ?? 8;
    if (cores <= 4 || memory <= 4) this.quality = 0.6;

    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    this.reducedMotion = motion.matches;
    const onMotion = () => {
      this.reducedMotion = motion.matches;
      this.restart();
    };
    motion.addEventListener("change", onMotion);
    this.cleanup.push(() => motion.removeEventListener("change", onMotion));

    const resize = new ResizeObserver(() => this.resize());
    resize.observe(canvas);
    this.cleanup.push(() => resize.disconnect());

    const seen = new IntersectionObserver((entries) => {
      this.visible = entries.some((e) => e.isIntersecting);
      this.restart();
    });
    seen.observe(canvas);
    this.cleanup.push(() => seen.disconnect());

    const onVisibility = () => this.restart();
    document.addEventListener("visibilitychange", onVisibility);
    this.cleanup.push(() => document.removeEventListener("visibilitychange", onVisibility));

    const onMove = (e: PointerEvent) => {
      const b = this.canvas.getBoundingClientRect();
      this.pointer.x = e.clientX - b.left;
      this.pointer.y = e.clientY - b.top;
      this.pointer.inside = this.pointer.x >= 0 && this.pointer.y >= 0 && this.pointer.x <= b.width && this.pointer.y <= b.height;
    };
    const onLeave = () => {
      this.pointer.inside = false;
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    document.addEventListener("pointerleave", onLeave);
    this.cleanup.push(() => {
      window.removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerleave", onLeave);
    });

    this.build();
    this.resize();
  }

  /** Applies new settings; the particles are regenerated only if their layout changed. */
  setOptions(options: Partial<GalaxyOptions>): void {
    const next = { ...DEFAULT_GALAXY, ...options };
    const layout =
      next.particleCount !== this.o.particleCount ||
      next.arms !== this.o.arms ||
      next.starDensity !== this.o.starDensity ||
      next.palette.join() !== this.o.palette.join();
    this.o = next;
    if (layout) this.build();
    this.buildStars();
    this.restart();
  }

  /** Transfers running now: light travels along the arms while either is above zero. */
  setStreams(receiving: number, sending: number): void {
    this.streams = { receiving, sending };
    if ((receiving > 0 || sending > 0) && this.nextComet < this.time) this.nextComet = this.time;
    this.restart();
  }

  /** A soft ring from the core outwards: a device connected. */
  pulse(): void {
    if (this.reducedMotion) return;
    this.rings.push({ start: this.time });
    this.restart();
  }

  /** A brief sparkle at the core: a transfer completed. */
  sparkle(): void {
    if (this.reducedMotion) return;
    const rand = Math.random;
    for (let i = 0; i < 26; i++) {
      this.sparks.push({
        start: this.time,
        angle: rand() * Math.PI * 2,
        speed: 0.18 + rand() * 0.32,
        life: 1.1 + rand() * 0.7,
        size: 1.2 + rand() * 1.6,
      });
    }
    this.restart();
  }

  /** What it is doing, for development checks. */
  stats() {
    return {
      animating: this.running,
      reducedMotion: this.reducedMotion,
      quality: this.quality,
      particles: this.particles.reduce((n, l) => n + l.filter((p) => p.rank < this.quality).length, 0),
      stars: this.stars.length,
      averageFrameMs: Math.round(this.lastCost * 100) / 100,
      rings: this.rings.length,
      comets: this.comets.length,
      sparks: this.sparks.length,
    };
  }

  destroy(): void {
    this.running = false;
    cancelAnimationFrame(this.frame);
    for (const f of this.cleanup) f();
  }

  private build(): void {
    const rand = rng(0x51ab1e);
    const ramped = ramp(this.o.palette, BUCKETS);
    this.bucketRgb = ramped;
    this.colors = ramped.map((c) => rgb(c));
    this.sprites = ramped.map(glowSprite);
    const byBucket: Particle[][] = Array.from({ length: BUCKETS }, () => []);
    const arms = Math.max(1, Math.round(this.o.arms));
    const n = Math.max(200, Math.round(this.o.particleCount));
    for (let i = 0; i < n; i++) {
      const kind = rand();
      let r: number;
      let a: number;
      let h: number;
      let tone: number;
      if (kind < 0.12) {
        // Bulge: dense, warm, close to the core.
        r = Math.abs(gauss(rand)) * 0.085 + 0.004;
        a = rand() * Math.PI * 2;
        h = gauss(rand) * 0.03;
        tone = r * 2.4;
      } else if (kind < 0.88) {
        // Arms: most particles close to the arm's centre line, a few scattered further out.
        const t = Math.pow(rand(), 0.78);
        const r0 = 0.05 + t * 0.97;
        const arm = i % arms;
        const a0 = (arm / arms) * Math.PI * 2 + r0 * TWIST;
        const spread = 0.22 * (0.3 + r0);
        const dx = Math.pow(rand(), 2.4) * (rand() < 0.5 ? -1 : 1) * spread;
        const dz = Math.pow(rand(), 2.4) * (rand() < 0.5 ? -1 : 1) * spread;
        const x = r0 * Math.cos(a0) + dx;
        const z = r0 * Math.sin(a0) + dz;
        r = Math.hypot(x, z);
        a = Math.atan2(z, x);
        h = gauss(rand) * 0.016 * (1.2 - r0 * 0.5);
        tone = 0.12 + r0 * 0.88 + gauss(rand) * 0.05;
      } else {
        // Disk and halo between the arms: sparse and dim.
        r = Math.pow(rand(), 0.7) * 1.08;
        a = rand() * Math.PI * 2;
        h = gauss(rand) * 0.03;
        tone = 0.2 + r * 0.8;
      }
      // A few bright lavender star-forming knots along the arms.
      if (kind >= 0.12 && kind < 0.88 && rand() < 0.07) tone = 0.18 + rand() * 0.08;
      const bucket = Math.max(0, Math.min(BUCKETS - 1, Math.round(tone * (BUCKETS - 1))));
      const glow = rand() < (kind < 0.12 ? 0.06 : 0.045);
      const drifter = rand() < 0.08;
      const p: Particle = {
        r,
        a,
        h,
        sway: drifter ? 0.05 + rand() * 0.07 : 0.004 + rand() * 0.014,
        swaySpeed: 0.05 + rand() * 0.12,
        swayPhase: rand() * Math.PI * 2,
        breathe: drifter ? 0.01 + rand() * 0.02 : 0,
        size: glow ? 1.4 + rand() * 1.3 : 0.7 + rand() * 0.9,
        alpha: (kind < 0.12 ? 0.75 : kind < 0.88 ? 0.62 * (0.85 + 0.4 * r) : 0.28) * (0.55 + rand() * 0.6),
        twinkle: glow ? 0.35 : 0.08 + rand() * 0.12,
        twinkleSpeed: 0.4 + rand() * 1.4,
        twinklePhase: rand() * Math.PI * 2,
        bucket,
        glow,
        rank: rand(),
      };
      byBucket[bucket]?.push(p);
    }
    this.particles = byBucket;
    this.buildStars();
  }

  private buildStars(): void {
    if (this.width === 0) return;
    const rand = rng(0x5ea);
    const count = Math.round(((this.width * this.height) / 100_000) * this.o.starDensity);
    this.stars = Array.from({ length: Math.min(count, 900) }, () => ({
      x: rand(),
      y: rand(),
      size: 0.4 + Math.pow(rand(), 3) * 1.3,
      alpha: 0.15 + rand() * 0.55,
      twinkle: 0.2 + rand() * 0.5,
      twinkleSpeed: 0.2 + rand() * 0.9,
      phase: rand() * Math.PI * 2,
      depth: 0.3 + rand() * 0.7,
      tint: rand(),
    }));
  }

  private resize(): void {
    const b = this.canvas.getBoundingClientRect();
    this.dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.width = Math.max(1, b.width);
    this.height = Math.max(1, b.height);
    this.canvas.width = Math.round(this.width * this.dpr);
    this.canvas.height = Math.round(this.height * this.dpr);
    this.buildStars();
    this.restart();
  }

  private animating(): boolean {
    return !this.reducedMotion && this.visible && !document.hidden;
  }

  /** Starts the loop if it should run, or draws one still frame if not. */
  private restart(): void {
    if (this.animating()) {
      if (!this.running) {
        this.running = true;
        this.last = performance.now();
        this.frame = requestAnimationFrame(this.tick);
      }
    } else {
      this.running = false;
      cancelAnimationFrame(this.frame);
      if (this.visible) this.draw(0);
    }
  }

  private readonly tick = (now: number) => {
    if (!this.running) return;
    this.frame = requestAnimationFrame(this.tick);
    const dt = now - this.last;
    if (dt < 1000 / MAX_FPS - 1) return;
    this.last = now;
    // A long pause (a hidden window) does not turn into a jump.
    const step = Math.min(dt, 100) / 1000;
    this.time += step * this.o.animationSpeed;
    this.turn += step * this.o.animationSpeed * ((this.o.rotationSpeed * Math.PI * 2) / 60);
    const started = performance.now();
    this.draw(step);
    this.adapt(performance.now() - started);
  };

  /** Lowers the particle density when drawing takes too long. */
  private adapt(cost: number): void {
    this.frameCost.push(cost);
    if (this.frameCost.length < 90) return;
    const avg = this.frameCost.reduce((s, c) => s + c, 0) / this.frameCost.length;
    this.frameCost = [];
    this.lastCost = avg;
    if (avg > 9 && this.quality > 0.25) this.quality = Math.max(0.25, this.quality * 0.7);
  }

  private draw(step: number): void {
    const ctx = this.ctx;
    if (!ctx) return;
    const { width: w, height: hgt, o } = this;
    const sens = o.interactionSensitivity;
    const interactive = this.animating() && sens > 0;

    // Parallax eases towards the pointer and back to rest.
    const cx0 = w * o.centerX;
    const cy0 = hgt * o.centerY;
    const target =
      interactive && this.pointer.inside
        ? { x: Math.max(-1, Math.min(1, (this.pointer.x - cx0) / (w / 2))), y: Math.max(-1, Math.min(1, (this.pointer.y - cy0) / (hgt / 2))) }
        : { x: 0, y: 0 };
    const ease = Math.min(1, step * 2.2);
    this.parallax.x += (target.x - this.parallax.x) * ease;
    this.parallax.y += (target.y - this.parallax.y) * ease;
    const px = this.parallax.x * sens;
    const py = this.parallax.y * sens;

    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    ctx.clearRect(0, 0, w, hgt);
    ctx.globalCompositeOperation = "lighter";

    const t = this.time;
    const R = (Math.max(w, hgt) / 2) * o.size;
    const cx = cx0 + px * 10;
    const cy = cy0 + py * 6;
    const theta = (o.tilt + py * 0.035) * (Math.PI / 2) * 0.92;
    const cosT = Math.cos(theta);
    const sinT = Math.sin(theta);
    const yaw = this.turn + px * 0.05;

    this.drawStars(ctx, w, hgt, px, py, t);
    this.drawHaze(ctx, cx, cy, R, cosT, yaw);

    // Hover: particles near the pointer brighten and lean away a little.
    const hover = interactive && this.pointer.inside;
    const hx = this.pointer.x;
    const hy = this.pointer.y;
    const hr = 80 * sens;
    const hr2 = hr * hr;
    const push = 5 * sens;
    const bright = o.brightness;
    const quality = this.quality;

    for (let b = 0; b < this.particles.length; b++) {
      const list = this.particles[b];
      if (!list || list.length === 0) continue;
      ctx.fillStyle = this.colors[b] ?? "#fff";
      const sprite = this.sprites[b];
      for (const p of list) {
        if (p.rank >= quality) continue;
        const ang = p.a + yaw + p.sway * Math.sin(p.swaySpeed * t + p.swayPhase);
        const rr = p.breathe ? p.r * (1 + p.breathe * Math.sin(p.swaySpeed * 0.7 * t + p.twinklePhase)) : p.r;
        const x = rr * Math.cos(ang);
        const z = rr * Math.sin(ang);
        const depth = z * sinT + p.h * cosT; // positive: away from the viewer
        const persp = 1 / (1 + depth * 0.22);
        let sx = cx + x * R * persp;
        let sy = cy + (z * cosT - p.h * sinT) * R * persp;
        let a = p.alpha * bright * (1 + p.twinkle * Math.sin(p.twinkleSpeed * t + p.twinklePhase)) * (1 - depth * 0.25);
        if (hover) {
          const dx = sx - hx;
          const dy = sy - hy;
          const d2 = dx * dx + dy * dy;
          if (d2 < hr2) {
            const d = Math.sqrt(d2) || 1;
            const k = 1 - d / hr;
            a += k * 0.45;
            sx += (dx / d) * k * k * push;
            sy += (dy / d) * k * k * push;
          }
        }
        if (a <= 0.01) continue;
        const s = p.size * persp;
        ctx.globalAlpha = a > 1 ? 1 : a;
        if (p.glow && sprite) {
          const g = s * 3.2;
          ctx.drawImage(sprite, sx - g, sy - g, g * 2, g * 2);
        } else {
          ctx.fillRect(sx - s / 2, sy - s / 2, s, s);
        }
      }
    }

    this.drawCore(ctx, cx, cy, R, cosT, t);
    this.drawEffects(ctx, cx, cy, R, cosT, sinT, yaw, t);
    ctx.globalAlpha = 1;
    ctx.globalCompositeOperation = "source-over";
  }

  private drawStars(ctx: CanvasRenderingContext2D, w: number, h: number, px: number, py: number, t: number): void {
    for (const s of this.stars) {
      const a = s.alpha * (1 + s.twinkle * Math.sin(s.twinkleSpeed * t + s.phase)) * 0.8;
      if (a <= 0.02) continue;
      ctx.globalAlpha = Math.min(1, a);
      ctx.fillStyle = s.tint < 0.7 ? "#e8ecff" : s.tint < 0.88 ? "#cfe3ff" : "#f6d9ff";
      ctx.fillRect(s.x * w - px * s.depth * 8, s.y * h - py * s.depth * 5, s.size, s.size);
    }
  }

  /** Faint clouds of colour along the arms. */
  private drawHaze(ctx: CanvasRenderingContext2D, cx: number, cy: number, R: number, cosT: number, yaw: number): void {
    const arms = Math.max(1, Math.round(this.o.arms));
    const last = this.bucketRgb.length - 1;
    ctx.save();
    ctx.translate(cx, cy);
    ctx.scale(1, Math.max(cosT, 0.12));
    for (let arm = 0; arm < arms; arm++) {
      for (const [r, tone, size, alpha] of [
        [0.25, 0.32, 0.26, 0.1],
        [0.5, 0.55, 0.3, 0.085],
        [0.75, 0.8, 0.3, 0.065],
        [0.98, 0.95, 0.28, 0.045],
      ] as const) {
        const ang = (arm / arms) * Math.PI * 2 + r * TWIST + yaw;
        const x = Math.cos(ang) * r * R;
        const y = Math.sin(ang) * r * R;
        const c = this.bucketRgb[Math.round(tone * last)] ?? [160, 140, 240];
        const g = ctx.createRadialGradient(x, y, 0, x, y, size * R);
        g.addColorStop(0, rgb(c, alpha * this.o.brightness));
        g.addColorStop(1, rgb(c, 0));
        ctx.globalAlpha = 1;
        ctx.fillStyle = g;
        ctx.fillRect(x - size * R, y - size * R, size * R * 2, size * R * 2);
      }
    }
    ctx.restore();
  }

  private drawCore(ctx: CanvasRenderingContext2D, cx: number, cy: number, R: number, cosT: number, t: number): void {
    const glow = this.o.coreGlow;
    if (glow <= 0) return;
    const pulse = 1 + 0.06 * Math.sin(t * 0.9);
    const inner = this.bucketRgb[0] ?? [255, 246, 251];
    const mid = this.bucketRgb[Math.round((BUCKETS - 1) * 0.3)] ?? [213, 156, 240];
    const outer = this.bucketRgb[Math.round((BUCKETS - 1) * 0.55)] ?? [123, 127, 240];
    ctx.save();
    ctx.translate(cx, cy);
    ctx.scale(1, 0.55 + 0.45 * cosT);
    ctx.globalAlpha = 1;
    const halo = ctx.createRadialGradient(0, 0, 0, 0, 0, R * 0.55 * pulse);
    halo.addColorStop(0, rgb(mid, 0.16 * glow));
    halo.addColorStop(0.4, rgb(outer, 0.06 * glow));
    halo.addColorStop(1, rgb(outer, 0));
    ctx.fillStyle = halo;
    ctx.fillRect(-R, -R, R * 2, R * 2);
    const core = ctx.createRadialGradient(0, 0, 0, 0, 0, R * 0.13 * pulse);
    core.addColorStop(0, rgb(inner, Math.min(1, 0.9 * glow)));
    core.addColorStop(0.25, rgb(inner, 0.5 * glow));
    core.addColorStop(0.6, rgb(mid, 0.16 * glow));
    core.addColorStop(1, rgb(mid, 0));
    ctx.fillStyle = core;
    ctx.fillRect(-R * 0.2, -R * 0.2, R * 0.4, R * 0.4);
    ctx.restore();
  }

  private drawEffects(
    ctx: CanvasRenderingContext2D,
    cx: number,
    cy: number,
    R: number,
    cosT: number,
    sinT: number,
    yaw: number,
    t: number,
  ): void {
    const cyan = this.bucketRgb[BUCKETS - 1] ?? [87, 201, 230];
    const white: [number, number, number] = [245, 248, 255];
    const glowSpriteCyan = this.sprites[BUCKETS - 1];

    // Connection: a ring in the galaxy's plane, out from the core.
    this.rings = this.rings.filter((ring) => t - ring.start < 2.4);
    for (const ring of this.rings) {
      const u = (t - ring.start) / 2.4;
      const r = (0.08 + u * 1.0) * R;
      ctx.globalAlpha = 1;
      ctx.strokeStyle = rgb(cyan, 0.38 * (1 - u) * (1 - u));
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.ellipse(cx, cy, r, Math.max(r * cosT, 1), 0, 0, Math.PI * 2);
      ctx.stroke();
    }

    // Transfers: light along a spiral arm, inwards when receiving, outwards when sending.
    const { receiving, sending } = this.streams;
    if ((receiving > 0 || sending > 0) && this.animating() && t >= this.nextComet && this.comets.length < 6) {
      const inward = receiving > 0 && (sending === 0 || Math.random() < 0.5);
      this.comets.push({
        start: t,
        arm: Math.floor(Math.random() * Math.max(1, Math.round(this.o.arms))),
        inward,
        spread: (Math.random() - 0.5) * 0.12,
      });
      this.nextComet = t + 0.9 + Math.random() * 0.6;
    }
    const arms = Math.max(1, Math.round(this.o.arms));
    const path = (c: Comet, u: number) => {
      const r = c.inward ? 1.02 - u * 0.95 : 0.07 + u * 0.95;
      const ang = (c.arm / arms) * Math.PI * 2 + r * TWIST + yaw + c.spread;
      const x = r * Math.cos(ang);
      const z = r * Math.sin(ang);
      const persp = 1 / (1 + z * sinT * 0.22);
      return [cx + x * R * persp, cy + z * cosT * R * persp] as const;
    };
    this.comets = this.comets.filter((c) => t - c.start < 3.2);
    for (const c of this.comets) {
      const u = (t - c.start) / 3.2;
      const fade = Math.sin(Math.PI * Math.min(1, u)) * 0.9;
      for (let k = 14; k >= 0; k--) {
        const uk = u - k * 0.011;
        if (uk < 0) continue;
        const [x, y] = path(c, uk);
        const a = fade * (1 - k / 15) * 0.7;
        ctx.globalAlpha = a;
        ctx.fillStyle = rgb(k === 0 ? white : cyan);
        const s = 1.8 - k * 0.08;
        ctx.fillRect(x - s / 2, y - s / 2, s, s);
      }
      const [hx, hy] = path(c, u);
      if (glowSpriteCyan) {
        ctx.globalAlpha = fade * 0.8;
        ctx.drawImage(glowSpriteCyan, hx - 7, hy - 7, 14, 14);
      }
    }

    // Completed: a short burst of soft sparks from the core.
    this.sparks = this.sparks.filter((s) => t - s.start < s.life);
    for (const s of this.sparks) {
      const u = (t - s.start) / s.life;
      const ease = 1 - (1 - u) * (1 - u);
      const r = s.speed * ease * R * 0.55;
      const x = cx + Math.cos(s.angle) * r;
      const y = cy + Math.sin(s.angle) * r * cosT;
      const a = (1 - u) * (1 - u) * 0.9;
      ctx.globalAlpha = a;
      ctx.fillStyle = rgb(white);
      const len = s.size * (1.6 - u);
      ctx.fillRect(x - len, y - 0.35, len * 2, 0.7);
      ctx.fillRect(x - 0.35, y - len, 0.7, len * 2);
      if (glowSpriteCyan) ctx.drawImage(glowSpriteCyan, x - 4, y - 4, 8, 8);
    }
  }
}
