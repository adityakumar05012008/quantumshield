// Draws and animates the breathing surface in a container until destroy(). WebGL 1 with its own
// shaders (shaders.ts); no dependencies, no network, nothing from the page besides the container
// it is given (the app's CSP allows nothing else). Without WebGL, or if it fails, a still picture
// on a 2D canvas takes its place (still.ts), so the area is never blank.
//
// Every motion is driven by phases that advance here and wrap at a full turn: the breath (about
// 7.8 s when idle), three smaller waves at other periods, slow noise and a slow drift of colour.
// The app's state only changes how fast and how high they move, eased over a second or two, so a
// change of state never makes the surface jump.
import { FRAGMENT_SHADER, UNIFORMS, VERTEX_SHADER, type UniformName } from "./shaders";
import { drawStill } from "./still";
import {
  DEFAULT_BREATHING,
  LIGHT,
  clamp,
  foldHeight,
  groundAt,
  makeGrid,
  makeView,
  orbit,
  type BreathingOptions,
  type Camera,
  type Grid,
  type Mood,
  type View,
} from "./surface";

export interface EngineSettings {
  /** Phones and tablets: fewer dots and a lower pixel-ratio cap. */
  mobile: boolean;
}

const TAU = Math.PI * 2;
/** Seconds per breath and per smaller wave at speed 1, idle. */
const PERIODS = [7.8, 11.3, 4.7, 6.9] as const;
/** Once around the noise circle (an hour and a half) and once through the colour drift. */
const DRIFT_SECONDS = 5400;
const HUE_SECONDS = 47;
const BREATH_HEIGHT = 0.04;
const WAVE_HEIGHT = 0.022;
const NOISE_HEIGHT = 0.03;
/** At most 60 frames a second, also on 120 Hz screens: it is a background. */
const MIN_FRAME_MS = 1000 / 60 - 2;
/** One pass of transfer light across the surface, in seconds, and the pause between passes. */
const FLOW_SECONDS = 3.4;
const FLOW_GAP = 0.6;
/** What a click must not land on to send a ripple. */
const CONTROLS = "button, a, input, select, textarea, label, summary, [role='dialog'], [contenteditable='true']";

interface Levels {
  breathRate: number;
  breath: number;
  waveRate: number;
  waves: number;
  noise: number;
  shimmer: number;
  light: number;
}

/** Calm when idle, a little more active while connecting, steady once connected. */
const MOODS: Record<Mood, Levels> = {
  idle: { breathRate: 1, breath: 1, waveRate: 1, waves: 1, noise: 1, shimmer: 1, light: 0.94 },
  connecting: { breathRate: 1.24, breath: 1.1, waveRate: 1.55, waves: 1.45, noise: 1.25, shimmer: 1.18, light: 1 },
  connected: { breathRate: 1.08, breath: 1.04, waveRate: 0.9, waves: 0.72, noise: 0.6, shimmer: 0.95, light: 1.04 },
};

interface Ripple {
  x: number;
  z: number;
  start: number;
  height: number;
}

export interface BreathingStats {
  renderer: "webgl" | "still" | "none";
  animating: boolean;
  /** Why it is not animating, or null. */
  paused: string | null;
  dots: number;
  pixelRatio: number;
  canvas: string;
  frames: number;
  /** Median time between drawn frames and median script time per frame, over the last 90 frames. */
  frameIntervalMs: number;
  cpuMsPerFrame: number;
  lighterSteps: number;
  mood: Mood;
  sending: number;
  receiving: number;
}

export class BreathingEngine {
  private o: BreathingOptions;
  private readonly mobile: boolean;
  private canvas: HTMLCanvasElement;
  private gl: WebGLRenderingContext | null = null;
  private program: WebGLProgram | null = null;
  private posBuffer: WebGLBuffer | null = null;
  private seedBuffer: WebGLBuffer | null = null;
  private loc: Partial<Record<UniformName, WebGLUniformLocation | null>> = {};
  private maxPoint = 64;
  private renderer: BreathingStats["renderer"] = "none";
  private view: View;
  private grid: Grid | null = null;
  private uploaded: Grid | null = null;
  private dpr = 1;
  private readonly lighter = { dpr: 1, density: 1, steps: 0 };

  private running = false;
  private frameId = 0;
  private last = 0;
  private startedAt = 0;
  private visible = true;
  private reducedMotion = false;
  private lost = false;
  private time = 0;
  private readonly phase: number[];
  private readonly levels: Levels = { ...MOODS.idle };
  private mood: Mood = "idle";
  private streams = { sending: 0, receiving: 0 };
  private readonly flow = { pos: 0, span: 1, dir: [1, 0] as [number, number], strength: 0, active: false, next: 0, inward: false };
  private liftAt = -1e9;
  private ripples: Ripple[] = [];
  private readonly pointer = {
    clientX: 0,
    clientY: 0,
    inside: false,
    inWindow: false,
    touch: false,
    strength: 0,
    x: 0,
    z: 0,
    known: false,
  };
  private readonly parallax = { yaw: 0, pitch: 0 };
  private readonly scroll = { target: 0, tilt: 0, lastWheel: 0, tops: new WeakMap<Element, number>() };
  private rect: DOMRect | null = null;

  private intervals: number[] = [];
  private cpu: number[] = [];
  private measured = { interval: 0, cpu: 0 };
  private frames = 0;
  private rebuildTimer = 0;
  private lostTimer = 0;
  private readonly cleanup: (() => void)[] = [];

  constructor(
    private readonly host: HTMLElement,
    options: Partial<BreathingOptions> = {},
    settings: EngineSettings = { mobile: false },
  ) {
    this.o = { ...DEFAULT_BREATHING, ...options };
    this.mobile = settings.mobile;
    // Phases from the clock: after the view is closed and opened again, the surface goes on
    // breathing where it would have been rather than starting over.
    const now = Date.now() / 1000;
    this.phase = [...PERIODS, DRIFT_SECONDS, HUE_SECONDS].map((p) => ((now / p) % 1) * TAU);
    this.view = makeView(1, 1, this.o.focusX, this.o.focusY);
    this.canvas = this.makeCanvas();
    if (!this.initWebGL()) this.useStill();

    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    this.reducedMotion = motion.matches;
    const onMotion = () => {
      this.reducedMotion = motion.matches;
      this.restart();
    };
    motion.addEventListener("change", onMotion);
    this.cleanup.push(() => motion.removeEventListener("change", onMotion));

    const resize = new ResizeObserver(() => this.resize());
    resize.observe(host);
    this.cleanup.push(() => resize.disconnect());

    const seen = new IntersectionObserver((entries) => {
      const last = entries[entries.length - 1];
      if (last) this.visible = last.isIntersecting;
      this.restart();
    });
    seen.observe(host);
    this.cleanup.push(() => seen.disconnect());

    this.listen(document, "visibilitychange", () => this.restart());
    this.listen(window, "pointermove", (e) => this.onPointer(e as PointerEvent));
    this.listen(window, "pointerdown", (e) => this.onDown(e as PointerEvent));
    this.listen(window, "pointerup", (e) => this.onUp(e as PointerEvent));
    this.listen(window, "pointercancel", (e) => this.onUp(e as PointerEvent));
    this.listen(window, "pointerout", (e) => {
      if (!(e as PointerEvent).relatedTarget) this.leave();
    });
    this.listen(window, "blur", () => this.leave());
    this.listen(window, "wheel", (e) => this.onWheel(e as WheelEvent));
    this.listen(window, "scroll", (e) => this.onScroll(e), true);

    this.resize();
  }

  /** Applies new settings; the dots are laid out again only if their spacing or framing changed. */
  setOptions(options: Partial<BreathingOptions>): void {
    const next = { ...DEFAULT_BREATHING, ...options };
    const layout = next.density !== this.o.density || next.focusX !== this.o.focusX || next.focusY !== this.o.focusY;
    this.o = next;
    if (layout) this.resize();
    else this.restart();
  }

  /** What the connection is doing now. */
  setMood(mood: Mood): void {
    this.mood = mood;
    // A still picture shows the new state at once; an animated one eases into it.
    if (!this.animating()) Object.assign(this.levels, MOODS[mood]);
    this.restart();
  }

  /** Transfers running now: light travels across the surface while either is above zero. */
  setTransfers(sending: number, receiving: number): void {
    this.streams = { sending: Math.max(0, sending), receiving: Math.max(0, receiving) };
    this.restart();
  }

  /** One brief, soft brightening: a transfer completed. */
  brighten(): void {
    if (!this.animating()) return;
    this.liftAt = this.time;
  }

  /** What it is doing, for development checks (`document.querySelector(".breathing").breathing.stats()`). */
  stats(): BreathingStats {
    const round = (x: number) => Math.round(x * 100) / 100;
    return {
      renderer: this.renderer,
      animating: this.running,
      paused: this.running ? null : this.pauseReason(),
      dots: this.renderer === "webgl" ? (this.grid?.count ?? 0) : 0,
      pixelRatio: round(this.dpr),
      canvas: `${this.canvas.width}×${this.canvas.height}`,
      frames: this.frames,
      frameIntervalMs: round(this.measured.interval),
      cpuMsPerFrame: round(this.measured.cpu),
      lighterSteps: this.lighter.steps,
      mood: this.mood,
      sending: this.streams.sending,
      receiving: this.streams.receiving,
    };
  }

  destroy(): void {
    this.running = false;
    cancelAnimationFrame(this.frameId);
    clearTimeout(this.rebuildTimer);
    clearTimeout(this.lostTimer);
    for (const f of this.cleanup) f();
    this.releaseGL();
    this.canvas.remove();
  }

  // ---- Set-up ----

  private listen(target: EventTarget, type: string, handler: (e: Event) => void, capture = false): void {
    const options: AddEventListenerOptions = { passive: true, capture };
    target.addEventListener(type, handler, options);
    this.cleanup.push(() => target.removeEventListener(type, handler, options));
  }

  private makeCanvas(): HTMLCanvasElement {
    const c = document.createElement("canvas");
    this.host.appendChild(c);
    return c;
  }

  private initWebGL(): boolean {
    const attributes: WebGLContextAttributes = {
      alpha: true,
      antialias: false,
      depth: false,
      stencil: false,
      premultipliedAlpha: true,
      preserveDrawingBuffer: false,
      // A background never needs the discrete GPU, and is not worth drawing without a GPU at all:
      // the still takes over then.
      powerPreference: "low-power",
      failIfMajorPerformanceCaveat: true,
    };
    const gl = (this.canvas.getContext("webgl", attributes) ??
      this.canvas.getContext("experimental-webgl", attributes)) as WebGLRenderingContext | null;
    if (!gl) return false;
    this.gl = gl;
    if (!this.setupGL()) return false;
    this.renderer = "webgl";
    this.canvas.addEventListener("webglcontextlost", this.onLost);
    this.canvas.addEventListener("webglcontextrestored", this.onRestored);
    return true;
  }

  /** Program, buffers and fixed state; again after the context comes back. */
  private setupGL(): boolean {
    const gl = this.gl;
    if (!gl) return false;
    const vs = compile(gl, gl.VERTEX_SHADER, VERTEX_SHADER);
    const fs = compile(gl, gl.FRAGMENT_SHADER, FRAGMENT_SHADER);
    const program = gl.createProgram();
    if (!vs || !fs || !program) return false;
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.bindAttribLocation(program, 0, "aPos");
    gl.bindAttribLocation(program, 1, "aSeed");
    gl.linkProgram(program);
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      if (import.meta.env.DEV) console.warn("Breathing surface:", gl.getProgramInfoLog(program));
      gl.deleteProgram(program);
      return false;
    }
    this.program = program;
    this.loc = {};
    for (const name of UNIFORMS) this.loc[name] = gl.getUniformLocation(program, name);
    this.posBuffer = gl.createBuffer();
    this.seedBuffer = gl.createBuffer();
    this.uploaded = null;
    const range = gl.getParameter(gl.ALIASED_POINT_SIZE_RANGE) as Float32Array | null;
    this.maxPoint = range?.[1] ?? 64;
    gl.disable(gl.DEPTH_TEST);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.clearColor(0, 0, 0, 0);
    return Boolean(this.posBuffer && this.seedBuffer);
  }

  private releaseGL(): void {
    const gl = this.gl;
    if (!gl) return;
    this.canvas.removeEventListener("webglcontextlost", this.onLost);
    this.canvas.removeEventListener("webglcontextrestored", this.onRestored);
    if (!gl.isContextLost()) {
      gl.deleteBuffer(this.posBuffer);
      gl.deleteBuffer(this.seedBuffer);
      gl.deleteProgram(this.program);
      // Frees the GPU's memory now rather than whenever the page collects it.
      gl.getExtension("WEBGL_lose_context")?.loseContext();
    }
    this.gl = null;
    this.program = null;
    this.posBuffer = null;
    this.seedBuffer = null;
    this.uploaded = null;
  }

  /** The still on a fresh 2D canvas (a canvas that had WebGL cannot draw in 2D). */
  private useStill(): void {
    this.releaseGL();
    this.canvas.remove();
    this.canvas = this.makeCanvas();
    this.renderer = "still";
    this.lost = false;
    this.running = false;
    cancelAnimationFrame(this.frameId);
    this.resize();
  }

  private readonly onLost = (e: Event) => {
    e.preventDefault(); // so it can be restored
    this.lost = true;
    this.uploaded = null;
    this.restart();
    // Not back after a while: the still is better than an empty area.
    this.lostTimer = window.setTimeout(() => this.useStill(), 3000);
  };

  private readonly onRestored = () => {
    clearTimeout(this.lostTimer);
    this.lost = false;
    if (!this.setupGL()) {
      this.useStill();
      return;
    }
    this.restart();
  };

  private resize(): void {
    const b = this.host.getBoundingClientRect();
    if (b.width < 1 || b.height < 1) return;
    this.rect = b;
    const cap = this.mobile ? 1.5 : 2;
    this.dpr = Math.max(1, Math.min(window.devicePixelRatio || 1, cap) * this.lighter.dpr);
    const w = Math.round(b.width);
    const h = Math.round(b.height);
    this.canvas.width = Math.round(w * this.dpr);
    this.canvas.height = Math.round(h * this.dpr);
    this.view = makeView(w, h, this.o.focusX, this.o.focusY);
    if (this.renderer === "still") {
      drawStill(this.canvas, this.view, this.o, this.dpr, this.mobile);
      return;
    }
    // Lay the dots out now the first time, and once a resize settles after that.
    clearTimeout(this.rebuildTimer);
    if (!this.grid) this.buildGrid();
    else
      this.rebuildTimer = window.setTimeout(() => {
        this.buildGrid();
        this.restart();
      }, 140);
    this.restart();
  }

  private spacingPx(): number {
    const density = this.o.density * (this.mobile ? 0.8 : 1) * this.lighter.density;
    return 100 / clamp(density, 4, 40);
  }

  private buildGrid(): void {
    this.grid = makeGrid(this.view, this.spacingPx(), this.mobile ? 22_000 : 70_000);
  }

  // ---- Running ----

  private animating(): boolean {
    return this.renderer === "webgl" && !this.lost && !this.reducedMotion && this.visible && !document.hidden;
  }

  private pauseReason(): string {
    if (this.renderer === "still") return "still picture (no WebGL)";
    if (this.lost) return "WebGL context lost";
    if (this.reducedMotion) return "reduced motion";
    if (document.hidden) return "window hidden";
    if (!this.visible) return "off screen";
    return "not started";
  }

  /** Starts the loop if it should run; otherwise draws one still frame if anything is in view. */
  private restart(): void {
    if (this.animating()) {
      if (!this.running) {
        this.running = true;
        this.last = performance.now();
        if (!this.startedAt) this.startedAt = this.last;
        this.frameId = requestAnimationFrame(this.tick);
      }
      return;
    }
    this.running = false;
    cancelAnimationFrame(this.frameId);
    if (this.renderer === "webgl" && !this.lost && this.visible && !document.hidden) this.render();
  }

  private readonly tick = (now: number) => {
    if (!this.running) return;
    this.frameId = requestAnimationFrame(this.tick);
    const elapsed = now - this.last;
    if (elapsed < MIN_FRAME_MS) return;
    this.last = now;
    // A long gap (a stalled page) does not turn into a jump.
    const dt = Math.min(elapsed, 100) / 1000;
    const started = performance.now();
    this.advance(dt);
    this.render();
    this.measure(elapsed, performance.now() - started);
  };

  private advance(dt: number): void {
    this.time += dt;
    const o = this.o;
    const L = this.levels;
    const target = MOODS[this.mood];
    const ease = 1 - Math.exp(-dt / 1.6);
    for (const k of Object.keys(target) as (keyof Levels)[]) L[k] += (target[k] - L[k]) * ease;

    const speed = clamp(o.breathingSpeed, 0, 3) * dt * TAU;
    const rates = [L.breathRate / PERIODS[0], L.waveRate / PERIODS[1], L.waveRate / PERIODS[2], L.waveRate / PERIODS[3]];
    for (let i = 0; i < 4; i++) this.phase[i] = ((this.phase[i] ?? 0) + speed * (rates[i] ?? 0)) % TAU;
    this.phase[4] = ((this.phase[4] ?? 0) + speed * ((0.7 + 0.3 * L.noise) / DRIFT_SECONDS)) % TAU;
    this.phase[5] = ((this.phase[5] ?? 0) + speed / HUE_SECONDS) % TAU;

    // The pointer's dent follows it closely; it appears and goes away softly.
    const react = clamp(o.pointerReactivity, 0, 2);
    const p = this.pointer;
    if (p.inside && react > 0) {
      const g = this.groundUnder(p.clientX, p.clientY);
      if (g) {
        if (!p.known) {
          p.x = g[0];
          p.z = g[1];
          p.known = true;
        } else {
          const k = 1 - Math.exp(-dt / 0.12);
          p.x += (g[0] - p.x) * k;
          p.z += (g[1] - p.z) * k;
        }
      }
    }
    p.strength += ((p.inside && p.known && react > 0 ? 1 : 0) - p.strength) * (1 - Math.exp(-dt / 0.35));

    // A slight tilt towards a mouse or pen anywhere in the window; none for touch.
    let px = 0;
    let py = 0;
    if (p.inWindow && !p.touch && react > 0) {
      px = clamp((p.clientX / Math.max(1, window.innerWidth)) * 2 - 1, -1, 1);
      py = clamp((p.clientY / Math.max(1, window.innerHeight)) * 2 - 1, -1, 1);
    }
    const tilt = 1 - Math.exp(-dt / 0.9);
    this.parallax.yaw += (px * 0.045 * react - this.parallax.yaw) * tilt;
    this.parallax.pitch += (py * 0.03 * react - this.parallax.pitch) * tilt;

    // Scrolling leans the view a little; it settles back once scrolling stops.
    this.scroll.target *= Math.exp(-dt / 0.7);
    this.scroll.tilt += (this.scroll.target - this.scroll.tilt) * (1 - Math.exp(-dt / 0.25));

    this.ripples = this.ripples.filter((r) => this.time - r.start < 5);
    this.advanceFlow(dt);
  }

  /** Transfer light: passes across the surface while transfers run; the last one finishes softly. */
  private advanceFlow(dt: number): void {
    const f = this.flow;
    const { sending, receiving } = this.streams;
    const running = sending + receiving > 0;
    if (running && !f.active && this.time >= f.next) {
      // Outgoing light runs right and away, incoming left and towards the viewer; with both, they take turns.
      f.inward = receiving > 0 && (sending === 0 || !f.inward);
      const d: [number, number] = f.inward ? [-0.89, -0.45] : [0.89, 0.45];
      f.dir = d;
      f.span = this.flowSpan(d);
      f.pos = -f.span;
      f.active = true;
    }
    if (f.active) {
      f.pos += ((2 * f.span) / FLOW_SECONDS) * dt;
      if (f.pos > f.span) {
        f.active = false;
        f.next = this.time + FLOW_GAP;
      }
    }
    f.strength += ((running && f.active ? 1 : 0) - f.strength) * (1 - Math.exp(-dt / 0.5));
  }

  /** How far the surface in view reaches along a direction, in pattern units, plus the band's width. */
  private flowSpan(d: [number, number]): number {
    const v = this.view;
    const cam = orbit(v.dist, v.pitch, v.yaw);
    let span = 0.5;
    for (const [sx, sy] of [
      [-1, -1],
      [1, -1],
      [-1, 1],
      [1, 1],
    ] as const) {
      const g = groundAt(cam, v, sx, sy) ?? groundAt(cam, v, sx, 0.3);
      if (!g) continue;
      const nx = (g[0] - v.focus[0]) / v.unit;
      const nz = (g[1] - v.focus[1]) / v.unit;
      span = Math.max(span, Math.abs(nx * d[0] + nz * d[1]));
    }
    return Math.min(span, 6) + 0.6;
  }

  private camera(): Camera {
    const v = this.view;
    return orbit(v.dist, v.pitch + this.parallax.pitch + this.scroll.tilt, v.yaw + this.parallax.yaw);
  }

  /** The ground under a point of the window, on the resting fold. */
  private groundUnder(clientX: number, clientY: number): [number, number] | null {
    const r = this.rect ?? this.host.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return null;
    const sx = ((clientX - r.left) / r.width) * 2 - 1;
    const sy = 1 - ((clientY - r.top) / r.height) * 2;
    const cam = this.camera();
    // Twice onto the fold's height there, which is close enough for a soft effect.
    let g = groundAt(cam, this.view, sx, sy);
    for (let i = 0; i < 2 && g; i++) {
      const h = foldHeight(this.view, clamp(this.o.curvature, 0, 2), g[0], g[1]);
      g = groundAt(cam, this.view, sx, sy, h) ?? g;
    }
    return g;
  }

  private render(): void {
    const gl = this.gl;
    const program = this.program;
    if (!gl || !program || this.lost || gl.isContextLost()) return;
    if (!this.grid) this.buildGrid();
    const grid = this.grid;
    if (!grid) return;
    if (this.uploaded !== grid) {
      gl.bindBuffer(gl.ARRAY_BUFFER, this.posBuffer);
      gl.bufferData(gl.ARRAY_BUFFER, grid.positions, gl.STATIC_DRAW);
      gl.bindBuffer(gl.ARRAY_BUFFER, this.seedBuffer);
      gl.bufferData(gl.ARRAY_BUFFER, grid.seeds, gl.STATIC_DRAW);
      this.uploaded = grid;
    }
    gl.viewport(0, 0, this.canvas.width, this.canvas.height);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.useProgram(program);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.posBuffer);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.seedBuffer);
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 2, gl.FLOAT, false, 0, 0);

    const o = this.o;
    const v = this.view;
    const L = this.levels;
    const u = this.loc;
    const cam = this.camera();
    const react = clamp(o.pointerReactivity, 0, 2);
    const age = this.time - this.liftAt;
    const lift = age < 0 ? 0 : age < 0.6 ? smooth(age / 0.6) : 1 - smooth((age - 0.6) / 1.6);
    const ripples = new Float32Array(16);
    this.ripples.slice(-4).forEach((r, i) => ripples.set([r.x, r.z, this.time - r.start, r.height], i * 4));
    const pxPerUnit = (v.focal * v.height) / 2 / v.dist;

    gl.uniform2f(u.uFocus ?? null, v.focus[0], v.focus[1]);
    gl.uniform1f(u.uUnit ?? null, v.unit);
    gl.uniform4f(u.uShape ?? null, clamp(o.curvature, 0, 2), clamp(o.waveHeight, 0, 2), L.shimmer, L.light);
    gl.uniform4f(u.uMove ?? null, BREATH_HEIGHT * L.breath, WAVE_HEIGHT * L.waves, NOISE_HEIGHT * L.noise, lift);
    gl.uniform4f(u.uPhaseA ?? null, this.phase[0] ?? 0, this.phase[1] ?? 0, this.phase[2] ?? 0, this.phase[3] ?? 0);
    gl.uniform4f(u.uPhaseB ?? null, this.phase[4] ?? 0, this.phase[5] ?? 0, 0, 0);
    gl.uniform4f(u.uPointer ?? null, this.pointer.x, this.pointer.z, this.pointer.strength * Math.min(react, 1.5), 0.3 * v.unit);
    gl.uniform4fv(u.uRipple ?? null, ripples);
    gl.uniform4f(u.uFlow ?? null, this.flow.pos, this.flow.strength, this.flow.dir[0], this.flow.dir[1]);
    gl.uniform3fv(u.uCamPos ?? null, cam.pos);
    gl.uniform3fv(u.uCamRight ?? null, cam.right);
    gl.uniform3fv(u.uCamUp ?? null, cam.up);
    gl.uniform3fv(u.uCamFwd ?? null, cam.fwd);
    gl.uniform3fv(u.uRise ?? null, orbit(v.dist, v.pitch, v.yaw).up);
    gl.uniform4f(u.uView ?? null, v.focal, v.aspect, this.dpr, v.dist);
    gl.uniform4f(u.uFade ?? null, v.near, v.far, 0.72, 0.62);
    gl.uniform3fv(u.uLight ?? null, LIGHT);
    gl.uniform3f(u.uDot ?? null, grid.spacing * pxPerUnit * 0.34, this.maxPoint, clamp(o.intensity, 0, 1.5));
    gl.uniform1f(u.uColor ?? null, clamp(o.colorIntensity, 0, 1.5));
    gl.drawArrays(gl.POINTS, 0, grid.count);
  }

  /**
   * Frame timing for stats(); fewer pixels, then fewer dots, if frames come far too slowly. Only
   * below 25 frames a second: systems slow animation to 30 on battery saving (Low Power Mode) and
   * in background windows, which is no reason to draw fewer dots.
   */
  private measure(intervalMs: number, cpuMs: number): void {
    this.frames++;
    this.intervals.push(intervalMs);
    this.cpu.push(cpuMs);
    if (this.intervals.length < 90) return;
    const median = (a: number[]) => a.slice().sort((x, y) => x - y)[a.length >> 1] ?? 0;
    this.measured = { interval: median(this.intervals), cpu: median(this.cpu) };
    this.intervals = [];
    this.cpu = [];
    const settled = performance.now() - this.startedAt > 2500;
    if (settled && !document.hidden && this.measured.interval > 40 && this.lighter.steps < 2) {
      this.lighter.steps++;
      if (this.dpr > 1.01) this.lighter.dpr *= 0.75;
      else this.lighter.density *= 0.8;
      this.grid = null;
      this.resize();
    }
  }

  // ---- Input ----

  private onPointer(e: PointerEvent): void {
    const p = this.pointer;
    p.clientX = e.clientX;
    p.clientY = e.clientY;
    p.inWindow = true;
    p.touch = e.pointerType === "touch";
    // A touch dents the surface only while the finger is down.
    if (p.touch && e.buttons === 0) {
      p.inside = false;
      return;
    }
    const r = (this.rect = this.host.getBoundingClientRect());
    const inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
    // Entering again: the dent appears where the pointer is, rather than sliding over from where it left.
    if (inside && !p.inside) p.known = false;
    p.inside = inside;
  }

  private onDown(e: PointerEvent): void {
    this.onPointer(e);
    const react = clamp(this.o.pointerReactivity, 0, 2);
    if (!this.animating() || react <= 0 || !this.pointer.inside) return;
    const target = e.target instanceof Element ? e.target : null;
    if (target?.closest(CONTROLS)) return;
    const g = this.groundUnder(e.clientX, e.clientY);
    if (!g) return;
    this.ripples.push({ x: g[0], z: g[1], start: this.time, height: 0.05 * Math.min(react, 1.5) });
    if (this.ripples.length > 4) this.ripples.shift();
  }

  private onUp(e: PointerEvent): void {
    if (e.pointerType === "touch") this.pointer.inside = false;
  }

  private leave(): void {
    this.pointer.inside = false;
    this.pointer.inWindow = false;
  }

  private onWheel(e: WheelEvent): void {
    this.scroll.lastWheel = performance.now();
    this.nudge(e.deltaMode === 1 ? e.deltaY * 16 : e.deltaY);
  }

  /** Touch scrolling has no wheel events: the scrolled distance stands in for them. */
  private onScroll(e: Event): void {
    this.rect = null;
    const t = e.target;
    const el = t instanceof Element ? t : t === document ? document.scrollingElement : null;
    if (!el) return;
    const before = this.scroll.tops.get(el);
    this.scroll.tops.set(el, el.scrollTop);
    if (before === undefined || performance.now() - this.scroll.lastWheel < 200) return;
    this.nudge(el.scrollTop - before);
  }

  private nudge(px: number): void {
    const react = clamp(this.o.pointerReactivity, 0, 2);
    if (react <= 0 || !this.animating()) return;
    this.scroll.target = clamp(this.scroll.target + clamp(px, -120, 120) * 0.0004 * react, -0.05, 0.05);
  }
}

function compile(gl: WebGLRenderingContext, type: number, source: string): WebGLShader | null {
  const s = gl.createShader(type);
  if (!s) return null;
  gl.shaderSource(s, source);
  gl.compileShader(s);
  if (gl.getShaderParameter(s, gl.COMPILE_STATUS) || gl.isContextLost()) return s;
  if (import.meta.env.DEV) console.warn("Breathing surface:", gl.getShaderInfoLog(s));
  gl.deleteShader(s);
  return null;
}

function smooth(t: number): number {
  const x = clamp(t, 0, 1);
  return x * x * (3 - 2 * x);
}
