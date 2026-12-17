// The breathing surface's geometry, shared by the WebGL renderer (engine.ts, shaders.ts) and the
// still drawn without WebGL (still.ts): the settings, the colours, the camera and the fold.
//
// The surface is a sheet lying on the ground plane (y = 0, x to the right, z away from the
// viewer), seen from above and in front by a camera that never moves with the breathing, so the
// motion can never read as zooming. A regular grid of dots covers the part of the sheet in view.

export type Vec3 = [number, number, number];

/** Settings for the surface. Every field has a default ({@link DEFAULT_BREATHING}). */
export interface BreathingOptions {
  /** Dots per 100 CSS pixels across the middle of the surface (about 8 to 24). Phones use 80 %. */
  density: number;
  /** Breathing speed: 1 is one breath about every 7.8 seconds when idle (0.5 to 1.5). */
  breathingSpeed: number;
  /** Height of the breathing and the waves (0 to 2). */
  waveHeight: number;
  /** Colour: 0 is grey, 1 the default palette, up to 1.5 (no further: it is meant to stay muted). */
  colorIntensity: number;
  /** How deeply the sheet is folded and curved (0 is flat, up to 2). */
  curvature: number;
  /** How strongly the pointer bends the dots, tilts the view and sends ripples; 0 turns that off (0 to 2). */
  pointerReactivity: number;
  /** Overall brightness (0 to 1.5). */
  intensity: number;
  /** Where the lit fold sits, as fractions of the width and the height. */
  focusX: number;
  focusY: number;
}

export const DEFAULT_BREATHING: BreathingOptions = {
  density: 15,
  breathingSpeed: 1,
  waveHeight: 1,
  colorIntensity: 1,
  curvature: 1,
  pointerReactivity: 1,
  intensity: 1,
  focusX: 0.36,
  focusY: 0.36,
};

/** What the connection is doing: calm, a little more active, or steady. */
export type Mood = "idle" | "connecting" | "connected";

/**
 * Muted, fitted to the app's indigo (styles.css): deep ink in the low areas, cool cyan, periwinkle
 * and violet on the lit slopes, a dusty rose only on the brightest crests, and a trace of green
 * only at the edge of the shadow. As 0–1 RGB.
 */
export const PALETTE = {
  ink: [0.13, 0.14, 0.33] as Vec3,
  cyan: [0.47, 0.74, 0.86] as Vec3,
  periwinkle: [0.56, 0.6, 0.95] as Vec3,
  violet: [0.65, 0.56, 0.93] as Vec3,
  magenta: [0.78, 0.55, 0.86] as Vec3,
  rose: [0.86, 0.62, 0.74] as Vec3,
  green: [0.5, 0.8, 0.66] as Vec3,
};

/** The fold: a broad crest through the focus, running from top left to bottom right on screen. */
export const FOLD = {
  /** Across and along the crest, on the ground (unit vectors). */
  across: [0.66, 0.75] as [number, number],
  along: [0.75, -0.66] as [number, number],
  crest: 0.55,
  sharpness: 1.9,
  tilt: -0.1,
  curl: 0.05,
};

/** Towards the light: above, to the left and a little in front (unit vector). */
export const LIGHT: Vec3 = normalize([-0.66, 0.44, -0.3]);

const PITCH = 0.86; // camera elevation above the sheet, radians (about 49°)
const YAW = -0.05;
const DIST = 3;
const MIN_FOCAL = 2.55; // vertical field of view at most about 43°
const MAX_HALF_FOV_X = 0.62; // horizontal field of view at most about 71°, so wide banners do not bulge

export interface Camera {
  pos: Vec3;
  right: Vec3;
  up: Vec3;
  fwd: Vec3;
}

/** How a canvas of a given size looks at the sheet. Depends on the size and the focus only. */
export interface View {
  width: number;
  height: number;
  aspect: number;
  /** Focal length in units of half the canvas height. */
  focal: number;
  pitch: number;
  yaw: number;
  dist: number;
  /** World size of the pattern: the fold and the waves scale with what is in view. */
  unit: number;
  /** The lit fold's centre on the ground (x, z). */
  focus: [number, number];
  /** Camera depths between which the dots fade into the dark. */
  near: number;
  far: number;
}

export function normalize(v: Vec3): Vec3 {
  const l = Math.hypot(v[0], v[1], v[2]) || 1;
  return [v[0] / l, v[1] / l, v[2] / l];
}

export function clamp(x: number, lo: number, hi: number): number {
  return x < lo ? lo : x > hi ? hi : x;
}

/** A camera on a sphere around the origin, looking at it. */
export function orbit(dist: number, pitch: number, yaw: number): Camera {
  const cp = Math.cos(pitch);
  const pos: Vec3 = [Math.sin(yaw) * cp * dist, Math.sin(pitch) * dist, -Math.cos(yaw) * cp * dist];
  const fwd = normalize([-pos[0], -pos[1], -pos[2]]);
  const right = normalize([fwd[2], 0, -fwd[0]]);
  const up: Vec3 = [
    fwd[1] * right[2] - fwd[2] * right[1],
    fwd[2] * right[0] - fwd[0] * right[2],
    fwd[0] * right[1] - fwd[1] * right[0],
  ];
  return { pos, right, up, fwd };
}

/** A world point on screen: x and y from -1 to 1 (y up), and its depth in front of the camera. */
export function project(cam: Camera, view: View, p: Vec3): [number, number, number] {
  const r: Vec3 = [p[0] - cam.pos[0], p[1] - cam.pos[1], p[2] - cam.pos[2]];
  const z = dot(r, cam.fwd);
  const k = view.focal / Math.max(z, 1e-4);
  return [(dot(r, cam.right) / view.aspect) * k, dot(r, cam.up) * k, z];
}

/** The point on the ground (y = `height`) under a screen position, or null above the horizon. */
export function groundAt(cam: Camera, view: View, sx: number, sy: number, height = 0): [number, number] | null {
  const dx = (sx * view.aspect) / view.focal;
  const dy = sy / view.focal;
  const dir: Vec3 = [
    cam.fwd[0] + cam.right[0] * dx + cam.up[0] * dy,
    cam.fwd[1] + cam.right[1] * dx + cam.up[1] * dy,
    cam.fwd[2] + cam.right[2] * dx + cam.up[2] * dy,
  ];
  if (dir[1] > -1e-3) return null;
  const t = (height - cam.pos[1]) / dir[1];
  return [cam.pos[0] + dir[0] * t, cam.pos[2] + dir[2] * t];
}

/** The resting fold's height at ground position (x, z): the shader's `rest` term. */
export function foldHeight(view: View, curvature: number, x: number, z: number): number {
  const nx = (x - view.focus[0]) / view.unit;
  const nz = (z - view.focus[1]) / view.unit;
  const s = nx * FOLD.across[0] + nz * FOLD.across[1];
  const a = nx * FOLD.along[0] + nz * FOLD.along[1];
  return curvature * (FOLD.crest * Math.exp(-s * s * FOLD.sharpness) + FOLD.tilt * s - FOLD.curl * a * a) * view.unit;
}

/** The camera and framing for a canvas of `width` × `height` CSS pixels. */
export function makeView(width: number, height: number, focusX: number, focusY: number): View {
  const w = Math.max(1, width);
  const h = Math.max(1, height);
  const aspect = w / h;
  const focal = Math.max(MIN_FOCAL, aspect / Math.tan(MAX_HALF_FOV_X));
  const unit = (DIST / focal) * Math.sqrt(clamp(aspect, 0.6, 2.4));
  const view: View = {
    width: w,
    height: h,
    aspect,
    focal,
    pitch: PITCH,
    yaw: YAW,
    dist: DIST,
    unit,
    focus: [0, 0],
    near: DIST + 0.2 * unit,
    far: DIST + 3 * unit,
  };
  const cam = orbit(DIST, PITCH, YAW);
  const f = groundAt(cam, view, clamp(focusX, 0, 1) * 2 - 1, 1 - clamp(focusY, 0, 1) * 2);
  view.focus = f ?? [0, 0];
  return view;
}

export interface Grid {
  /** Ground positions (x, z), far rows first so nearer dots are drawn over farther ones. */
  positions: Float32Array;
  /** Per dot: colour channel (0, 1 or 2) and a random number. */
  seeds: Float32Array;
  count: number;
  /** Ground distance between neighbouring dots. */
  spacing: number;
}

/**
 * A regular, staggered grid over the part of the ground in view (with a margin for the motion),
 * with neighbouring dots `spacingPx` CSS pixels apart in the middle of the view.
 */
export function makeGrid(view: View, spacingPx: number, maxDots: number): Grid {
  const cam = orbit(view.dist, view.pitch, view.yaw);
  // CSS pixels per ground unit at the camera's target.
  const pxPerUnit = (view.focal * view.height) / 2 / view.dist;
  let spacing = Math.max(spacingPx, 2) / pxPerUnit;
  // Bounds of the ground in view, through the frame's corners and edge midpoints.
  let x0 = Infinity;
  let x1 = -Infinity;
  let z0 = Infinity;
  let z1 = -Infinity;
  const maxZ = cam.pos[2] + view.far * 1.05;
  for (const sx of [-1.15, 0, 1.15]) {
    for (const sy of [-1.2, 0, 1.2]) {
      const g = groundAt(cam, view, sx, sy) ?? groundAt(cam, view, sx, 0.2);
      if (!g) continue;
      x0 = Math.min(x0, g[0]);
      x1 = Math.max(x1, g[0]);
      z0 = Math.min(z0, g[1]);
      z1 = Math.max(z1, Math.min(g[1], maxZ));
    }
  }
  if (!Number.isFinite(x0) || !Number.isFinite(z0)) {
    x0 = -2;
    x1 = 2;
    z0 = -1;
    z1 = 2;
  }
  const keep = (x: number, z: number) => {
    const [sx, sy, depth] = project(cam, view, [x, foldHeight(view, 1, x, z) * 0.5, z]);
    return depth > 0.1 && depth < view.far * 1.05 && Math.abs(sx) < 1.12 && Math.abs(sy) < 1.18;
  };
  // Rows from far to near. Whole steps from the origin, so the dots do not swim when the window
  // is resized; odd rows offset by half a step.
  const collect = (step: number, limit: number): number[] | null => {
    const out: number[] = [];
    const rowStep = step * 0.866;
    for (let j = Math.ceil(z1 / rowStep); j * rowStep >= z0; j--) {
      const z = j * rowStep;
      const offset = (j & 1) * step * 0.5;
      for (let i = Math.floor((x0 - offset) / step); i * step + offset <= x1; i++) {
        const x = i * step + offset;
        if (!keep(x, z)) continue;
        if (out.length >= limit * 4) return null;
        out.push(x, z, (((i + j) % 3) + 3) % 3, fract(Math.sin(i * 127.1 + j * 311.7) * 43758.5453));
      }
    }
    return out;
  };
  let dots = collect(spacing, maxDots);
  // Too many for the budget: wider steps until they fit.
  for (let attempt = 0; !dots && attempt < 8; attempt++) {
    spacing *= 1.25;
    dots = collect(spacing, maxDots);
  }
  const list = dots ?? [];
  const count = list.length / 4;
  const positions = new Float32Array(count * 2);
  const seeds = new Float32Array(count * 2);
  for (let n = 0; n < count; n++) {
    positions[n * 2] = list[n * 4] ?? 0;
    positions[n * 2 + 1] = list[n * 4 + 1] ?? 0;
    seeds[n * 2] = list[n * 4 + 2] ?? 0;
    seeds[n * 2 + 1] = list[n * 4 + 3] ?? 0;
  }
  return { positions, seeds, count, spacing };
}

function dot(a: Vec3, b: Vec3): number {
  return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

function fract(x: number): number {
  return x - Math.floor(x);
}
