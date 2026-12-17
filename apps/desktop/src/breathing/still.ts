// The surface as one still picture on a 2D canvas: what shows when WebGL is not available
// (WebKitGTK on Linux can have it switched off) or stops working. The resting fold, the same dots,
// colours and light as the shader (shaders.ts), without motion and a little quieter.
import {
  FOLD,
  LIGHT,
  PALETTE,
  clamp,
  foldHeight,
  makeGrid,
  normalize,
  orbit,
  project,
  type BreathingOptions,
  type Vec3,
  type View,
} from "./surface";

const TAU = Math.PI * 2;

/** Draws the still; false if the canvas has no 2D context either. */
export function drawStill(canvas: HTMLCanvasElement, view: View, o: BreathingOptions, dpr: number, mobile: boolean): boolean {
  const ctx = canvas.getContext("2d");
  if (!ctx) return false;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, view.width, view.height);
  const cam = orbit(view.dist, view.pitch, view.yaw);
  const density = clamp(o.density * (mobile ? 0.8 : 1), 4, 40) * 0.9;
  const grid = makeGrid(view, 100 / density, mobile ? 9000 : 18000);
  const pxPerUnit = (view.focal * view.height) / 2 / view.dist;
  const diameter = grid.spacing * pxPerUnit * 0.34;
  const e = 0.012 * view.unit;
  const curve = clamp(o.curvature, 0, 2);
  const intensity = clamp(o.intensity, 0, 1.5) * 0.85;
  const color = clamp(o.colorIntensity, 0, 1.5);
  const near = view.near;
  const far = view.far;
  for (let i = 0; i < grid.count; i++) {
    const x = grid.positions[i * 2] ?? 0;
    const z = grid.positions[i * 2 + 1] ?? 0;
    const y = foldHeight(view, curve, x, z);
    const gx = (foldHeight(view, curve, x + e, z) - y) / e;
    const gz = (foldHeight(view, curve, x, z + e) - y) / e;
    const nrm = normalize([-gx, 1, -gz]);
    const [sx, sy, depth] = project(cam, view, [x, y, z]);

    const diffuse = Math.max(dot(nrm, LIGHT), 0);
    const eye = normalize([cam.pos[0] - x, cam.pos[1] - y, cam.pos[2] - z]);
    const half = normalize([LIGHT[0] + eye[0], LIGHT[1] + eye[1], LIGHT[2] + eye[2]]);
    const sheen = Math.pow(Math.max(dot(nrm, half), 0), 24);
    const nx = (x - view.focus[0]) / view.unit;
    const nz = (z - view.focus[1]) / view.unit;
    const s = nx * FOLD.across[0] + nz * FOLD.across[1];
    const ridge = Math.exp(-s * s * 3.2);
    const qx = (nx * FOLD.along[0] + nz * FOLD.along[1]) * 0.42;
    const qz = s * 0.62;
    const pool = Math.exp(-(qx * qx + qz * qz));
    const lit = (0.05 + 0.8 * diffuse * diffuse + 0.45 * ridge * curve) * (0.08 + 0.92 * pool) + 0.3 * sheen * pool;
    const l = clamp(lit, 0, 1.3);

    const fade =
      (1 - smoothstep(near, far, depth)) * (1 - smoothstep(0.72, 1, Math.abs(sx))) * (1 - smoothstep(0.62, 1, Math.abs(sy)));
    let alpha = clamp(l * 1.15, 0, 1) * fade * intensity;
    let size = diameter * (view.dist / depth) * (0.7 + 0.5 * clamp(l, 0, 1));
    if (size < 0.8) {
      alpha *= size / 0.8;
      size = 0.8;
    }
    if (alpha < 0.004) continue;

    const hue = 0.5 + 0.5 * Math.sin(nx * 0.62 - nz * 0.45 + 1);
    const slope = mix(mix(PALETTE.cyan, PALETTE.periwinkle, smoothstep(0, 0.55, hue)), PALETTE.violet, smoothstep(0.5, 1, hue));
    let col = mix(PALETTE.ink, slope, smoothstep(0.05, 0.6, l));
    const high = y / (view.unit * FOLD.crest * Math.max(curve, 0.2));
    col = mix(col, PALETTE.rose, smoothstep(0.7, 1, l) * smoothstep(0.5, 0.9, high) * 0.7);
    const channel = grid.seeds[i * 2] ?? 0;
    const tint = channel < 0.5 ? PALETTE.cyan : channel < 1.5 ? PALETTE.periwinkle : PALETTE.magenta;
    col = mix(col, tint, 0.42);
    const luma = col[0] * 0.2126 + col[1] * 0.7152 + col[2] * 0.0722;
    col = mix([luma, luma, luma], col, color);
    const k = 0.7 + 0.45 * l;
    const r = Math.round(clamp(col[0] * k, 0, 1) * 255);
    const g = Math.round(clamp(col[1] * k, 0, 1) * 255);
    const b = Math.round(clamp(col[2] * k, 0, 1) * 255);

    ctx.fillStyle = `rgba(${r},${g},${b},${alpha.toFixed(3)})`;
    ctx.beginPath();
    ctx.arc(((sx + 1) / 2) * view.width, ((1 - sy) / 2) * view.height, size / 2, 0, TAU);
    ctx.fill();
  }
  return true;
}

function dot(a: Vec3, b: Vec3): number {
  return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

function mix(a: Vec3, b: Vec3, t: number): Vec3 {
  return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
}

function smoothstep(a: number, b: number, x: number): number {
  const t = clamp((x - a) / (b - a), 0, 1);
  return t * t * (3 - 2 * t);
}
