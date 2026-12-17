// The breathing surface's shaders (WebGL 1, GLSL ES 1.00). The vertex shader moves every dot:
// the resting fold, the breath, smaller waves out of step with it, slow noise, the pointer's dent
// and click ripples; it lights the sheet and fades it with depth. The fragment shader draws each
// dot as a small soft-edged disc. Colours and the fold's constants come from surface.ts, which the
// still drawn without WebGL uses too.
import { FOLD, PALETTE, type Vec3 } from "./surface";

const f = (x: number) => (Number.isInteger(x) ? x.toFixed(1) : x.toFixed(6));
const vec2 = (v: readonly [number, number]) => `vec2(${f(v[0])}, ${f(v[1])})`;
const vec3 = (v: Vec3) => `vec3(${f(v[0])}, ${f(v[1])}, ${f(v[2])})`;

export const VERTEX_SHADER = `
precision highp float;

attribute vec2 aPos;   // ground position (x, z)
attribute vec2 aSeed;  // x: colour channel 0, 1 or 2; y: random 0..1

uniform vec2 uFocus;       // the lit fold's centre on the ground
uniform float uUnit;       // world size of the pattern
uniform vec4 uShape;       // curvature, wave height setting, shimmer, light
uniform vec4 uMove;        // breath height, wave height, noise height, completion lift
uniform vec4 uPhaseA;      // breath, three smaller waves (radians)
uniform vec4 uPhaseB;      // noise drift, colour drift (radians)
uniform vec4 uPointer;     // ground x, z under the pointer; strength; radius
uniform vec4 uRipple[4];   // ground x, z; age in seconds; height (0: none)
uniform vec4 uFlow;        // front position, strength, direction (x, z)
uniform vec3 uCamPos;
uniform vec3 uCamRight;
uniform vec3 uCamUp;
uniform vec3 uCamFwd;
uniform vec3 uRise;        // which way the moving part lifts the dots: the resting view's up
uniform vec4 uView;        // focal length, aspect, device pixels per CSS pixel, reference depth
uniform vec4 uFade;        // depth where the fade starts and ends; where the frame's edges start to fade (x, y)
uniform vec3 uLight;       // towards the light
uniform vec3 uDot;         // dot diameter (CSS px at the reference depth), largest point size, intensity
uniform float uColor;      // colour intensity

varying vec4 vColor;       // premultiplied
varying float vSize;

const vec3 INK = ${vec3(PALETTE.ink)};
const vec3 CYAN = ${vec3(PALETTE.cyan)};
const vec3 PERI = ${vec3(PALETTE.periwinkle)};
const vec3 VIOLET = ${vec3(PALETTE.violet)};
const vec3 MAGENTA = ${vec3(PALETTE.magenta)};
const vec3 ROSE = ${vec3(PALETTE.rose)};
const vec3 GREEN = ${vec3(PALETTE.green)};
const vec2 ACROSS = ${vec2(FOLD.across)};
const vec2 ALONG = ${vec2(FOLD.along)};

// 1 below a, 0 above b (GLSL leaves smoothstep with reversed edges undefined).
float fall(float a, float b, float x) {
  return 1.0 - smoothstep(a, b, x);
}

float hash(vec3 p) {
  p = fract(p * vec3(0.1031, 0.11369, 0.13787) + vec3(0.17, 0.43, 0.71));
  p += dot(p, p.zyx + 31.32);
  return fract((p.x + p.y) * p.z);
}

// Smooth value noise, -1..1.
float noise(vec3 p) {
  vec3 i = floor(p);
  vec3 t = fract(p);
  vec3 u = t * t * (3.0 - 2.0 * t);
  float a = hash(i);
  float b = hash(i + vec3(1.0, 0.0, 0.0));
  float c = hash(i + vec3(0.0, 1.0, 0.0));
  float d = hash(i + vec3(1.0, 1.0, 0.0));
  float e = hash(i + vec3(0.0, 0.0, 1.0));
  float g = hash(i + vec3(1.0, 0.0, 1.0));
  float h = hash(i + vec3(0.0, 1.0, 1.0));
  float k = hash(i + vec3(1.0, 1.0, 1.0));
  return mix(mix(mix(a, b, u.x), mix(c, d, u.x), u.y), mix(mix(e, g, u.x), mix(h, k, u.x), u.y), u.z) * 2.0 - 1.0;
}

// The sheet's height at ground position w: x the resting fold, y what moves.
vec2 height(vec2 w) {
  vec2 n = (w - uFocus) / uUnit;
  float s = dot(n, ACROSS);
  float a = dot(n, ALONG);
  float rest = uShape.x * (${f(FOLD.crest)} * exp(-s * s * ${f(FOLD.sharpness)}) + ${f(FOLD.tilt)} * s - ${f(FOLD.curl)} * a * a);

  // The breath: one slow swell, quicker in than out, reaching each region a little later than
  // the last, so the sheet rises and settles in places rather than all at once.
  float ph = uPhaseA.x - dot(n, vec2(0.45, 0.89)) * 0.85;
  float breath = sin(ph + 0.35 * sin(ph)) * (0.62 + 0.38 * exp(-dot(n, n) * 0.45));
  // Smaller waves at other periods, drifting in and out of step with the breath.
  float waves = 0.5 * sin(dot(n, vec2(1.7, -0.7)) - uPhaseA.y)
              + 0.32 * sin(dot(n, vec2(-0.8, 2.3)) - uPhaseA.z)
              + 0.22 * sin(dot(n, vec2(2.6, 1.5)) - uPhaseA.w);
  // Slow noise along a circle, so it never repeats visibly and never runs out of precision.
  vec2 d = vec2(cos(uPhaseB.x), sin(uPhaseB.x)) * 37.0;
  float drift = noise(vec3(n * 1.1 + d, 1.7 * sin(2.0 * uPhaseB.x)));
  float move = uMove.x * breath + uMove.y * waves + uMove.z * drift;

  // A soft dent under the pointer.
  vec2 dp = (w - uPointer.xy) / uPointer.w;
  move -= uPointer.z * 0.09 * exp(-dot(dp, dp));

  // Click ripples: one gentle crest moving outwards and fading.
  for (int i = 0; i < 4; i++) {
    vec4 r = uRipple[i];
    float x = (length(w - r.xy) / uUnit - r.z * 0.6) / 0.17;
    move += r.w * (1.0 - x * x) * exp(-0.5 * x * x) * exp(-r.z * 0.75);
  }
  return vec2(rest, move * uShape.y) * uUnit;
}

void main() {
  vec2 w = aPos;
  float e = 0.012 * uUnit;
  vec2 h = height(w);
  vec2 hx = height(w + vec2(e, 0.0));
  vec2 hz = height(w + vec2(0.0, e));
  float y = h.x + h.y;
  vec2 slope = vec2(hx.x + hx.y - y, hz.x + hz.y - y) / e;
  // A little sideways too: dots lean towards the passing crests, as on water.
  vec2 sway = vec2(hx.y - h.y, hz.y - h.y) / e;
  // The resting fold is real height; what moves lifts the dots straight up the screen, so the
  // breathing moves them up and down and never towards the viewer, which would look like zooming.
  vec3 p = vec3(w.x - 0.45 * sway.x * uUnit, h.x, w.y - 0.45 * sway.y * uUnit) + uRise * h.y;
  vec3 nrm = normalize(vec3(-slope.x, 1.0, -slope.y));

  // A transfer: a soft band of light travelling across the sheet.
  vec2 n = (w - uFocus) / uUnit;
  float fx = (dot(n, uFlow.zw) - uFlow.x) / 0.24;
  float band = uFlow.y * exp(-fx * fx);
  p.y += band * 0.012 * uUnit;

  vec3 rel = p - uCamPos;
  float z = max(dot(rel, uCamFwd), 0.05);
  vec2 ndc = vec2(dot(rel, uCamRight) / uView.y, dot(rel, uCamUp)) * (uView.x / z);

  // Light from the top left, brightest along the fold's ridge and in a long pool around it, so
  // the sheet fades into the dark away from it.
  float diffuse = max(dot(nrm, uLight), 0.0);
  vec3 eye = normalize(uCamPos - p);
  float sheen = pow(max(dot(nrm, normalize(uLight + eye)), 0.0), 24.0);
  float s = dot(n, ACROSS);
  float ridge = exp(-s * s * 3.2);
  vec2 q = vec2(dot(n, ALONG) * 0.42, s * 0.62);
  float pool = exp(-dot(q, q));
  float lit = ((0.05 + 0.8 * diffuse * diffuse + 0.45 * ridge * uShape.x) * mix(0.08, 1.0, pool) + 0.3 * sheen * pool) * uShape.w;
  lit *= 1.0 + 0.3 * uMove.w;
  lit += band * 0.42 * mix(0.3, 1.0, pool);
  float l = clamp(lit, 0.0, 1.3);

  float fade = fall(uFade.x, uFade.y, z) * fall(uFade.z, 1.0, abs(ndc.x)) * fall(uFade.w, 1.0, abs(ndc.y));

  // Deep ink in the low areas; cyan, periwinkle and violet drifting slowly across the lit slopes;
  // dusty rose only on the brightest crests.
  float hue = 0.5 + 0.5 * sin(dot(n, vec2(0.62, -0.45)) + uPhaseB.y);
  vec3 lit3 = mix(mix(CYAN, PERI, smoothstep(0.0, 0.55, hue)), VIOLET, smoothstep(0.5, 1.0, hue));
  vec3 col = mix(INK, lit3, smoothstep(0.05, 0.6, l));
  float high = y / (uUnit * ${f(FOLD.crest)} * max(uShape.x, 0.2));
  col = mix(col, ROSE, smoothstep(0.7, 1.0, l) * smoothstep(0.5, 0.9, high) * 0.7);
  // A hint of a screen's sub-pixels: each dot leans towards one of three tints.
  vec3 tint = aSeed.x < 0.5 ? CYAN : (aSeed.x < 1.5 ? PERI : MAGENTA);
  col = mix(col, tint, 0.42 * uShape.z);
  // Green only as a faint fringe where light turns to shadow.
  float edge = (l - 0.3) / 0.09;
  col = mix(col, GREEN, (aSeed.x < 0.5 ? 0.2 : 0.0) * exp(-edge * edge));
  col = mix(vec3(dot(col, vec3(0.2126, 0.7152, 0.0722))), col, uColor);

  float alpha = clamp(l * 1.15, 0.0, 1.0) * fade * uDot.z;
  vec3 rgb = clamp(col * (0.7 + 0.45 * l), 0.0, 1.0);
  // Like a halftone: dots grow a little where the light is.
  float size = uDot.x * uView.z * (uView.w / z) * (0.7 + 0.5 * clamp(l, 0.0, 1.0));
  // Points smaller than this flicker as they move: keep the size and fade them instead.
  if (size < 1.6) {
    alpha *= size / 1.6;
    size = 1.6;
  }
  if (alpha < 0.004) {
    gl_Position = vec4(2.0, 2.0, 2.0, 1.0);
    gl_PointSize = 1.0;
    vColor = vec4(0.0);
    vSize = 1.0;
    return;
  }
  gl_Position = vec4(ndc, 0.0, 1.0);
  gl_PointSize = min(size, uDot.y);
  vSize = size;
  vColor = vec4(rgb * alpha, alpha);
}
`;

export const FRAGMENT_SHADER = `
precision mediump float;

varying vec4 vColor;
varying float vSize;

void main() {
  vec2 c = gl_PointCoord * 2.0 - 1.0;
  float d = length(c);
  // About one device pixel of soft edge; tiny dots are soft all the way through.
  float soft = min(1.0, 2.0 / vSize);
  gl_FragColor = vColor * (1.0 - smoothstep(1.0 - soft, 1.0, d));
}
`;

/** Every uniform the program uses (looked up once after linking). */
export const UNIFORMS = [
  "uFocus",
  "uUnit",
  "uShape",
  "uMove",
  "uPhaseA",
  "uPhaseB",
  "uPointer",
  "uRipple",
  "uFlow",
  "uCamPos",
  "uCamRight",
  "uCamUp",
  "uCamFwd",
  "uRise",
  "uView",
  "uFade",
  "uLight",
  "uDot",
  "uColor",
] as const;

export type UniformName = (typeof UNIFORMS)[number];
