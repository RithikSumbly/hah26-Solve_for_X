// The antibody, rendered as material. Three directions behind ?dir= (BRAND.md §1 hero form):
//   a  honey relief: a thick translucent height field lying in the plasma (Beer-Lambert amber, refraction,
//      soft edge highlights; domains merge like touching drops of honey, creases keep the structure)
//   b  specimen: a ray-marched 3D Y of honey that turns slowly, refracting the plasma through its body
//   c  engraving: gold contour lines like a scientific plate, honey only in the paratope loops
// Every Y draws its own quad; loops come from the live rule's conditions (antibody-geom.ts).

import { type GL, type Program, program, bindTex, GLSL_NOISE } from './gl';
import type { YGeometry } from './antibody-geom';

export type HeroDir = 'a' | 'b' | 'c';

export interface YInstance {
  geom: YGeometry;
  x: number; y: number;      // canvas px, y down (centre of the hinge)
  scale: number;             // canvas px per local unit (the Y is ~1.1 units tall)
  angle: number;             // radians, in-plane
  growth: number;            // 0..1 budding
  dissolve: number;          // 0..1 destroyed (pearl, falling opacity)
  fill: number;              // 0 outline only (pending approval) .. 1 honey
  alpha: number;
  highlight: number;         // loop index lit, or -1
  highlightAmt: number;
  glow: number;              // 0..1 the bind: loops and rim light up
  loopGrowth: number;        // 0..1 the paratope loops (regrow when the rule changes)
  seed: number;
  sway: number;              // direction b: turn amount
}

const MAXD = 12, MAXL = 16, MAXS = 3;

const VERT = /* glsl */ `#version 300 es
precision highp float;
layout(location=0) in vec2 aCorner;
uniform vec4 uBounds;   // minX, minY, maxX, maxY (local)
uniform vec2 uRes;
uniform vec2 uCenter;   // canvas px, y down
uniform float uScale;
uniform float uAngle;
out vec2 vLocal;
void main(){
  vec2 pad = vec2(0.09);
  vec2 lo = uBounds.xy - pad, hi = uBounds.zw + pad;
  vec2 l = mix(lo, hi, aCorner * 0.5 + 0.5);
  vLocal = l;
  float c = cos(uAngle), s = sin(uAngle);
  vec2 r = vec2(l.x * c - l.y * s, l.x * s + l.y * c);
  vec2 px = uCenter + vec2(r.x, -r.y) * uScale;
  gl_Position = vec4(px.x / uRes.x * 2.0 - 1.0, 1.0 - px.y / uRes.y * 2.0, 0.0, 1.0);
}`;

const COMMON = /* glsl */ `#version 300 es
precision highp float;
precision highp sampler2D;
in vec2 vLocal;
out vec4 o;
uniform sampler2D uBg;
uniform sampler2D uVel;
uniform vec2 uSimTexel;
uniform vec2 uRes;
uniform vec2 uCenter;
uniform float uScale;
uniform float uAngle;
uniform float uTime;
uniform vec4 uDomA[${MAXD}];
uniform vec4 uDomB[${MAXD}];
uniform int uDomN;
uniform vec4 uLoopA[${MAXL}];
uniform vec4 uLoopB[${MAXL}];
uniform int uLoopN;
uniform vec4 uStrA[${MAXS}];
uniform vec4 uStrB[${MAXS}];
uniform int uStrN;
uniform float uGrowth;
uniform float uDissolve;
uniform float uFill;
uniform float uAlpha;
uniform float uHL;
uniform float uHLAmt;
uniform float uGlow;
uniform float uSeed;
uniform float uSway;
uniform float uLoopGrowth;
uniform vec2 uPointer;     // canvas px, y down
uniform float uSceneMask;
${GLSL_NOISE}

const vec3 PEARL = vec3(0.9176, 0.8745, 0.8471);
const vec3 GOLD = vec3(0.9098, 0.6902, 0.2941);
const vec3 GOLDHI = vec3(0.9686, 0.8471, 0.5608);
const vec3 IVORY = vec3(0.949, 0.918, 0.89);
const vec3 P0 = vec3(0.0784, 0.0431, 0.0627);

vec2 toScreen(vec2 l){
  float c = cos(uAngle), s = sin(uAngle);
  vec2 r = vec2(l.x * c - l.y * s, l.x * s + l.y * c);
  return uCenter + vec2(r.x, -r.y) * uScale;
}
float stageGate(float stage){ return smoothstep(stage, stage + 0.38, uGrowth); }

float loopDist(vec2 p, int i){
  vec4 A = uLoopA[i], B = uLoopB[i];
  vec2 q = p - A.xy;
  vec2 dir = B.xy;
  vec2 lq = vec2(dot(q, dir), dot(q, vec2(-dir.y, dir.x)));
  float phi = atan(lq.y, lq.x);
  float gap = B.z * 3.14159;
  float r = A.z;
  if (abs(phi) > gap) return abs(length(lq) - r);
  vec2 e1 = r * vec2(cos(gap), sin(gap));
  vec2 e2 = r * vec2(cos(gap), -sin(gap));
  return min(length(lq - e1), length(lq - e2));
}
float segDist(vec2 p, vec2 a, vec2 b){
  vec2 pa = p - a, ba = b - a;
  float h = clamp(dot(pa, ba) / dot(ba, ba), 0.0, 1.0);
  return length(pa - ba * h);
}

// Honey: Beer-Lambert absorption (blue first, then green), lit from behind by the plasma's warm light so thin
// honey glows pale gold and thick honey deepens to amber; a studio of soft strips draws the edge highlights.
uniform float uBacklight;
// 2: the round-3 honey (honey2 below, the default); 1: the round-2 tune (?honey=r2: golden absorption, a thin
// bright rim, fewer studio streaks); 0: the round-1 look (?honey=old). Kept for side-by-side comparison.
uniform float uHoney;
vec3 honey(vec3 n, float tau, vec3 behind, vec2 sp, float lightChain, float loopAmt, out float F){
  float hy = min(uHoney, 1.0);
  vec3 V = vec3(0.0, 0.0, 1.0);
  float dens = mix(1.0, 0.8, lightChain);
  // honey: thick honey deepens to amber, thin honey stays luminous gold (more contrast with thickness)
  float th = tau * mix(1.0, 1.65, hy);
  vec3 Tview = exp(-mix(vec3(0.22, 0.44, 1.7), vec3(0.12, 0.27, 1.15), hy) * dens * th);
  vec3 Tlight = exp(-mix(vec3(0.11, 0.25, 1.1), vec3(0.06, 0.15, 0.8), hy) * dens * th);
  vec3 warmLight = vec3(1.0, 0.93, 0.8);
  vec3 Lk = normalize(vec3(-0.45, 0.6, 0.66));
  float wrap = clamp((dot(n, Lk) + 0.5) / 1.5, 0.0, 1.0);
  float edge = 1.0 - clamp(n.z, 0.0, 1.0);
  // the plasma seen through the honey, tinted by it
  vec3 col = behind * Tview * mix(1.3, 1.5, hy);
  // light passing through: strongest where the honey is thin (the edges), deepening to amber in the body
  col += warmLight * Tlight * uBacklight * mix(0.1 + 0.95 * pow(edge, 1.3) + 0.26 * wrap, 0.04 + 1.15 * pow(edge, 1.5) + 0.14 * wrap, hy);
  // light scattered inside: the body glows warm, never black, brightest on the lit side
  col += GOLD * mix(vec3(1.0, 0.84, 0.56), vec3(0.95, 0.72, 0.4), hy) * (1.0 - exp(-tau * 1.2)) * mix(0.12 + 0.3 * wrap, 0.05 + 0.17 * wrap, hy);
  // reflections: a tall strip at the upper left, a thin one at the right, an overhead box, the key light
  vec3 R = reflect(-V, n);
  float strip = smoothstep(0.16, 0.02, abs(R.x + 0.46)) * smoothstep(-0.1, 0.5, R.y);
  float strip2 = smoothstep(0.06, 0.008, abs(R.x - 0.55)) * smoothstep(0.0, 0.6, R.y) * 0.3;
  float over = smoothstep(0.55, 0.95, R.y) * smoothstep(0.5, 0.0, abs(R.x)) * 0.6;
  F = 0.04 + 0.96 * pow(edge, mix(4.0, 5.5, hy));
  vec3 env = mix(GOLDHI, IVORY, 0.45);
  col += env * (strip + strip2) * mix(0.28 + 0.6 * F, 0.1 + 0.42 * F, hy);
  col += env * over * mix(0.12 + 0.5 * F, 0.04 + 0.3 * F, hy);
  col = mix(col, GOLDHI * 0.9, F * mix(0.35, 0.55, hy));
  col += mix(GOLDHI, IVORY, 0.6) * pow(max(dot(R, Lk), 0.0), mix(120.0, 220.0, hy)) * mix(1.3, 1.7, hy);
  return col;
}

// Honey, material pass (round 3): a thick translucent liquid, not a lit solid. The plasma shows through it,
// tinted by real absorption (blue goes first, green slowly, so mid thickness stays gold and only the thickest
// pools deepen to amber); light that enters is scattered inside (subsurface warmth, strongest on the lit side
// and where the honey is thick enough to hold it); the thin edges let the warm backlight through and catch
// light along the meniscus; one broad slow sheen and one small wet highlight, no studio strips.
vec3 honey2(vec3 n, float tau, vec3 behind, float lightChain, float meniscus, out float F){
  vec3 V = vec3(0.0, 0.0, 1.0);
  vec3 Lk = normalize(vec3(-0.45, 0.6, 0.66));
  float dens = mix(1.0, 0.84, lightChain);
  float th = tau * dens;
  vec3 k = vec3(0.08, 0.21, 0.8);
  float wrap = clamp((dot(n, Lk) + 0.6) / 1.6, 0.0, 1.0);
  float edge = 1.0 - clamp(n.z, 0.0, 1.0);
  float lum = dot(behind, vec3(0.3, 0.5, 0.2));
  // the plasma seen through the honey: its plum is absorbed, its light and its wisps survive
  vec3 seen = mix(behind, vec3(lum) * 1.2, 0.7);
  vec3 col = seen * exp(-k * th) * 1.5;
  // the warm light pooled in the plasma, passing through: pale gold where thin, amber where thick
  vec3 Tl = exp(-k * th * 0.7);
  col += vec3(1.0, 0.9, 0.7) * Tl * (0.09 + 0.62 * lum) * uBacklight;
  // the caustic: key light enters on the lit shoulder, bends, and gathers along the far inner edge
  vec2 away = -normalize(Lk.xy);
  float far = clamp(dot(normalize(n.xy + 1e-5), away), 0.0, 1.0);
  float caustic = pow(edge, 0.75) * far * far;
  col += mix(GOLD, GOLDHI, 0.35) * exp(-k * th * 0.35) * caustic * 1.15;
  // subsurface: a little light held inside, warmest on the lit side
  col += GOLD * vec3(0.9, 0.62, 0.25) * (1.0 - exp(-th * 0.5)) * (0.03 + 0.07 * wrap);
  // fresnel: a dim warm room reflected at grazing angles
  F = 0.035 + 0.965 * pow(edge, 5.0);
  col = mix(col, mix(GOLD, GOLDHI, 0.6), F * 0.5);
  // the meniscus catches light along the silhouette, brightest facing the key light
  col += mix(GOLDHI, IVORY, 0.2) * meniscus * (0.12 + 0.75 * wrap * wrap);
  // one broad slow sheen and one small wet highlight
  vec3 R = reflect(-V, n);
  float rl = max(dot(R, Lk), 0.0);
  col += GOLDHI * pow(rl, 16.0) * 0.12;
  col += mix(GOLDHI, IVORY, 0.7) * pow(rl, 240.0) * 1.2;
  return col;
}
`;

// ---------- a: honey relief ----------
const FRAG_A = COMMON + /* glsl */ `
// height field: p-norm soft max of domain domes, strands and loop tubes
float field(vec2 p, out float lightChain, out float loopAmt, out float loopId){
  float acc = 0.0; float lc = 0.0; float la = 0.0; float wsum = 1e-6; loopId = -1.0; float best = 0.0;
  for (int i = 0; i < ${MAXD}; i++) {
    if (i >= uDomN) break;
    vec4 A = uDomA[i], B = uDomB[i];
    float g = stageGate(B.w - floor(B.w));
    if (g <= 0.001) continue;
    vec2 d = p - A.xy;
    vec2 ax = A.zw;
    float u = dot(d, ax) / (B.x * g);
    float v = dot(d, vec2(-ax.y, ax.x)) / (B.y * g);
    float f = max(0.0, 1.0 - (u * u + v * v));
    float b = B.z * g * pow(f, 0.6);
    float b4 = b * b * b;
    acc += b4;
    lc += b4 * floor(B.w); wsum += b4;
  }
  for (int i = 0; i < ${MAXS}; i++) {
    if (i >= uStrN) break;
    float g = stageGate(uStrB[i].y);
    float r = uStrB[i].x * g;
    float dd = segDist(p, uStrA[i].xy, uStrA[i].zw);
    float b = r * sqrt(max(0.0, 1.0 - (dd * dd) / max(r * r, 1e-6))) * 0.85;
    acc += b * b * b;
  }
  // a low web along the Y's skeleton keeps the outline whole between domains (one silhouette, no inner
  // rings); filled, it would read as a thin tinted film, so it melts away as the honey fills in
  {
    float g = stageGate(0.05) * (1.0 - uFill);
    float ang = 0.6981;
    vec2 tipL = vec2(-sin(ang), cos(ang)) * 0.47, tipR = vec2(sin(ang), cos(ang)) * 0.47;
    float dw = min(segDist(p, vec2(0.0, -0.5), vec2(0.0, 0.0)), min(segDist(p, vec2(0.0), tipL), segDist(p, vec2(0.0), tipR)));
    float b = 0.014 * g * smoothstep(0.06 * g + 1e-4, 0.0, dw);
    acc += b * b * b;
  }
  // round A2: one honey body under the domains. A filled antibody read as a cluster of gold beans; a thick
  // rounded Y of honey along the same skeleton fills the creases, so the domains are gentle lobes on one
  // silhouette. It grows with the arms (stage gates) and stays when filled.
  if (uHoney > 1.5) {
    float ga = stageGate(0.25), gs = stageGate(0.0);
    float ang = 0.6981;
    vec2 aL = vec2(-sin(ang), cos(ang)), aR = vec2(sin(ang), cos(ang));
    float ds = segDist(p, vec2(0.0, -0.5), vec2(0.0, -0.02));
    float dl = segDist(p, vec2(0.0, -0.04), aL * 0.44 * ga);
    float dr = segDist(p, vec2(0.0, -0.04), aR * 0.44 * ga);
    float rs = 0.104 * gs, ra = 0.108 * ga;
    float bs = 0.044 * gs * sqrt(max(0.0, 1.0 - ds * ds / max(rs * rs, 1e-6)));
    float bl = 0.044 * ga * sqrt(max(0.0, 1.0 - dl * dl / max(ra * ra, 1e-6)));
    float br = 0.044 * ga * sqrt(max(0.0, 1.0 - dr * dr / max(ra * ra, 1e-6)));
    float b = max(bs, max(bl, br));
    acc += b * b * b;
  }
  float lg = smoothstep(0.72, 1.0, uGrowth) * uLoopGrowth;
  for (int i = 0; i < ${MAXL}; i++) {
    if (i >= uLoopN) break;
    float t = uLoopA[i].w * lg;
    float dd = loopDist(p, i);
    float b = t * sqrt(max(0.0, 1.0 - (dd * dd) / max(t * t, 1e-6))) * 1.25;
    float b4 = b * b * b;
    acc += b4;
    if (b > best) { best = b; loopId = uLoopB[i].w; }
    la = max(la, smoothstep(0.0, t * 0.9, b));
  }
  lightChain = lc / wsum;
  loopAmt = la;
  return pow(acc, 1.0 / 3.0);
}

void main(){
  vec2 p = vLocal;
  vec2 sp = toScreen(p);
  vec2 suv = vec2(sp.x / uRes.x, 1.0 - sp.y / uRes.y);
  // liquid edges: the plasma's own current and a slow breath move the outline a little
  vec2 vpx = texture(uVel, suv).xy * uSimTexel * uRes; // px per second, y up like local space
  float c = cos(-uAngle), s = sin(-uAngle);
  vec2 lv = vec2(vpx.x * c - vpx.y * s, vpx.x * s + vpx.y * c);
  p -= lv * 0.035 / uScale;
  p += 0.0035 * vec2(sin(p.y * 23.0 + uTime * 0.9 + uSeed), cos(p.x * 19.0 - uTime * 0.7 + uSeed));
  if (uDissolve > 0.0) {
    float nz = fbm(p * 14.0 + uSeed);
    p += (vec2(fbm(p * 9.0 + 3.0), fbm(p * 9.0 - 2.0)) - 0.5) * uDissolve * 0.08;
    p *= 1.0 + uDissolve * 0.12 * nz;
  }

  float lightChain, loopAmt, loopId;
  float h = field(p, lightChain, loopAmt, loopId);
  if (uDissolve > 0.0) h -= uDissolve * (0.012 + 0.06 * fbm(p * 11.0 - uSeed));
  float px = 1.0 / uScale;
  float e = px * 0.9;
  float d1, d2, d3;
  float hx1 = field(p + vec2(e, 0.0), d1, d2, d3);
  float hx0 = field(p - vec2(e, 0.0), d1, d2, d3);
  float hy1 = field(p + vec2(0.0, e), d1, d2, d3);
  float hy0 = field(p - vec2(0.0, e), d1, d2, d3);
  vec2 grad = vec2(hx1 - hx0, hy1 - hy0) / (2.0 * e);
  float cov = smoothstep(0.0, max(length(grad) * px * 1.3, 1e-5), h);
  if (cov < 0.002) discard;

  // normal in screen orientation. Round 3: a liquid settles flat on top and steepens only at its edge, so
  // the slope is eased where the honey is deep (domains merge like pooled drops, not separate beads)
  float settle = uHoney > 1.5 ? mix(1.0, 0.32, smoothstep(0.012, 0.06, h)) : 1.0;
  vec3 nl = normalize(vec3(-grad * 0.85 * settle, 1.0));
  float ca = cos(uAngle), sa = sin(uAngle);
  vec3 n = normalize(vec3(nl.x * ca - nl.y * sa, nl.x * sa + nl.y * ca, nl.z)); // y up
  vec3 V = vec3(0.0, 0.0, 1.0);
  float tau = h / 0.07 * 2.3; // both walls of the honey

  // refraction through the honey (a thick lens: stronger where it is deep)
  vec2 offPx = -n.xy * h * uScale * (uHoney > 1.5 ? 1.1 : 0.6);
  vec3 behind = texture(uBg, suv + offPx / uRes).rgb;
  float bgMask = mix(1.0, smoothstep(0.2, 0.9, texture(uBg, suv).a), uSceneMask);
  float F;
  float dEdge0 = h / max(length(grad), 1e-4) * uScale;
  float meniscus = cov * exp(-dEdge0 / max(1.2, uScale * 0.006)) * (1.0 - smoothstep(0.006, 0.022, h));
  vec3 col = uHoney > 1.5 ? honey2(n, tau * 1.25 * (0.8 + 0.4 * fbm(p * 5.0 + vec2(uTime * 0.015, -uTime * 0.01) + uSeed)), behind, lightChain, meniscus, F) : honey(n, tau, behind, sp, lightChain, loopAmt, F);
  // the pointer is a light
  vec3 R = reflect(-V, n);
  vec3 lp = vec3((uPointer.x - sp.x) / uScale, -(uPointer.y - sp.y) / uScale, 0.55);
  float pfall = 1.0 / (1.0 + dot(lp.xy, lp.xy) * 2.2);
  col += GOLDHI * pow(max(dot(R, normalize(lp)), 0.0), 46.0) * pfall * 0.6;
  float hair = smoothstep(0.4, 0.05, n.z) * cov;
  col += GOLDHI * hair * 0.22;
  // the paratope: loops lit when bound or when their condition is pointed at
  float hl = (abs(loopId - uHL) < 0.5 ? uHLAmt : 0.0);
  col += GOLDHI * loopAmt * (0.12 + 0.55 * uGlow + 0.8 * hl);

  // pending approval: gold outline without fill
  // the silhouette only: first-order distance to the edge (h / |grad h|), in pixels, so creases between
  // domains (low h but flat) never draw a line
  float dEdge = h / max(length(grad), 1e-4) * uScale;
  float edge = cov * (1.0 - smoothstep(1.4, 3.2, dEdge));
  vec3 outlineCol = mix(GOLD, GOLDHI, 0.35);
  vec4 filled = vec4(col, cov);
  vec4 outline = vec4(outlineCol, edge);
  vec4 res = mix(outline, filled, uFill);
  // dissolving into plasma: pearl at falling opacity
  res.rgb = mix(res.rgb, mix(PEARL, behind, 0.35), smoothstep(0.0, 0.6, uDissolve));
  res.a *= (1.0 - smoothstep(0.35, 1.0, uDissolve)) * uAlpha * bgMask;
  if (res.a < 0.003) discard;
  o = vec4(res.rgb * res.a, res.a);
}`;

// ---------- c: engraving ----------
const FRAG_C = FRAG_A.replace(
  '  // pending approval: gold outline without fill',
  /* glsl */ `  // engraving: contour lines of the height field, like a copper plate; honey kept only in the loops
  float lines = 0.0;
  {
    float k = h / 0.07 * 7.0;
    float w = fwidth(k) * 1.1;
    lines = 1.0 - smoothstep(0.0, w, abs(fract(k) - 0.5) * 2.0 - (1.0 - w * 1.6));
  }
  float outlineE = cov * (1.0 - smoothstep(0.002, 0.008, h));
  vec3 inkCol = mix(GOLD, GOLDHI, 0.25);
  float inkA = max(outlineE, lines * cov * 0.55 * (1.0 - loopAmt));
  col = mix(inkCol, col, loopAmt);
  cov = max(inkA, loopAmt * cov);
  // pending approval: gold outline without fill`
);

// ---------- b: specimen (ray-marched) ----------
const FRAG_B = COMMON + /* glsl */ `
float smin(float a, float b, float k){ float h = max(k - abs(a - b), 0.0) / k; return min(a, b) - h * h * k * 0.25; }
float sdEllipsoid(vec3 p, vec3 r){ float k0 = length(p / r); float k1 = length(p / (r * r)); return k0 * (k0 - 1.0) / max(k1, 1e-6); }
float sdTorusArc(vec3 p, float R, float t, float gap){
  // ring in the xz plane (x = outward), gap centred on +x
  float phi = atan(p.z, p.x);
  if (abs(phi) > gap) { vec2 q = vec2(length(p.xz) - R, p.y); return length(q) - t; }
  vec3 e1 = vec3(R * cos(gap), 0.0, R * sin(gap)), e2 = vec3(R * cos(gap), 0.0, -R * sin(gap));
  return min(length(p - e1), length(p - e2)) - t;
}
float map(vec3 p, out float lightChain, out float loopHit){
  float d = 1e3; lightChain = 0.0; loopHit = -1.0;
  float best = 1e3;
  for (int i = 0; i < ${MAXD}; i++) {
    if (i >= uDomN) break;
    vec4 A = uDomA[i], B = uDomB[i];
    float g = stageGate(B.w - floor(B.w));
    if (g <= 0.001) continue;
    vec2 q = p.xy - A.xy;
    vec2 ax = A.zw;
    vec3 lq = vec3(dot(q, ax), dot(q, vec2(-ax.y, ax.x)), p.z);
    float de = sdEllipsoid(lq, vec3(B.x, B.y, B.y * 0.95) * g);
    if (de < best) { best = de; lightChain = floor(B.w); }
    d = smin(d, de, 0.022);
  }
  for (int i = 0; i < ${MAXS}; i++) {
    if (i >= uStrN) break;
    float g = stageGate(uStrB[i].y);
    vec2 a = uStrA[i].xy, b = uStrA[i].zw;
    vec3 pa = p - vec3(a, 0.0), ba = vec3(b - a, 0.0);
    float h = clamp(dot(pa, ba) / dot(ba, ba), 0.0, 1.0);
    d = smin(d, length(pa - ba * h) - uStrB[i].x * g * 0.85, 0.03);
  }
  float lg = smoothstep(0.72, 1.0, uGrowth) * uLoopGrowth;
  for (int i = 0; i < ${MAXL}; i++) {
    if (i >= uLoopN) break;
    vec4 A = uLoopA[i], B = uLoopB[i];
    vec2 q = p.xy - A.xy;
    vec3 lq = vec3(dot(q, B.xy), p.z, dot(q, vec2(-B.y, B.x)));
    float dl = sdTorusArc(lq, A.z, A.w * 1.15 * lg + 1e-4, B.z * 3.14159);
    if (dl < 0.004) loopHit = B.w;
    d = smin(d, dl, 0.012);
  }
  return d;
}
vec3 calcNormal(vec3 p){
  vec2 k = vec2(1.0, -1.0) * 0.0015; float a, b;
  return normalize(k.xyy * map(p + k.xyy, a, b) + k.yyx * map(p + k.yyx, a, b) + k.yxy * map(p + k.yxy, a, b) + k.xxx * map(p + k.xxx, a, b));
}
mat3 turn(float ang){ float c = cos(ang), s = sin(ang); return mat3(c, 0.0, -s, 0.0, 1.0, 0.0, s, 0.0, c); }
void main(){
  vec2 p2 = vLocal;
  vec2 sp = toScreen(p2);
  vec2 suv = vec2(sp.x / uRes.x, 1.0 - sp.y / uRes.y);
  float pxn = clamp(uPointer.x / uRes.x - 0.5, -0.5, 0.5);
  float sw = (sin(uTime * 0.35 + uSeed) * 0.22 + pxn * 0.3) * uSway;
  mat3 T = turn(sw);
  vec3 ro = T * vec3(p2, 0.6);
  vec3 rd = T * vec3(0.0, 0.0, -1.0);
  float t = 0.0, lc, lh; bool hit = false;
  for (int i = 0; i < 56; i++) {
    float d = map(ro + rd * t, lc, lh);
    if (d < 0.0008) { hit = true; break; }
    t += d * 0.9;
    if (t > 1.3) break;
  }
  if (!hit) discard;
  vec3 pos = ro + rd * t;
  map(pos, lc, lh);
  vec3 nw = calcNormal(pos);
  vec3 n = transpose(T) * nw; // back to view space
  float ca = cos(uAngle), sa = sin(uAngle);
  n = normalize(vec3(n.x * ca - n.y * sa, n.x * sa + n.y * ca, n.z));
  // thickness: march through the body
  float th = 0.0; vec3 ip = pos - nw * 0.003; float dummy;
  for (int i = 0; i < 10; i++) { float d = map(ip, dummy, dummy); if (d > 0.0) break; float st = max(-d, 0.006); ip += rd * st; th += st; }
  float tau = th / 0.07 * 0.85;
  vec2 offPx = -n.xy * th * uScale * 0.55;
  vec3 behind = texture(uBg, suv + offPx / uRes).rgb;
  float F;
  vec3 col = honey(n, tau, behind, sp, lc, 0.0, F);
  vec3 V = vec3(0.0, 0.0, 1.0);
  vec3 R = reflect(-V, n);
  vec3 lp = vec3((uPointer.x - sp.x) / uScale, -(uPointer.y - sp.y) / uScale, 0.55);
  float pfall = 1.0 / (1.0 + dot(lp.xy, lp.xy) * 2.2);
  col += GOLDHI * pow(max(dot(R, normalize(lp)), 0.0), 46.0) * pfall * 0.6;
  float hl = (abs(lh - uHL) < 0.5 ? uHLAmt : 0.0);
  col += GOLDHI * (lh >= 0.0 ? 1.0 : 0.0) * (0.12 + 0.55 * uGlow + 0.8 * hl);
  float a = uAlpha * mix(1.0, smoothstep(0.2, 0.9, texture(uBg, suv).a), uSceneMask) * (1.0 - smoothstep(0.35, 1.0, uDissolve));
  col = mix(col, PEARL, smoothstep(0.0, 0.6, uDissolve));
  if (uFill < 0.5) { float rim = smoothstep(0.35, 0.1, n.z); col = GOLD; a *= rim; }
  o = vec4(col * a, a);
}`;

/** ?honey=old shows the round-1 material and ?honey=r2 the round-2 tune, for comparison; the default is the round-3 honey. */
const HONEY_Q = typeof location !== 'undefined' ? new URLSearchParams(location.search).get('honey') : null;
const HONEY = HONEY_Q === 'old' ? 0 : HONEY_Q === 'r2' ? 1 : 2;

export class AntibodyRenderer {
  private progs: Partial<Record<HeroDir, Program>> = {};
  private vao: WebGLVertexArrayObject;
  /** 2 round-3 honey, 1 the round-2 tune (?honey=r2), 0 the round-1 material (?honey=old); switchable on the debug handle for side-by-side checks */
  honey = HONEY;

  constructor(private gl: GL, public dir: HeroDir) {
    this.vao = gl.createVertexArray()!;
    gl.bindVertexArray(this.vao);
    const quad = gl.createBuffer()!;
    gl.bindBuffer(gl.ARRAY_BUFFER, quad);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
    gl.bindVertexArray(null);
    this.prog(dir);
  }

  private prog(dir: HeroDir): Program {
    const have = this.progs[dir];
    if (have) return have;
    const src = dir === 'b' ? FRAG_B : dir === 'c' ? FRAG_C : FRAG_A;
    const p = program(this.gl, VERT, src, 'antibody-' + dir);
    this.progs[dir] = p;
    return p;
  }

  draw(list: YInstance[], o: { bg: WebGLTexture; vel: WebGLTexture; simTexel: [number, number]; w: number; h: number; time: number; pointer: [number, number]; sceneMask: number }) {
    if (!list.length) return;
    const gl = this.gl;
    const p = this.prog(this.dir);
    const u = p.u;
    gl.useProgram(p.prog);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    bindTex(gl, 0, o.bg, u.uBg);
    bindTex(gl, 1, o.vel, u.uVel);
    gl.uniform2f(u.uSimTexel, ...o.simTexel);
    gl.uniform2f(u.uRes, o.w, o.h);
    gl.uniform1f(u.uTime, o.time);
    gl.uniform2f(u.uPointer, ...o.pointer);
    gl.uniform1f(u.uSceneMask, o.sceneMask);
    gl.uniform1f(u.uBacklight, 0.7);
    gl.uniform1f(u.uHoney, this.honey);
    gl.bindVertexArray(this.vao);
    const domA = new Float32Array(MAXD * 4), domB = new Float32Array(MAXD * 4);
    const loopA = new Float32Array(MAXL * 4), loopB = new Float32Array(MAXL * 4);
    const strA = new Float32Array(MAXS * 4), strB = new Float32Array(MAXS * 4);
    for (const y of list) {
      if (y.alpha <= 0.002 || y.growth <= 0.001) continue;
      const g = y.geom;
      const nd = Math.min(MAXD, g.domains.length);
      for (let i = 0; i < nd; i++) {
        const d = g.domains[i];
        domA.set([d.c[0], d.c[1], d.a[0], d.a[1]], i * 4);
        domB.set([d.ra, d.rs, d.h, d.chain + Math.min(0.999, d.stage)], i * 4);
      }
      const nl = Math.min(MAXL, g.loops.length);
      for (let i = 0; i < nl; i++) {
        const l = g.loops[i];
        loopA.set([l.c[0], l.c[1], l.r, l.t], i * 4);
        loopB.set([l.dir[0], l.dir[1], l.open, l.index], i * 4);
      }
      const ns = Math.min(MAXS, g.strands.length);
      for (let i = 0; i < ns; i++) {
        const s = g.strands[i];
        strA.set([s.a[0], s.a[1], s.b[0], s.b[1]], i * 4);
        strB.set([s.r, s.stage, 0, 0], i * 4);
      }
      gl.uniform4fv(u.uDomA, domA); gl.uniform4fv(u.uDomB, domB); gl.uniform1i(u.uDomN, nd);
      gl.uniform4fv(u.uLoopA, loopA); gl.uniform4fv(u.uLoopB, loopB); gl.uniform1i(u.uLoopN, nl);
      gl.uniform4fv(u.uStrA, strA); gl.uniform4fv(u.uStrB, strB); gl.uniform1i(u.uStrN, ns);
      gl.uniform4f(u.uBounds, g.bounds.minX, g.bounds.minY, g.bounds.maxX, g.bounds.maxY);
      gl.uniform2f(u.uCenter, y.x, y.y);
      gl.uniform1f(u.uScale, y.scale);
      gl.uniform1f(u.uAngle, y.angle);
      gl.uniform1f(u.uGrowth, y.growth);
      gl.uniform1f(u.uDissolve, y.dissolve);
      gl.uniform1f(u.uFill, y.fill);
      gl.uniform1f(u.uAlpha, y.alpha);
      gl.uniform1f(u.uHL, y.highlight);
      gl.uniform1f(u.uHLAmt, y.highlightAmt);
      gl.uniform1f(u.uGlow, y.glow);
      gl.uniform1f(u.uSeed, y.seed);
      gl.uniform1f(u.uSway, y.sway);
      gl.uniform1f(u.uLoopGrowth, y.loopGrowth);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    }
    gl.bindVertexArray(null);
  }
}
