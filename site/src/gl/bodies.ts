// Bodies in the plasma, one instanced draw: pearl cells (real benign process events), the cold cyan attack,
// and dose droplets (mutants of the attack). Membranes refract the plasma behind them.
//
// The attack is drawn as a pathogen surface, after electron micrographs and Goodsell's cell paintings: an
// irregular membrane with a fine protein texture, carrying epitopes, the knobs an antibody binds. Each
// epitope is one antigen atom the engine extracted from the incident (a switch, an argument, the program,
// a path, the parent), so the body's surface is the attack's own antigen: tall knobs are behaviour atoms
// never seen in normal activity, broad low domes the program's identity, small nubs one-run details, thin
// stalks the parent link. A variant that drops an atom loses that knob.

import { type GL, type Program, program, bindTex } from './gl';

export const KIND_CELL = 0;
export const KIND_ATTACK = 1;
export const KIND_DROP = 2;
/** Epitopes drawn on the attack at most (the engine's most foreign antigen atoms first). */
export const MAX_EPITOPES = 18;

const VERT = /* glsl */ `#version 300 es
precision highp float;
layout(location=0) in vec2 aCorner;
layout(location=1) in vec4 aA; // cx, cy (canvas px, y down), radius px, seed
layout(location=2) in vec4 aB; // kind, hover, flash, alpha
layout(location=3) in vec4 aC; // depth, bound, spin, knobs (attack: epitope slot 0, 1 or 2)
uniform vec2 uRes;
out vec2 vQ; out vec4 vA; out vec4 vB; out vec4 vC;
void main(){
  float margin = aB.x > 0.5 ? 1.75 : 1.3;
  vec2 p = aA.xy + aCorner * aA.z * margin;
  vQ = aCorner * margin;
  vA = aA; vB = aB; vC = aC;
  gl_Position = vec4(p.x / uRes.x * 2.0 - 1.0, 1.0 - p.y / uRes.y * 2.0, 0.0, 1.0);
}`;

const FRAG = /* glsl */ `#version 300 es
precision highp float;
precision highp sampler2D;
in vec2 vQ; in vec4 vA; in vec4 vB; in vec4 vC;
out vec4 o;
uniform sampler2D uBg;
uniform vec2 uRes;
uniform float uTime;
uniform float uSceneMask; // 1: bodies follow the liquid reveal
uniform vec4 uEpi[${MAX_EPITOPES}];    // per epitope: angle (rad), height, cap radius (body units), kind
uniform int uEpiN;
uniform float uPresA[${MAX_EPITOPES}]; // epitope presence on the attack in slot 1 (eased 0..1)
uniform float uPresB[${MAX_EPITOPES}]; // and in slot 2 (the visitor's variant)

const vec3 PEARL = vec3(0.9176, 0.8745, 0.8471);
const vec3 BLUSH = vec3(0.7882, 0.5569, 0.5451);
const vec3 GOLD = vec3(0.9098, 0.6902, 0.2941);
const vec3 GOLDHI = vec3(0.9686, 0.8471, 0.5608);
const vec3 CYAN = vec3(0.3725, 0.8784, 0.8392);
const vec3 IVORY = vec3(0.949, 0.918, 0.89);

float hash21(vec2 p){ p = fract(p * vec2(123.34, 456.21)); p += dot(p, p + 45.32); return fract(p.x * p.y); }
float vnoise(vec2 p){
  vec2 i = floor(p), f = fract(p);
  vec2 u = f * f * (3.0 - 2.0 * f);
  return mix(mix(hash21(i), hash21(i + vec2(1.0, 0.0)), u.x), mix(hash21(i + vec2(0.0, 1.0)), hash21(i + vec2(1.0, 1.0)), u.x), u.y);
}
float smin(float a, float b, float k){ float h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0); return mix(b, a, h) - k * h * (1.0 - h); }

mat2 rot2(float a){ float c = cos(a), s = sin(a); return mat2(c, -s, s, c); }

// The body frame: an oval cell (a bacterium, not a round virus icon), slightly irregular and breathing, with
// a fine fringe of surface proteins. Distance is Quilez's ellipse approximation, good enough for shading.
const vec2 AXES = vec2(0.9, 0.62);
float membraneD(vec2 p, float seed, float t){
  float k0 = length(p / AXES);
  float k1 = length(p / (AXES * AXES));
  float d = k0 * (k0 - 1.0) / max(k1, 1e-4);
  float ang = atan(p.y, p.x);
  vec2 cs = vec2(cos(ang), sin(ang));
  d -= 0.026 * sin(2.0 * ang + seed * 6.283 + t * 0.21) + 0.018 * sin(3.0 * ang - seed * 11.0 - t * 0.17);
  d -= 0.024 * (vnoise(cs * 4.0 + seed * 3.0 + vec2(t * 0.03)) - 0.5) + 0.03 * (vnoise(cs * 16.0 + seed * 9.0) - 0.5) + 0.012 * (vnoise(cs * 37.0 + seed * 5.0) - 0.5);
  return d;
}

float sdSeg(vec2 p, vec2 a, vec2 b, float r){
  vec2 pa = p - a, ba = b - a;
  float h = clamp(dot(pa, ba) / dot(ba, ba), 0.0, 1.0);
  return length(pa - ba * h) - r;
}

// Signed distance to the pathogen in its own frame (negative inside). mem is the distance to the membrane
// alone; cap says how much of this point is an epitope. Epitopes are fused to the membrane: lumpy protein
// clusters for behaviour, a low dome for the program's identity, a small nub for a one-run detail, a slender
// pilus for the parent link. pres grows or shrinks each one as a variant keeps or drops its atom.
float pathogen(vec2 p, float seed, float slot, float t, out float mem, out float cap){
  mem = membraneD(p, seed, t);
  float d = mem;
  cap = 0.0;
  if (slot < 0.5) return d;
  for (int i = 0; i < ${MAX_EPITOPES}; i++) {
    if (i >= uEpiN) break;
    float pres = slot < 1.5 ? uPresA[i] : uPresB[i];
    if (pres < 0.01) continue;
    vec4 E = uEpi[i];
    float a = E.x;
    vec2 bp = AXES * vec2(cos(a), sin(a));
    vec2 nr = normalize(vec2(cos(a) / AXES.x, sin(a) / AXES.y));
    vec2 tg = vec2(-nr.y, nr.x);
    float h = E.y * pres;
    float w = E.z * mix(0.35, 1.0, pres);
    float side = fract(float(i) * 0.618 + seed) > 0.5 ? 1.0 : -1.0;
    float ep;
    if (E.w < 0.5) {
      // no two clusters alike: lobe sizes and spread vary per epitope
      float v = fract(sin(float(i) * 12.9898 + seed * 78.233) * 43758.5453);
      vec2 c1 = bp + nr * h + tg * (w * 0.25 * (v - 0.5));
      vec2 c2 = bp + nr * (h * (0.4 + 0.3 * v)) + tg * (w * (0.8 + 0.3 * v) * side);
      vec2 c3 = bp + nr * (h * 0.3) - tg * (w * (0.6 + 0.35 * (1.0 - v)) * side);
      // sessile: the lobes sit on the membrane, no stalk, so the outline is lumpy rather than spiked
      ep = smin(length(p - c1) - w, length(p - c2) - w * (0.55 + 0.3 * v), 0.07);
      ep = smin(ep, length(p - c3) - w * (0.4 + 0.25 * (1.0 - v)), 0.07);
      cap = max(cap, (1.0 - smoothstep(-0.04, 0.01, length(p - c1) - w)) * pres);
    } else if (E.w < 1.5) {
      // a broad swelling: a large circle sunk into the membrane so only its crown shows
      vec2 c = bp + nr * (h - w);
      ep = length(p - c) - w;
      cap = max(cap, (1.0 - smoothstep(-0.03, 0.01, ep)) * smoothstep(-0.03, 0.01, mem) * pres * 0.5);
    } else if (E.w < 2.5) {
      vec2 c = bp + nr * h;
      ep = smin(length(p - c) - w, sdSeg(p, bp - nr * 0.04, c, w * 0.6), 0.03);
      cap = max(cap, (1.0 - smoothstep(-0.03, 0.01, length(p - c) - w)) * pres * 0.8);
    } else {
      vec2 tip = bp + nr * h + tg * (0.05 * side * pres);
      ep = smin(sdSeg(p, bp - nr * 0.04, tip, 0.016), length(p - tip) - w, 0.02);
      cap = max(cap, (1.0 - smoothstep(-0.02, 0.01, length(p - tip) - w)) * pres);
    }
    d = smin(d, ep, 0.065);
  }
  return d;
}

void main(){
  vec2 q = vQ;
  float kind = vB.x;
  float seed = vA.w;
  float R = vA.z;
  float depth = vC.x;
  float t = uTime;
  float ang = atan(q.y, q.x);

  float rad = 1.0
    + 0.038 * sin(3.0 * ang + t * 0.55 + seed * 6.283)
    + 0.014 * sin(5.0 * ang - t * 0.72 + seed * 17.0)
    + 0.018 * sin(2.0 * ang + t * 0.31 + seed * 41.0);
  float r = length(q);
  float d = r / rad;
  float px = 1.0 / R;
  float soft = mix(1.3 * px, 0.2, depth);
  float inside = 1.0 - smoothstep(1.0 - soft, 1.0 + soft * 0.35, d);

  vec2 suv = gl_FragCoord.xy / uRes;
  vec4 bgc = texture(uBg, suv);
  float mask = mix(1.0, smoothstep(0.2, 0.9, bgc.a), uSceneMask);

  float dz = min(d, 1.0);
  float z = sqrt(max(0.0, 1.0 - dz * dz));
  vec3 n = normalize(vec3(q / rad * 0.95, z + 0.2));
  vec3 L = normalize(vec3(-0.42, -0.55, 0.72)); // q is y-down: light from the upper left

  vec3 col;
  float a;
  if (kind < 0.5) {
    // pearl cell (world pass, round 8): a living cell, not a bubble. Opaque-ish milky cytoplasm that glows
    // warm from inside (light scattered through the body pools blush along the far edge), a blush nucleus
    // with a brighter envelope, chromatin grain and a nucleolus, and a double membrane (a bright outer film
    // and a darker inner leaflet). Depth of field: one focal plane at the near layer; far cells are soft
    // (edges, nucleus and membrane all widen) but keep their nucleus, so they still read as cells.
    float hover = vB.y, flash = vB.z;
    float dis = vC.y;                                   // dissolving into the plasma (0..1)
    float near = 1.0 - depth;
    float blur = smoothstep(0.35, 1.0, depth) * 0.26 + (1.0 - smoothstep(0.0, 0.14, depth)) * 0.05;
    float bw = max(blur, 1.2 * px);                     // blur width in body units
    // edge: re-shaped for depth of field (the shared one is too hard for far cells)
    inside = 1.0 - smoothstep(1.0 - bw, 1.0 + bw * 0.5, d);
    vec2 off = -n.xy * R * 0.35 / uRes;
    vec3 refr = texture(uBg, suv + off * vec2(1.0, -1.0)).rgb;
    float facing = clamp(dot(n, L) * 0.5 + 0.5, 0.0, 1.0);
    // cytoplasm: warm milky body, thicker (brighter, more opaque) at the centre
    vec3 cyto = mix(PEARL, BLUSH, 0.62) * vec3(1.06, 0.93, 0.9);
    float thick = 0.55 + 0.45 * z;
    col = mix(refr * vec3(1.0, 0.86, 0.88), cyto * (0.5 + 0.22 * facing) * thick, 0.84);
    // granules (near cells only): a fine stipple of organelles
    vec2 gq = q * 8.0 + seed * 31.0 + vec2(t * 0.03, 0.0);
    float gran = smoothstep(0.62, 0.92, vnoise(gq)) * (1.0 - smoothstep(0.5, 0.9, d)) * near * (1.0 - blur * 3.0);
    col += mix(PEARL, BLUSH, 0.2) * gran * 0.05;
    // subsurface: light that entered on the upper left gathers, blush, along the far inner edge
    vec2 away = -L.xy;
    float farSide = clamp(dot(normalize(q + 1e-4), normalize(away)) * 0.5 + 0.5, 0.0, 1.0);
    float sss = smoothstep(0.35, 0.92, d) * (1.0 - smoothstep(0.92, 1.0 + bw, d)) * farSide * farSide;
    col += mix(BLUSH, PEARL, 0.25) * sss * 0.46;
    // inner warmth: a soft glow around the nucleus, as if lit from within
    vec2 nOff = vec2(0.16 * sin(seed * 9.0 + t * 0.21), 0.13 * cos(seed * 7.0 + t * 0.17));
    float nd = length((q - nOff) * vec2(1.0, 1.0 + 0.18 * sin(seed * 5.0)));
    col += BLUSH * exp(-nd * nd / 0.3) * 0.1 * (1.0 - 0.5 * depth);
    // nucleus: blush, denser, with chromatin grain, a brighter envelope and a dark nucleolus
    float nR = 0.4 + 0.08 * seed;
    float nb = max(0.04, bw * 0.9);
    float nuc = 1.0 - smoothstep(nR - nb, nR + nb * 0.5, nd);
    vec3 nucCol = mix(BLUSH, vec3(0.62, 0.36, 0.4), 0.35) * (0.62 + 0.18 * facing);
    float chrom = (vnoise(rot2(seed * 6.0) * q * 9.0 + seed * 17.0) * 0.65 + vnoise(rot2(1.3) * q * 21.0 - seed * 5.0) * 0.35) * (1.0 - blur * 3.0);
    nucCol *= 0.86 + 0.3 * chrom;
    col = mix(col, nucCol, nuc * 0.82);
    float env = exp(-pow((nd - nR) / max(0.03, nb * 0.8), 2.0));
    col += mix(BLUSH, PEARL, 0.55) * env * 0.12 * (0.4 + facing);
    vec2 nlo = nOff + vec2(0.09, -0.06) * (0.6 + seed);
    float nucleolus = 1.0 - smoothstep(0.05, 0.1 + nb * 0.5, length(q - nlo));
    col = mix(col, vec3(0.42, 0.22, 0.26), nucleolus * 0.55 * nuc);
    // membrane: a bright outer film brightest facing the light, a darker inner leaflet just inside it
    float rimW = max(0.022, bw * 0.7);
    float rimO = exp(-pow((d - 0.975) / rimW, 2.0));
    float rimI = exp(-pow((d - 0.9) / max(0.016, bw * 0.6), 2.0));
    col *= 1.0 - rimI * 0.22 * near;
    col += mix(PEARL, BLUSH, 0.15) * rimO * (0.1 + 0.26 * facing + 0.5 * hover + 0.6 * flash);
    // lustre: a broad soft sheen, and a small wet highlight only in focus
    float spec = pow(max(dot(n, L), 0.0), 30.0);
    col += PEARL * pow(max(dot(n, L), 0.0), 4.0) * 0.06;
    col += IVORY * spec * (0.32 + 0.3 * hover) * (1.0 - smoothstep(0.0, 0.12, blur));
    col = mix(col, IVORY, 0.12 * hover * rimO);
    // depth: far cells sink into the warm plasma (atmosphere), but keep their nucleus
    col = mix(col, mix(refr, BLUSH * 0.42, 0.5), depth * 0.42);
    a = inside * (0.97 - depth * 0.4);
    // dissolving: the membrane breaks up from the outside in, the body pales to pearl and thins away
    if (dis > 0.0) {
      float er = vnoise(q * 5.0 + seed * 11.0) * 0.6 + vnoise(q * 13.0 - seed * 3.0) * 0.4;
      float keep = smoothstep(dis * 1.15 - 0.12, dis * 1.15 + 0.02, er * (1.15 - 0.35 * d));
      col = mix(col, PEARL * 0.8, dis * 0.6);
      a *= keep * (1.0 - dis * dis);
    }
  } else if (kind < 1.5) {
    // the attack: a pathogen surface, the only cold thing in a warm body
    float bound = vC.y;
    float slot = vC.w;
    vec2 pb = rot2(vC.z) * q;              // its own frame, turning slowly
    float mem, cap, m0, c0;
    float sd = pathogen(pb, seed, slot, t, mem, cap);
    float aa = 1.2 * px;
    float body = 1.0 - smoothstep(-aa, aa, sd);
    // relief from the distance field (in screen space): rounded at the silhouette, flat towards the middle
    float e = max(0.01, 1.2 * px);
    mat2 rb = rot2(vC.z);
    float gx = pathogen(rb * (q + vec2(e, 0.0)), seed, slot, t, m0, c0) - pathogen(rb * (q - vec2(e, 0.0)), seed, slot, t, m0, c0);
    float gy = pathogen(rb * (q + vec2(0.0, e)), seed, slot, t, m0, c0) - pathogen(rb * (q - vec2(0.0, e)), seed, slot, t, m0, c0);
    vec2 g = vec2(gx, gy) / (2.0 * e);
    float inner = clamp(-sd / 0.2, 0.0, 1.0);
    float hgt = sqrt(1.0 - (1.0 - inner) * (1.0 - inner));
    vec3 nn = normalize(vec3(g * (1.0 - hgt) * 1.6, hgt + 0.15));
    // material pass, round 3: a cold glassy gel, the only cold thing in a warm body. The plasma behind it is
    // lensed and drained of warmth; a frosted surface scatters the key light into a fine grain; cold light
    // gathers along the far inner edge (subsurface); the outline is a fresnel film, not a drawn line.
    vec3 cold = mix(CYAN, PEARL, bound);
    vec2 fq = pb * 26.0 + seed * 13.0;
    vec2 frost = vec2(vnoise(fq), vnoise(fq + 17.3)) - 0.5;
    nn = normalize(nn + vec3(frost * 0.22 * hgt, 0.0));
    vec3 refr = texture(uBg, suv + (-nn.xy * R * 0.55 / uRes) * vec2(1.0, -1.0)).rgb;
    float lumB = dot(refr, vec3(0.3, 0.5, 0.2));
    float lit = clamp(dot(nn, L) * 0.5 + 0.5, 0.0, 1.0);
    // inside the membrane: a translucent cold gel over the plasma, a nucleoid, scattered granules
    float deep = smoothstep(0.03, 0.3, -mem);
    float nucleoid = smoothstep(0.5, 0.72, vnoise(pb * 2.6 + seed * 7.0 + vec2(t * 0.02, 0.0))) * smoothstep(0.1, 0.32, -mem);
    vec2 gq = pb * 10.0 + seed * 17.0;
    vec2 gi = floor(gq), gf = fract(gq) - 0.5;
    vec2 jit = vec2(hash21(gi), hash21(gi + 7.31)) - 0.5;
    float gran = (1.0 - smoothstep(0.07, 0.15, length(gf - jit * 0.6))) * step(0.5, hash21(gi + 3.7)) * deep;
    float rim = exp(-pow(sd / max(0.018, 1.0 * px), 2.0));
    float memLine = exp(-pow((mem + 0.06) / max(0.012, 0.9 * px), 2.0)) * smoothstep(14.0, 44.0, R) * deep;
    float spec = pow(max(dot(nn, L), 0.0), 60.0);
    float fres = pow(1.0 - hgt, 3.0);
    vec3 gel = mix(vec3(lumB) * vec3(0.8, 1.05, 1.05), cold * 0.56, 0.6);
    col = mix(refr * 0.85, gel, 0.7) * (0.72 + 0.42 * lit);
    col = mix(col, col * 0.55 + cold * 0.04, nucleoid * 0.65);
    col -= cold * gran * 0.07;
    // cold light gathered on the far inner edge
    float farSide = clamp(dot(normalize(pb + 1e-4), normalize(-(rot2(vC.z) * L.xy))), 0.0, 1.0);
    col += cold * smoothstep(-0.2, -0.02, sd) * farSide * farSide * 0.22;
    // the cell envelope: a slightly brighter band just inside the membrane
    float envelope = smoothstep(-0.12, -0.03, mem) * (1.0 - smoothstep(-0.03, 0.0, mem));
    col += cold * envelope * 0.06;
    col += mix(cold, IVORY, 0.2) * (rim * mix(0.75, 0.42, smoothstep(20.0, 50.0, R)) + fres * 0.22) * (0.55 + 0.6 * lit);
    col += cold * memLine * 0.22;
    col += mix(cold, IVORY, 0.4) * cap * (0.22 + 0.22 * (1.0 - bound)) * lit;
    col += IVORY * spec * 0.55;
    a = body * 0.96;
    // a faint emitted halo, only because the material emits
    float halo = exp(-max(sd, 0.0) * 14.0) * (1.0 - body) * 0.18 * (1.0 - bound);
    col = (col * a + cold * halo) / max(a + halo, 1e-4);
    a = a + halo;
    // gold closing around it when bound
    float gring = exp(-pow((r - 1.3 + 0.12 * (1.0 - bound)) / 0.07, 2.0)) * bound;
    col = mix(col, mix(GOLD, GOLDHI, 0.35), clamp(gring, 0.0, 1.0));
    a = max(a, gring * 0.95);
  } else {
    // a dose: one small measured drop of a mutant
    float bound = vC.y;
    vec3 cold = mix(CYAN, PEARL, bound);
    float rim = smoothstep(0.55, 0.95, d) * (1.0 - smoothstep(0.95, 1.05, d));
    vec3 refr = texture(uBg, suv).rgb;
    col = mix(refr, cold * 0.4, 0.5) + cold * rim * 0.85;
    a = inside * 0.95;
    float gring = exp(-pow((d - 1.25) / 0.12, 2.0)) * bound;
    col = mix(col, GOLD, clamp(gring, 0.0, 1.0));
    a = max(a, gring);
  }
  a *= vB.w * mask;
  if (a < 0.003) discard;
  o = vec4(col * a, a);
}`;

export const STRIDE = 12; // floats per instance

/** One epitope of the attack: an antigen atom laid out on the membrane. */
export interface EpitopeShape { angle: number; height: number; width: number; kind: number }

export class BodyRenderer {
  private p: Program;
  private vao: WebGLVertexArrayObject;
  private inst: WebGLBuffer;
  private cap = 0;

  constructor(private gl: GL) {
    this.p = program(gl, VERT, FRAG, 'bodies');
    this.vao = gl.createVertexArray()!;
    gl.bindVertexArray(this.vao);
    const quad = gl.createBuffer()!;
    gl.bindBuffer(gl.ARRAY_BUFFER, quad);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
    this.inst = gl.createBuffer()!;
    gl.bindBuffer(gl.ARRAY_BUFFER, this.inst);
    for (let i = 0; i < 3; i++) {
      gl.enableVertexAttribArray(1 + i);
      gl.vertexAttribPointer(1 + i, 4, gl.FLOAT, false, STRIDE * 4, i * 16);
      gl.vertexAttribDivisor(1 + i, 1);
    }
    gl.bindVertexArray(null);
  }

  private epi = new Float32Array(MAX_EPITOPES * 4);
  private epiN = 0;
  presA = new Float32Array(MAX_EPITOPES);
  presB = new Float32Array(MAX_EPITOPES);

  setEpitopes(list: EpitopeShape[]) {
    this.epi.fill(0);
    this.epiN = Math.min(MAX_EPITOPES, list.length);
    for (let i = 0; i < this.epiN; i++) {
      const e = list[i];
      this.epi.set([e.angle, e.height, e.width, e.kind], i * 4);
    }
  }

  draw(data: Float32Array, count: number, bg: WebGLTexture, w: number, h: number, time: number, sceneMask: number) {
    if (count <= 0) return;
    const gl = this.gl;
    gl.bindBuffer(gl.ARRAY_BUFFER, this.inst);
    if (count > this.cap) {
      this.cap = Math.max(count, this.cap * 2, 64);
      gl.bufferData(gl.ARRAY_BUFFER, this.cap * STRIDE * 4, gl.DYNAMIC_DRAW);
    }
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, data, 0, count * STRIDE);
    gl.useProgram(this.p.prog);
    gl.uniform2f(this.p.u.uRes, w, h);
    gl.uniform1f(this.p.u.uTime, time);
    gl.uniform1f(this.p.u.uSceneMask, sceneMask);
    gl.uniform4fv(this.p.u.uEpi, this.epi);
    gl.uniform1i(this.p.u.uEpiN, this.epiN);
    gl.uniform1fv(this.p.u.uPresA, this.presA);
    gl.uniform1fv(this.p.u.uPresB, this.presB);
    bindTex(gl, 0, bg, this.p.u.uBg);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.bindVertexArray(this.vao);
    gl.drawArraysInstanced(gl.TRIANGLE_STRIP, 0, 4, count);
    gl.bindVertexArray(null);
  }
}
