// The plasma: deep warm fluid with soft optics, drawn from the fluid's velocity and semantic dye.
// Output alpha carries the per-pixel scene reveal so every later pass can follow the liquid wipe.

import { type GL, type Program, type Target, program, drawFullscreen, bindTex, VERT_FULLSCREEN, GLSL_NOISE } from './gl';

export interface Look {
  light: [number, number, number];          // x, y (uv), intensity
  follicle: [number, number, number, number]; // x, y, radius, strength : a brighter warm region (germinal centre)
  rings: [number, number, number, number];    // x, y, radius (uv, aspect-corrected), strength : release rings
  wall: number;                              // memory: a vessel wall along the bottom
  wallY: number;                             // its height in uv from the bottom (phones lift it above the copy)
  depth: number;                             // how dark the edges fall
}

export const LOOK_DEFAULT: Look = {
  light: [0.62, 0.6, 1.0],
  follicle: [0.5, 0.5, 0.3, 0.0],
  rings: [0.7, 0.5, 0.2, 0.0],
  wall: 0,
  wallY: 0.2,
  depth: 1,
};

const FRAG = /* glsl */ `#version 300 es
precision highp float;
precision highp sampler2D;
in vec2 vUv;
out vec4 o;
uniform sampler2D uDye;
uniform sampler2D uVel;
uniform vec2 uSimTexel;
uniform vec2 uDyeTexel;
uniform vec2 uRes;
uniform float uAspect;
uniform float uTime;
uniform float uReveal;      // global transition progress 0..1 (guarantees completion)
uniform float uRevealOn;
uniform vec4 uRipple;       // x, y, radius, strength
uniform vec4 uLookA[4];     // light(xyz,_), follicle, rings, (wall, depth, wallY, _)
uniform vec4 uLookB[4];
uniform float uReduced;
uniform float uLift;
${GLSL_NOISE}

const vec3 P0 = vec3(0.0784, 0.0431, 0.0627);
const vec3 P1 = vec3(0.1176, 0.0627, 0.0902);
const vec3 P2 = vec3(0.1647, 0.0824, 0.1255);
const vec3 PEARL = vec3(0.9176, 0.8745, 0.8471);
const vec3 BLUSH = vec3(0.7882, 0.5569, 0.5451);
const vec3 GOLD = vec3(0.9098, 0.6902, 0.2941);
const vec3 GOLDHI = vec3(0.9686, 0.8471, 0.5608);
const vec3 CYAN = vec3(0.3725, 0.8784, 0.8392);

vec3 lookColor(vec2 uv, vec2 asp, vec4 L[4], float warpN, out float ringsOut, out float wallOut){
  // warm light pooled in the plasma
  vec2 lp = L[0].xy;
  float r = length((uv - lp) * asp);
  vec3 col = mix(P1 * (1.0 + 0.35 * L[0].z), P0, smoothstep(0.0, 1.05 * L[3].y + 0.25, r));
  // the warm light pooled inside the body: a soft luminous region, never a spotlight
  col += mix(P2, BLUSH, 0.22) * exp(-r * r / 0.16) * 0.32 * L[0].z;
  // follicle: a brighter, warmer region
  float fr = length((uv - L[1].xy) * asp) / max(L[1].z, 1e-3);
  col += (P2 - P0) * L[1].w * exp(-fr * fr * 1.6) * 1.9;
  col += BLUSH * L[1].w * exp(-fr * fr * 2.4) * 0.085;
  // release rings: three soft concentric vessel membranes
  float rr = length((uv - L[2].xy) * asp);
  float rings = 0.0;
  for (int k = 0; k < 3; k++) {
    float R = L[2].z * (1.0 + float(k) * 0.42);
    float w = 0.0035 + 0.0012 * float(k);
    float d = abs(rr - R + (warpN - 0.5) * 0.012);
    rings += exp(-d * d / (w * w)) * (1.0 - float(k) * 0.18);
  }
  ringsOut = rings * L[2].w;
  // memory: a vessel wall along the bottom edge, gently curved
  float wy = L[3].z + 0.035 * sin(uv.x * 3.1 + 0.6) + (warpN - 0.5) * 0.02;
  float wallBand = smoothstep(wy + 0.012, wy - 0.004, uv.y);
  float wallEdge = exp(-pow((uv.y - wy) / 0.0045, 2.0));
  wallOut = L[3].x * wallEdge;
  col = mix(col, P2 * 1.05, wallBand * L[3].x * 0.85);
  return col;
}

void main(){
  vec2 uv = vUv;
  vec2 asp = vec2(uAspect, 1.0);

  // the bind ripple: one wave front travelling outward through a viscous fluid. The surface is the derivative
  // of a gaussian (a crest followed by a trough), so it lenses the plasma like a real wave: the crest
  // magnifies and catches light, the trough thins and darkens; it widens and loses height as it goes.
  vec2 rd = (uv - uRipple.xy) * asp;
  float rl = length(rd);
  // a short wave train (round 8): the leading front and a smaller second crest behind it, so the wave reads
  // at a glance on a phone as well as at 1440
  float rw = 0.028 + 0.03 * uRipple.z;
  float rx = (rl - uRipple.z) / rw;
  float rx2 = (rl - uRipple.z * 0.8 + rw * 0.6) / (rw * 0.8);
  float slope = (-2.0 * rx * exp(-rx * rx) - 0.9 * rx2 * exp(-rx2 * rx2) * smoothstep(0.05, 0.25, uRipple.z)) * uRipple.w;
  vec2 ruv = uv + (rd / max(rl, 1e-4)) * slope * 0.04 / asp;

  vec4 d = texture(uDye, ruv);
  vec2 vel = texture(uVel, ruv).xy * uSimTexel;

  // density gradient of the warm current: soft refraction where membranes of fluid overlap
  vec2 e = uDyeTexel * 2.0;
  float bL = texture(uDye, ruv - vec2(e.x, 0.0)).b, bR = texture(uDye, ruv + vec2(e.x, 0.0)).b;
  float bB = texture(uDye, ruv - vec2(0.0, e.y)).b, bT = texture(uDye, ruv + vec2(0.0, e.y)).b;
  vec2 grad = vec2(bR - bL, bT - bB);
  float gL = texture(uDye, ruv - vec2(e.x, 0.0)).r, gR = texture(uDye, ruv + vec2(e.x, 0.0)).r;
  float gB = texture(uDye, ruv - vec2(0.0, e.y)).r, gT = texture(uDye, ruv + vec2(0.0, e.y)).r;
  vec2 ggrad = vec2(gR - gL, gT - gB);

  vec2 wuv = (ruv + grad * 0.018) * asp;
  float slow = uTime * mix(1.0, 0.05, uReduced);
  float wisp = fbm(wuv * 2.1 - vel * 0.9 + vec2(slow * 0.006, -slow * 0.004));
  float wisp2 = fbm(wuv * 4.3 + vec2(-slow * 0.009, slow * 0.007) + wisp * 1.3);

  // per-pixel scene: where the reveal has diffused, the next scene's look applies
  float revealed = clamp(d.a * 2.6 + max(0.0, (uReveal - 0.55) / 0.45), 0.0, 1.0);
  revealed = mix(1.0, revealed, uRevealOn);
  float ringsA, wallA, ringsB, wallB;
  vec3 colA = lookColor(ruv, asp, uLookA, wisp, ringsA, wallA);
  vec3 colB = lookColor(ruv, asp, uLookB, wisp, ringsB, wallB);
  float m = smoothstep(0.15, 0.85, revealed);
  vec3 col = mix(colA, colB, m);
  float rings = mix(ringsA, ringsB, m);
  float wall = mix(wallA, wallB, m);

  // light pooled in the plasma (scene look), used to modulate the optics below
  float pool = mix(
    exp(-pow(length((ruv - uLookA[0].xy) * asp) / 0.62, 2.0)) * uLookA[0].z,
    exp(-pow(length((ruv - uLookB[0].xy) * asp) / 0.62, 2.0)) * uLookB[0].z, m);

  // depth wisps: lighter plasma-2 strands, then a finer filament layer
  col = mix(col, P2 * 1.25, smoothstep(0.38, 0.92, wisp) * 0.62);
  col += (P2 - P1) * smoothstep(0.5, 0.95, wisp2) * 0.85;

  // membranes of light: thin filaments where the warped field crosses its midline, like light through
  // stacked membranes; brightest in the scene's light pool, bent by the current
  float fil = fbm(wuv * 1.6 + vec2(slow * 0.004, slow * 0.003) - vel * 1.4 + wisp * 0.9);
  float w1 = abs(fil - 0.5);
  float filament = 1.0 - smoothstep(0.0, 0.022 + 0.02 * wisp2, w1);
  float filament2 = 1.0 - smoothstep(0.0, 0.05, abs(fbm(wuv * 3.1 - vec2(slow * 0.006, 0.0) + fil) - 0.5));
  col += mix(BLUSH, PEARL, 0.35) * filament * (0.022 + 0.05 * pool);
  col += P2 * filament2 * 0.35;

  // suspended matter: two layers of fine specks (proteins and debris, after Goodsell's crowded cells), each
  // drifting with its own parallax and gathered where the plasma is dense, so the fluid has body without
  // adding objects to read. Each speck sits inside its own grid cell, so one lookup per layer.
  for (int k = 0; k < 2; k++) {
    float sc = k == 0 ? 110.0 : 64.0;
    vec2 drift = vec2(slow * (0.0016 + 0.001 * float(k)), -slow * 0.0011) - vel * (0.03 + 0.02 * float(k));
    vec2 gp = (ruv * asp + drift + grad * 0.01) * sc;
    vec2 gi = floor(gp), gf = fract(gp);
    float hsh = hash12(gi + float(k) * 41.0);
    vec2 c = vec2(hash12(gi + 3.1), hash12(gi + 8.7)) * 0.6 + 0.2;
    float rad = (k == 0 ? 0.16 : 0.12) * (0.6 + 0.8 * hash12(gi + 5.3));
    float spk = 1.0 - smoothstep(rad * 0.2, rad, length(gf - c));
    float present = step(0.7, hsh) * smoothstep(0.35, 0.75, wisp + 0.25 * hsh);
    col += mix(BLUSH, PEARL, 0.4) * spk * present * (k == 0 ? 0.045 : 0.065) * (0.45 + pool);
  }

  // warm current: living blush, lit on its upper edges like a membrane catching light
  float warm = 1.0 - exp(-d.b * 1.6);
  vec3 nrm = normalize(vec3(-grad * 30.0, 1.0));
  float lit = clamp(dot(nrm, normalize(vec3(-0.35, 0.55, 0.75))), 0.0, 1.0);
  col = mix(col, mix(P2 * 1.2, BLUSH, 0.3), warm * 0.5);
  col += BLUSH * warm * 0.05 + PEARL * pow(lit, 8.0) * warm * 0.09;

  // world pass, round 8: two depth layers and a brighter, deeper body. A far layer of large slow swirls
  // (domain-warped, turning about the light pool, out of focus) seen through a nearer layer of the plasma
  // above. The lift is a gain on the plum (hue kept, never grey) plus warm light in the swirls' bright arms;
  // it is strongest in the light pool and falls off towards the edges, so the copy sits on calmer plasma.
  {
    vec2 sp = ruv * asp;
    vec2 lc = mix(uLookA[0].xy, uLookB[0].xy, m) * asp;
    float ang = slow * 0.018;
    mat2 rt = mat2(cos(ang), -sin(ang), sin(ang), cos(ang));
    vec2 q1 = rt * (sp - lc) * 0.9 - vel * 0.25;
    vec2 wq = vec2(fbm(q1 * 0.8 + vec2(slow * 0.012, 0.0)), fbm(q1 * 0.8 + vec2(5.2, -slow * 0.01)));
    float deep = fbm(q1 * 1.15 + wq * 1.9);
    float arm = smoothstep(0.38, 0.78, deep);
    float poolF = exp(-pow(length(sp - lc) / 0.8, 2.0));
    vec3 armCol = mix(P2, BLUSH, 0.3) * vec3(2.05, 1.72, 1.42);
    vec3 deepCol = mix(P0 * 0.9, armCol, arm * arm);
    // portrait screens: the pool covers most of a phone, so the lift is trimmed to keep the copy calm
    float lift = uLift * mix(0.6, 1.0, poolF) * mix(0.62, 1.0, smoothstep(0.6, 1.2, uAspect));
    col = col * (1.0 + 0.28 * lift) + deepCol * (0.19 + 0.32 * poolF) * lift;
    // the near layer: a faint sharper rim on the swirls' arms, light catching the edge of a sheet of fluid
    float edgeArm = exp(-pow((deep - 0.56) / 0.02, 2.0));
    col += mix(BLUSH, PEARL, 0.3) * edgeArm * 0.03 * lift * (0.4 + poolF);
  }

  // vessel structures for release and memory
  col += mix(BLUSH, PEARL, 0.4) * rings * 0.11;
  col += mix(BLUSH, PEARL, 0.5) * wall * 0.16;

  // gold: honey diffusing. thin = bright gold, thick = deep amber, edges catch light
  float g = d.r;
  float gA = 1.0 - exp(-g * 2.2);
  vec3 honey = mix(GOLD, GOLD * vec3(0.62, 0.5, 0.32), smoothstep(0.25, 1.4, g));
  vec3 gn = normalize(vec3(-ggrad * 18.0, 1.0));
  float gspec = pow(clamp(dot(reflect(-normalize(vec3(0.0, 0.0, 1.0)), gn), normalize(vec3(-0.3, 0.45, 0.85))), 0.0, 1.0), 14.0);
  col = mix(col, honey * (0.78 + 0.22 * wisp), gA * 0.74);
  col += GOLDHI * gspec * gA * 0.35;

  // cyan: the attack only, at falling opacity
  float c = 1.0 - exp(-d.g * 2.4);
  col = mix(col, CYAN * 0.9, c * 0.6);

  // the ripple catches light on its crest (warm near the bind, pearl further out) and darkens in its trough
  float crest = max(slope, 0.0), trough = max(-slope, 0.0);
  col += mix(GOLDHI, mix(PEARL, BLUSH, 0.35), smoothstep(0.05, 0.6, uRipple.z)) * crest * 0.3;
  col *= 1.0 - trough * 0.32;

  // vignette into the deepest plasma
  vec2 vq = (uv - 0.5) * asp;
  col = mix(col, P0 * 0.82, smoothstep(0.55, 1.25, length(vq * vec2(0.82, 1.0))) * 0.75);

  // dither against banding in the dark gradients
  col += (hash12(gl_FragCoord.xy + fract(uTime) * 61.0) - 0.5) / 255.0;
  o = vec4(col, revealed);
}`;

export class Plasma {
  private p: Program;
  constructor(private gl: GL) {
    this.p = program(gl, VERT_FULLSCREEN, FRAG, 'plasma');
  }
  draw(dst: Target, o: {
    dye: Target; vel: Target; simTexel: [number, number]; dyeTexel: [number, number];
    aspect: number; time: number; reveal: number; revealOn: number; ripple: [number, number, number, number];
    lookA: Look; lookB: Look; reduced: number; lift?: number;
  }) {
    const gl = this.gl, u = this.p.u;
    gl.disable(gl.BLEND);
    gl.useProgram(this.p.prog);
    bindTex(gl, 0, o.dye.tex, u.uDye);
    bindTex(gl, 1, o.vel.tex, u.uVel);
    gl.uniform2f(u.uSimTexel, ...o.simTexel);
    gl.uniform2f(u.uDyeTexel, ...o.dyeTexel);
    gl.uniform2f(u.uRes, dst.w, dst.h);
    gl.uniform1f(u.uAspect, o.aspect);
    gl.uniform1f(u.uTime, o.time);
    gl.uniform1f(u.uReveal, o.reveal);
    gl.uniform1f(u.uRevealOn, o.revealOn);
    gl.uniform4f(u.uRipple, ...o.ripple);
    gl.uniform4fv(u.uLookA, packLook(o.lookA));
    gl.uniform4fv(u.uLookB, packLook(o.lookB));
    gl.uniform1f(u.uReduced, o.reduced);
    gl.uniform1f(u.uLift, o.lift ?? 1);
    drawFullscreen(gl, dst);
  }
}

function packLook(l: Look): Float32Array {
  return new Float32Array([
    l.light[0], l.light[1], l.light[2], 0,
    ...l.follicle,
    ...l.rings,
    l.wall, l.depth, l.wallY, 0,
  ]);
}
