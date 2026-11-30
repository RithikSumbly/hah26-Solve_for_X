// Stable fluids (semi-Lagrangian advection, vorticity confinement, Jacobi pressure projection).
// Method after Jos Stam (1999) and Pavel Dobryakov's WebGL-Fluid-Simulation (MIT); written fresh for WebGL2.
//
// Dye channels carry meaning, never raw colour (BRAND.md §2):
//   r = gold (ours: the antidote, the liquid wipe)    g = cyan (the attack only)
//   b = warm plasma current (blush, life)              a = reveal mask for the scene transition

import {
  type GL, type Pair, type Program, type Target,
  program, pair, target, destroyPair, destroyTarget, drawFullscreen, bindTex, GLSL_NOISE,
} from './gl';

const VERT_STENCIL = /* glsl */ `#version 300 es
precision highp float;
layout(location=0) in vec2 aPos;
uniform vec2 uTexel;
out vec2 vUv; out vec2 vL; out vec2 vR; out vec2 vT; out vec2 vB;
void main(){
  vUv = aPos * 0.5 + 0.5;
  vL = vUv - vec2(uTexel.x, 0.0); vR = vUv + vec2(uTexel.x, 0.0);
  vT = vUv + vec2(0.0, uTexel.y); vB = vUv - vec2(0.0, uTexel.y);
  gl_Position = vec4(aPos, 0.0, 1.0);
}`;

const HEAD = `#version 300 es
precision highp float;
precision highp sampler2D;
in vec2 vUv; in vec2 vL; in vec2 vR; in vec2 vT; in vec2 vB;
out vec4 o;
`;

const FRAG_SPLAT = HEAD + /* glsl */ `
uniform sampler2D uTarget;
uniform float uAspect;
uniform int uCount;
uniform vec4 uPoint[16];   // x, y, radius, mode (0 add, 1 radial burst)
uniform vec4 uValue[16];
void main(){
  vec4 base = texture(uTarget, vUv);
  for (int i = 0; i < 16; i++) {
    if (i >= uCount) break;
    vec2 p = vUv - uPoint[i].xy;
    p.x *= uAspect;
    float g = exp(-dot(p, p) / uPoint[i].z);
    if (uPoint[i].w > 0.5) {
      // radial burst: value.x is outward speed (texels/s); used for the liquid wipe
      vec2 d = normalize(p + 1e-5);
      base.xy += d * uValue[i].x * g;
    } else {
      base += uValue[i] * g;
    }
  }
  o = base;
}`;

const FRAG_ADVECT = HEAD + /* glsl */ `
uniform sampler2D uVelocity;
uniform sampler2D uSource;
uniform vec2 uSimTexel;
uniform float uDt;
uniform vec4 uDissipation;
void main(){
  vec2 coord = vUv - uDt * texture(uVelocity, vUv).xy * uSimTexel;
  vec4 v = texture(uSource, coord);
  o = v / (1.0 + uDissipation * uDt);
}`;

const FRAG_CURL = HEAD + /* glsl */ `
uniform sampler2D uVelocity;
void main(){
  float L = texture(uVelocity, vL).y;
  float R = texture(uVelocity, vR).y;
  float T = texture(uVelocity, vT).x;
  float B = texture(uVelocity, vB).x;
  o = vec4(0.5 * (R - L - T + B), 0.0, 0.0, 1.0);
}`;

const FRAG_VORTICITY = HEAD + /* glsl */ `
uniform sampler2D uVelocity;
uniform sampler2D uCurl;
uniform float uCurlStrength;
uniform float uDt;
void main(){
  float L = texture(uCurl, vL).x;
  float R = texture(uCurl, vR).x;
  float T = texture(uCurl, vT).x;
  float B = texture(uCurl, vB).x;
  float C = texture(uCurl, vUv).x;
  vec2 force = 0.5 * vec2(abs(T) - abs(B), abs(R) - abs(L));
  force /= length(force) + 1e-4;
  force *= uCurlStrength * C;
  force.y *= -1.0;
  vec2 vel = texture(uVelocity, vUv).xy + force * uDt;
  o = vec4(clamp(vel, -1200.0, 1200.0), 0.0, 1.0);
}`;

const FRAG_DIVERGENCE = HEAD + /* glsl */ `
uniform sampler2D uVelocity;
void main(){
  float L = texture(uVelocity, vL).x;
  float R = texture(uVelocity, vR).x;
  float T = texture(uVelocity, vT).y;
  float B = texture(uVelocity, vB).y;
  vec2 C = texture(uVelocity, vUv).xy;
  if (vL.x < 0.0) L = -C.x;
  if (vR.x > 1.0) R = -C.x;
  if (vT.y > 1.0) T = -C.y;
  if (vB.y < 0.0) B = -C.y;
  o = vec4(0.5 * (R - L + T - B), 0.0, 0.0, 1.0);
}`;

const FRAG_SCALE = HEAD + /* glsl */ `
uniform sampler2D uTexture;
uniform float uValue;
void main(){ o = uValue * texture(uTexture, vUv); }`;

const FRAG_PRESSURE = HEAD + /* glsl */ `
uniform sampler2D uPressure;
uniform sampler2D uDivergence;
void main(){
  float L = texture(uPressure, vL).x;
  float R = texture(uPressure, vR).x;
  float T = texture(uPressure, vT).x;
  float B = texture(uPressure, vB).x;
  float div = texture(uDivergence, vUv).x;
  o = vec4((L + R + B + T - div) * 0.25, 0.0, 0.0, 1.0);
}`;

const FRAG_GRADIENT = HEAD + /* glsl */ `
uniform sampler2D uPressure;
uniform sampler2D uVelocity;
void main(){
  float L = texture(uPressure, vL).x;
  float R = texture(uPressure, vR).x;
  float T = texture(uPressure, vT).x;
  float B = texture(uPressure, vB).x;
  vec2 vel = texture(uVelocity, vUv).xy - vec2(R - L, T - B);
  o = vec4(vel, 0.0, 1.0);
}`;

// Ambient life: a slow curl-noise current so the plasma is never still, plus warm dye from drifting sources.
const FRAG_AMBIENT_VEL = HEAD + GLSL_NOISE + /* glsl */ `
uniform sampler2D uVelocity;
uniform float uTime;
uniform float uAspect;
uniform float uStrength;
uniform float uDt;
float pot(vec2 p){ return fbm(p * 1.3 + vec2(uTime * 0.021, -uTime * 0.017)); }
void main(){
  vec2 p = vec2(vUv.x * uAspect, vUv.y) * 1.7;
  float e = 0.02;
  float a = pot(p + vec2(0.0, e)), b = pot(p - vec2(0.0, e));
  float c = pot(p + vec2(e, 0.0)), d = pot(p - vec2(e, 0.0));
  vec2 curl = vec2(a - b, -(c - d)) / (2.0 * e);
  vec2 vel = texture(uVelocity, vUv).xy + curl * uStrength * uDt;
  o = vec4(vel, 0.0, 1.0);
}`;

const FRAG_AMBIENT_DYE = HEAD + GLSL_NOISE + /* glsl */ `
uniform sampler2D uDye;
uniform float uTime;
uniform float uAspect;
uniform float uRate;
uniform float uDt;
void main(){
  vec2 p = vec2(vUv.x * uAspect, vUv.y);
  float n = fbm(p * 1.1 + vec2(uTime * 0.013, uTime * 0.008));
  float m = fbm(p * 2.3 - vec2(uTime * 0.009, -uTime * 0.012));
  float src = smoothstep(0.56, 0.78, n) * (0.55 + 0.45 * m);
  vec4 d = texture(uDye, vUv);
  d.b = min(d.b + src * uRate * uDt, 1.6);
  o = d;
}`;

// Velocity downsampled and packed to RGBA8 (16 bits per axis) for an async CPU read-back that drives the cells.
const FRAG_PACK = HEAD + /* glsl */ `
uniform sampler2D uVelocity;
uniform vec2 uSrcTexel;
uniform float uScale;
vec2 enc(float v){ float x = clamp(v / uScale * 0.5 + 0.5, 0.0, 1.0) * 65535.0; float hi = floor(x / 256.0); return vec2(hi, x - hi * 256.0) / 255.0; }
void main(){
  vec2 v = vec2(0.0);
  for (int j = -1; j <= 1; j++) for (int i = -1; i <= 1; i++) v += texture(uVelocity, vUv + vec2(float(i), float(j)) * uSrcTexel * 1.5).xy;
  v /= 9.0;
  o = vec4(enc(v.x), enc(v.y));
}`;

export interface Splat { x: number; y: number; r: number; mode: 0 | 1; v: [number, number, number, number]; }

export interface FluidQuality { sim: number; dye: number; iterations: number; }

export const QUALITY: FluidQuality[] = [
  { sim: 88, dye: 320, iterations: 12 },   // floor
  { sim: 112, dye: 448, iterations: 16 },
  { sim: 136, dye: 576, iterations: 20 },
  { sim: 160, dye: 768, iterations: 22 },
];

export class Fluid {
  velocity!: Pair;
  dye!: Pair;
  pressure!: Pair;
  divergence!: Target;
  curl!: Target;
  pack!: Target;
  simW = 0; simH = 0; dyeW = 0; dyeH = 0;
  aspect = 1;
  readonly packW = 48;
  packH = 27;
  readonly packScale = 900; // texels/s that saturate the packed range

  private p: Record<string, Program>;
  private velSplats: Splat[] = [];
  private dyeSplats: Splat[] = [];
  private packBytes: Uint8Array = new Uint8Array(0);
  /** CPU copy of the downsampled velocity, sim texels per second, row-major from the bottom. */
  cpuVel: Float32Array = new Float32Array(0);
  cpuVelReady = false;

  curlStrength = 9;
  velDissipation = 0.42;
  dyeDissipation: [number, number, number, number] = [0.62, 1.25, 0.16, 0.0];
  ambient = 1;
  ambientDyeRate = 0.2;
  timeScale = 1;

  constructor(private gl: GL, public quality: FluidQuality, w: number, h: number) {
    const s = VERT_STENCIL;
    this.p = {
      splat: program(gl, s, FRAG_SPLAT, 'splat'),
      advect: program(gl, s, FRAG_ADVECT, 'advect'),
      curl: program(gl, s, FRAG_CURL, 'curl'),
      vorticity: program(gl, s, FRAG_VORTICITY, 'vorticity'),
      divergence: program(gl, s, FRAG_DIVERGENCE, 'divergence'),
      scale: program(gl, s, FRAG_SCALE, 'scale'),
      pressure: program(gl, s, FRAG_PRESSURE, 'pressure'),
      gradient: program(gl, s, FRAG_GRADIENT, 'gradient'),
      ambVel: program(gl, s, FRAG_AMBIENT_VEL, 'ambientVel'),
      ambDye: program(gl, s, FRAG_AMBIENT_DYE, 'ambientDye'),
      pack: program(gl, s, FRAG_PACK, 'pack'),
    };
    this.allocate(w, h);
  }

  private dims(res: number, w: number, h: number): [number, number] {
    const a = w / h;
    return a >= 1 ? [Math.round(res * a), res] : [res, Math.round(res / a)];
  }

  allocate(w: number, h: number) {
    const gl = this.gl;
    const had = !!this.velocity;
    const old = had ? { velocity: this.velocity, dye: this.dye, pressure: this.pressure, divergence: this.divergence, curl: this.curl, pack: this.pack } : null;
    this.aspect = w / h;
    [this.simW, this.simH] = this.dims(this.quality.sim, w, h);
    [this.dyeW, this.dyeH] = this.dims(this.quality.dye, w, h);
    const L = gl.LINEAR;
    this.velocity = pair(gl, this.simW, this.simH, gl.RG16F, gl.RG, gl.HALF_FLOAT, L);
    this.dye = pair(gl, this.dyeW, this.dyeH, gl.RGBA16F, gl.RGBA, gl.HALF_FLOAT, L);
    this.pressure = pair(gl, this.simW, this.simH, gl.R16F, gl.RED, gl.HALF_FLOAT, gl.NEAREST);
    this.divergence = target(gl, this.simW, this.simH, gl.R16F, gl.RED, gl.HALF_FLOAT, gl.NEAREST);
    this.curl = target(gl, this.simW, this.simH, gl.R16F, gl.RED, gl.HALF_FLOAT, gl.NEAREST);
    this.packH = Math.max(12, Math.round(this.packW / this.aspect));
    this.pack = target(gl, this.packW, this.packH, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, gl.NEAREST);
    this.packBytes = new Uint8Array(this.packW * this.packH * 4);
    this.cpuVel = new Float32Array(this.packW * this.packH * 2);
    this.cpuVelReady = false;
    if (old) {
      // carry the dye and velocity over so a resize or quality step never blanks the world
      this.copyInto(old.dye.read, this.dye.read);
      this.copyInto(old.velocity.read, this.velocity.read);
      destroyPair(gl, old.velocity); destroyPair(gl, old.dye); destroyPair(gl, old.pressure);
      destroyTarget(gl, old.divergence); destroyTarget(gl, old.curl); destroyTarget(gl, old.pack);
    }
  }

  private copyInto(src: Target, dst: Target) {
    const gl = this.gl;
    const p = this.p.scale;
    gl.useProgram(p.prog);
    gl.uniform2f(p.u.uTexel, 1 / dst.w, 1 / dst.h);
    bindTex(gl, 0, src.tex, p.u.uTexture);
    gl.uniform1f(p.u.uValue, 1);
    drawFullscreen(gl, dst);
  }

  setQuality(q: FluidQuality, w: number, h: number) {
    this.quality = q;
    this.allocate(w, h);
  }

  resize(w: number, h: number) {
    const [sw, sh] = this.dims(this.quality.sim, w, h);
    if (sw === this.simW && sh === this.simH) return;
    this.allocate(w, h);
  }

  /** Velocity in sim texels/s (y up), colour in dye units; radius in uv^2 (aspect corrected). */
  splat(x: number, y: number, dx: number, dy: number, dye: [number, number, number, number] | null, radius = 0.0016) {
    if (dx !== 0 || dy !== 0) this.velSplats.push({ x, y, r: radius, mode: 0, v: [dx, dy, 0, 0] });
    if (dye) this.dyeSplats.push({ x, y, r: radius, mode: 0, v: dye });
  }

  burst(x: number, y: number, speed: number, radius: number) {
    this.velSplats.push({ x, y, r: radius, mode: 1, v: [speed, 0, 0, 0] });
  }

  private flushSplats(list: Splat[], dst: Pair) {
    const gl = this.gl;
    const p = this.p.splat;
    while (list.length) {
      const batch = list.splice(0, 16);
      const pts = new Float32Array(64), vals = new Float32Array(64);
      batch.forEach((s, i) => {
        pts.set([s.x, s.y, s.r, s.mode], i * 4);
        vals.set(s.v, i * 4);
      });
      gl.useProgram(p.prog);
      gl.uniform2f(p.u.uTexel, 1 / dst.w, 1 / dst.h);
      bindTex(gl, 0, dst.read.tex, p.u.uTarget);
      gl.uniform1f(p.u.uAspect, this.aspect);
      gl.uniform1i(p.u.uCount, batch.length);
      gl.uniform4fv(p.u.uPoint, pts);
      gl.uniform4fv(p.u.uValue, vals);
      drawFullscreen(gl, dst.write);
      dst.swap();
    }
  }

  step(dtReal: number, time: number) {
    const gl = this.gl;
    const dt = Math.min(dtReal, 1 / 30) * this.timeScale;
    gl.disable(gl.BLEND);
    const tx = 1 / this.simW, ty = 1 / this.simH;

    // ambient current
    if (this.ambient > 0) {
      const a = this.p.ambVel;
      gl.useProgram(a.prog);
      gl.uniform2f(a.u.uTexel, tx, ty);
      bindTex(gl, 0, this.velocity.read.tex, a.u.uVelocity);
      gl.uniform1f(a.u.uTime, time);
      gl.uniform1f(a.u.uAspect, this.aspect);
      gl.uniform1f(a.u.uStrength, 26 * this.ambient);
      gl.uniform1f(a.u.uDt, dt);
      drawFullscreen(gl, this.velocity.write);
      this.velocity.swap();

      const d = this.p.ambDye;
      gl.useProgram(d.prog);
      gl.uniform2f(d.u.uTexel, 1 / this.dyeW, 1 / this.dyeH);
      bindTex(gl, 0, this.dye.read.tex, d.u.uDye);
      gl.uniform1f(d.u.uTime, time);
      gl.uniform1f(d.u.uAspect, this.aspect);
      gl.uniform1f(d.u.uRate, this.ambientDyeRate * this.ambient);
      gl.uniform1f(d.u.uDt, dt);
      drawFullscreen(gl, this.dye.write);
      this.dye.swap();
    }

    this.flushSplats(this.velSplats, this.velocity);
    this.flushSplats(this.dyeSplats, this.dye);

    // curl + vorticity confinement
    let p = this.p.curl;
    gl.useProgram(p.prog);
    gl.uniform2f(p.u.uTexel, tx, ty);
    bindTex(gl, 0, this.velocity.read.tex, p.u.uVelocity);
    drawFullscreen(gl, this.curl);

    p = this.p.vorticity;
    gl.useProgram(p.prog);
    gl.uniform2f(p.u.uTexel, tx, ty);
    bindTex(gl, 0, this.velocity.read.tex, p.u.uVelocity);
    bindTex(gl, 1, this.curl.tex, p.u.uCurl);
    gl.uniform1f(p.u.uCurlStrength, this.curlStrength);
    gl.uniform1f(p.u.uDt, dt);
    drawFullscreen(gl, this.velocity.write);
    this.velocity.swap();

    // divergence
    p = this.p.divergence;
    gl.useProgram(p.prog);
    gl.uniform2f(p.u.uTexel, tx, ty);
    bindTex(gl, 0, this.velocity.read.tex, p.u.uVelocity);
    drawFullscreen(gl, this.divergence);

    // warm-start pressure
    p = this.p.scale;
    gl.useProgram(p.prog);
    gl.uniform2f(p.u.uTexel, tx, ty);
    bindTex(gl, 0, this.pressure.read.tex, p.u.uTexture);
    gl.uniform1f(p.u.uValue, 0.8);
    drawFullscreen(gl, this.pressure.write);
    this.pressure.swap();

    // Jacobi
    p = this.p.pressure;
    gl.useProgram(p.prog);
    gl.uniform2f(p.u.uTexel, tx, ty);
    bindTex(gl, 1, this.divergence.tex, p.u.uDivergence);
    for (let i = 0; i < this.quality.iterations; i++) {
      bindTex(gl, 0, this.pressure.read.tex, p.u.uPressure);
      drawFullscreen(gl, this.pressure.write);
      this.pressure.swap();
    }

    // subtract gradient
    p = this.p.gradient;
    gl.useProgram(p.prog);
    gl.uniform2f(p.u.uTexel, tx, ty);
    bindTex(gl, 0, this.pressure.read.tex, p.u.uPressure);
    bindTex(gl, 1, this.velocity.read.tex, p.u.uVelocity);
    drawFullscreen(gl, this.velocity.write);
    this.velocity.swap();

    // advect velocity
    p = this.p.advect;
    gl.useProgram(p.prog);
    gl.uniform2f(p.u.uTexel, tx, ty);
    gl.uniform2f(p.u.uSimTexel, tx, ty);
    gl.uniform1f(p.u.uDt, dt);
    bindTex(gl, 0, this.velocity.read.tex, p.u.uVelocity);
    bindTex(gl, 1, this.velocity.read.tex, p.u.uSource);
    gl.uniform4f(p.u.uDissipation, this.velDissipation, this.velDissipation, 0, 0);
    drawFullscreen(gl, this.velocity.write);
    this.velocity.swap();

    // advect dye
    gl.uniform2f(p.u.uTexel, 1 / this.dyeW, 1 / this.dyeH);
    bindTex(gl, 0, this.velocity.read.tex, p.u.uVelocity);
    bindTex(gl, 1, this.dye.read.tex, p.u.uSource);
    gl.uniform4f(p.u.uDissipation, ...this.dyeDissipation);
    drawFullscreen(gl, this.dye.write);
    this.dye.swap();
  }

  /** Clears one dye channel (used to end a transition's reveal mask). */
  scaleDye(mul: [number, number, number, number]) {
    const gl = this.gl;
    const p = this.p.scale;
    // per-channel scale through the advect shader with zero velocity would be overkill; use splat-free trick:
    // run the advection shader with dt=1 and dissipation chosen so v/(1+d)=v*mul.
    const a = this.p.advect;
    gl.useProgram(a.prog);
    gl.uniform2f(a.u.uTexel, 1 / this.dyeW, 1 / this.dyeH);
    gl.uniform2f(a.u.uSimTexel, 0, 0);
    gl.uniform1f(a.u.uDt, 1);
    bindTex(gl, 0, this.velocity.read.tex, a.u.uVelocity);
    bindTex(gl, 1, this.dye.read.tex, a.u.uSource);
    gl.uniform4f(a.u.uDissipation, ...(mul.map((m) => (m <= 0 ? 1e6 : 1 / m - 1)) as [number, number, number, number]));
    drawFullscreen(gl, this.dye.write);
    this.dye.swap();
    void p;
  }

  /**
   * Reads the packed, downsampled velocity back to the CPU (48 x 27 RGBA8, about 5 KB) for the cells.
   * A plain synchronous read of a tiny target: Chrome's asynchronous pixel-pack path warned on every
   * frame here, and this target is small enough that the read costs little (measured in bench()).
   */
  readback() {
    const gl = this.gl;
    const p = this.p.pack;
    gl.useProgram(p.prog);
    gl.uniform2f(p.u.uTexel, 1 / this.packW, 1 / this.packH);
    gl.uniform2f(p.u.uSrcTexel, 1 / this.simW, 1 / this.simH);
    gl.uniform1f(p.u.uScale, this.packScale);
    bindTex(gl, 0, this.velocity.read.tex, p.u.uVelocity);
    drawFullscreen(gl, this.pack);
    gl.bindFramebuffer(gl.FRAMEBUFFER, this.pack.fbo);
    gl.readPixels(0, 0, this.packW, this.packH, gl.RGBA, gl.UNSIGNED_BYTE, this.packBytes);
    const b = this.packBytes, out = this.cpuVel, s = this.packScale;
    for (let i = 0, n = this.packW * this.packH; i < n; i++) {
      const vx = (b[i * 4] * 256 + b[i * 4 + 1]) / 65535;
      const vy = (b[i * 4 + 2] * 256 + b[i * 4 + 3]) / 65535;
      out[i * 2] = (vx * 2 - 1) * s;
      out[i * 2 + 1] = (vy * 2 - 1) * s;
    }
    this.cpuVelReady = true;
  }

  /** Bilinear sample of the CPU velocity at uv (y up). Returns sim texels/s. */
  sampleVel(u: number, v: number, out: [number, number]): [number, number] {
    if (!this.cpuVelReady) { out[0] = 0; out[1] = 0; return out; }
    const W = this.packW, H = this.packH;
    const x = Math.min(W - 1.001, Math.max(0, u * W - 0.5));
    const y = Math.min(H - 1.001, Math.max(0, v * H - 0.5));
    const x0 = Math.floor(x), y0 = Math.floor(y), fx = x - x0, fy = y - y0;
    const a = this.cpuVel, i00 = (y0 * W + x0) * 2, i10 = i00 + 2, i01 = i00 + W * 2, i11 = i01 + 2;
    out[0] = (a[i00] * (1 - fx) + a[i10] * fx) * (1 - fy) + (a[i01] * (1 - fx) + a[i11] * fx) * fy;
    out[1] = (a[i00 + 1] * (1 - fx) + a[i10 + 1] * fx) * (1 - fy) + (a[i01 + 1] * (1 - fx) + a[i11 + 1] * fx) * fy;
    return out;
  }
}
