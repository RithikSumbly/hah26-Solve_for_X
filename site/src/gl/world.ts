// The world: one persistent canvas behind the DOM. Plasma, cells, the attack, doses and antibodies,
// stirred by the pointer and the scroll, with adaptive resolution (hysteresis + floor).

import { type GL, type Target, createContext, program, target, destroyTarget, drawFullscreen, bindTex, VERT_FULLSCREEN } from './gl';
import { Fluid, QUALITY } from './fluid';
import { Plasma, type Look, LOOK_DEFAULT } from './plasma';
import { BodyRenderer, STRIDE, KIND_CELL, KIND_ATTACK, KIND_DROP, MAX_EPITOPES, type EpitopeShape } from './bodies';
import { AntibodyRenderer, type YInstance, type HeroDir } from './antibody';
import type { CellEvent } from '../engine/types';
import { damp, hash01, clamp, easeOut } from '../lib/motion';
import { attachWorld } from './hooks';

const BLIT = /* glsl */ `#version 300 es
precision highp float;
in vec2 vUv; out vec4 o;
uniform sampler2D uTex;
void main(){ o = vec4(texture(uTex, vUv).rgb, 1.0); }`;

export interface Cell {
  ev: CellEvent;
  x: number; y: number; vx: number; vy: number;
  r: number; depth: number; seed: number;
  hover: number; flash: number; alpha: number; quiet: number;
  hold: number; // > 0: held in place (pointed at, or touched by a candidate)
  /** 0..1: dissolving into the plasma (driven by World.dissolve) */
  dissolve?: number;
}

export interface Body {
  kind: 1 | 2;
  x: number; y: number; r: number;
  alpha: number; bound: number; knobs: number; spin: number; seed: number;
  /** attack bodies: presence (0..1) of each epitope, in the order given to setEpitopes; empty draws a bare membrane */
  epi?: number[];
}

export interface WorldOptions {
  dir: HeroDir;
  reduced: boolean;
  debug: boolean;
}

export class World {
  readonly canvas: HTMLCanvasElement;
  readonly gl: GL;
  fluid: Fluid;
  private plasma: Plasma;
  private bodiesR: BodyRenderer;
  antibodies: AntibodyRenderer;
  private blit;
  private bg!: Target;

  // sizes
  cssW = 1; cssH = 1; pxW = 1; pxH = 1;
  dpr = 1;
  renderScale = 1;
  private maxScale = 1.25;
  private minScale = 1;
  private qualityIndex = QUALITY.length - 1;
  private maxQualityIndex = QUALITY.length - 1;

  // content
  cells: Cell[] = [];
  bodies: Body[] = [];
  ys: YInstance[] = [];
  /** antibodies the cells should part around: x, y (css px), radius */
  obstacles: { x: number; y: number; r: number }[] = [];
  quietRects: DOMRect[] = [];
  private inst = new Float32Array(STRIDE * 512);

  // scene look + liquid wipe
  lookA: Look = { ...LOOK_DEFAULT };
  lookB: Look = { ...LOOK_DEFAULT };
  private reveal = 1;
  private revealOn = 0;
  private revealT0 = 0;
  private revealDur = 1600;
  private onRevealDone: (() => void) | null = null;
  ripple: [number, number, number, number] = [0.5, 0.5, 0, 0];
  private rippleT0 = -1;
  private rippleDur = 2600;
  private rippleAmp = 1;
  /** things dissolving into the plasma: a candidate (YInstance) or a cell, each with its own clock */
  private dissolving: { inst?: YInstance; cell?: Cell; t0: number; dur: number; a0: number; x: number; y: number; done?: () => void }[] = [];
  stillUntil = 0;
  /** overall plasma brightness (hooks.plasmaLift) */
  plasmaLift = 1;
  private goldFadeUntil = 0;

  // input
  pointer = { x: -1e4, y: -1e4, px: -1e4, py: -1e4, inside: false, moved: false, down: false, lastMove: 0 };
  hovered: Cell | null = null;
  hoverEnabled = true;
  onHover: ((c: Cell | null) => void) | null = null;
  onStir: ((speed: number) => void) | null = null;
  private scrollY = 0;
  private scrollV = 0;

  // time + measurement
  time = 0;
  private last = 0;
  private frameNo = 0;
  fps = 60;
  private winStart = 0;
  private winFrames = 0;
  private lowWins = 0;
  private highWins = 0;
  fpsLog: number[] = [];
  onFrame: ((dt: number, now: number) => void) | null = null;
  private raf = 0;
  reduced: boolean;
  lost = false;

  constructor(canvas: HTMLCanvasElement, readonly opts: WorldOptions) {
    this.canvas = canvas;
    const gl = createContext(canvas, opts.debug);
    if (!gl) throw new Error('webgl2 with float render targets is unavailable');
    this.gl = gl;
    this.reduced = opts.reduced;
    this.measure();
    const phone = Math.min(this.cssW, this.cssH) < 560;
    if (phone) {
      this.maxScale = Math.min(this.dpr, 1.5);
      this.minScale = 1;
      this.maxQualityIndex = 1;
    } else {
      this.maxScale = Math.min(this.dpr, 1.25);
      this.minScale = Math.min(1, this.dpr);
    }
    this.qualityIndex = this.maxQualityIndex;
    this.renderScale = this.maxScale;
    this.applySize();
    this.fluid = new Fluid(gl, QUALITY[this.qualityIndex], this.pxW, this.pxH);
    this.plasma = new Plasma(gl);
    this.bodiesR = new BodyRenderer(gl);
    this.antibodies = new AntibodyRenderer(gl, opts.dir);
    this.blit = program(gl, VERT_FULLSCREEN, BLIT, 'blit');
    this.allocBg();
    if (this.reduced) this.applyReduced();
    canvas.addEventListener('webglcontextlost', (e) => {
      e.preventDefault();
      this.lost = true;
      cancelAnimationFrame(this.raf);
      document.documentElement.classList.add('no-gl');
    });
    this.bindInput();
    this.scrollY = window.scrollY;
    attachWorld(this);
  }

  private applyReduced() {
    this.fluid.timeScale = 0.06;
    this.fluid.ambient = 0.4;
  }

  private measure() {
    this.cssW = Math.max(1, window.innerWidth);
    this.cssH = Math.max(1, window.innerHeight);
    this.dpr = Math.max(1, window.devicePixelRatio || 1);
  }

  private applySize() {
    // cap internal pixels (~2.4 MP) so very large screens get their own budget
    let s = this.renderScale;
    const cap = 2.4e6;
    if (this.cssW * this.cssH * s * s > cap) s = Math.sqrt(cap / (this.cssW * this.cssH));
    this.pxW = Math.max(2, Math.round(this.cssW * s));
    this.pxH = Math.max(2, Math.round(this.cssH * s));
    this.canvas.width = this.pxW;
    this.canvas.height = this.pxH;
  }

  private allocBg() {
    if (this.bg) destroyTarget(this.gl, this.bg);
    const gl = this.gl;
    this.bg = target(gl, this.pxW, this.pxH, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, gl.LINEAR);
  }

  resize() {
    const oldW = this.cssW, oldH = this.cssH;
    this.measure();
    this.applySize();
    this.allocBg();
    this.fluid.resize(this.pxW, this.pxH);
    // keep cells where they were, proportionally
    for (const c of this.cells) {
      c.x *= this.cssW / oldW;
      c.y *= this.cssH / oldH;
    }
  }

  setHeroDir(d: HeroDir) {
    this.antibodies.dir = d;
  }

  // ------------------------------------------------------------------ input
  private bindInput() {
    const onMove = (e: PointerEvent) => {
      const p = this.pointer;
      p.x = e.clientX;
      p.y = e.clientY;
      p.inside = true;
      p.moved = true;
      p.lastMove = performance.now();
    };
    window.addEventListener('pointermove', onMove, { passive: true });
    window.addEventListener('pointerdown', (e) => { onMove(e); this.pointer.down = true; }, { passive: true });
    window.addEventListener('pointerup', () => { this.pointer.down = false; }, { passive: true });
    document.addEventListener('pointerleave', () => { this.pointer.inside = false; });
    window.addEventListener('blur', () => { this.pointer.inside = false; });
    window.addEventListener('scroll', () => {
      const y = window.scrollY;
      this.scrollV += y - this.scrollY;
      this.scrollY = y;
    }, { passive: true });
    window.addEventListener('resize', () => this.resize());
  }

  // ------------------------------------------------------------------ content
  setCells(events: CellEvent[]) {
    const area = this.cssW * this.cssH;
    const nearN = Math.round(clamp(area / 36000, 16, 40));
    const farN = Math.round(clamp(area / 14000, 26, 96));
    const pick = events.slice(0, nearN + farN);
    this.cells = pick.map((ev, i) => {
      const depth = i < nearN ? 0.05 + 0.25 * hash01(ev.id + 'd') : 0.6 + 0.4 * hash01(ev.id + 'd');
      const near = depth < 0.5;
      const base = near ? 12 + 18 * Math.sqrt(ev.commonness) : 7 + 10 * Math.sqrt(ev.commonness);
      const sizeScale = clamp(Math.min(this.cssW, this.cssH) / 900, 0.72, 1.25);
      return {
        ev,
        x: hash01(ev.id + 'x') * this.cssW,
        y: hash01(ev.id + 'y') * this.cssH,
        vx: 0, vy: 0,
        r: base * sizeScale * (0.85 + 0.3 * hash01(ev.id + 'r')),
        depth,
        seed: hash01(ev.id + 's'),
        hover: 0, flash: 0, alpha: 0, quiet: 0, hold: 0,
      };
    });
  }

  cellById(id: string): Cell | undefined {
    return this.cells.find((c) => c.ev.id === id);
  }

  // ------------------------------------------------------------------ the liquid wipe
  /** Gold is injected and advected; the next look is revealed where it diffuses (BRAND.md §4). */
  transition(next: Look, origin: [number, number], onDone?: () => void) {
    // commit any running transition
    if (this.revealOn) this.lookA = { ...this.lookB };
    this.lookB = { ...next };
    this.onRevealDone = onDone || null;
    this.revealT0 = performance.now();
    this.reveal = 0;
    this.revealOn = 1;
    this.fluid.scaleDye([1, 1, 1, 0]);
    const [ox, oy] = origin; // css px
    const u = ox / this.cssW, v = 1 - oy / this.cssH;
    if (this.reduced) {
      this.revealDur = 700;
      return;
    }
    this.revealDur = 1700;
    const a = this.cssW / this.cssH;
    this.fluid.burst(u, v, 420, 0.02 * Math.max(1, a));
    for (let i = 0; i < 9; i++) {
      const ang = (i / 9) * Math.PI * 2 + hash01(performance.now() + i) * 0.6;
      const rr = 0.04 + 0.05 * hash01(i * 7.1 + this.frameNo);
      this.fluid.splat(u + Math.cos(ang) * rr / a, v + Math.sin(ang) * rr, Math.cos(ang) * 200, Math.sin(ang) * 200, [0.22, 0, 0, 0.9], 0.0036);
    }
    this.fluid.splat(u, v, 0, 0, [0.42, 0, 0, 1.4], 0.01);
    this.goldFadeUntil = performance.now() + this.revealDur + 2600;
  }

  /** Dye injection in css px. channel: 0 gold, 1 cyan, 2 warm, 3 reveal. */
  inject(x: number, y: number, channel: 0 | 1 | 2, amount: number, radiusPx = 40, vx = 0, vy = 0) {
    const v: [number, number, number, number] = [0, 0, 0, 0];
    v[channel] = amount;
    const r = (radiusPx / this.cssH) ** 2 * 0.9;
    this.fluid.splat(x / this.cssW, 1 - y / this.cssH, vx, -vy, v, r);
  }

  push(x: number, y: number, vx: number, vy: number, radiusPx = 60) {
    const r = (radiusPx / this.cssH) ** 2 * 0.9;
    this.fluid.splat(x / this.cssW, 1 - y / this.cssH, vx, -vy, null, r);
  }

  /** A travelling wave through the plasma from (x, y) css px. strength 1 is the bind's; 0.3 a quiet stir. */
  rippleAt(x: number, y: number, strength = 1) {
    this.ripple = [x / this.cssW, 1 - y / this.cssH, 0, 0];
    this.rippleT0 = performance.now();
    this.rippleAmp = clamp(strength, 0, 1.5);
    // the wave runs to the farthest corner at a steady pace, so a phone sees it cross as well as a desktop
    const asp = this.cssW / this.cssH, u = x / this.cssW, v = 1 - y / this.cssH;
    this.rippleReach = Math.hypot(Math.max(u, 1 - u) * asp, Math.max(v, 1 - v)) + 0.12;
    this.rippleDur = (1300 + 1500 * this.rippleReach) * (0.75 + 0.25 * Math.min(1, strength));
  }
  private rippleReach = 1;

  /** The one loud moment: one ripple travels out through the plasma, everything else holds still for a beat. */
  bind(x: number, y: number, strength = 1) {
    this.rippleAt(x, y, strength);
    if (!this.reduced) this.stillUntil = performance.now() + 667;
  }

  /**
   * A candidate (YInstance) or a cell dissolves into the plasma: pearl at falling opacity, its membrane
   * eroding, its matter released as a faint pearl-blush current that the fluid carries off. No red.
   * x, y: where it is (css px), for the released matter. Cells come back elsewhere once gone.
   */
  dissolveThing(t: { inst?: YInstance; cell?: Cell }, x: number, y: number, durMs = 1600, done?: () => void) {
    const dur = this.reduced ? 900 : durMs;
    this.dissolving = this.dissolving.filter((d) => d.inst !== t.inst || d.cell !== t.cell);
    this.dissolving.push({ ...t, t0: performance.now(), dur, a0: t.inst ? t.inst.alpha : 1, x, y, done });
    if (!this.reduced) {
      // the released matter: a slow warm swirl, never a burst
      const r = t.inst ? Math.max(18, t.inst.scale * 0.25) : (t.cell?.r || 14) * 1.6; // css px
      this.inject(x, y, 2, 0.35, r, 0, -10);
      const a = hash01(x * 7.3 + y);
      this.push(x, y, Math.cos(a * 6.28) * 40, Math.sin(a * 6.28) * 40, r * 1.5);
    }
  }

  /** geometries of candidates that have dissolved: they stay gone until revived */
  private gone = new WeakSet<object>();
  revive(inst: YInstance) { this.gone.delete(inst.geom); }

  private updateDissolves(now: number) {
    // the scenes hand the world copies of their instances each frame, so a dissolve is matched by geometry
    for (const y of this.ys) if (this.gone.has(y.geom)) { y.alpha = 0; y.dissolve = 1; }
    if (!this.dissolving.length) return;
    const keep: typeof this.dissolving = [];
    for (const d of this.dissolving) {
      const k = clamp((now - d.t0) / d.dur);
      const e = k * k * (3 - 2 * k);
      if (d.inst) {
        const apply = (y: YInstance) => {
          y.dissolve = Math.max(y.dissolve, e);
          y.alpha = Math.min(y.alpha, d.a0 * (1 - e));
        };
        apply(d.inst);
        for (const y of this.ys) if (y !== d.inst && y.geom === d.inst.geom) apply(y);
        if (k >= 1) this.gone.add(d.inst.geom);
      }
      if (d.cell) {
        d.cell.dissolve = e;
        d.cell.hold = Math.max(d.cell.hold, 0.1);
      }
      if (k < 1) { keep.push(d); continue; }
      if (d.cell) {
        // a new cell drifts in elsewhere, so the field keeps its density
        const c = d.cell;
        c.dissolve = 0; c.alpha = 0; c.flash = 0; c.hold = 0;
        c.x = hash01(now + c.seed) * this.cssW; c.y = hash01(now * 1.7 + c.seed) * this.cssH;
      }
      d.done?.();
    }
    this.dissolving = keep;
  }

  // ------------------------------------------------------------------ frame
  start() {
    if (new URLSearchParams(location.search).has('rafshim')) {
      // verification only: a hidden browser pane throttles requestAnimationFrame to ~1 Hz
      const tick = () => {
        this.raf = window.setTimeout(tick, 16) as unknown as number;
        this.frame(performance.now());
      };
      tick();
      return;
    }
    const loop = (now: number) => {
      this.raf = requestAnimationFrame(loop);
      this.frame(now);
    };
    this.raf = requestAnimationFrame(loop);
  }

  /**
   * Frame cost, measured synchronously: n frames at 60 Hz steps, each forced to finish on the GPU with a
   * one-pixel read-back. Returns milliseconds per frame (CPU + GPU) for the current size and quality.
   */
  bench(n = 120): { msPerFrame: number; fpsCapacity: number; quality: string } {
    const gl = this.gl;
    const px = new Uint8Array(4);
    let t = performance.now();
    this.last = 0;
    for (let i = 0; i < 6; i++) { this.frame(t); gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px); t += 1000 / 60; }
    const t0 = performance.now();
    for (let i = 0; i < n; i++) {
      this.frame(t);
      gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
      t += 1000 / 60;
    }
    const ms = (performance.now() - t0) / n;
    this.last = 0;
    return { msPerFrame: Math.round(ms * 100) / 100, fpsCapacity: Math.round(10000 / ms) / 10, quality: this.qualityLabel };
  }

  /** Locks quality (used while measuring). */
  setQualityIndex(i: number, scale?: number) {
    this.qualityIndex = Math.max(0, Math.min(QUALITY.length - 1, i));
    this.fluid.setQuality(QUALITY[this.qualityIndex], this.pxW, this.pxH);
    if (scale) { this.renderScale = scale; this.resize(); }
  }
  adaptive = true;

  private frame(now: number) {
    if (this.lost) return;
    const dt = this.last ? Math.min(0.05, (now - this.last) / 1000) : 1 / 60;
    this.last = now;
    this.frameNo++;
    // the bind's beat of stillness: the plasma, the cells and every shader's own life hold, only the gold
    // closing (driven by the scene) and the ripple move
    const holding = now < this.stillUntil;
    this.time += holding ? dt * 0.04 : dt;
    this.measureFps(now);

    this.onFrame?.(dt, now);

    const gl = this.gl;
    const still = now < this.stillUntil;
    const simDt = still ? dt * 0.04 : dt;
    this.inputSplats(dt);
    this.updateCells(still ? dt * 0.05 : dt);

    // reveal progress
    if (this.revealOn) {
      this.reveal = clamp((now - this.revealT0) / this.revealDur);
      if (this.reveal >= 1) {
        this.revealOn = 0;
        this.lookA = { ...this.lookB };
        // the wipe has done its work: the gold thins at once and then dissolves, so the subject is clear
        // (reduced motion: the near-still fluid would hold old gold for minutes, so it clears with the cross-fade)
        this.fluid.scaleDye([this.reduced ? 0.12 : 0.45, 1, 1, 0]);
        const cb = this.onRevealDone;
        this.onRevealDone = null;
        cb?.();
      }
    }
    // ripple: one wave front travelling out to past the farthest corner (reduced motion: none, the bind
    // is a single colour change)
    if (this.rippleT0 >= 0) {
      const k = (now - this.rippleT0) / this.rippleDur;
      if (k >= 1 || this.reduced) { this.rippleT0 = -1; this.ripple[3] = 0; }
      else {
        // a viscous wave: leaves fast, then slows; a viewer can follow it across the screen
        this.ripple[2] = (0.55 * k + 0.45 * easeOut(k)) * this.rippleReach;
        this.ripple[3] = this.rippleAmp * Math.min(1, k * 14) * (1 - k * k) * (1 - 0.35 * k);
      }
    }
    this.updateDissolves(now);

    const fading = now < this.goldFadeUntil && !this.revealOn;
    this.fluid.dyeDissipation[0] = fading ? 3.2 : 0.62;
    this.fluid.step(simDt, this.time);
    if (this.frameNo % 4 === 0) this.fluid.readback();

    this.plasma.draw(this.bg, {
      dye: this.fluid.dye.read,
      vel: this.fluid.velocity.read,
      simTexel: [1 / this.fluid.simW, 1 / this.fluid.simH],
      dyeTexel: [1 / this.fluid.dyeW, 1 / this.fluid.dyeH],
      aspect: this.cssW / this.cssH,
      time: this.time,
      reveal: this.revealOn ? this.reveal : 1,
      revealOn: this.revealOn,
      ripple: this.ripple,
      lookA: this.lookA,
      lookB: this.lookB,
      reduced: this.reduced ? 1 : 0,
      lift: this.plasmaLift,
    });

    // to screen: plasma, then bodies (far to near), then antibodies
    gl.useProgram(this.blit.prog);
    bindTex(gl, 0, this.bg.tex, this.blit.u.uTex);
    gl.disable(gl.BLEND);
    drawFullscreen(gl, null, this.pxW, this.pxH);

    const n = this.buildInstances();
    this.bodiesR.draw(this.inst, n, this.bg.tex, this.pxW, this.pxH, this.time, this.revealOn);

    const s = this.pxW / this.cssW;
    const list: YInstance[] = this.ys.map((y) => ({ ...y, x: y.x * s, y: y.y * s, scale: y.scale * s }));
    this.antibodies.draw(list, {
      bg: this.bg.tex,
      vel: this.fluid.velocity.read.tex,
      simTexel: [1 / this.fluid.simW, 1 / this.fluid.simH],
      w: this.pxW, h: this.pxH,
      time: this.time,
      pointer: [this.pointer.x * s, this.pointer.y * s],
      sceneMask: this.revealOn,
    });
  }

  private inputSplats(dt: number) {
    const p = this.pointer;
    if (p.moved && p.px > -1e3) {
      const dx = p.x - p.px, dy = p.y - p.py;
      const len = Math.hypot(dx, dy);
      if (len > 0.5) {
        const k = this.reduced ? 0.15 : 1;
        const vScale = (this.fluid.simW / this.cssW) / Math.max(dt, 1 / 120) * 0.55 * k;
        const r = (16 / this.cssH) ** 2 * 3.2;
        this.fluid.splat(p.x / this.cssW, 1 - p.y / this.cssH, dx * vScale, -dy * vScale, [0, 0, Math.min(0.06, len * 0.0012) * k, 0], r);
        this.onStir?.(clamp(len / dt / 2400));
      }
    }
    p.px = p.x; p.py = p.y; p.moved = false;
    // scroll drags the plasma with the page
    const sv = this.scrollV;
    this.scrollV = 0;
    if (Math.abs(sv) > 0.5 && !this.reduced) {
      const vy = clamp(sv, -120, 120) * (this.fluid.simH / this.cssH) / Math.max(dt, 1 / 120) * 0.35;
      for (let i = 0; i < 4; i++) {
        const x = (i + 0.5 + (hash01(this.frameNo + i) - 0.5) * 0.6) / 4;
        this.fluid.splat(x, sv > 0 ? 0.08 : 0.92, 0, vy, null, 0.006);
      }
    }
  }

  private updateCells(dt: number) {
    const W = this.cssW, H = this.cssH;
    const tmp: [number, number] = [0, 0];
    const kx = W / this.fluid.simW, ky = H / this.fluid.simH;
    const p = this.pointer;
    const pointerActive = p.inside && performance.now() - p.lastMove < 4000;
    let best: Cell | null = null, bestD = Infinity;
    const t = this.time;
    for (const c of this.cells) {
      this.fluid.sampleVel(c.x / W, 1 - c.y / H, tmp);
      const par = 1 - c.depth * 0.6;
      let tx = tmp[0] * kx * par * 0.85;
      let ty = -tmp[1] * ky * par * 0.85;
      // Brownian life
      tx += Math.sin(t * 0.37 + c.seed * 40) * 6 + Math.sin(t * 0.91 + c.seed * 13) * 3;
      ty += Math.cos(t * 0.29 + c.seed * 23) * 6 + Math.cos(t * 0.83 + c.seed * 7) * 3;
      // the pointer is a current: cells part around it
      if (pointerActive && c.depth < 0.5) {
        const dx = c.x - p.x, dy = c.y - p.y;
        const d = Math.hypot(dx, dy);
        const R = 110 + c.r * 2;
        if (d < R && d > 1) {
          const f = (1 - d / R) ** 2 * 230;
          tx += (dx / d) * f; ty += (dy / d) * f;
        }
        const hitR = c.r + 10;
        if (d < hitR && d < bestD) { best = c; bestD = d; }
      }
      // antibodies part the cells
      for (const o of this.obstacles) {
        const dx = c.x - o.x, dy = c.y - o.y;
        const d = Math.hypot(dx, dy);
        const R = o.r + c.r * 1.5;
        if (d < R && d > 1) {
          const f = (1 - d / R) * 160 * (1 - c.depth * 0.5);
          tx += (dx / d) * f; ty += (dy / d) * f;
        }
      }
      if (c.hold > 0) { tx *= 0.08; ty *= 0.08; c.hold -= dt; }
      const a = 1 - Math.exp(-2.4 * dt);
      c.vx += (tx - c.vx) * a;
      c.vy += (ty - c.vy) * a;
      c.x += c.vx * dt;
      c.y += c.vy * dt;
      // wrap softly
      const m = c.r * 2.5;
      if (c.x < -m) { c.x = W + m; c.alpha = 0; }
      else if (c.x > W + m) { c.x = -m; c.alpha = 0; }
      if (c.y < -m) { c.y = H + m; c.alpha = 0; }
      else if (c.y > H + m) { c.y = -m; c.alpha = 0; }
      c.alpha = damp(c.alpha, 1, 1.5, dt);
      c.flash = damp(c.flash, 0, 1.6, dt);
      // quiet under text: cells dim where the copy is being read
      let q = 0;
      for (const r of this.quietRects) {
        if (c.x > r.left - 12 && c.x < r.right + 12 && c.y > r.top - 12 && c.y < r.bottom + 12) { q = 1; break; }
      }
      c.quiet = damp(c.quiet, q, 4, dt);
    }
    if (!this.hoverEnabled) best = null;
    if (best !== this.hovered) {
      this.hovered = best;
      this.onHover?.(best);
    }
    for (const c of this.cells) {
      c.hover = damp(c.hover, c === this.hovered ? 1 : 0, 9, dt);
      if (c === this.hovered) c.hold = Math.max(c.hold, 0.1);
    }
    // bodies drift with the plasma too, unless steered by a scene
  }

  private buildInstances(): number {
    const s = this.pxW / this.cssW;
    const need = (this.cells.length + this.bodies.length) * STRIDE;
    if (this.inst.length < need) this.inst = new Float32Array(need * 2);
    const a = this.inst;
    let n = 0;
    const order = this.cells.slice().sort((p, q) => q.depth - p.depth);
    // the ripple carries the cells: each rides the wave front out and back as it passes (near cells more)
    const [rx, ry, rr, rs] = this.ripple;
    const asp = this.cssW / this.cssH;
    const rw = 0.028 + 0.03 * rr;
    for (const c of order) {
      const o = n * STRIDE;
      let cx = c.x, cy = c.y;
      if (rs > 0.001) {
        const dx = (c.x / this.cssW - rx) * asp, dy = (1 - c.y / this.cssH) - ry;
        const dl = Math.hypot(dx, dy) || 1e-4;
        const xr = (dl - rr) / rw;
        const slope = -2 * xr * Math.exp(-xr * xr) * rs;
        const push = slope * this.cssH * 0.022 * (1 - c.depth * 0.6);
        cx += (dx / dl) * push; cy -= (dy / dl) * push;
      }
      a[o] = cx * s; a[o + 1] = cy * s; a[o + 2] = c.r * s; a[o + 3] = c.seed;
      a[o + 4] = KIND_CELL; a[o + 5] = c.hover; a[o + 6] = c.flash;
      a[o + 7] = c.alpha * (1 - c.quiet * (c === this.hovered ? 0.1 : 0.62));
      a[o + 8] = c.depth; a[o + 9] = c.dissolve || 0; a[o + 10] = 0; a[o + 11] = 0;
      n++;
    }
    // attack bodies with epitopes take one of two uniform slots (the attack and the visitor's variant)
    let slot = 0;
    this.bodiesR.presA.fill(0);
    this.bodiesR.presB.fill(0);
    for (const b of this.bodies) {
      if (b.alpha <= 0.002) continue;
      let sl = 0;
      if (b.kind === 1 && b.epi && b.epi.length && slot < 2) {
        sl = ++slot;
        const dst = sl === 1 ? this.bodiesR.presA : this.bodiesR.presB;
        for (let i = 0; i < Math.min(MAX_EPITOPES, b.epi.length); i++) dst[i] = b.epi[i];
      }
      const o = n * STRIDE;
      a[o] = b.x * s; a[o + 1] = b.y * s; a[o + 2] = b.r * s; a[o + 3] = b.seed;
      a[o + 4] = b.kind === 1 ? KIND_ATTACK : KIND_DROP; a[o + 5] = 0; a[o + 6] = 0; a[o + 7] = b.alpha;
      a[o + 8] = 0; a[o + 9] = b.bound; a[o + 10] = b.spin; a[o + 11] = b.kind === 1 ? sl : b.knobs;
      n++;
    }
    return n;
  }

  // ------------------------------------------------------------------ adaptive quality
  private measureFps(now: number) {
    if (!this.winStart) { this.winStart = now; this.winFrames = 0; return; }
    this.winFrames++;
    const span = now - this.winStart;
    if (span < 1000) return;
    const fps = (this.winFrames * 1000) / span;
    this.fps = fps;
    this.fpsLog.push(Math.round(fps * 10) / 10);
    if (this.fpsLog.length > 120) this.fpsLog.shift();
    this.winStart = now;
    this.winFrames = 0;
    if (document.visibilityState !== 'visible' || !this.adaptive) return;
    if (fps < 8) { this.lowWins = 0; this.highWins = 0; return; } // throttled (background pane), not load
    if (fps < 50) { this.lowWins++; this.highWins = 0; }
    else if (fps > 57) { this.highWins++; this.lowWins = 0; }
    else { this.lowWins = 0; this.highWins = 0; }
    if (this.lowWins >= 2) {
      this.lowWins = 0;
      if (this.qualityIndex > 0) {
        this.qualityIndex--;
        this.fluid.setQuality(QUALITY[this.qualityIndex], this.pxW, this.pxH);
      } else if (this.renderScale > this.minScale + 0.01) {
        this.renderScale = Math.max(this.minScale, this.renderScale - 0.125);
        this.resize();
      }
    } else if (this.highWins >= 4) {
      this.highWins = 0;
      if (this.renderScale < this.maxScale - 0.01) {
        this.renderScale = Math.min(this.maxScale, this.renderScale + 0.125);
        this.resize();
      } else if (this.qualityIndex < this.maxQualityIndex) {
        this.qualityIndex++;
        this.fluid.setQuality(QUALITY[this.qualityIndex], this.pxW, this.pxH);
      }
    }
  }

  get qualityLabel(): string {
    return `q${this.qualityIndex} sim${this.fluid.simW}x${this.fluid.simH} dye${this.fluid.dyeW}x${this.fluid.dyeH} px${this.pxW}x${this.pxH} @${this.renderScale.toFixed(2)}`;
  }

  setBodies(b: Body[]) {
    this.bodies = b;
  }

  /**
   * The attack's epitopes: one per antigen atom the engine extracted, laid around the membrane in an
   * irregular order (a hash of the atom, so the same incident always grows the same surface). Size follows
   * what the atom is: tall knobs for behaviour never seen in normal activity, low domes for the program's
   * identity, small nubs for one-run details, thin stalks for the parent link.
   */
  setEpitopes(atoms: { id: string; kind: number; rarity: number }[]) {
    const list = atoms.slice(0, MAX_EPITOPES);
    const n = list.length;
    // Patches, not a ring: antigens sit in clusters on a cell's surface with bare membrane between them,
    // which also keeps the body from reading as the evenly spiked virus glyph. Atoms of a kind share a
    // patch; patch centres and the spacing inside a patch come from a hash, so an incident always grows the
    // same surface.
    const groupOf = (kind: number) => (kind === 0 ? 'behaviour' : kind === 2 ? 'instance' : 'identity');
    const groups = new Map<string, { a: (typeof list)[number]; i: number }[]>();
    list.forEach((a, i) => {
      const g = groupOf(a.kind);
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g)!.push({ a, i });
    });
    const halves: { items: { a: (typeof list)[number]; i: number }[] }[] = [];
    const rest: { items: { a: (typeof list)[number]; i: number }[] }[] = [];
    for (const items of groups.values()) {
      // a large group splits into two patches, as antigens spread over several surface proteins
      if (items.length > 5) {
        const h = Math.ceil(items.length / 2);
        halves.push({ items: items.slice(0, h) }, { items: items.slice(h) });
      } else rest.push({ items });
    }
    // the halves of a split group sit on opposite sides, the other patches between them
    const patches = halves.length ? [halves[0], ...rest.slice(0, 1), halves[1], ...rest.slice(1), ...halves.slice(2)] : rest;
    const shapes: EpitopeShape[] = new Array(n);
    const base = hash01(list.map((a) => a.id).join('|')) * Math.PI * 2;
    patches.forEach((p, pi) => {
      const centre = base + (pi / patches.length) * Math.PI * 2 + (hash01('patch' + pi + base) - 0.5) * 0.6;
      const span = Math.min(Math.PI * 0.9, 0.3 + p.items.length * 0.2);
      const items = p.items.slice().sort((x, y) => hash01(x.a.id) - hash01(y.a.id));
      items.forEach((it, k) => {
        const f = items.length === 1 ? 0 : k / (items.length - 1) - 0.5;
        const angle = centre + f * span + (hash01(it.a.id + 'j') - 0.5) * 0.12;
        const r = clamp(it.a.rarity);
        let height: number, width: number;
        switch (it.a.kind) {
          case 1: height = 0.06; width = 0.22; break;                              // identity: a broad low swelling
          case 2: height = 0.06; width = 0.045; break;                             // instance: a small nub
          case 3: height = 0.3; width = 0.032; break;                              // parent: a slender pilus
          default: height = 0.06 + 0.07 * r; width = 0.06 + 0.03 * r;              // behaviour: a sessile protein cluster
        }
        shapes[it.i] = { angle, height, width, kind: it.a.kind };
      });
    });
    this.bodiesR.setEpitopes(shapes);
  }
}

export { KIND_ATTACK, KIND_DROP };
