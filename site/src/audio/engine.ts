// Mithridate sound engine. Nothing here runs at import time: the graph is built in Engine.init().
import { PARAMS as P } from './params';
import {
  Cooldowns, RoundRobin, VoiceLimiter, between, brownNoise, clamp, dbToGain, halfSine, mtof,
  mulberry32, nextGrid, pickDifferent, softCeilingCurve, type Rnd,
} from './dsp';

type Ctx = AudioContext;
type Bus = 'bed' | 'evt' | 'foley';

interface PlayOpts {
  rate?: number;
  db?: number;
  lp?: number;
  lpTo?: number; // lowpass sweep end (down only)
  pan?: number;
  send?: number; // 0..1 reverb send
  when?: number;
  attack?: number;
  decay?: number; // fade-out start offset from end, seconds
  bus?: Bus;
  cat: string;
  max?: number;
  invert?: boolean; // reversed envelope (swell in, short release), never reversed time
}

const NAMES = [
  'ir_warm', 'bed_water_a', 'bed_room', 'bed_water_b', 'swirl',
  'drop_a', 'drop_b', 'viscous', 'glass_a', 'glass_b',
  'bubble_1', 'bubble_2', 'bubble_3', 'bubble_4', 'bubble_5', 'bubble_6',
  'swish_1', 'swish_2', 'swish_3',
] as const;
type Name = (typeof NAMES)[number];

export interface InitOptions {
  /** Where /audio/*.ogg|mp3 live. Defaults to Vite's BASE_URL or "/". */
  baseUrl?: string;
  /** Start muted (graph built, context suspended). Default false: init is called on the user's unmute. */
  muted?: boolean;
}

const beat = 60 / P.bpm;

function defaultBase(): string {
  try {
    const env = (import.meta as unknown as { env?: { BASE_URL?: string } }).env;
    return env?.BASE_URL ?? '/';
  } catch {
    return '/';
  }
}

export class Engine {
  private ctx: Ctx | null = null;
  private initP: Promise<void> | null = null;
  private muted = true;
  private base = '/';
  private ext = 'ogg';
  private rnd: Rnd = mulberry32(Date.now() & 0xffffffff);
  private buf = new Map<Name, AudioBuffer>();
  private origin = 0;

  // graph
  private buses!: Record<Bus, GainNode>;
  private bedGain!: GainNode;
  private spotBus!: GainNode;
  private sendIn!: GainNode;
  private bedSend!: GainNode; // reverb send of the bed: scaled by the same activity gain, never a bypass
  private conv!: ConvolverNode;
  private masterGain!: GainNode;
  private pre!: GainNode;

  // state
  private loop: ReturnType<typeof setInterval> | null = null;
  private suspendT: ReturnType<typeof setTimeout> | null = null;
  private activity = 0;
  private activityAt = 0;
  private duckUntil = 0;
  private calm = false;
  private chord = 0;
  private lastGeneration: number | null = null;
  private nextSpot = 0;
  private lastSpot: string | undefined;
  private layers: GrainLayer[] = [];
  private fallback: { src: AudioBufferSourceNode; gain: GainNode } | null = null;
  private assetsReady = false;
  private pad: { gain: GainNode; stop: () => void } | null = null;
  private padBus!: GainNode;
  private stirIn = 0;
  private stirLevel = 0;
  private stirSrc: AudioBufferSourceNode | null = null;
  private stirBp!: BiquadFilterNode;
  private stirGain!: GainNode;
  private stirIdle = 0;
  private cd = new Cooldowns();
  private voices = new VoiceLimiter();
  private slots = new Map<string, number>();
  private rr: Record<string, RoundRobin> = {};
  private mq: MediaQueryList | null = null;

  // ---------- public ----------
  init(opts: InitOptions = {}): Promise<void> {
    if (opts.muted !== undefined) this.muted = opts.muted;
    else if (!this.ctx) this.muted = false;
    if (this.initP) {
      if (!opts.muted) this.setMuted(false);
      return this.initP;
    }
    this.base = (opts.baseUrl ?? defaultBase()).replace(/\/?$/, '/');
    this.initP = this.build().catch((e) => {
      this.initP = null;
      throw e;
    });
    return this.initP;
  }

  setMuted(m: boolean): void {
    this.muted = m;
    if (!this.ctx) {
      if (!m) void this.init();
      return;
    }
    const ctx = this.ctx;
    if (this.suspendT) clearTimeout(this.suspendT);
    this.suspendT = null;
    if (m) {
      this.masterGain.gain.cancelScheduledValues(ctx.currentTime);
      this.masterGain.gain.setTargetAtTime(0, ctx.currentTime, 0.12);
      this.suspendT = setTimeout(() => {
        if (this.muted && this.ctx) {
          void this.ctx.suspend();
          this.stopLoop();
        }
      }, 1200);
    } else {
      void ctx.resume().then(() => {
        this.startLoop();
        this.masterGain.gain.cancelScheduledValues(ctx.currentTime);
        this.masterGain.gain.setTargetAtTime(1, ctx.currentTime, 0.5);
      });
    }
  }

  /**
   * Milliseconds of wall time until the next slot of the event grid, as heard: the slot this engine picks for
   * an event requested now (the 90 BPM grid anchored at init, read on the AudioContext clock), plus the
   * output latency, so a visual timed with it lands when the sound reaches the ear. Null while the context is
   * not running (muted, suspended or not built): there is no sound to land with.
   */
  msToNextSlot(subdiv = 0.5, leadMs = 20): number | null {
    const ctx = this.ctx;
    if (!ctx || this.muted || ctx.state !== 'running') return null;
    const step = beat * subdiv;
    const t = nextGrid(ctx.currentTime + leadMs / 1000, this.origin, step);
    const latency = ctx.outputLatency || ctx.baseLatency || 0;
    return Math.max(0, (t - ctx.currentTime + latency) * 1000);
  }

  event(name: string, payload?: object): void {
    const p = (payload ?? {}) as Record<string, unknown>;
    // chord state follows the engine even while muted, so sound stays consistent when it returns
    if (name === 'dose_round') this.advanceChord(p);
    if (!this.ctx || this.muted || this.ctx.state !== 'running') return;
    const now = this.ctx.currentTime;
    const bump = (v: number) => {
      this.decayActivity(now);
      this.activity = Math.min(1, Math.max(this.activity, v));
    };
    switch (name) {
      case 'detected': bump(0.6); this.swell(now + 0.02, 0.9); break;
      case 'injection_found': bump(0.7); this.injection(); break;
      case 'candidate_born': bump(0.8); this.born(); break;
      case 'candidate_destroyed': bump(0.85); this.destroyed(p.reason === 'self'); break;
      case 'dose_round': bump(0.9); this.dose(p); break;
      case 'winner': bump(1); this.winner(); break;
      case 'certificate': bump(0.9); this.certificate(); break;
      case 'gate': bump(0.8); this.gate(p.verdict === 'reject'); break;
      case 'ring': bump(0.7); this.ring(p.needsHuman === true); break;
      case 'rollback': bump(0.7); this.rollback(); break;
      case 'bound': bump(1); this.bound(); break;
      case 'antigen': case 'generation': case 'experiment': bump(0.5); break;
      default: break;
    }
  }

  pointerStir(speed: number): void {
    const s = clamp(speed, 0, 1);
    if (s > this.stirIn) this.stirIn = s;
  }

  hoverCell(): void {
    if (!this.ctx || this.muted || this.ctx.state !== 'running') return;
    const h = P.events.hover;
    if (!this.cd.ok('hover', this.ctx.currentTime, h.cooldownMs)) return;
    const names: Name[] = ['drop_b', 'bubble_6', 'bubble_5'];
    const n = names[this.pick('hover', names.length)];
    this.sample(n, {
      cat: 'hover', max: h.voices, bus: 'foley', rate: between(this.rnd, h.rate[0], h.rate[1]),
      db: h.db + this.eventTrim(), lp: h.lpHz, pan: between(this.rnd, -0.3, 0.3), send: 0.35, attack: 0.012,
    }, () => this.synthDrop(this.ctx!.currentTime, 320, h.db + this.eventTrim(), 'foley'));
  }

  // ---------- build ----------
  private async build(): Promise<void> {
    const AC = (window.AudioContext ?? (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext);
    const ctx = new AC({ latencyHint: 'playback' });
    this.ctx = ctx;
    const a = document.createElement('audio');
    this.ext = a.canPlayType('audio/ogg; codecs="vorbis"') ? 'ogg' : 'mp3';
    this.mq = typeof matchMedia === 'function' ? matchMedia('(prefers-reduced-motion: reduce)') : null;
    this.calm = !!this.mq?.matches;
    this.mq?.addEventListener?.('change', (e) => { this.calm = e.matches; });

    const m = P.master;
    this.pre = ctx.createGain();
    const hpf = ctx.createBiquadFilter(); hpf.type = 'highpass'; hpf.frequency.value = m.hpfHz; hpf.Q.value = 0.707;
    const shelf = ctx.createBiquadFilter(); shelf.type = 'highshelf'; shelf.frequency.value = m.shelfHz; shelf.gain.value = m.shelfDb;
    const lpf = ctx.createBiquadFilter(); lpf.type = 'lowpass'; lpf.frequency.value = m.lpfHz; lpf.Q.value = 0.707;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = m.compThresh; comp.knee.value = m.compKnee; comp.ratio.value = m.compRatio; comp.attack.value = 0.02; comp.release.value = 0.3;
    const clip = ctx.createWaveShaper(); clip.curve = softCeilingCurve(4097, m.ceiling, m.kneeStart); clip.oversample = '2x';
    this.masterGain = ctx.createGain(); this.masterGain.gain.value = 0;
    this.pre.connect(hpf); hpf.connect(shelf); shelf.connect(lpf); lpf.connect(comp); comp.connect(clip);
    clip.connect(this.masterGain); this.masterGain.connect(ctx.destination);

    // every source reaches the master chain only through these buses: no bypass sends
    this.bedGain = ctx.createGain(); this.bedGain.gain.value = dbToGain(P.levelsDb.bedIdle);
    this.buses = { bed: ctx.createGain(), evt: ctx.createGain(), foley: ctx.createGain() };
    this.buses.bed.connect(this.bedGain); this.bedGain.connect(this.pre);
    this.buses.evt.connect(this.pre); this.buses.foley.connect(this.pre);
    this.spotBus = ctx.createGain(); this.spotBus.connect(this.bedGain);
    this.sendIn = ctx.createGain();
    this.bedSend = ctx.createGain(); this.bedSend.gain.value = dbToGain(P.levelsDb.bedIdle); this.bedSend.connect(this.sendIn);
    this.conv = ctx.createConvolver();
    const ret = ctx.createGain(); ret.gain.value = dbToGain(P.levelsDb.reverbReturn);
    this.sendIn.connect(this.conv); this.conv.connect(ret); ret.connect(this.pre);
    this.origin = ctx.currentTime;

    // synthesised IR as a placeholder until the generated one loads
    this.conv.buffer = this.synthIR(ctx);
    this.padBus = ctx.createGain(); this.padBus.gain.value = dbToGain(P.levelsDb.pad);
    const padLp = ctx.createBiquadFilter(); padLp.type = 'lowpass'; padLp.frequency.value = 700;
    this.padBus.connect(padLp); padLp.connect(this.buses.bed);
    this.startPad(this.chord);
    this.startFallbackBed();
    this.stirBp = ctx.createBiquadFilter(); this.stirBp.type = 'bandpass'; this.stirBp.Q.value = 0.6;
    this.stirGain = ctx.createGain(); this.stirGain.gain.value = 0;
    this.stirBp.connect(this.stirGain); this.stirGain.connect(this.buses.foley);
    this.nextSpot = ctx.currentTime + between(this.rnd, 5, 9);

    if (this.muted) {
      await ctx.suspend();
    } else {
      this.startLoop();
      this.masterGain.gain.setTargetAtTime(1, ctx.currentTime, 0.5);
    }
    void this.loadAll();
  }

  private async fetchBuf(n: Name): Promise<void> {
    const ctx = this.ctx;
    if (!ctx) return;
    try {
      const r = await fetch(`${this.base}audio/${n}.${this.ext}`);
      if (!r.ok) throw new Error(String(r.status));
      const ab = await r.arrayBuffer();
      this.buf.set(n, await ctx.decodeAudioData(ab));
    } catch {
      /* keep the synthesised fallback for this sound */
    }
  }

  private async loadAll(): Promise<void> {
    // bed first so the fallback can hand over, then one-shots in parallel
    await Promise.all(['ir_warm', 'bed_water_a', 'bed_room'].map((n) => this.fetchBuf(n as Name)));
    const ir = this.buf.get('ir_warm');
    if (ir && this.conv) this.conv.buffer = ir;
    this.startBedLayers();
    await Promise.all(NAMES.filter((n) => !this.buf.has(n) && n !== 'bed_water_b').map((n) => this.fetchBuf(n)));
    await this.fetchBuf('bed_water_b');
    this.startBedLayers();
    this.assetsReady = true;
  }

  // ---------- bed ----------
  private startBedLayers(): void {
    const ctx = this.ctx;
    if (!ctx) return;
    const defs: [Name, number, number][] = [
      ['bed_water_a', P.levelsDb.water, -0.25],
      ['bed_water_b', P.levelsDb.waterB, 0.3],
      ['bed_room', P.levelsDb.room, 0.1],
    ];
    for (const [n, db, pan] of defs) {
      const b = this.buf.get(n);
      if (!b || this.layers.some((l) => l.name === n)) continue;
      this.layers.push(new GrainLayer(n, b, db, pan, this));
    }
    if (this.fallback && this.layers.length > 0) {
      const f = this.fallback;
      f.gain.gain.setTargetAtTime(0, ctx.currentTime, 1.6);
      setTimeout(() => { try { f.src.stop(); f.src.disconnect(); f.gain.disconnect(); } catch { /* ok */ } }, 9000);
      this.fallback = null;
    }
  }

  private startFallbackBed(): void {
    const ctx = this.ctx as Ctx;
    const n = Math.floor(ctx.sampleRate * 6);
    const b = ctx.createBuffer(2, n, ctx.sampleRate);
    for (let c = 0; c < 2; c++) {
      const d = b.getChannelData(c); d.set(brownNoise(n, this.rnd));
      const f = Math.floor(ctx.sampleRate * 0.4); // loop seam: equal-power blend of the last 0.4 s into the head
      for (let i = 0; i < f; i++) {
        const t = i / f;
        d[i] = d[i] * Math.sin((t * Math.PI) / 2) + d[n - f + i] * Math.cos((t * Math.PI) / 2);
      }
    }
    const src = ctx.createBufferSource(); src.buffer = b; src.loop = true; src.loopStart = 0; src.loopEnd = (n - Math.floor(ctx.sampleRate * 0.4)) / ctx.sampleRate;
    const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 520;
    const gain = ctx.createGain(); gain.gain.value = 0.55;
    src.connect(lp); lp.connect(gain); gain.connect(this.buses.bed); src.start();
    this.fallback = { src, gain };
  }

  private startPad(chordIdx: number): void {
    const ctx = this.ctx as Ctx;
    const ch = P.chords[chordIdx];
    const g = ctx.createGain(); g.gain.value = 0;
    const oscs: OscillatorNode[] = [];
    const notes: [number, number][] = [[ch.pad[0] - 12, 0.5], ...ch.pad.map((m, i) => [m, i === 0 ? 0.7 : 0.45] as [number, number])];
    for (const [m, amp] of notes) {
      for (const cents of [-4, 4]) {
        const o = ctx.createOscillator(); o.type = 'sine'; o.frequency.value = mtof(m); o.detune.value = cents;
        const og = ctx.createGain(); og.gain.value = amp * 0.5;
        o.connect(og); og.connect(g); o.start(); oscs.push(o);
      }
    }
    let lfo: OscillatorNode | null = null;
    if (!this.calm) {
      lfo = ctx.createOscillator(); lfo.frequency.value = 0.06;
      const ld = ctx.createGain(); ld.gain.value = 0.15;
      lfo.connect(ld); ld.connect(g.gain); lfo.start();
    }
    g.connect(this.padBus);
    g.gain.setTargetAtTime(0.35, ctx.currentTime, 2.2);
    const old = this.pad;
    this.pad = {
      gain: g,
      stop: () => {
        g.gain.setTargetAtTime(0, (this.ctx as Ctx).currentTime, 1.8);
        setTimeout(() => { for (const o of oscs) { try { o.stop(); } catch { /* ok */ } } try { lfo?.stop(); } catch { /* ok */ } g.disconnect(); }, 9000);
      },
    };
    old?.stop();
  }

  private advanceChord(p: Record<string, unknown>): void {
    const g = typeof p.generation === 'number' ? p.generation : null;
    if (g !== null && g === this.lastGeneration) return;
    this.lastGeneration = g ?? (this.lastGeneration ?? 0) + 1;
    this.chord = (this.chord + 1) % P.chords.length;
    if (this.ctx && !this.muted && this.ctx.state === 'running') this.startPad(this.chord);
  }

  // ---------- control loop ----------
  private startLoop(): void {
    if (this.loop) return;
    this.loop = setInterval(() => this.tick(), 160);
  }

  private stopLoop(): void {
    if (this.loop) clearInterval(this.loop);
    this.loop = null;
  }

  private decayActivity(now: number): void {
    const dt = Math.max(0, now - this.activityAt);
    this.activity *= Math.exp(-dt / P.activity.decaySec);
    this.activityAt = now;
  }

  private tick(): void {
    const ctx = this.ctx;
    if (!ctx || ctx.state !== 'running') return;
    const now = ctx.currentTime;
    this.decayActivity(now);
    // bed level: about -36 LUFS idle up to the walkthrough level, ducked for the bind
    let target = P.levelsDb.bedIdle + (P.levelsDb.bedWalk - P.levelsDb.bedIdle) * Math.min(1, this.activity);
    if (now < this.duckUntil) target -= this.calm ? 2 : 4;
    this.bedGain.gain.setTargetAtTime(dbToGain(target), now, 0.7);
    this.bedSend.gain.setTargetAtTime(dbToGain(target), now, 0.7);
    for (const l of this.layers) l.schedule(now);
    if (now >= this.nextSpot) {
      this.spot();
      const k = this.calm ? 1.7 : 1;
      this.nextSpot = now + between(this.rnd, P.spot.minSec, P.spot.maxSec) * k;
    }
    // pointer stir
    this.stirLevel += (this.stirIn - this.stirLevel) * (this.stirIn > this.stirLevel ? 0.6 : 0.25);
    this.stirIn = 0;
    const lvl = this.stirLevel < 0.01 ? 0 : this.stirLevel;
    if (lvl > 0) {
      this.stirIdle = 0;
      this.ensureStir();
      const st = P.events.stir;
      const f = st.bpLo + (st.bpHi - st.bpLo) * lvl;
      this.stirBp.frequency.setTargetAtTime(f, now, 0.1);
      const g = dbToGain(st.db) * Math.pow(lvl, 1.4) * (this.calm ? 0.5 : 1);
      this.stirGain.gain.setTargetAtTime(g, now, 0.12);
    } else {
      this.stirGain.gain.setTargetAtTime(0, now, 0.2);
      this.stirIdle += 0.16;
      if (this.stirIdle > 3 && this.stirSrc) {
        try { this.stirSrc.stop(); } catch { /* ok */ }
        this.stirSrc = null;
      }
    }
  }

  private ensureStir(): void {
    const ctx = this.ctx as Ctx;
    if (this.stirSrc) return;
    const b = this.buf.get('swirl');
    if (b) {
      const s = ctx.createBufferSource(); s.buffer = b; s.loop = true;
      s.connect(this.stirBp); s.start(0, this.rnd() * b.duration * 0.9);
      this.stirSrc = s;
    } else {
      const n = Math.floor(ctx.sampleRate * 3);
      const nb = ctx.createBuffer(1, n, ctx.sampleRate);
      const d = nb.getChannelData(0); for (let i = 0; i < n; i++) d[i] = this.rnd() * 2 - 1;
      const s = ctx.createBufferSource(); s.buffer = nb; s.loop = true; s.connect(this.stirBp); s.start();
      this.stirSrc = s;
    }
  }

  // ---------- spots ----------
  private spot(): void {
    const ctx = this.ctx as Ctx;
    const kind = pickDifferent(P.spot.kinds as readonly string[], this.lastSpot, this.rnd);
    this.lastSpot = kind;
    const t = ctx.currentTime + 0.05;
    const pan = between(this.rnd, -0.6, 0.6);
    if (kind === 'bubble') {
      const names: Name[] = ['bubble_1', 'bubble_2', 'bubble_3', 'bubble_4'];
      this.sample(names[this.pick('spotb', names.length)], { cat: 'spot', max: 1, bus: 'bed', rate: between(this.rnd, 0.8, 0.98), db: P.spot.db.bubble, lp: 1800, pan, send: 0.7, when: t, attack: 0.02 }, () => this.synthDrop(t, 420, P.spot.db.bubble - 2, 'bed'));
    } else if (kind === 'pressure') {
      const names: Name[] = ['swish_1', 'swish_2', 'swish_3'];
      this.sample(names[this.pick('spotp', names.length)], { cat: 'spot', max: 1, bus: 'bed', rate: between(this.rnd, 0.85, 1), db: P.spot.db.pressure, lp: 700, pan, send: 0.5, when: t, attack: 0.4 }, () => this.synthSwell(t, 2.2, P.spot.db.pressure - 6, 'bed'));
    } else {
      const names: Name[] = ['drop_a', 'drop_b'];
      this.sample(names[this.pick('spotd', names.length)], { cat: 'spot', max: 1, bus: 'bed', rate: between(this.rnd, 0.72, 0.9), db: P.spot.db.farDrop, lp: 900, pan, send: 0.85, when: t, attack: 0.01 }, () => this.synthDrop(t, 260, P.spot.db.farDrop - 2, 'bed'));
    }
  }

  // ---------- events ----------
  private eventTrim(): number { return this.calm ? -3 : 0; }
  private pick(key: string, n: number): number {
    const k = `${key}:${n}`;
    return (this.rr[k] ??= new RoundRobin(n, this.rnd)).next();
  }

  /** Quantise to the 90 BPM grid (eighth-note steps); at most two voices per category per slot. */
  private grid(cat: string, subdiv = 0.5): number {
    const ctx = this.ctx as Ctx;
    const step = beat * subdiv;
    let t = nextGrid(ctx.currentTime + 0.02, this.origin, step);
    for (let i = 0; i < 4; i++) {
      const key = `${cat}:${Math.round((t - this.origin) / step)}`;
      const c = this.slots.get(key) ?? 0;
      if (c < 2) { this.slots.set(key, c + 1); if (this.slots.size > 64) this.slots.clear(); return t; }
      t += step;
    }
    return t;
  }

  private born(): void {
    const e = P.events.born;
    if (!this.cd.ok('born', this.ctx!.currentTime, e.cooldownMs)) return;
    const names: Name[] = ['drop_a', 'drop_b', 'bubble_5', 'bubble_6'];
    const t = this.grid('born');
    this.sample(names[this.pick('born', names.length)], { cat: 'born', max: e.voices, rate: between(this.rnd, e.rate[0], e.rate[1]), db: e.db + this.eventTrim(), pan: between(this.rnd, -0.5, 0.5), send: 0.45, when: t, attack: 0.008 },
      () => this.synthDrop(t, 520, e.db + this.eventTrim(), 'evt'));
  }

  private destroyed(self: boolean): void {
    const e = P.events.destroyed;
    if (!this.cd.ok('destroyed', this.ctx!.currentTime, e.cooldownMs)) return;
    const names: Name[] = ['bubble_1', 'bubble_2', 'bubble_3', 'bubble_4'];
    const t = this.grid('destroyed');
    this.sample(names[this.pick('destroyed', names.length)], { cat: 'destroyed', max: e.voices, rate: between(this.rnd, e.rate[0], e.rate[1]), db: e.db + this.eventTrim() + (self ? 2 : 0), lp: 3200, lpTo: 450, pan: between(this.rnd, -0.5, 0.5), send: 0.5, when: t, attack: 0.01, decay: 0.25 },
      () => this.synthDrop(t, 300, e.db + this.eventTrim(), 'evt', true));
  }

  private dose(p: Record<string, unknown>): void {
    const ctx = this.ctx as Ctx;
    const e = P.events.tick;
    const total = typeof p.mutants === 'number' && p.mutants > 0 ? p.mutants : e.maxTicks;
    const caught = typeof p.caught === 'number' ? clamp(p.caught, 0, total) : total;
    const n = Math.max(1, Math.min(this.calm ? Math.ceil(e.maxTicks / 2) : e.maxTicks, total));
    const missed = Math.round(n * (1 - caught / total));
    const t0 = this.grid('dose', 1);
    const spacing = beat * e.spacingBeats * (this.calm ? 2 : 1);
    const bell = P.chords[this.chord].bell;
    let last = -1;
    for (let i = 0; i < n; i++) {
      if (!this.voices.take('tick', e.voices)) break;
      let k = Math.floor(this.rnd() * bell.length); if (k === last) k = (k + 1) % bell.length; last = k;
      const isMiss = i >= n - missed;
      const midi = bell[k] - 12 - (isMiss ? 1 : 0); // a missed variant sits a semitone below the chord: gentle dissonance
      this.blip(t0 + i * spacing, mtof(midi), e.db + this.eventTrim() - (isMiss ? 3 : 0), this.rnd() * 0.8 - 0.4);
      setTimeout(() => this.voices.release('tick'), (t0 + i * spacing - ctx.currentTime) * 1000 + 300);
    }
  }

  private winner(): void {
    const t = this.grid('winner', 1);
    this.swell(t, 0.85);
    const bell = P.chords[this.chord].bell;
    this.bell(t + 0.1, mtof(bell[0]), -24 + this.eventTrim());
  }

  private certificate(): void {
    const e = P.events.clink;
    if (!this.cd.ok('clink', this.ctx!.currentTime, e.cooldownMs)) return;
    const names: Name[] = ['glass_a', 'glass_b'];
    const t = this.grid('certificate');
    this.sample(names[this.pick('cert', names.length)], { cat: 'clink', max: e.voices, rate: between(this.rnd, e.rate[0], e.rate[1]), db: e.db + this.eventTrim(), pan: between(this.rnd, -0.2, 0.2), send: 0.55, when: t, attack: 0.001 },
      () => this.synthClink(t, e.db + this.eventTrim()));
  }

  private injection(): void {
    const e = P.events.clink;
    if (!this.cd.ok('inj', this.ctx!.currentTime, 600)) return;
    const t = this.grid('inj');
    this.sample('glass_b', { cat: 'clink', max: e.voices, rate: 0.78, db: e.db - 12 + this.eventTrim(), lp: 2800, pan: -0.25, send: 0.6, when: t, attack: 0.001 },
      () => this.synthClink(t, e.db - 12 + this.eventTrim()));
  }

  private gate(reject: boolean): void {
    const t = this.grid('gate');
    if (reject) {
      this.sample('bubble_2', { cat: 'destroyed', max: 3, rate: 0.72, db: P.events.destroyed.db - 2 + this.eventTrim(), lp: 1400, lpTo: 350, send: 0.6, when: t, attack: 0.01, decay: 0.3 }, () => this.synthDrop(t, 240, -16, 'evt', true));
    } else {
      this.sample('drop_b', { cat: 'born', max: 4, rate: 0.85, db: -18 + this.eventTrim(), lp: 2400, send: 0.5, when: t, attack: 0.01 }, () => this.synthDrop(t, 420, -18, 'evt'));
    }
  }

  private ring(needsHuman: boolean): void {
    const e = P.events.drop;
    const t = this.grid('ring');
    if (needsHuman) {
      if (!this.cd.ok('drop', this.ctx!.currentTime, e.cooldownMs)) return;
      this.sample('viscous', { cat: 'drop', max: e.voices, rate: between(this.rnd, e.rate[0], e.rate[1]), db: e.db + this.eventTrim(), lp: 2200, send: 0.55, when: t, attack: 0.01 }, () => this.synthDrop(t, 190, e.db + this.eventTrim(), 'evt'));
    } else {
      this.sample('drop_a', { cat: 'born', max: 4, rate: 0.88, db: -20 + this.eventTrim(), lp: 2400, send: 0.5, when: t, attack: 0.01 }, () => this.synthDrop(t, 400, -20, 'evt'));
    }
  }

  /** Same drop, reversed envelope: it swells in and is cut short. Time is never reversed. */
  private rollback(): void {
    const e = P.events.drop;
    const t = this.grid('rollback');
    this.sample('viscous', { cat: 'drop', max: e.voices, rate: 0.85, db: e.db + this.eventTrim(), lp: 2000, send: 0.5, when: t, invert: true }, () => this.synthDrop(t, 190, e.db + this.eventTrim(), 'evt'));
  }

  private bound(): void {
    const ctx = this.ctx as Ctx;
    const t = this.grid('bound', 0.5);
    this.duckUntil = t + 1.6;
    this.thock(t);
    const bell = P.chords[this.chord].bell;
    this.bell(t + 0.05, mtof(bell[0]), P.events.bell.db + this.eventTrim());
    this.bell(t + 0.12, mtof(bell[2]), P.events.bell.db - 5 + this.eventTrim());
    this.swell(t + 0.15, 0.7, true); // the one ripple travelling out through the plasma
    void ctx;
  }

  // ---------- voices ----------
  private route(node: AudioNode, bus: Bus, pan: number, send: number, t: number, extra?: AudioNode): GainNode {
    const ctx = this.ctx as Ctx;
    const out = ctx.createGain();
    node.connect(out);
    let tail: AudioNode = out;
    if (pan !== 0 && typeof ctx.createStereoPanner === 'function') {
      const p = ctx.createStereoPanner(); p.pan.value = clamp(pan, -1, 1); out.connect(p); tail = p;
    }
    tail.connect(bus === 'bed' ? this.spotBus : this.buses[bus]);
    if (send > 0) { const s = ctx.createGain(); s.gain.value = send; tail.connect(s); s.connect(bus === 'bed' ? this.bedSend : this.sendIn); }
    void t; void extra;
    return out;
  }

  private sample(n: Name, o: PlayOpts, fallback?: () => void): void {
    const ctx = this.ctx as Ctx;
    const b = this.buf.get(n);
    if (!b) { fallback?.(); return; }
    if (!this.voices.take(o.cat, o.max ?? 4)) return;
    const t = Math.max(o.when ?? ctx.currentTime, ctx.currentTime);
    const rate = Math.min(1, o.rate ?? 1); // pitched material only ever shifts down
    const src = ctx.createBufferSource(); src.buffer = b; src.playbackRate.value = rate;
    let node: AudioNode = src;
    let lp: BiquadFilterNode | null = null;
    if (o.lp) {
      lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.setValueAtTime(o.lp, t); lp.Q.value = 0.5;
      if (o.lpTo) lp.frequency.exponentialRampToValueAtTime(Math.min(o.lpTo, o.lp), t + (b.duration / rate) * 0.9);
      src.connect(lp); node = lp;
    }
    const out = this.route(node, o.bus === 'bed' ? 'bed' : (o.bus ?? 'evt'), o.pan ?? 0, o.send ?? 0, t);
    const dur = b.duration / rate;
    const g = out.gain; const peak = dbToGain(o.db ?? -12);
    g.setValueAtTime(0, t);
    if (o.invert) {
      // swell in over 60% then a quick release
      g.linearRampToValueAtTime(0, t + 0.001);
      g.exponentialRampToValueAtTime(peak, t + dur * 0.6);
      g.setTargetAtTime(0, t + dur * 0.6, 0.03);
    } else {
      g.linearRampToValueAtTime(peak, t + (o.attack ?? 0.005));
      const tail = Math.min(o.decay ?? 0.08, dur * 0.4);
      g.setValueAtTime(peak, Math.max(t + dur - tail, t + (o.attack ?? 0.005)));
      g.linearRampToValueAtTime(0, t + dur);
    }
    src.start(t);
    src.stop(t + dur + 0.05);
    src.onended = () => { this.voices.release(o.cat); try { src.disconnect(); out.disconnect(); lp?.disconnect(); } catch { /* ok */ } };
  }

  // ---------- synthesised sounds (fallbacks and the thock/bell/tick) ----------
  private env(g: GainNode, t: number, peak: number, att: number, dec: number): void {
    g.gain.setValueAtTime(0, t);
    g.gain.linearRampToValueAtTime(peak, t + att);
    g.gain.setTargetAtTime(0, t + att, dec / 4);
  }

  private blip(t: number, f: number, db: number, pan: number): void {
    const ctx = this.ctx as Ctx;
    const o = ctx.createOscillator(); o.type = 'sine'; o.frequency.setValueAtTime(f, t);
    const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 1200;
    o.connect(lp);
    const out = this.route(lp, 'evt', pan, 0.3, t);
    this.env(out, t, dbToGain(db), 0.004, 0.09);
    o.start(t); o.stop(t + 0.5);
    o.onended = () => { try { o.disconnect(); out.disconnect(); lp.disconnect(); } catch { /* ok */ } };
  }

  private thock(t: number): void {
    const ctx = this.ctx as Ctx; const e = P.events.thock;
    const o = ctx.createOscillator(); o.type = 'sine';
    o.frequency.setValueAtTime(e.hz[0], t);
    o.frequency.exponentialRampToValueAtTime(e.hz[1], t + e.ms / 1000); // down only
    const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 420;
    o.connect(lp);
    const out = this.route(lp, 'evt', 0, 0.25, t);
    this.env(out, t, dbToGain(e.db + this.eventTrim()), 0.006, 0.26);
    o.start(t); o.stop(t + 0.7);
    // soft wet click: short filtered noise
    const n = Math.floor(ctx.sampleRate * 0.04);
    const nb = ctx.createBuffer(1, n, ctx.sampleRate);
    const d = nb.getChannelData(0); for (let i = 0; i < n; i++) d[i] = (this.rnd() * 2 - 1) * (1 - i / n);
    const ns = ctx.createBufferSource(); ns.buffer = nb;
    const nf = ctx.createBiquadFilter(); nf.type = 'lowpass'; nf.frequency.value = 600;
    ns.connect(nf);
    const no = this.route(nf, 'evt', 0, 0.2, t);
    no.gain.setValueAtTime(dbToGain(e.db - 9 + this.eventTrim()), t);
    ns.start(t);
    o.onended = () => { try { o.disconnect(); out.disconnect(); lp.disconnect(); ns.disconnect(); no.disconnect(); nf.disconnect(); } catch { /* ok */ } };
  }

  private bell(t: number, f: number, db: number): void {
    const ctx = this.ctx as Ctx; const dec = P.events.bell.decaySec;
    const parts: [number, number, number][] = [[1, 1, 1], [2.0, 0.32, 0.55], [3.01, 0.1, 0.3], [1.003, 0.6, 1.1]]; // ratio, amp, decay factor
    const mix = ctx.createGain();
    const oscs: OscillatorNode[] = [];
    for (const [r, a, df] of parts) {
      const o = ctx.createOscillator(); o.type = 'sine'; o.frequency.value = f * r;
      const g = ctx.createGain();
      g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(a, t + 0.006);
      g.gain.setTargetAtTime(0, t + 0.006, (dec * df) / 4.5);
      o.connect(g); g.connect(mix); o.start(t); o.stop(t + dec * df * 1.6); oscs.push(o);
    }
    const out = this.route(mix, 'evt', 0.1, 0.6, t);
    out.gain.value = dbToGain(db) * 0.55;
    oscs[0].onended = () => { try { for (const o of oscs) o.disconnect(); mix.disconnect(); out.disconnect(); } catch { /* ok */ } };
  }

  private swell(t: number, lvl: number, ripple = false): void {
    const names: Name[] = ['swish_1', 'swish_2', 'swish_3'];
    const e = P.events.swell;
    const db = e.db + 20 * Math.log10(lvl) + this.eventTrim();
    this.sample(names[this.pick('swell', names.length)], { cat: 'swell', max: 2, bus: 'evt', rate: ripple ? 0.82 : between(this.rnd, 0.88, 1), db, lp: ripple ? 1800 : 1200, lpTo: ripple ? 300 : undefined, pan: between(this.rnd, -0.3, 0.3), send: 0.6, when: t, attack: ripple ? 0.5 : 0.35, decay: 0.5 },
      () => this.synthSwell(t, e.sec, db, 'evt'));
  }

  private synthDrop(t: number, f: number, db: number, bus: Bus, bubble = false): void {
    const ctx = this.ctx as Ctx;
    const o = ctx.createOscillator(); o.type = 'sine';
    o.frequency.setValueAtTime(f * (bubble ? 1.0 : 1.5), t);
    o.frequency.exponentialRampToValueAtTime(f, t + 0.06); // downward chirp
    const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 1100;
    o.connect(lp);
    const out = this.route(lp, bus, between(this.rnd, -0.3, 0.3), 0.5, t);
    this.env(out, t, dbToGain(db), 0.004, bubble ? 0.28 : 0.16);
    o.start(t); o.stop(t + 0.6);
    o.onended = () => { try { o.disconnect(); out.disconnect(); lp.disconnect(); } catch { /* ok */ } };
  }

  private synthClink(t: number, db: number): void {
    const ctx = this.ctx as Ctx;
    const mix = ctx.createGain();
    const oscs: OscillatorNode[] = [];
    for (const [f, a, d] of [[1180, 1, 0.5], [1870, 0.5, 0.3], [2710, 0.22, 0.18]] as const) {
      const o = ctx.createOscillator(); o.type = 'sine'; o.frequency.value = f;
      const g = ctx.createGain(); g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(a, t + 0.001); g.gain.setTargetAtTime(0, t + 0.001, d / 4);
      o.connect(g); g.connect(mix); o.start(t); o.stop(t + d * 2); oscs.push(o);
    }
    const out = this.route(mix, 'evt', 0, 0.5, t); out.gain.value = dbToGain(db) * 0.5;
    oscs[0].onended = () => { try { for (const o of oscs) o.disconnect(); mix.disconnect(); out.disconnect(); } catch { /* ok */ } };
  }

  private synthSwell(t: number, sec: number, db: number, bus: Bus): void {
    const ctx = this.ctx as Ctx;
    const n = Math.floor(ctx.sampleRate * sec);
    const nb = ctx.createBuffer(1, n, ctx.sampleRate);
    nb.getChannelData(0).set(brownNoise(n, this.rnd));
    const s = ctx.createBufferSource(); s.buffer = nb;
    const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.setValueAtTime(900, t); lp.frequency.exponentialRampToValueAtTime(260, t + sec);
    s.connect(lp);
    const out = this.route(lp, bus, 0, 0.5, t);
    out.gain.setValueAtTime(0, t); out.gain.linearRampToValueAtTime(dbToGain(db), t + sec * 0.35); out.gain.linearRampToValueAtTime(0, t + sec);
    s.start(t);
    s.onended = () => { try { s.disconnect(); out.disconnect(); lp.disconnect(); } catch { /* ok */ } };
  }

  private synthIR(ctx: Ctx): AudioBuffer {
    const n = Math.floor(ctx.sampleRate * 1.6);
    const b = ctx.createBuffer(2, n, ctx.sampleRate);
    const r = mulberry32(7);
    for (let c = 0; c < 2; c++) {
      const d = b.getChannelData(c); let lp = 0;
      for (let i = 0; i < n; i++) {
        const t = i / ctx.sampleRate;
        const k = 0.35 * Math.exp(-1.6 * t) + 0.04; // darker as it decays
        lp += k * ((r() * 2 - 1) - lp);
        d[i] = lp * Math.exp(-6.9 * t / 1.4) * 2;
      }
    }
    return b;
  }

  // grain layer hooks
  _ctx(): Ctx { return this.ctx as Ctx; }
  _dest(): AudioNode { return this.buses.bed; }
  _send(): AudioNode { return this.bedSend; }
  _rnd(): Rnd { return this.rnd; }
  _ready(): boolean { return this.assetsReady; }
}

/** A layer of overlapped grains from random offsets: half-sine envelopes at 50% overlap, detune and pan per grain. */
class GrainLayer {
  private next = 0;
  private env = new Map<number, Float32Array>();
  constructor(readonly name: string, private b: AudioBuffer, private db: number, private pan: number, private e: Engine) {}

  schedule(now: number): void {
    const ctx = this.e._ctx(); const rnd = this.e._rnd();
    if (this.next === 0) this.next = now + 0.1;
    while (this.next < now + 0.5) {
      const bd = P.bed;
      let len = between(rnd, bd.grainSec[0], bd.grainSec[1]);
      const cents = (rnd() * 2 - 1) * bd.detuneCents;
      const rate = Math.pow(2, cents / 1200);
      len = Math.min(len, (this.b.duration - 0.2) / rate);
      const srcLen = len * rate;
      const off = rnd() * Math.max(0, this.b.duration - srcLen - 0.05);
      const t = this.next;
      const src = ctx.createBufferSource(); src.buffer = this.b; src.playbackRate.value = rate;
      const g = ctx.createGain();
      const n = 256;
      let curve = this.env.get(n); if (!curve) { curve = halfSine(n); this.env.set(n, curve); }
      g.gain.setValueAtTime(0, t);
      g.gain.setValueCurveAtTime(curve as Float32Array<ArrayBuffer>, t, len);
      const lvl = ctx.createGain(); lvl.gain.value = dbToGain(this.db);
      const pn = ctx.createStereoPanner();
      pn.pan.value = clamp(this.pan + (rnd() * 2 - 1) * bd.panSpread * 0.5, -1, 1);
      src.connect(g); g.connect(lvl); lvl.connect(pn); pn.connect(this.e._dest());
      const s = ctx.createGain(); s.gain.value = P.bed.sendLevel; pn.connect(s); s.connect(this.e._send());
      src.start(t, off, srcLen + 0.02);
      src.onended = () => { try { src.disconnect(); g.disconnect(); lvl.disconnect(); pn.disconnect(); s.disconnect(); } catch { /* ok */ } };
      this.next = t + len * (1 - bd.overlap) * between(rnd, 0.92, 1.08);
    }
  }
}
