"""Offline reimplementation of the engine's mix, from the shipped assets and params.json.
Renders: a scripted 90 s walkthrough, a 60 s idle bed, an event sampler. Measures and writes METRICS.md.
Approximations (honest list is written into METRICS.md): the safety compressor is a block model, the pointer
swirl band is fixed, panning uses a simple law, pad LFO is multiplicative. The real engine runs in Web Audio.

uv run --with numpy --with scipy --with soundfile --with pyloudnorm python render.py
"""
import json, pathlib, math, datetime
import numpy as np, soundfile as sf, pyloudnorm as pyln
from scipy import signal

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]                      # site/
PUB = ROOT / "public" / "audio"
PREV = ROOT.parent / "notes" / "audio-previews"
PREV.mkdir(parents=True, exist_ok=True)
P = json.loads((HERE.parent / "params.json").read_text())
SR = P["sampleRate"]
BEAT = 60 / P["bpm"]
db = lambda d: 10 ** (d / 20)
mtof = lambda m: 440 * 2 ** ((m - 69) / 12)

def load(name):
    x, s = sf.read(PUB / f"{name}.ogg", dtype="float64", always_2d=True)
    assert s == SR, (name, s)
    return x if x.shape[1] == 2 else np.repeat(x, 2, 1)

A = {n: load(n) for n in ["ir_warm", "bed_water_a", "bed_water_b", "bed_room", "swirl", "drop_a", "drop_b", "viscous",
     "glass_a", "glass_b", *[f"bubble_{i}" for i in range(1, 7)], *[f"swish_{i}" for i in range(1, 4)]]}

def pitch(x, rate):
    idx = np.arange(0, len(x) - 1, rate)
    i0 = idx.astype(int); fr = (idx - i0)[:, None]
    return x[i0] * (1 - fr) + x[i0 + 1] * fr

def lowpass(x, fc, order=2, zi=None):
    sos = signal.butter(order, min(fc, SR / 2 - 100), "lp", fs=SR, output="sos")
    return signal.sosfilt(sos, x, axis=0)

def lp_sweep(x, f0, f1, steps=8):
    out = np.zeros_like(x); n = len(x); edges = np.linspace(0, n, steps + 1).astype(int)
    zi = None
    for k in range(steps):
        fc = f0 * (f1 / f0) ** (k / max(steps - 1, 1))
        sos = signal.butter(2, fc, "lp", fs=SR, output="sos")
        if zi is None: zi = np.zeros((sos.shape[0], 2, x.shape[1]))
        out[edges[k]:edges[k + 1]], zi = signal.sosfilt(sos, x[edges[k]:edges[k + 1]], axis=0, zi=zi)
    return out

def pan_apply(x, pan):
    th = (pan + 1) * math.pi / 4
    return x * np.array([math.cos(th), math.sin(th)]) * math.sqrt(2) / math.sqrt(2) * 1.0

class Mix:
    def __init__(self, sec):
        self.n = int(sec * SR)
        self.bed = np.zeros((self.n, 2)); self.bedsend = np.zeros((self.n, 2))
        self.evt = np.zeros((self.n, 2)); self.foley = np.zeros((self.n, 2)); self.send = np.zeros((self.n, 2))
        self.log = []  # (t, kind)
    def add(self, arr, t, x):
        i = int(round(t * SR))
        if i >= self.n or i + len(x) <= 0: return
        a = max(0, -i); b = min(len(x), self.n - i)
        arr[i + a:i + b] += x[a:b]
    def play(self, bus, x, t, pan=0.0, send=0.0):
        y = pan_apply(x, pan)
        tgt = {"bed": self.bed, "evt": self.evt, "foley": self.foley}[bus]
        self.add(tgt, t, y)
        if send > 0: self.add(self.bedsend if bus == "bed" else self.send, t, y * send)

def grid(t, step, origin=0.0):
    k = math.ceil((t - origin) / step - 1e-6)
    return origin + max(0, k) * step

def env_apply(x, peak, att, dur_tail):
    n = len(x); e = np.ones(n)
    na = max(1, int(att * SR)); e[:na] = np.linspace(0, 1, na)
    nt = min(int(dur_tail * SR), n // 2)
    if nt > 0: e[n - nt:] = np.linspace(1, 0, nt)
    return x * (e * peak)[:, None]

def sample_voice(name, rate, dbv, lp=None, lp_to=None, att=0.005, tail=0.08, invert=False):
    x = A[name]; rate = min(1.0, rate)
    x = pitch(x, rate)
    if lp:
        x = lp_sweep(x, lp, min(lp_to, lp), 8) if lp_to else lowpass(x, lp)
    n = len(x); dur = n / SR; pk = db(dbv)
    t = np.arange(n) / SR
    if invert:
        e = np.where(t < dur * 0.6, np.exp(np.log(1e-3) * (1 - t / (dur * 0.6))), np.exp(-(t - dur * 0.6) / 0.03))
        e = e * pk
    else:
        e = np.ones(n) * pk
        na = max(1, int(att * SR)); e[:na] = np.linspace(0, pk, na)
        nt = int(min(tail, dur * 0.4) * SR)
        if nt > 0: e[n - nt:] = np.linspace(pk, 0, nt)
    return x * e[:, None]

def tc_env(n, t0, att, tau, peak):
    t = np.arange(n) / SR
    e = np.where(t < att, t / att, np.exp(-(t - att) / tau))
    return e * peak

def synth_blip(f, dbv):
    n = int(0.5 * SR); t = np.arange(n) / SR
    y = np.sin(2 * np.pi * f * t) * tc_env(n, 0, 0.004, 0.09 / 4, db(dbv))
    return lowpass(np.repeat(y[:, None], 2, 1), 1200)

def synth_thock(dbv):
    e = P["events"]["thock"]; n = int(0.7 * SR); t = np.arange(n) / SR
    f = e["hz"][0] * (e["hz"][1] / e["hz"][0]) ** np.minimum(t / (e["ms"] / 1000), 1)
    ph = 2 * np.pi * np.cumsum(f) / SR
    y = np.sin(ph) * tc_env(n, 0, 0.006, 0.26 / 4, db(dbv))
    y = lowpass(np.repeat(y[:, None], 2, 1), 420)
    rng = np.random.default_rng(3); k = int(0.04 * SR)
    nz = np.zeros(n); nz[:k] = (rng.random(k) * 2 - 1) * (1 - np.arange(k) / k) * db(dbv - 9)
    y += lowpass(np.repeat(nz[:, None], 2, 1), 600)
    return y

def synth_bell(f, dbv):
    dec = P["events"]["bell"]["decaySec"]; n = int(dec * 2.0 * SR); t = np.arange(n) / SR
    y = np.zeros(n)
    for r, a, df in [(1, 1, 1), (2.0, 0.32, 0.55), (3.01, 0.1, 0.3), (1.003, 0.6, 1.1)]:
        env = np.where(t < 0.006, t / 0.006, np.exp(-(t - 0.006) / (dec * df / 4.5))) * a
        y += np.sin(2 * np.pi * f * r * t) * env * (t < dec * df * 1.6)
    return np.repeat((y * db(dbv) * 0.55)[:, None], 2, 1)

def synth_drop(f, dbv, bubble=False):
    n = int(0.6 * SR); t = np.arange(n) / SR
    fr = f * (1.0 if bubble else 1.5) * ((1 / (1.0 if bubble else 1.5)) ** np.minimum(t / 0.06, 1))
    y = np.sin(2 * np.pi * np.cumsum(fr) / SR) * tc_env(n, 0, 0.004, (0.28 if bubble else 0.16) / 4, db(dbv))
    return lowpass(np.repeat(y[:, None], 2, 1), 1100)

def rr_factory(rng):
    state = {}
    def pick(key, n):
        s = state.setdefault(key, {"order": [], "last": -1})
        if n <= 1: return 0
        if not s["order"]:
            o = list(rng.permutation(n))
            if o[0] == s["last"]: o.append(o.pop(0))
            s["order"] = o
        s["last"] = int(s["order"].pop(0)); return s["last"]
    return pick

class Walk:
    """Event dispatcher mirroring engine.ts."""
    def __init__(self, sec, seed=11):
        self.m = Mix(sec); self.rng = np.random.default_rng(seed); self.pick = rr_factory(self.rng)
        self.sec = sec; self.chord = 0; self.lastgen = None; self.chord_times = [(0.0, 0)]
        self.activity_events = []   # (t, level)
        self.cool = {}; self.slots = {}
        self.calm = False; self.trim = 0.0
        self.trace = []
    def u(self, a, b): return a + (b - a) * self.rng.random()
    def ok(self, key, t, ms):
        if key in self.cool and t - self.cool[key] < ms / 1000: return False
        self.cool[key] = t; return True
    def grid(self, cat, t, subdiv=0.5):
        step = BEAT * subdiv; g = grid(t + 0.02, step)
        for _ in range(4):
            key = (cat, round(g / step)); c = self.slots.get(key, 0)
            if c < 2: self.slots[key] = c + 1; return g
            g += step
        return g
    def play(self, bus, x, t, pan=0.0, send=0.0, tag=""):
        self.m.play(bus, x, t, pan, send); self.trace.append((round(t, 3), tag))
    def event(self, name, t, p=None):
        p = p or {}; E = P["events"]
        bumpv = {"detected": .6, "injection_found": .7, "candidate_born": .8, "candidate_destroyed": .85, "dose_round": .9,
                 "winner": 1, "certificate": .9, "gate": .8, "ring": .7, "rollback": .7, "bound": 1}.get(name, .5)
        self.activity_events.append((t, bumpv))
        if name == "dose_round":
            g = p.get("generation")
            if g is None or g != self.lastgen:
                self.lastgen = g; self.chord = (self.chord + 1) % len(P["chords"]); self.chord_times.append((t, self.chord))
        c = P["chords"][self.chord]
        if name == "detected": self.swell(t + 0.02, 0.9)
        elif name == "injection_found":
            if self.ok("inj", t, 600):
                g = self.grid("inj", t); self.play("evt", sample_voice("glass_b", 0.78, E["clink"]["db"] - 12, lp=2800, att=0.001), g, -0.25, 0.6, "inj")
        elif name == "candidate_born":
            e = E["born"]
            if self.ok("born", t, e["cooldownMs"]):
                nm = ["drop_a", "drop_b", "bubble_5", "bubble_6"][self.pick("born", 4)]; g = self.grid("born", t)
                self.play("evt", sample_voice(nm, self.u(*e["rate"]), e["db"], att=0.008), g, self.u(-.5, .5), 0.45, "born")
        elif name == "candidate_destroyed":
            e = E["destroyed"]
            if self.ok("destroyed", t, e["cooldownMs"]):
                nm = f"bubble_{1 + self.pick('destroyed', 4)}"; g = self.grid("destroyed", t)
                self.play("evt", sample_voice(nm, self.u(*e["rate"]), e["db"] + (2 if p.get("reason") == "self" else 0), lp=3200, lp_to=450, att=0.01, tail=0.25), g, self.u(-.5, .5), 0.5, "destroyed")
        elif name == "dose_round":
            e = E["tick"]; total = p.get("mutants", e["maxTicks"]); caught = min(p.get("caught", total), total)
            n = max(1, min(e["maxTicks"], total)); missed = round(n * (1 - caught / total))
            t0 = self.grid("dose", t, 1); last = -1
            for i in range(n):
                k = int(self.rng.integers(4))
                if k == last: k = (k + 1) % 4
                last = k; miss = i >= n - missed
                midi = c["bell"][k] - 12 - (1 if miss else 0)
                self.play("evt", synth_blip(mtof(midi), e["db"] - (3 if miss else 0)), t0 + i * BEAT * e["spacingBeats"], self.u(-.4, .4), 0.3, "tick")
        elif name == "winner":
            g = self.grid("winner", t, 1); self.swell(g, 0.85); self.play("evt", synth_bell(mtof(c["bell"][0]), -24), g + 0.1, 0.1, 0.6, "winner-bell")
        elif name == "certificate":
            e = E["clink"]
            if self.ok("clink", t, e["cooldownMs"]):
                nm = ["glass_a", "glass_b"][self.pick("cert", 2)]; g = self.grid("certificate", t)
                self.play("evt", sample_voice(nm, self.u(*e["rate"]), e["db"], att=0.001), g, self.u(-.2, .2), 0.55, "certificate")
        elif name == "gate":
            g = self.grid("gate", t)
            if p.get("verdict") == "reject":
                self.play("evt", sample_voice("bubble_2", 0.72, E["destroyed"]["db"] - 2, lp=1400, lp_to=350, att=0.01, tail=0.3), g, 0, 0.6, "gate-reject")
            else:
                self.play("evt", sample_voice("drop_b", 0.85, -18, lp=2400, att=0.01), g, 0, 0.5, "gate-shadow")
        elif name == "ring":
            g = self.grid("ring", t); e = E["drop"]
            if p.get("needsHuman"):
                if self.ok("drop", t, e["cooldownMs"]):
                    self.play("evt", sample_voice("viscous", self.u(*e["rate"]), e["db"], lp=2200, att=0.01), g, 0, 0.55, "ring-human")
            else:
                self.play("evt", sample_voice("drop_a", 0.88, -20, lp=2400, att=0.01), g, 0, 0.5, "ring-auto")
        elif name == "rollback":
            g = self.grid("rollback", t); e = E["drop"]
            self.play("evt", sample_voice("viscous", 0.85, e["db"], lp=2000, invert=True), g, 0, 0.5, "rollback")
        elif name == "bound":
            g = self.grid("bound", t, 0.5); self.duck = getattr(self, "duck", []) + [g + 1.6]
            self.play("evt", synth_thock(E["thock"]["db"]), g, 0, 0.25, "thock")
            self.play("evt", synth_bell(mtof(c["bell"][0]), E["bell"]["db"]), g + 0.05, 0.1, 0.6, "bell1")
            self.play("evt", synth_bell(mtof(c["bell"][2]), E["bell"]["db"] - 5), g + 0.12, 0.1, 0.6, "bell2")
            self.swell(g + 0.15, 0.7, True)
    def swell(self, t, lvl, ripple=False):
        nm = f"swish_{1 + self.pick('swell', 3)}"; e = P["events"]["swell"]
        dbv = e["db"] + 20 * math.log10(lvl)
        x = sample_voice(nm, 0.82 if ripple else self.u(0.88, 1), dbv, lp=1800 if ripple else 1200, lp_to=300 if ripple else None, att=0.5 if ripple else 0.35, tail=0.5)
        self.play("evt", x, t, self.u(-.3, .3), 0.6, "swell")

def smooth_gain(n, events, floor_db, walk_db, decay, duck_ends, calm=False):
    """Replicates tick(): control at 160 ms, activity decays, setTargetAtTime tau 0.7."""
    gains = np.zeros(n); g = db(floor_db); act = 0.0; last = 0.0
    evs = sorted(events); k = 0; ctrl = 0.16; tgt = g
    step = int(ctrl * SR)
    for s in range(0, n, step):
        t = s / SR
        act *= math.exp(-ctrl / decay)
        while k < len(evs) and evs[k][0] <= t:
            act = min(1, max(act, evs[k][1])); k += 1
        tdb = floor_db + (walk_db - floor_db) * min(1, act)
        if any(t < d and t > d - 1.6 - 3 for d in duck_ends) and any(d - 1.6 <= t < d for d in duck_ends): tdb -= 4
        tgt = db(tdb)
        # integrate one-pole over this block
        a = 1 - math.exp(-1 / (0.7 * SR))
        blk = min(step, n - s)
        # closed form per block
        tt = np.arange(blk) / SR
        gains[s:s + blk] = tgt + (g - tgt) * np.exp(-tt / 0.7)
        g = gains[s + blk - 1]
    return gains

def render_bed(m, rng, t_end, fix_chord_times):
    # grain layers
    for nm, dbv, pan in [("bed_water_a", P["levelsDb"]["water"], -0.25), ("bed_water_b", P["levelsDb"]["waterB"], 0.3), ("bed_room", P["levelsDb"]["room"], 0.1)]:
        b = A[nm]; dur = len(b) / SR; nxt = 0.1; bd = P["bed"]
        while nxt < t_end:
            ln = rng.uniform(*bd["grainSec"]); cents = (rng.random() * 2 - 1) * bd["detuneCents"]; rate = 2 ** (cents / 1200)
            ln = min(ln, (dur - 0.2) / rate); srcl = ln * rate
            off = rng.random() * max(0, dur - srcl - 0.05)
            seg = b[int(off * SR):int((off + srcl) * SR) + 2]
            seg = pitch(seg, rate)[:int(ln * SR)]
            e = np.sin(np.pi * np.arange(len(seg)) / (len(seg) - 1))
            pn = float(np.clip(pan + (rng.random() * 2 - 1) * bd["panSpread"] * 0.5, -1, 1))
            y = pan_apply(seg * e[:, None] * db(dbv), pn)
            m.add(m.bed, nxt, y); m.add(m.bedsend, nxt, y * P['bed']['sendLevel'])
            nxt += ln * (1 - bd["overlap"]) * rng.uniform(0.92, 1.08)
    # pad
    n = m.n; t = np.arange(n) / SR; pad = np.zeros(n)
    times = fix_chord_times + [(1e9, None)]
    for i, (t0, ci) in enumerate(times[:-1]):
        t1 = times[i + 1][0]
        ch = P["chords"][ci]; tone = np.zeros(n)
        notes = [(ch["pad"][0] - 12, 0.5)] + [(mm, 0.7 if j == 0 else 0.45) for j, mm in enumerate(ch["pad"])]
        for mm, amp in notes:
            for cents in (-4, 4):
                tone += np.sin(2 * np.pi * mtof(mm) * 2 ** (cents / 1200) * t) * amp * 0.5
        env = np.zeros(n)
        rise = 1 - np.exp(-np.maximum(t - t0, 0) / 2.2)
        fall = np.exp(-np.maximum(t - t1, 0) / 1.8) if t1 < 1e8 else 1.0
        env = np.where(t >= t0, 0.35 * rise * fall, 0)
        lfo = 1 + 0.43 * np.sin(2 * np.pi * 0.06 * t)
        pad += tone * env * lfo
    pad = lowpass(np.repeat(pad[:, None], 2, 1), 700) * db(P["levelsDb"]["pad"])
    m.bed += pad

def render_spots(w, rng, t_end):
    kinds = P["spot"]["kinds"]; last = None; t = w.u(5, 9)
    while t < t_end:
        pool = [k for k in kinds if k != last]; k = pool[int(rng.integers(len(pool)))]; last = k
        pan = rng.uniform(-.6, .6)
        if k == "bubble":
            nm = f"bubble_{1 + w.pick('spotb', 4)}"; x = sample_voice(nm, rng.uniform(.8, .98), P['spot']['db']['bubble'], lp=1800, att=0.02); send = .7
        elif k == "pressure":
            nm = f"swish_{1 + w.pick('spotp', 3)}"; x = sample_voice(nm, rng.uniform(.85, 1), P['spot']['db']['pressure'], lp=700, att=0.4); send = .5
        else:
            nm = ["drop_a", "drop_b"][w.pick("spotd", 2)]; x = sample_voice(nm, rng.uniform(.72, .9), P['spot']['db']['farDrop'], lp=900, att=0.01); send = .85
        w.m.play("bed", x, t + 0.05, pan, send); w.trace.append((round(t, 2), "spot-" + k))
        t += rng.uniform(P["spot"]["minSec"], P["spot"]["maxSec"])

def render_foley(w, script, rng):
    """script: list of (t0, t1, peak speed). Fixed 900 Hz bandpass approximation of the speed-swept band."""
    m = w.m; sw = A["swirl"]; n = m.n
    lvl = np.zeros(int(n / SR / 0.16) + 2); cur = 0.0
    for i in range(len(lvl)):
        t = i * 0.16; inp = 0.0
        for t0, t1, pk in script:
            if t0 <= t < t1: inp = max(inp, pk * math.sin(math.pi * (t - t0) / (t1 - t0)) ** 0.7)
        cur += (inp - cur) * (0.6 if inp > cur else 0.25); lvl[i] = cur if cur >= 0.01 else 0
    L = np.interp(np.arange(n) / SR, np.arange(len(lvl)) * 0.16, lvl)
    if L.max() <= 0: return
    reps = int(np.ceil(n / len(sw))) + 1
    loop = np.tile(sw, (reps, 1))[:n]
    st = P["events"]["stir"]
    sos = signal.butter(1, [st["bpLo"], 1300], "bp", fs=SR, output="sos")
    y = signal.sosfilt(sos, loop, axis=0)
    g = db(st["db"]) * L ** 1.4
    g = lowpass(g[:, None], 8, 1)[:, 0]
    m.foley += y * g[:, None]

def master(x):
    M = P["master"]
    sos = signal.butter(2, M["hpfHz"], "hp", fs=SR, output="sos"); x = signal.sosfilt(sos, x, axis=0)
    # high shelf (RBJ), -3 dB at 6 kHz
    A_ = 10 ** (M["shelfDb"] / 40); w0 = 2 * math.pi * M["shelfHz"] / SR; cs, sn = math.cos(w0), math.sin(w0); al = sn / 2 * math.sqrt(2)
    b0 = A_ * ((A_ + 1) + (A_ - 1) * cs + 2 * math.sqrt(A_) * al); b1 = -2 * A_ * ((A_ - 1) + (A_ + 1) * cs)
    b2 = A_ * ((A_ + 1) + (A_ - 1) * cs - 2 * math.sqrt(A_) * al); a0 = (A_ + 1) - (A_ - 1) * cs + 2 * math.sqrt(A_) * al
    a1 = 2 * ((A_ - 1) - (A_ + 1) * cs); a2 = (A_ + 1) - (A_ - 1) * cs - 2 * math.sqrt(A_) * al
    x = signal.lfilter([b0 / a0, b1 / a0, b2 / a0], [1, a1 / a0, a2 / a0], x, axis=0)
    sos = signal.butter(2, M["lpfHz"], "lp", fs=SR, output="sos"); x = signal.sosfilt(sos, x, axis=0)
    # safety compressor (block model)
    blk = 64; nb = len(x) // blk
    pk = np.abs(x[:nb * blk]).max(1).reshape(nb, blk).max(1); lev = 20 * np.log10(pk + 1e-9)
    thr, knee, ratio = M['compThresh'], M['compKnee'], M['compRatio']
    over = lev - thr
    gr = np.where(over < -knee / 2, 0, np.where(over > knee / 2, over * (1 - 1 / ratio), (over + knee / 2) ** 2 / (2 * knee) * (1 - 1 / ratio)))
    sm = np.zeros(nb); a_att = math.exp(-blk / SR / 0.02); a_rel = math.exp(-blk / SR / 0.3); s = 0.0
    for i in range(nb):
        s = a_att * s + (1 - a_att) * gr[i] if gr[i] > s else a_rel * s + (1 - a_rel) * gr[i]
        sm[i] = s
    gcur = np.interp(np.arange(len(x)), (np.arange(nb) + .5) * blk, 10 ** (-sm / 20))
    x = x * gcur[:, None]
    # soft ceiling
    ce, kn = M["ceiling"], M["kneeStart"]; room = ce - kn
    a = np.abs(x); y = np.where(a <= kn, a, kn + room * np.tanh((a - kn) / room))
    return np.sign(x) * y, float(sm.max())

def mixdown(w, floor_db, walk_db, with_foley=None):
    m = w.m; rng = np.random.default_rng(5)
    g = smooth_gain(m.n, w.activity_events, floor_db, walk_db, P["activity"]["decaySec"], getattr(w, "duck", []))
    ir = A["ir_warm"]
    ir = ir * (0.00125 / math.sqrt((ir ** 2).sum() / ir.size))  # mimic ConvolverNode normalize=true (Chrome: rms 0.00125 at 44.1 kHz)
    sendbus = m.send + m.bedsend * g[:, None]
    from scipy.signal import fftconvolve
    wet = np.stack([fftconvolve(sendbus[:, 0], ir[:, 0])[:m.n] + fftconvolve(sendbus[:, 1], ir[:, 1])[:m.n] * 0.0,
                    fftconvolve(sendbus[:, 1], ir[:, 1])[:m.n]], 1)
    wet[:, 0] = fftconvolve(sendbus[:, 0], ir[:, 0])[:m.n]
    pre = m.bed * g[:, None] + m.evt + m.foley + wet * db(P["levelsDb"]["reverbReturn"])
    out, grmax = master(pre)
    return out, g, grmax, pre, m.bed * g[:, None]

# ---------- metrics ----------
def true_peak(x):
    up = signal.resample_poly(x, 4, 1, axis=0)
    return 20 * np.log10(np.abs(up).max() + 1e-12)

def hf_ratio(x, cut=8000):
    m = x.mean(1); f, p = signal.welch(m, SR, nperseg=8192)
    return 10 * np.log10(p[f >= cut].sum() / p.sum() + 1e-18), float(f[np.argmax(np.cumsum(p) >= 0.5 * p.sum())])

def pad_pitch_drift(bed_only):
    """Track the pad partial near A3 (220 Hz, window 200-245 Hz) per 6 s window; slope in cents/s. Also its prominence."""
    m = bed_only.mean(1); w = 6 * SR; pts = []; prom = []
    for i in range(0, len(m) - w, w):
        seg = m[i:i + w] * np.hanning(w); N = 1 << 20; sp = np.abs(np.fft.rfft(seg, N)); fr = np.fft.rfftfreq(N, 1 / SR)
        band = (fr > 200) & (fr < 245); k = np.argmax(sp * band)
        nar = (fr > 217.5) & (fr < 222.5)  # the +-4 cent detuned pair beats at 1 Hz: take the power centroid of the pair
        f0 = (fr[nar] * sp[nar] ** 2).sum() / (sp[nar] ** 2).sum()
        pts.append((i / SR + 3, 1200 * math.log2(f0 / 220.0)))
        nb = (fr > 150) & (fr < 320) & ~band
        prom.append(20 * np.log10(sp[k] / np.median(sp[nb])))
    t = np.array([p[0] for p in pts]); c = np.array([p[1] for p in pts])
    return float(np.polyfit(t, c, 1)[0]), float(c.max() - c.min()), float(np.mean(prom)), pts

def centroid_slope(x):
    m = x.mean(1); w = 6 * SR; pts = []
    for i in range(0, len(m) - w, w):
        sp = np.abs(np.fft.rfft(m[i:i + w] * np.hanning(w))); fr = np.fft.rfftfreq(w, 1 / SR)
        pts.append((i / SR + 3, (sp * fr).sum() / sp.sum()))
    t = np.array([p[0] for p in pts]); c = np.array([p[1] for p in pts])
    return float(np.polyfit(t, 1200 * np.log2(c / c[0]), 1)[0]), float(c.min()), float(c.max())

def loop_clicks():
    rows = []
    for nm in ["bed_water_a", "bed_water_b", "bed_room", "swirl"]:
        x = A[nm].mean(1)
        two = np.concatenate([x, x]); k = len(x); d = np.abs(np.diff(two))
        seam = d[k - 2:k + 2].max(); med = np.median(d[k - 5000:k + 5000]); p999 = np.percentile(d, 99.9)
        # level step across the seam: rms 50 ms before vs after
        w = int(0.5 * SR); r0 = np.sqrt(np.mean(two[k - w:k] ** 2)); r1 = np.sqrt(np.mean(two[k:k + w] ** 2))
        rows.append((nm, float(seam / (p999 + 1e-12)), float(20 * np.log10(r1 / r0))))
    return rows

def clicks_in(x):
    """largest sample-to-sample jump vs local RMS of derivative, in the final mix"""
    m = x.mean(1); d = np.abs(np.diff(m)); w = SR // 20
    pad = (-len(d)) % w; dd = np.pad(d, (0, pad)).reshape(-1, w)
    loc = np.sqrt((dd ** 2).mean(1)) + 1e-9
    r = dd.max(1) / loc
    return float(r.max())

def write_prev(name, x, q=0.4):
    f = sf.SoundFile(PREV / name, "w", SR, 2, format="OGG", subtype="VORBIS")
    try: f.compression_level = q
    except Exception: pass
    f.write(x.astype(np.float32)); f.close()

def lufs_of(x, a=None, b=None):
    seg = x if a is None else x[int(a * SR):int(b * SR)]
    return float(pyln.Meter(SR).integrated_loudness(seg))

def walkthrough():
    w = Walk(90.0)
    ev = [
        (6.0, "detected", {}), (9.0, "injection_found", {}), (12.0, "antigen", {}),
        (14.0, "candidate_born", {}), (15.2, "candidate_born", {}), (16.0, "candidate_born", {}), (16.1, "candidate_born", {}),
        (17.5, "candidate_born", {}), (18.4, "candidate_destroyed", {"reason": "self"}), (19.0, "candidate_destroyed", {"reason": "invalid"}),
        (20.5, "candidate_born", {}), (22.0, "candidate_destroyed", {"reason": "self"}),
        (26.0, "dose_round", {"generation": 1, "mutants": 32, "caught": 31}),
        (31.0, "candidate_born", {}), (32.2, "candidate_destroyed", {"reason": "self"}),
        (34.0, "dose_round", {"generation": 2, "mutants": 32, "caught": 29}),
        (41.0, "dose_round", {"generation": 3, "mutants": 32, "caught": 32}),
        (46.0, "winner", {}), (52.0, "certificate", {}), (57.0, "gate", {"verdict": "shadow"}),
        (60.0, "ring", {"needsHuman": True}), (66.0, "bound", {}),
        (72.0, "rollback", {}),
    ]
    for t, n, p in ev: w.event(n, t, p)
    return w, ev

def hover_trace(w):
    E = P["events"]["hover"]
    for t in [20.0, 20.3, 23.5, 47.0, 47.2, 47.5, 61.0]:
        if w.ok("hover", t, E["cooldownMs"]):
            nm = ["drop_b", "bubble_6", "bubble_5"][w.pick("hover", 3)]
            w.play("foley", sample_voice(nm, w.u(*E["rate"]), E["db"], lp=E["lpHz"], att=0.012), t, w.u(-.3, .3), 0.35, "hover")

def main():
    W = 90.0; rng = np.random.default_rng(23)
    w, ev = walkthrough(); hover_trace(w)
    render_bed(w.m, rng, W, w.chord_times); render_spots(w, rng, W)
    render_foley(w, [(10, 13, 0.5), (27, 30, 0.9), (36, 38.5, 0.35), (54, 57, 0.7)], rng)
    out, grmax, = None, None
    out, g, grmax, pre, bedonly = mixdown(w, P["levelsDb"]["bedIdle"], P["levelsDb"]["bedWalk"])
    write_prev("walkthrough-90s.ogg", out)

    # idle bed 60 s, no events: LUFS, drift
    wi = Walk(60.0); render_bed(wi.m, np.random.default_rng(31), 60.0, [(0.0, 0)]); render_spots(wi, np.random.default_rng(32), 60.0)
    oi, gi, gri, _, bi = mixdown(wi, P["levelsDb"]["bedIdle"], P["levelsDb"]["bedWalk"])
    write_prev("bed-idle-60s.ogg", oi)
    # full-activity bed 60 s (activity pinned high) for the walkthrough bed level
    wa = Walk(60.0); render_bed(wa.m, np.random.default_rng(31), 60.0, [(0.0, 0)]); render_spots(wa, np.random.default_rng(32), 60.0)
    wa.activity_events = [(i * 0.5, 1.0) for i in range(120)]
    oa, ga, gra, _, ba = mixdown(wa, P["levelsDb"]["bedIdle"], P["levelsDb"]["bedWalk"])
    # 180 s pad+room drift run (no events, constant chord)
    wd = Walk(180.0); render_bed(wd.m, np.random.default_rng(41), 180.0, [(0.0, 0)])
    od, gd, _, _, bd = mixdown(wd, P["levelsDb"]["bedWalk"], P["levelsDb"]["bedWalk"])
    drift, span, prom, pts = pad_pitch_drift(od); res_prom = prom
    cslope, cmin, cmax = centroid_slope(od)

    # event sampler
    ws = Walk(60.0, seed=4); order = [("detected", {}), ("injection_found", {}), ("candidate_born", {}), ("candidate_born", {}), ("candidate_destroyed", {"reason": "self"}),
        ("dose_round", {"generation": 1, "mutants": 32, "caught": 29}), ("winner", {}), ("certificate", {}), ("gate", {"verdict": "reject"}), ("gate", {"verdict": "shadow"}),
        ("ring", {"needsHuman": True}), ("rollback", {}), ("bound", {})]
    t = 2.0
    for n, p in order: ws.event(n, t, p); t += 4.0
    t += 1
    for i in range(3): hover_trace  # (hover shown in walkthrough)
    render_bed(ws.m, np.random.default_rng(51), 60.0, ws.chord_times)
    wsout, _, _, _, _ = mixdown(ws, P["levelsDb"]["bedIdle"], P["levelsDb"]["bedWalk"])
    write_prev("events-sampler.ogg", wsout)

    # ---- numbers
    res = {}
    res["nan"] = bool(np.isnan(out).any() or np.isinf(out).any())
    res["peak_db"] = float(20 * np.log10(np.abs(out).max())); res["true_peak_db"] = float(true_peak(out))
    res["dc"] = float(np.abs(out.mean(0)).max())
    res["lufs_whole"] = lufs_of(out); res["lufs_active"] = lufs_of(out, 8, 76); res["lufs_idle_tail"] = lufs_of(out, 80, 90)
    res["lufs_idle_bed60"] = lufs_of(oi, 5, 60); res["lufs_active_bed60"] = lufs_of(oa, 5, 60)
    res["lufs_bed_only_walk_active"] = lufs_of(bedonly, 28, 70)
    res["hf_ratio_db"], res["median_freq"] = hf_ratio(out)
    res["hf_ratio_idle_db"], _ = hf_ratio(oi)
    res["click_ratio"] = clicks_in(out)
    res["comp_max_gr_db"] = grmax
    res["pad_prominence_db"] = res_prom; res["drift_cents_per_s"] = drift; res["drift_span_cents"] = span; res["centroid_slope_cents_per_s"] = cslope
    res["centroid_range"] = (cmin, cmax)
    res["loops"] = loop_clicks()
    res["grid_error_ms_max"] = max(abs((t / (BEAT * 0.5)) - round(t / (BEAT * 0.5))) * BEAT * 0.5 * 1000 for t, tag in w.trace if tag in ("born", "destroyed", "certificate", "inj", "thock", "gate-shadow", "ring-human"))
    # event peaks: render each trace entry window in the mix without bed
    evtonly, _ = master(w.m.evt + w.m.foley)
    res["event_only_peak_db"] = float(20 * np.log10(np.abs(evtonly).max()))
    # per-event peak (pre-master, per dispatched voice)
    per = {}
    for tt, tag in w.trace:
        a = int(tt * SR); seg = np.abs(w.m.evt[a:a + int(0.6 * SR)]).max() if tag not in ("hover",) else np.abs(w.m.foley[a:a + int(0.4 * SR)]).max()
        if tag.startswith('spot'): continue
        per.setdefault(tag, []).append(20 * np.log10(seg + 1e-9))
    res["event_peaks"] = {k: (round(max(v), 1), len(v)) for k, v in per.items()}
    # repeat check: consecutive identical spot kinds, sample reuse
    spots = [tag for _, tag in sorted(w.trace) if tag.startswith("spot-")]
    wi_spots = [tag for _, tag in sorted(wi.trace) if tag.startswith("spot-")]
    res["spot_repeats"] = sum(1 for a, b in zip(wi_spots, wi_spots[1:]) if a == b)
    res["spot_trace_idle"] = wi_spots
    res["spot_gaps"] = [round(b[0] - a[0], 1) for a, b in zip([x for x in sorted(wi.trace) if x[1].startswith("spot-")], [x for x in sorted(wi.trace) if x[1].startswith("spot-")][1:])]
    json.dump(res, open(HERE / "metrics.json", "w"), indent=1, default=float)
    write_metrics(res, w)
    print(json.dumps(res, indent=1, default=float))

def write_metrics(r, w):
    lines = ["# Sound metrics", "",
        f"Generated {datetime.date.today().isoformat()} by tools/render.py from the shipped assets in public/audio and src/audio/params.json.",
        "These are measurements of an offline reimplementation of the engine mix. The live Web Audio engine has not been measured in a browser, and nothing here has been heard by a human.", "",
        "| Metric | Value | Target | Pass |", "|---|---|---|---|"]
    def row(n, v, t, ok): lines.append(f"| {n} | {v} | {t} | {'yes' if ok else 'NO'} |")
    row("NaN or Inf in 90 s walkthrough", r["nan"], "none", not r["nan"])
    row("Sample peak", f"{r['peak_db']:.2f} dBFS", "<= -1 dBFS", r["peak_db"] <= -1)
    row("True peak (4x oversampled)", f"{r['true_peak_db']:.2f} dBTP", "<= -1 dBTP", r["true_peak_db"] <= -1)
    row("DC offset (max channel mean)", f"{r['dc']:.2e}", "< 1e-3", r["dc"] < 1e-3)
    row("Integrated loudness, active part (8-76 s)", f"{r['lufs_active']:.1f} LUFS", "-24 to -20", -24.5 <= r["lufs_active"] <= -19.5)
    row("Integrated loudness, whole 90 s", f"{r['lufs_whole']:.1f} LUFS", "info", True)
    row("Integrated loudness, idle tail (80-90 s)", f"{r['lufs_idle_tail']:.1f} LUFS", "info", True)
    row("Idle bed, 60 s no events", f"{r['lufs_idle_bed60']:.1f} LUFS", "about -36", -39 <= r["lufs_idle_bed60"] <= -33)
    row("Bed at full activity, 60 s", f"{r['lufs_active_bed60']:.1f} LUFS", "-24 to -20", -24.5 <= r["lufs_active_bed60"] <= -19.5)
    row("Energy above 8 kHz, walkthrough", f"{r['hf_ratio_db']:.1f} dB of total", "< -35 dB", r["hf_ratio_db"] < -35)
    row("Energy above 8 kHz, idle bed", f"{r['hf_ratio_idle_db']:.1f} dB of total", "< -45 dB", r["hf_ratio_idle_db"] < -45)
    row("Median spectral frequency, walkthrough", f"{r['median_freq']:.0f} Hz", "warm (< 600 Hz)", r["median_freq"] < 600)
    row("Largest derivative jump / local RMS (click scan)", f"{r['click_ratio']:.1f}", "< 40", r["click_ratio"] < 40)
    row("Bed pitch drift (pad partial near 220 Hz, 180 s)", f"{r['drift_cents_per_s']:.4f} cents/s (span {r['drift_span_cents']:.2f} cents)", "0 cents/s", abs(r["drift_cents_per_s"]) < 0.05)
    lines.append(f"| Pad partial prominence over local noise | {r['pad_prominence_db']:.1f} dB | audible as a tone floor only if > 6 dB | info |")
    row("Bed spectral-centroid drift (180 s)", f"{r['centroid_slope_cents_per_s']:.3f} cents/s (range {r['centroid_range'][0]:.0f}-{r['centroid_range'][1]:.0f} Hz)", "about 0", abs(r["centroid_slope_cents_per_s"]) < 0.5)
    row("Safety compressor max gain reduction", f"{r['comp_max_gr_db']:.2f} dB", "rarely engaged", r["comp_max_gr_db"] < 6)
    row("Event timing vs 90 BPM eighth-note grid, max error", f"{r['grid_error_ms_max']:.2f} ms", "< 1 ms", r["grid_error_ms_max"] < 1)
    row("Spot sounds: same kind twice in a row (idle 60 s)", r["spot_repeats"], "0", r["spot_repeats"] == 0)
    lines += ["", "Spot kinds in the 60 s idle render: " + ", ".join(r["spot_trace_idle"]) + f". Gaps in seconds: {r['spot_gaps']}.", "", "## Loop seams (equal-power crossfaded loops)", "",
              "| Asset | Seam jump / 99.9th percentile jump | Level step across seam (0.5 s rms) | Pass |", "|---|---|---|---|"]
    for nm, ratio, step in r["loops"]:
        lines.append(f"| {nm} | {ratio:.2f} | {step:+.2f} dB | {'yes' if ratio < 3 and abs(step) < 2.0 else 'NO'} |")
    lines += ["", "## Event peaks before the master chain (dBFS, loudest voice, count in the 90 s walkthrough)", "", "| Event sound | Peak | Count |", "|---|---|---|"]
    for k, (pk, c) in sorted(r["event_peaks"].items()): lines.append(f"| {k} | {pk} | {c} |")
    lines += ["", f"Loudest event-only sample after the master chain: {r['event_only_peak_db']:.1f} dBFS. Brand target: event peaks about -6 dBFS; the bind is the one loud moment, the rest are deliberately lower so they sit with the bed.", "",
        "## What the offline model does not capture",
        "- The safety compressor is a 64-sample block model, not the browser's DynamicsCompressor.",
        "- The pointer swirl uses a fixed band in the render; live, the band centre follows pointer speed (260 to 1900 Hz).",
        "- Stereo panning uses a simple law, not the Web Audio StereoPanner.",
        "- Pad amplitude modulation is modelled multiplicatively.",
        "- Browser decoding of ogg or mp3 and the device speaker response are not modelled.",
        "- The render runs the shipped assets through the same params; the TypeScript was type-checked but not run in a browser by this builder.", "",
        "Previews for listening: notes/audio-previews/walkthrough-90s.ogg, bed-idle-60s.ogg, events-sampler.ogg.", ""]
    (HERE.parent / "METRICS.md").write_text("\n".join(lines))

if __name__ == "__main__":
    main()
