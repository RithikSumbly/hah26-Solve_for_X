"""Deterministic asset processing for Mithridate sound.
Reads raw CC0 previews from site/audio-src, writes ogg + mp3 to site/public/audio.
Run: uv run --with numpy --with scipy --with soundfile --with pyloudnorm --with lameenc python process.py
"""
import json, hashlib, pathlib, numpy as np, soundfile as sf, pyloudnorm as pyln, lameenc
from scipy import signal

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = ROOT / "audio-src"
OUT = ROOT / "public" / "audio"
OUT.mkdir(parents=True, exist_ok=True)
SR = 44100
rng = np.random.default_rng(1109)

def load(name, sr=SR):
    x, s = sf.read(SRC / name, dtype="float64", always_2d=True)
    if s != sr:
        g = np.gcd(s, sr)
        x = signal.resample_poly(x, sr // g, s // g, axis=0)
    return x

def sos_f(x, sos):
    return signal.sosfiltfilt(sos, x, axis=0)

def hp(x, f, o=2): return sos_f(x, signal.butter(o, f, "hp", fs=SR, output="sos"))
def lp(x, f, o=4): return sos_f(x, signal.butter(o, f, "lp", fs=SR, output="sos"))
def bp(x, lo, hi, o=2): return sos_f(x, signal.butter(o, [lo, hi], "bp", fs=SR, output="sos"))

def dehum(x, fund=(50, 60), n=5, q=30):
    for f0 in fund:
        for k in range(1, n + 1):
            f = f0 * k
            if f < SR / 2 - 100:
                b, a = signal.iirnotch(f, q, fs=SR)
                x = signal.filtfilt(b, a, x, axis=0)
    return x

def lufs(x):
    m = pyln.Meter(SR)
    return m.integrated_loudness(x if x.shape[1] > 1 else x[:, [0]])

def norm_lufs(x, target):
    l = lufs(x)
    return x * 10 ** ((target - l) / 20)

def norm_peak(x, db=-6):
    return x * 10 ** (db / 20) / (np.abs(x).max() + 1e-12)

def stable_window(x, sec, lo=0.0, hi=None):
    """window with the smallest swing in 0.5 s rms (dB) and not silent"""
    m = x.mean(1); n = int(0.5 * SR)
    r = 20 * np.log10(np.array([np.sqrt(np.mean(m[i:i + n] ** 2)) + 1e-9 for i in range(0, len(m) - n, n)]))
    w = int(sec / 0.5); best = None
    a0 = int(lo / 0.5); a1 = (len(r) - w) if hi is None else int(hi / 0.5) - w
    for i in range(a0, a1):
        seg = r[i:i + w]
        if seg.min() < -55: continue
        s = seg.max() - seg.min() + 0.2 * (seg.mean() < -48)
        if best is None or s < best[0]: best = (s, i)
    i = best[1] * n
    return x[i:i + int(sec * SR)], best[1] * 0.5

def fade(x, a=0.004, b=0.02):
    x = x.copy(); na, nb = int(a * SR), int(b * SR)
    x[:na] *= np.linspace(0, 1, na)[:, None] ** 1
    x[-nb:] *= np.cos(np.linspace(0, np.pi / 2, nb))[:, None]
    return x

def make_loop(x, xf):
    """equal-power crossfade of tail into head; returns len(x)-xf samples whose end flows into its start"""
    n = int(xf * SR)
    t = np.linspace(0, np.pi / 2, n)[:, None]
    head, tail = x[:n], x[-n:]
    body = x[n:-n] if len(x) > 2 * n else x[:0]
    # blend region: tail fades out, head fades in -> placed at the start of the loop
    blend = tail * np.cos(t) + head * np.sin(t)
    return np.concatenate([blend, x[n:-n] if len(x) > 2 * n else x[n:len(x) - n]], 0)

def active_slice(x, thr_db=-38, pre=0.01, post=0.6, maxlen=1.6):
    m = np.abs(x).max(1)
    idx = np.where(m > 10 ** (thr_db / 20) * m.max())[0]
    a = max(idx[0] - int(pre * SR), 0); b = min(idx[-1] + int(post * SR), len(x))
    return x[a:min(b, a + int(maxlen * SR))]

def slice_events(x, n_max, min_gap=0.25, thr=0.12, lens=(0.12, 0.9)):
    env = np.abs(x).max(1)
    k = int(0.005 * SR)
    env = np.convolve(env, np.ones(k) / k, "same")
    thr_v = thr * env.max(); out = []; i = 0
    while i < len(env) and len(out) < 60:
        if env[i] > thr_v:
            a = max(i - int(0.01 * SR), 0)
            # end when envelope under 4% of its segment peak for 60 ms
            j = i + int(lens[0] * SR); pk = env[i:i + int(0.4 * SR)].max()
            while j < min(len(env), i + int(lens[1] * SR)) and env[j] > 0.04 * pk: j += 1
            out.append((a, j)); i = j + int(min_gap * SR)
        else: i += 1
    return [x[a:b] for a, b in out]

def tame(x, f): return lp(x, f, 4)

def write_ogg_mp3(name, x, ogg_q=0.35, mp3_kbps=80):
    x = np.clip(x, -1, 1)
    ch = x.shape[1]
    f = sf.SoundFile(OUT / f"{name}.ogg", "w", SR, ch, format="OGG", subtype="VORBIS")
    try: f.compression_level = ogg_q
    except Exception: pass
    f.write(x.astype(np.float32)); f.close()
    enc = lameenc.Encoder(); enc.set_bit_rate(mp3_kbps); enc.set_in_sample_rate(SR)
    enc.set_channels(ch); enc.set_quality(2); enc.set_out_sample_rate(SR)
    pcm = (x * 32767).astype("<i2")
    data = enc.encode(pcm.tobytes()) + enc.flush()
    (OUT / f"{name}.mp3").write_bytes(data)

manifest = {}
def emit(name, x, kind, src, **kw):
    x = np.nan_to_num(x)
    dc = float(np.abs(x.mean(0)).max())
    write_ogg_mp3(name, x, **{k: kw[k] for k in ("ogg_q", "mp3_kbps") if k in kw})
    info = dict(kind=kind, source=src, channels=int(x.shape[1]), seconds=round(len(x) / SR, 3),
                peak_db=float(round(20 * np.log10(np.abs(x).max() + 1e-12), 2)), dc=round(dc, 6))
    try: info["lufs"] = float(round(lufs(x), 2))
    except Exception: pass
    info.update({k: v for k, v in kw.items() if k not in ("ogg_q", "mp3_kbps")})
    manifest[name] = info
    print(name, info)

S_AMB, S_MOV, S_AIR, S_BUB = "482167", "484187", "234918", "395556"
S_GL1, S_GL2, S_DRIP, S_DROP, S_VISC = "404477", "738633", "22438", "425209", "315931"

# ---- bed: water A and B (two disjoint windows of the hydrophone ambience, decorrelated)
x = load("482167_4838691.ogg")
w, t0 = stable_window(x, 36, 4, 62)
w = hp(dehum(w), 35); w = tame(w, 4200)
w = make_loop(norm_lufs(w, -30), 2.5)
emit("bed_water_a", w, "bed", S_AMB, loop=True, window_start=float(t0), ogg_q=0.2, mp3_kbps=64)
w, t0 = stable_window(x, 24, 64, 119)
w = hp(dehum(w), 40); w = tame(w, 2600)
w = make_loop(norm_lufs(w, -30), 2.0)
emit("bed_water_b", w, "bed", S_AMB, loop=True, window_start=float(t0), ogg_q=0.2, mp3_kbps=64)

# ---- bed: warm room tone from aircon hum (de-hummed, stripped of its tone, kept as air body)
x = load("234918_3463736.ogg")
w, t0 = stable_window(x, 24, 2, 55)
w = hp(dehum(w, n=6, q=12), 45); w = lp(w, 1500, 4)
w = make_loop(norm_lufs(w, -30), 2.5)
emit("bed_room", w, "bed", S_AIR, loop=True, window_start=t0, ogg_q=0.2, mp3_kbps=64)

# ---- foley: swirl = livelier band of the same ambience, seamless loop
x = load("482167_4838691.ogg")
w, t0 = stable_window(x, 12, 4, 119)
w = hp(w, 160); w = bp(w, 180, 3000)
w = make_loop(norm_lufs(w, -26), 1.5)
emit("swirl", w, "foley", S_AMB, loop=True, window_start=float(t0), ogg_q=0.2, mp3_kbps=64)

# ---- pressure shifts: the loud second of each movement burst, attack softened
xm = load("484187_4838691.ogg"); mm = xm.mean(1)
cand = []
for i in range(0, len(mm) - SR * 2, SR * 3):
    seg = mm[i:i + SR * 3]; k = np.argmax(np.abs(seg) > 0.15 * np.abs(seg).max())
    cand.append((float(np.abs(seg).max()), i + int(k)))
cand = sorted(cand, reverse=True)[2:5]
for j, (_, i) in enumerate(cand):
    s = xm[i:i + int(1.6 * SR)]
    s = tame(hp(s, 60), 2400)
    s = s * np.minimum(np.arange(len(s)) / (0.35 * SR), 1)[:, None] ** 1.5
    s = fade(s, 0.0, 0.5)
    emit(f"swish_{j+1}", norm_peak(s, -8), "oneshot", S_MOV, ogg_q=0.25, mp3_kbps=64)

# ---- bubbles: slice single bubbles from the decanter recording
x = load("395556_2247456.ogg")
x = hp(x, 60)
sl = slice_events(x, 8, min_gap=0.15, thr=0.1, lens=(0.15, 1.0))
sl = sorted(sl, key=lambda s: -len(s))[:6]
for i, s in enumerate(sl):
    s = tame(fade(s, 0.003, 0.05), 3800)
    emit(f"bubble_{i+1}", norm_peak(s, -8), "oneshot", S_BUB, ogg_q=0.3, mp3_kbps=64)

# ---- glass ampoule clinks
x = load("404477_5200244.ogg"); x = active_slice(x, -50, maxlen=1.2)
x = tame(hp(x, 300), 8500)
emit("glass_a", norm_peak(fade(x, 0.001, 0.15), -6), "oneshot", S_GL1, ogg_q=0.35, mp3_kbps=80)
x = load("738633_14861700.ogg"); x = active_slice(x, -50, maxlen=1.0)
x = tame(hp(x, 300), 5200)
emit("glass_b", norm_peak(fade(x, 0.001, 0.12), -6), "oneshot", S_GL2, ogg_q=0.35, mp3_kbps=80)

# ---- drops
x = load("22438_120830.ogg"); x = active_slice(x, -45, maxlen=1.6)
x = tame(hp(x, 120), 3400)
emit("drop_a", norm_peak(fade(x, 0.002, 0.2), -6), "oneshot", S_DRIP, ogg_q=0.3, mp3_kbps=64)
x = load("425209_8520270.ogg"); x = active_slice(x, -45, maxlen=0.8)
x = tame(hp(x, 120), 3400)
emit("drop_b", norm_peak(fade(x, 0.002, 0.12), -6), "oneshot", S_DROP, ogg_q=0.3, mp3_kbps=64)
x = load("315931_4557960.ogg"); x = active_slice(x, -45, maxlen=0.9)
x = tame(hp(x, 60), 2600)
emit("viscous", norm_peak(fade(x, 0.003, 0.12), -5), "oneshot", S_VISC, ogg_q=0.3, mp3_kbps=64)

# ---- generated impulse response: small warm space (not a recording), RT60 ~1.5 s, damped highs
def ir():
    n = int(1.9 * SR); t = np.arange(n) / SR
    out = np.zeros((n, 2))
    for c in range(2):
        noise = rng.standard_normal(n)
        # progressive damping: blend of low-passed copies over time
        y = np.zeros(n); seg = 2048
        for k in range(0, n, seg):
            fc = max(4200 * np.exp(-1.7 * k / SR), 380)
            sos = signal.butter(2, fc, "lp", fs=SR, output="sos")
            y[k:k + seg] = signal.sosfilt(sos, noise[k:k + seg] if k == 0 else noise[k - 256:k + seg])[-len(y[k:k + seg]):]
        env = np.exp(-6.9 * t / 1.5)
        y *= env
        # sparse early reflections
        for d in rng.uniform(0.007, 0.06, 9):
            y[int(d * SR)] += rng.uniform(-0.8, 0.8) * 0.5
        y[int(0.0004 * SR)] += 0.0
        out[:, c] = y
    out = hp(out, 70, 2)
    out *= np.hanning(2 * len(out))[len(out):][:, None] ** 0.1
    out /= np.sqrt((out ** 2).sum(0)).max()
    return out
irx = ir()
irx = irx / np.abs(irx).max() * 0.9
emit("ir_warm", irx, "ir", "generated by tools/process.py (seed 1109)", ogg_q=0.3, mp3_kbps=64)

(OUT / "manifest.json").write_text(json.dumps(manifest, indent=1))
(SRC / "MANIFEST.json").write_text(json.dumps(manifest, indent=1))
tot = sum(p.stat().st_size for p in OUT.glob("*.ogg")); tm = sum(p.stat().st_size for p in OUT.glob("*.mp3"))
print("ogg bytes", tot, "mp3 bytes", tm, "total", tot + tm)
