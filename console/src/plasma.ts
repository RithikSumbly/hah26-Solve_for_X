/**
 * The ground: warm plasma at rest, a few pearl cells drifting with viscous damping. Drawn small and scaled up,
 * at about 30 frames a second, and still under reduced motion. It carries no data and no meaning.
 */
export function startPlasma(canvas: HTMLCanvasElement) {
  const ctx = canvas.getContext("2d", { alpha: false });
  if (!ctx) return;
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const SCALE = 0.25;
  let w = 0, h = 0;
  const resize = () => {
    w = Math.max(1, Math.round(innerWidth * SCALE));
    h = Math.max(1, Math.round(innerHeight * SCALE));
    canvas.width = w; canvas.height = h;
  };
  resize();
  addEventListener("resize", resize);
  let seed = 7;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const blobs = Array.from({ length: 5 }, (_, i) => ({ x: rnd(), y: rnd(), r: 0.35 + rnd() * 0.3, s: 0.00004 + rnd() * 0.00005, p: i * 1.7, c: i % 2 ? "56,32,43" : "42,21,32" }));
  const cells = Array.from({ length: 14 }, () => ({ x: rnd(), y: rnd(), r: 1.2 + rnd() * 2.2, vx: (rnd() - 0.5) * 0.00004, vy: (rnd() - 0.5) * 0.00003, a: 0.035 + rnd() * 0.05 }));
  let last = 0;
  const frame = (t: number) => {
    if (!still) requestAnimationFrame(frame);
    if (t - last < 33 && !still) return;
    const dt = Math.min(64, t - last || 16);
    last = t;
    ctx.fillStyle = "#140B10";
    ctx.fillRect(0, 0, w, h);
    for (const b of blobs) {
      const x = (b.x + Math.sin(t * b.s + b.p) * 0.12) * w;
      const y = (b.y + Math.cos(t * b.s * 0.8 + b.p) * 0.1) * h;
      const r = b.r * Math.max(w, h);
      const g = ctx.createRadialGradient(x, y, 0, x, y, r);
      g.addColorStop(0, `rgba(${b.c},0.55)`);
      g.addColorStop(1, `rgba(${b.c},0)`);
      ctx.fillStyle = g;
      ctx.fillRect(0, 0, w, h);
    }
    for (const c of cells) {
      c.x = (c.x + c.vx * dt + 1) % 1;
      c.y = (c.y + c.vy * dt + 1) % 1;
      ctx.beginPath();
      ctx.arc(c.x * w, c.y * h, c.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(234,223,216,${c.a})`;
      ctx.fill();
    }
  };
  requestAnimationFrame(frame);
}
