// A deliberate gesture for a consequential action: hold for 1.2 s (pointer, Enter or Space). Releasing early
// cancels. Under reduced motion a plain press confirms. Progress is traced in gold around the outline.

export function initHold(btn: HTMLButtonElement, reduced: boolean, onConfirm: () => void, ms = 1200) {
  let t0 = 0;
  let raf = 0;
  let active = false;
  const label = btn.querySelector('.commit-label') as HTMLElement | null;
  const set = (p: number) => btn.style.setProperty('--hold', p.toFixed(3));
  const stop = (done = false) => {
    active = false;
    cancelAnimationFrame(raf);
    if (!done) {
      const start = parseFloat(btn.style.getPropertyValue('--hold') || '0');
      const t1 = performance.now();
      const back = () => {
        const p = Math.max(0, start - (performance.now() - t1) / 300);
        set(p);
        if (p > 0) raf = requestAnimationFrame(back);
      };
      raf = requestAnimationFrame(back);
    }
  };
  const tick = () => {
    if (!active) return;
    const p = Math.min(1, (performance.now() - t0) / ms);
    set(p);
    if (p >= 1) {
      stop(true);
      set(1);
      onConfirm();
      return;
    }
    raf = requestAnimationFrame(tick);
  };
  const start = () => {
    if (btn.disabled || active) return;
    if (reduced) { onConfirm(); return; }
    active = true;
    t0 = performance.now();
    raf = requestAnimationFrame(tick);
  };
  btn.addEventListener('pointerdown', (e) => {
    e.preventDefault();
    try { btn.setPointerCapture(e.pointerId); } catch { /* synthetic or already released pointer */ }
    start();
  });
  btn.addEventListener('pointerup', () => { if (active) stop(); });
  btn.addEventListener('pointercancel', () => { if (active) stop(); });
  btn.addEventListener('lostpointercapture', () => { if (active) stop(); });
  let lastKey = 0;
  btn.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') lastKey = performance.now();
    if ((e.key === 'Enter' || e.key === ' ') && !e.repeat) { e.preventDefault(); start(); }
  });
  btn.addEventListener('keyup', (e) => {
    if (e.key === 'Enter' || e.key === ' ') lastKey = performance.now();
    if ((e.key === 'Enter' || e.key === ' ') && active) stop();
  });
  btn.addEventListener('click', (e) => {
    e.preventDefault();
    // a screen reader's activate (VoiceOver, NVDA, TalkBack) sends a lone click with no pointer or key
    // behind it and cannot hold; that activation is itself the deliberate act, so it confirms
    if (e.detail === 0 && !active && !btn.disabled && performance.now() - lastKey > 1500) onConfirm();
  });
  if (label && !reduced) btn.setAttribute('aria-description', 'Press and hold for about one second to approve');
}
