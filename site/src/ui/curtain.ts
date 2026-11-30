// The loader: one drop of gold diffusing into plasma; progress is the diffusion radius (BRAND.md §8).

export class Curtain {
  private el = document.getElementById('curtain')!;
  private halo = this.el.querySelector('.drop-halo') as SVGCircleElement;
  private core = this.el.querySelector('.drop-core') as SVGCircleElement;
  private line = document.getElementById('curtain-line')!;
  private disp = this.el.querySelector('feDisplacementMap');
  private progress = 0;
  private shown = performance.now();
  lifted = false;

  set(stage: string, fraction: number) {
    if (this.lifted) return;
    this.progress = Math.max(this.progress, Math.min(1, fraction));
    this.line.textContent = stage;
    const r = 8 + this.progress * 88;
    this.halo.setAttribute('r', r.toFixed(1));
    this.core.setAttribute('r', (5 + this.progress * 3).toFixed(1));
    this.core.style.opacity = String(1 - this.progress * 0.6);
    // the further it has spread, the more the current has drawn it into wisps
    this.disp?.setAttribute('scale', (8 + this.progress * 30).toFixed(1));
  }

  lift(after = 0) {
    if (this.lifted) return;
    const wait = Math.max(after, 700 - (performance.now() - this.shown));
    window.setTimeout(() => {
      this.set(this.line.textContent || '', 1);
      this.lifted = true;
      this.el.classList.add('lift');
      this.el.setAttribute('aria-busy', 'false');
    }, wait);
  }
}
