// Header controls, menu and the cell tooltip. All made of the world's material (BRAND.md §7).

import type { World, Cell } from '../gl/world';
import type { Director } from '../scenes/director';
import { setSound, soundOn, onSoundChange, soundAvailable, soundStir, soundHoverCell, soundEvent } from '../lib/sound';

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

export function initChrome(world: World | null, director: Director) {
  // the header scrim deepens only once copy can scroll beneath it, so the opening statement is never dimmed
  const bar = document.querySelector('.bar');
  const onScroll = () => bar?.classList.toggle('over', window.scrollY > 24);
  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();
  // a monospaced comma takes a full cell; in the display numerals it is tucked in so 1,193 reads as one number
  document.querySelectorAll<HTMLElement>('.hero-num, .giant-num .n').forEach((el) => {
    if (el.children.length || !el.textContent?.includes(',')) return;
    const parts = el.textContent.split(',');
    el.replaceChildren(...parts.flatMap((t, i) => {
      if (i === 0) return [document.createTextNode(t)];
      const sep = document.createElement('span');
      sep.className = 'sep';
      sep.textContent = ',';
      return [sep, document.createTextNode(t)];
    }));
  });
  // ---------------------------------------------------------------- sound: muted by default
  const toggle = $<HTMLButtonElement>('sound-toggle');
  const invite = $<HTMLButtonElement>('sound-invite');
  const reflect = (on: boolean) => {
    toggle.setAttribute('aria-pressed', String(on));
    toggle.setAttribute('aria-label', on ? 'Turn sound off' : 'Turn sound on');
    // the drop keeps its place (the opening does not jump); once heard it fades and leaves the tab order
    if (on && document.activeElement === invite) toggle.focus({ preventScroll: true });
    invite.classList.toggle('heard', on);
    if (!on) invite.classList.remove('falling');
  };
  reflect(soundOn());
  onSoundChange(reflect);
  if (!soundAvailable()) {
    toggle.hidden = true;
    invite.hidden = true;
  }
  toggle.addEventListener('click', () => void setSound(!soundOn()));
  // the Listen drop: tapping it lets the drop fall into the plasma, starts the bed and plays the droplet
  invite.addEventListener('click', () => {
    invite.classList.add('falling');
    if (world && !director.reduced) {
      const r = invite.querySelector('.drop-bead')!.getBoundingClientRect();
      world.inject(r.left + r.width / 2, r.top + r.height / 2, 0, 0.5, 46, 0, 60);
    }
    void setSound(true).then(() => window.setTimeout(() => soundEvent('candidate_born'), 120));
  });

  // ---------------------------------------------------------------- menu
  const menu = $<HTMLElement>('menu');
  const menuBtn = $<HTMLButtonElement>('menu-toggle');
  let lastFocus: HTMLElement | null = null;
  const setMenu = (open: boolean) => {
    menuBtn.setAttribute('aria-expanded', String(open));
    menuBtn.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    document.documentElement.classList.toggle('menu-open', open);
    if (open) {
      lastFocus = document.activeElement as HTMLElement;
      menu.hidden = false;
      director.menuWipe(menuBtn);
      requestAnimationFrame(() => menu.classList.add('open'));
      const cur = menu.querySelector<HTMLAnchorElement>(`a[href="#${director.activeSectionId}"]`);
      menu.querySelectorAll('a').forEach((a) => a.removeAttribute('aria-current'));
      cur?.setAttribute('aria-current', 'true');
      (cur || menu.querySelector('a'))?.focus({ preventScroll: true });
    } else {
      menu.classList.remove('open');
      window.setTimeout(() => { if (menuBtn.getAttribute('aria-expanded') === 'false') menu.hidden = true; }, 600);
      lastFocus?.focus({ preventScroll: true });
    }
  };
  menuBtn.addEventListener('click', () => setMenu(menuBtn.getAttribute('aria-expanded') !== 'true'));
  menu.addEventListener('click', (e) => {
    const a = (e.target as HTMLElement).closest('a');
    if (a && a.getAttribute('href')?.startsWith('#')) {
      e.preventDefault();
      const target = document.querySelector(a.getAttribute('href')!);
      setMenu(false);
      target?.scrollIntoView({ behavior: director.reduced ? 'auto' : 'smooth', block: 'start' });
      // keyboard and screen reader users land in the scene they chose, not back on the menu button
      const head = target?.querySelector<HTMLElement>('h1, h2') || (target as HTMLElement | null);
      if (head) { head.tabIndex = -1; head.focus({ preventScroll: true }); }
    }
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && menuBtn.getAttribute('aria-expanded') === 'true') setMenu(false);
    if (e.key === 'Tab' && !menu.hidden && menu.classList.contains('open')) {
      // the open menu covers the page: Tab cycles the header (still visible above it) and the menu's links
      const items = [...document.querySelectorAll<HTMLElement>('#bar a, #bar button'), ...menu.querySelectorAll<HTMLElement>('a')]
        .filter((el) => !el.hidden && el.getClientRects().length > 0);
      const i = items.indexOf(document.activeElement as HTMLElement);
      e.preventDefault();
      const n = items.length;
      items[i < 0 ? 0 : (i + (e.shiftKey ? n - 1 : 1)) % n].focus();
    }
  });

  // ---------------------------------------------------------------- cell tooltip: the real command line
  if (!world) return;
  const tip = $<HTMLElement>('cell-tip');
  const tImage = tip.querySelector('[data-bind="tip.image"]') as HTMLElement;
  const tCmd = tip.querySelector('[data-bind="tip.cmd"]') as HTMLElement;
  const tMeta = tip.querySelector('[data-bind="tip.meta"]') as HTMLElement;
  let shown: Cell | null = null;
  let hideT = 0;
  world.onHover = (c) => {
    if (c) {
      window.clearTimeout(hideT);
      shown = c;
      const img = c.ev.image.split(/[\\/]/).pop() || c.ev.image;
      tImage.textContent = img;
      tCmd.textContent = c.ev.commandLine;
      const parent = c.ev.parentImage ? (c.ev.parentImage.split(/[\\/]/).pop() || '') : '';
      tMeta.textContent = [parent && `parent ${parent}`, c.ev.user, c.ev.utc].filter(Boolean).join('  ·  ');
      tip.hidden = false;
      requestAnimationFrame(() => tip.classList.add('show'));
      soundHoverCell();
    } else {
      tip.classList.remove('show');
      hideT = window.setTimeout(() => { tip.hidden = true; shown = null; }, 260);
    }
  };
  world.onStir = (s) => soundStir(s);
  const place = () => {
    if (shown && !tip.hidden) {
      const w = tip.offsetWidth, h = tip.offsetHeight;
      let x = shown.x + shown.r + 16;
      let y = shown.y - h / 2;
      if (x + w > window.innerWidth - 16) x = shown.x - shown.r - 16 - w;
      x = Math.max(16, Math.min(window.innerWidth - 16 - w, x));
      y = Math.max(72, Math.min(window.innerHeight - 16 - h, y));
      tip.style.setProperty('--tx', `${x.toFixed(1)}px`);
      tip.style.setProperty('--ty', `${y.toFixed(1)}px`);
    }
    requestAnimationFrame(place);
  };
  requestAnimationFrame(place);
  // touch: a tap on the plasma selects the nearest cell
  window.addEventListener('pointerdown', (e) => {
    if (e.pointerType !== 'touch') return;
    const t = e.target as HTMLElement;
    if (t.closest('button, a, textarea, input, details, .copy')) return;
    world.pointer.inside = true;
  }, { passive: true });
}
