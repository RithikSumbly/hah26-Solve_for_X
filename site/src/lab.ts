// Development lab (?lab=hero on the dev server only): the hero on real SigmaHQ rules, to settle the material
// and test the paratope encoding. Keys: 1 2 3 switch direction a b c, n next rule, p previous, o outline.

import type { World } from './gl/world';
import { layoutY, conditionsFromYaml } from './gl/antibody-geom';
import type { YInstance, HeroDir } from './gl/antibody';

export async function runLab(world: World) {
  const r = await fetch(new URL('./rules/sigmahq.json', location.href).href);
  const bundle = (await r.json()) as { files: { name: string; yaml: string }[] };
  const picks = [
    'proc_creation_win_powershell_encode',
    'proc_creation_win_certutil_download',
    'proc_creation_win_mshta_susp_execution',
    'proc_creation_win_regsvr32_susp_parent',
    'proc_creation_win_schtasks_creation',
    'proc_creation_win_wmic_recon_process',
    'proc_creation_win_vssadmin_delete_shadow',
    'proc_creation_win_rundll32_mshtml_runhtmlapplication',
  ];
  const files = bundle.files.filter((f) => picks.some((p) => f.name.startsWith(p)));
  const pool = files.length ? files : bundle.files.slice(0, 8);
  let i = 0;
  const panel = document.createElement('pre');
  panel.style.cssText = 'position:fixed;left:16px;bottom:28px;z-index:60;max-width:44vw;font:11px/1.5 var(--font-mono);color:var(--ivory-2);white-space:pre-wrap;pointer-events:none;margin:0';
  document.body.appendChild(panel);
  const y: YInstance = {
    geom: layoutY([]), x: 0, y: 0, scale: 1, angle: 0, growth: 1, dissolve: 0, fill: 1, alpha: 1,
    highlight: -1, highlightAmt: 0, glow: 0, loopGrowth: 1, seed: 1.7, sway: 1,
  };
  const place = () => {
    const W = innerWidth, H = innerHeight;
    const h = W < 760 ? H * 0.34 : Math.min(H * 0.62, W * 0.42);
    y.x = W < 760 ? W * 0.5 : W * 0.66;
    y.y = W < 760 ? H * 0.32 : H * 0.56;
    y.scale = h / 1.15;
  };
  const show = () => {
    const f = pool[i % pool.length];
    const conds = conditionsFromYaml(f.yaml);
    y.geom = layoutY(conds, f.name);
    panel.textContent = `${f.name}\n` + conds.map((c) => `${c.field}${c.modifier ? '|' + c.modifier : ''}: ${c.value}`).join('\n');
  };
  place();
  show();
  addEventListener('resize', place);
  addEventListener('keydown', (e) => {
    if (e.key === 'n') { i++; show(); }
    if (e.key === 'p') { i = (i + pool.length - 1) % pool.length; show(); }
    if (e.key === 'o') y.fill = y.fill > 0.5 ? 0 : 1;
    if (['1', '2', '3'].includes(e.key)) world.setHeroDir((['a', 'b', 'c'] as HeroDir[])[Number(e.key) - 1]);
    if (e.key === 'g') { y.growth = 0; }
    if (e.key === 'd') { y.dissolve = y.dissolve > 0.5 ? 0 : 1; }
  });
  const prev = world.onFrame;
  world.onFrame = (dt, now) => {
    prev?.(dt, now);
    y.growth = Math.min(1, y.growth + dt * 0.5);
    world.ys = [...world.ys, y];
    world.obstacles = [...world.obstacles, { x: y.x, y: y.y - y.scale * 0.15, r: y.scale * 0.55 }];
  };
  (window as unknown as { __lab: unknown }).__lab = { y, next: () => { i++; show(); }, pool };
}
