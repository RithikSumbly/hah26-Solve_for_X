// Numbers read right (two significant digits for small values, never "0.00" for something non-zero).

export { int, pct } from '../lib/numbers';

export const basename = (p?: string | null) => (p ? p.split(/[\\/]/).pop() || p : '');

export const short = (h?: string | null, n = 12) => (h ? h.slice(0, n) : 'n/a');

export function when(utc?: string): string {
  if (!utc) return 'n/a';
  const m = utc.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}:\d{2}:\d{2})/);
  if (!m) return utc;
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${m[4]} UTC, ${Number(m[3])} ${months[Number(m[2]) - 1]} ${m[1]}`;
}

export const plural = (n: number, one: string, many = one + 's') => (n === 1 ? one : many);

export function clock(d = new Date()): string {
  return d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

/** Light YAML colouring for a Sigma rule: keys in gold, everything else pearl. Escapes HTML. */
export function yamlHtml(y: string): string {
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return y.split('\n').map((line) => {
    const m = line.match(/^(\s*-?\s*)([A-Za-z_][\w|.-]*)(:)(.*)$/);
    if (!m) return esc(line);
    return `${esc(m[1])}<span class="k">${esc(m[2])}</span>${esc(m[3])}${esc(m[4])}`;
  }).join('\n');
}
