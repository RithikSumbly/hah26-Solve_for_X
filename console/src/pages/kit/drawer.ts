/**
 * The sheet that opens over the page (the certificate view): a dialog with a close button, Escape and a click on the backdrop
 * to close, focus moved in and returned to the opener. Extracted from certificate.ts; the markup and classes are unchanged.
 * `#sheet` is the container index.html already has.
 */
export function openDrawer(inner: string, opener: HTMLElement, o: { closeLabel?: string; cls?: string } = {}): { root: HTMLElement; close(): void } {
  const sheet = document.getElementById("sheet")!;
  const cls = o.cls ?? "report";
  sheet.innerHTML = `
    <article class="${cls}" tabindex="-1">
      <button class="close" aria-label="${o.closeLabel ?? "Close"}"><svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M3 3l10 10M13 3L3 13" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg></button>
      ${inner}
    </article>`;
  sheet.hidden = false;
  const onBack = (e: MouseEvent) => { if (e.target === sheet) close(); };
  const close = () => { sheet.hidden = true; sheet.innerHTML = ""; document.removeEventListener("keydown", onKey); sheet.removeEventListener("click", onBack); opener.focus(); };
  const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") close(); };
  document.addEventListener("keydown", onKey);
  sheet.querySelector<HTMLButtonElement>(".close")!.addEventListener("click", close);
  sheet.addEventListener("click", onBack);
  sheet.querySelector<HTMLElement>(`.${cls}`)!.focus();
  return { root: sheet, close };
}
