import { esc } from "./text.ts";

/** The small status label (`.tag`): kind picks the colour class (`enforce`, `canary`, `shadow`, `foreign`, or none). */
export const badge = (kind: string, text: string) => `<span class="tag ${esc(kind)}"><i></i>${esc(text)}</span>`;
