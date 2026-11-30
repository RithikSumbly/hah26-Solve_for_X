/**
 * Hold to confirm, and the step-up call that goes with it. The control is the one the approvals page has always used (the
 * gold outline that fills while held); `installHold` in pages/actions.ts is its event delegate. Extracted unchanged.
 *
 * Step-up: today nothing asks a person to prove presence again, so `stepUp()` resolves at once with no header. When the
 * identity feature lands it installs a provider with `setStepUpProvider`; every confirm then calls it first and sends what it
 * returns (`x-stepup`) with the action. A caller never needs to change.
 */
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

export function holdButton(rule: string, label: string, cannot: string): string {
  return `<button class="commit" data-hold="approve" data-rule="${rule}" ${cannot ? `disabled aria-describedby="hold-hint-${rule}"` : ""} ${reduced ? "" : 'aria-description="Press and hold for about one and a half seconds, or hold Enter or Space, to approve"'}><span class="fill"></span><span>${label}</span></button>`;
}

export interface StepUpRequest { action: string; target: string; /** sha256 of what is being confirmed, so a confirmation cannot be replayed on something else. */ bind?: string }
export type StepUpProvider = (r: StepUpRequest) => Promise<{ headers: Record<string, string> } | { refused: string }>;
let provider: StepUpProvider | null = null;
export function setStepUpProvider(p: StepUpProvider | null): void { provider = p; }

/** The headers to send with a confirmed action: none until a provider is installed. A refusal is the person's words, not an exception. */
export async function stepUp(r: StepUpRequest): Promise<{ headers: Record<string, string> } | { refused: string }> {
  return provider ? provider(r) : { headers: {} };
}
