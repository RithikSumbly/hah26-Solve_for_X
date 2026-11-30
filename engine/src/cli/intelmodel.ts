// The intel model step uses the engine's existing provider selection (environment variables only).
import { selectModelProvider, type ModelProvider } from "../proposers/model.ts";

export function modelProposerForIntel(env: Record<string, string | undefined>): ModelProvider | null {
  return selectModelProvider(env);
}
