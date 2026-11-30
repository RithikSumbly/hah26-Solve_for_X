/// <reference types="vite/client" />
interface ImportMetaEnv {
  /** "session": calls go straight to /v1 with the session cookie (api.ts). Default "proxy". */
  readonly VITE_API_MODE?: string;
  /** "1": register the template page folders whose name starts with _. */
  readonly VITE_PAGES_EXAMPLE?: string;
}
