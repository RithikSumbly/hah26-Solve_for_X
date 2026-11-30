// The build-time facts the page's code reads at run time (scripts/facts.ts, runtimeFacts). Every number the
// page prints from the bench is prerendered into index.html instead (data-fact spans), so this module only
// carries what the code needs: the release key, the bench's response seed, the per-file rows that name the
// release certificates, and the variant the bench found. The digest lets check-numbers find it in the bundle.
declare module 'virtual:engine-facts' {
  const facts: {
    publicKey: { alg: string; publicKey: string; keyId: string } | null;
    summary: { seed: number; engine: string | null; generatedAt: string | null };
    rows: { file: string; technique: string | null; verdict: string; seedProgram: string | null; ruleId: string | null; certificate: string | null }[];
    variant: { certificate: string; eventId: string; parentId: string; family: string; seed: number; file: string; verdict: string | null } | null;
    digest: string;
  };
  export default facts;
}
