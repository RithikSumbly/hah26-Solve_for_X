/**
 * The template for a feature. Copy this folder to `server/src/features/<name>/` (lowercase letters and digits), rename every
 * `example`, delete what you do not use. Folders whose name starts with `_` load only when MITHRIDATE_FEATURES_EXAMPLE=1 (the
 * tests set it); a production deployment never loads them.
 *
 * It shows each piece once: a migration, a read route, a write route that records in the ledger, an event handler and a job.
 */
import { defineFeature } from "../runtime.ts";

export default defineFeature({
  name: "example",
  version: "0.1.0",
  requires: [],
  ledgerKinds: ["example.note_added"],
  migrations: "migrations",
  config: { maxNotes: { type: "int", default: 100, min: 1, max: 10_000 } },
  register(ctx) {
    const noteItem = {
      type: "object", additionalProperties: false, required: ["id", "body", "created_at"],
      properties: { id: { type: "string" }, body: { type: "string" }, created_at: { type: "string" } },
    } as const;
    ctx.route({
      method: "GET", url: "/v1/example/notes", role: "viewer",
      schema: { summary: "List this tenant's notes", response: { 200: { type: "object", additionalProperties: false, required: ["notes"], properties: { notes: { type: "array", items: noteItem } } } } },
      handler(req) {
        const rows = ctx.db.prepare("SELECT id, body, created_at FROM example_notes WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?").all(ctx.tenant(req), ctx.cfg.maxNotes);
        return { notes: rows };
      },
    });
    ctx.route({
      method: "POST", url: "/v1/example/notes", role: "analyst",
      schema: {
        summary: "Add a note (analyst)",
        body: { type: "object", additionalProperties: false, required: ["body"], properties: { body: { type: "string", minLength: 1, maxLength: 500 } } },
        response: { 201: noteItem },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        const body = (req.body as { body: string }).body;
        const note = { id: `note_${Math.random().toString(16).slice(2, 14).padEnd(12, "0")}`, body, created_at: new Date().toISOString() };
        // The write and its ledger entry commit together or not at all.
        ctx.store.tx(() => {
          ctx.db.prepare("INSERT INTO example_notes (tenant_id, id, body, created_at) VALUES (?,?,?,?)").run(ctx.tenant(req), note.id, note.body, note.created_at);
          ctx.record(p, "example.note_added", note.id, { length: body.length });
        });
        reply.status(201);
        return note;
      },
    });
    ctx.bus.on("events.ingested", () => { /* react to the core: idempotent by event id, after commit */ });
    ctx.jobs.every("tidy", 3600, () => { /* periodic work; `{ heavy: true }` for a scan, which runs one at a time */ });
  },
});
