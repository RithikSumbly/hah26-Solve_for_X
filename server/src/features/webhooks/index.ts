/**
 * Webhook deliveries: the first feature built through the seam. It reads the core's outbox (`webhook_outbox`, read only) and sends
 * one test delivery through the facade. It has no tables of its own, so it has no migrations.
 */
import { ServiceError, defineFeature } from "../runtime.ts";

const STATES = ["pending", "sending", "delivered", "failed", "dropped"] as const;
/** One analyst can queue this many tests a minute. A test is a lane-0 notification that is retried until it is taken. */
const TESTS_PER_MINUTE = 5;

const deliveryItem = {
  type: "object", additionalProperties: false,
  required: ["id", "kind", "created_at", "attempts", "state", "last_status", "next_attempt_at"],
  properties: {
    id: { type: "string" }, kind: { type: "string" }, created_at: { type: "string" }, attempts: { type: "integer" },
    state: { type: "string", enum: [...STATES] },
    last_status: { type: ["integer", "null"], description: "HTTP status of the last attempt, null before any answer." },
    next_attempt_at: { type: ["string", "null"], description: "When the next attempt is due; null once delivered or failed." },
  },
} as const;

export default defineFeature({
  name: "webhooks",
  version: "1.0.0",
  requires: [],
  ledgerKinds: ["webhooks.test_sent"],
  register(ctx) {
    ctx.route({
      method: "GET", url: "/v1/webhooks/deliveries", role: "viewer",
      schema: {
        summary: "Webhook deliveries, newest first (no bodies, no secrets)",
        description: "The durable outbox as the dispatcher sees it: state, attempts, the last HTTP status and when the next attempt is due. A delivery's body and the webhook address are never returned.",
        querystring: { type: "object", additionalProperties: false, properties: { limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, state: { type: "string", enum: [...STATES] }, cursor: { type: "string", maxLength: 40 } } },
        response: {
          200: {
            type: "object", additionalProperties: false, required: ["deliveries", "enabled", "next_cursor"],
            properties: { deliveries: { type: "array", items: deliveryItem }, enabled: { type: "boolean" }, next_cursor: { type: ["string", "null"] } },
          },
        },
      },
      handler(req) {
        const q = req.query as { limit?: number; state?: string; cursor?: string };
        const limit = q.limit ?? 50;
        let before = Number.MAX_SAFE_INTEGER;
        if (q.cursor) {
          const n = Number(Buffer.from(q.cursor, "base64url").toString("utf8"));
          if (!Number.isInteger(n) || n < 1) throw new ServiceError(400, "rejected", "Rejected. The cursor is not one this service issued.");
          before = n;
        }
        const rows = ctx.db.prepare(
          `SELECT seq, delivery_id, kind, created_at, attempts, status, http_status, next_attempt_at FROM webhook_outbox WHERE seq < ?${q.state ? " AND status = ?" : ""} ORDER BY seq DESC LIMIT ?`,
        ).all(...(q.state ? [before, q.state, limit + 1] : [before, limit + 1])) as { seq: number; delivery_id: string; kind: string; created_at: string; attempts: number; status: string; http_status: number | null; next_attempt_at: number }[];
        const page = rows.slice(0, limit);
        return {
          deliveries: page.map((r) => ({
            id: r.delivery_id, kind: r.kind, created_at: r.created_at, attempts: r.attempts, state: r.status,
            last_status: r.http_status, next_attempt_at: r.status === "pending" ? new Date(r.next_attempt_at).toISOString() : null,
          })),
          enabled: ctx.facade.webhookEnabled,
          next_cursor: rows.length > limit ? Buffer.from(String(page[page.length - 1]!.seq)).toString("base64url") : null,
        };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/webhooks/test", role: "analyst",
      schema: {
        summary: "Send one signed test delivery to the configured webhook (analyst)",
        description: `Queues a \`webhooks.test\` notification through the same outbox, signature and retries as every other delivery, and records who sent it in the ledger. Refused when no webhook address and secret are configured, and always refused (403) in the public sandbox, which makes no outbound network calls. At most ${TESTS_PER_MINUTE} a minute.`,
        body: { type: "object", additionalProperties: false, properties: { reason: { type: "string", maxLength: 200 } } },
        response: { 202: { type: "object", additionalProperties: false, required: ["delivery_id", "state"], properties: { delivery_id: { type: "string" }, state: { type: "string" } } } },
      },
      async handler(req, reply) {
        const p = ctx.principal(req);
        const reason = ((req.body ?? {}) as { reason?: string }).reason?.trim() || null;
        if (ctx.coreConfig.sandbox) {
          reply.status(403);
          return reply.send({ error: { code: "sandbox_no_outbound", message: "Not sent. The public sandbox makes no outbound network calls, so no webhook is delivered. Run your own copy to test webhooks.", request_id: req.id } });
        }
        if (!ctx.facade.webhookEnabled) {
          reply.status(409);
          return reply.send({ error: { code: "webhook_not_configured", message: "Not sent. No webhook is configured. An operator sets MITHRIDATE_WEBHOOK_URL and MITHRIDATE_WEBHOOK_SECRET in the service's environment.", request_id: req.id } });
        }
        const since = new Date(Date.now() - 60_000).toISOString();
        const recent = (ctx.db.prepare("SELECT COUNT(*) c FROM webhook_outbox WHERE kind = 'webhooks.test' AND created_at > ?").get(since) as { c: number }).c;
        if (recent >= TESTS_PER_MINUTE) {
          reply.status(429).header("retry-after", "30");
          return reply.send({ error: { code: "rate_limited", message: `Not sent. ${TESTS_PER_MINUTE} test deliveries went out in the last minute. Wait 30 s.`, request_id: req.id } });
        }
        const id = ctx.store.tx(() => {
          const did = ctx.facade.notify("webhooks", "webhooks.test", { message: "Mithridate test delivery. Nothing is wrong.", requested_by: p.label, ...(reason ? { reason } : {}), request_id: req.id });
          ctx.record(p, "webhooks.test_sent", did, { reason });
          return did;
        });
        reply.status(202);
        return { delivery_id: id!, state: "pending" };
      },
    });
  },
});
