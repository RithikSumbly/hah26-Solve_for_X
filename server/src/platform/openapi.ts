/** The platform plane's paths for server/openapi.json. The plane is served by the front server, not by a tenant app, so the generator cannot see it; this is its description. */
const err = { description: "Refused", content: { "application/json": { schema: { type: "object", properties: { error: { type: "object", properties: { code: { type: "string" }, message: { type: "string" }, request_id: { type: "string" } } } } } } } };
const tenant = { type: "object", properties: { id: { type: "string" }, name: { type: "string" }, status: { type: "string", enum: ["active", "suspended"] }, state: { type: "string", enum: ["running", "stopped", "failed"] }, created_at: { type: "string" }, suspended_at: { type: ["string", "null"] }, reason: { type: "string" } } };
const json = (schema: unknown) => ({ "application/json": { schema } });
const idParam = [{ name: "id", in: "path", required: true, schema: { type: "string", pattern: "^[a-z][a-z0-9-]{1,31}$" } }];
const sec = [{ platformBearer: [] }];
const op = (summary: string, description: string, ok: unknown, body?: unknown, code = "200", params?: unknown) => ({
  tags: ["platform"], summary, description, security: sec, ...(params ? { parameters: params } : {}),
  ...(body ? { requestBody: { required: true, content: json(body) } } : {}),
  responses: { [code]: { description: "OK", content: json(ok) }, "401": err, "403": err, "404": err, "409": err },
});

export const PLATFORM_PATHS: Record<string, unknown> = {
  "/v1/platform/tenants": {
    get: op("List tenants (platform admin key)", "Platform mode only (MITHRIDATE_TENANTS_DIR). Served by the front server. A platform admin key is the only credential it accepts, and it cannot call tenant routes. It may make keys and the first invite only while a tenant is being bootstrapped.", { type: "object", properties: { tenants: { type: "array", items: tenant }, max: { type: "integer" } } }),
    post: op("Create a tenant (platform admin key)", "Makes the tenant's folder, signing key, database and app. Refused past MITHRIDATE_TENANTS_MAX. The id is 2 to 32 characters: lower-case letters, digits, dashes, starting with a letter.", tenant, { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string" }, name: { type: "string", maxLength: 80 } } }, "201"),
  },
  "/v1/platform/tenants/{id}": { get: op("One tenant (platform admin key)", "State of one tenant. No tenant data.", tenant, undefined, "200", idParam) },
  "/v1/platform/tenants/{id}/suspend": { post: op("Suspend a tenant (platform admin key)", "Every key and session of the tenant is refused with 403 tenant_suspended, and its app is stopped.", tenant, undefined, "200", idParam) },
  "/v1/platform/tenants/{id}/resume": { post: op("Resume a tenant (platform admin key)", "Starts the tenant's app again.", tenant, undefined, "200", idParam) },
  "/v1/platform/tenants/{id}/keys": { post: op("Create a tenant key (platform admin key)", "A tenant-scoped key, shown once. Roles: sensor, viewer, analyst. Only while the tenant has no person yet (bootstrap); after that the answer is 409 bootstrap_over and the tenant's own admins make keys. Each key is recorded in the tenant's own ledger with the platform actor named.", { type: "object", properties: { tenant: { type: "string" }, token: { type: "string" }, ref: { type: "string" }, role: { type: "string" }, label: { type: "string" }, expires_at: { type: ["string", "null"] }, note: { type: "string" } } }, { type: "object", additionalProperties: false, required: ["role", "label"], properties: { role: { type: "string", enum: ["sensor", "viewer", "analyst"] }, label: { type: "string" }, expires_days: { type: "integer", minimum: 1, maximum: 3650 } } }, "201", idParam) },
  "/v1/platform/tenants/{id}/people/invite": { post: op("Invite the tenant's first admin (platform admin key)", "Issues a single-use invite for the tenant's first admin, through the tenant's own admin route. Works once: after the tenant has a person, its own admin invites everyone.", { type: "object", properties: { tenant: { type: "string" }, person: { type: "string" }, invite: { type: ["object", "null"] } } }, { type: "object", additionalProperties: false, required: ["person"], properties: { person: { type: "string", maxLength: 128 }, display: { type: "string", maxLength: 80 } } }, "201", idParam) },
  "/v1/platform/ledger/verify": { get: op("Verify the platform ledger (platform admin key)", "Walks the platform ledger's hash chain and checks every signature.", { type: "object", properties: { ok: { type: "boolean" }, entries: { type: "integer" }, reason: { type: "string" }, first_bad: { type: "integer" } } }) },
};
