# Platform mode (F11 Tenants)

Off by default. It is on only when `MITHRIDATE_TENANTS_DIR` is set. Without it, `main.ts serve` is the single-tenant service it always was.

## The choice: one complete app per tenant

The spec asked for isolation by service instance per tenant, so that a bug cannot cross a tenant boundary and each tenant has its own signing key and ledger. Features prepare statements on `ctx.db` at load and read the core tables through it, so swapping only the core `Service` for a request would leave every feature talking to one database. So each tenant gets a whole app: `buildApp` with its own SQLite file, its own signing key, ledger head, features, engine and workers. A small front server in front picks the tenant and hands the raw request to that tenant's app with Fastify's `routing(req, res)` on a non-listening instance. Feature code does not change. `ctx.tenant(req)` returns the instance's tenant id (`cfg.tenantId`).

Why this and not tenant columns: adding a tenant column to about 20 core tables and to every query is the most error-prone change available, and one missed `WHERE` leaks across tenants. Here there is no query that can reach another tenant's rows, and a certificate, approval token or ledger proof made in one tenant never verifies in another, because the keys differ.

## Layout

```
<dir>/platform.db                 tenants, platform keys, credential index, platform ledger (no tenant data)
<dir>/keys/platform.key           the platform signing seed (mode 0600)
<dir>/tenants/<id>/mithridate.db  the tenant's database
<dir>/tenants/<id>/keys/          signing.key, ledger-head.json (what a single-tenant service keeps)
```

Tenant ids match `^[a-z][a-z0-9-]{1,31}$`. `MITHRIDATE_TENANTS_MAX` (default 20) caps the tenants in one process; creating more is refused (409 `tenant_cap`). Suspended tenants count, so a resume never goes over the cap.

## Parts

- `host.ts`: starts, stops and creates tenant apps; makes tenant keys; makes the first admin's invite through the tenant's own admin route.
- `front.ts`: the front server. It serves the platform plane and the console, and routes everything else.
- `store.ts`: `platform.db`, the platform keys, the credential index and the platform ledger.
- `cli.ts`: `main.ts platform ...` and the serve loop.
- `openapi.ts`: the platform plane's paths for `server/openapi.json` (the generator cannot see routes the front server serves).

## Which tenant a request belongs to

From the credential only. A bearer key's id (the 10 hex characters in `mth_<id>_<secret>`) maps to exactly one tenant in the credential index. A session cookie maps through the index, which the front fills from the `Set-Cookie` header of a tenant's own sign-in response. The index is a routing aid: the tenant's app still checks the key or session, so a wrong row fails closed. No header, path or query overrides a credential. A bearer that is not a tenant key (a platform key, junk, an id the index does not hold) is refused with 401 and reaches no tenant. A cookie together with an `X-Mithridate-Tenant` header for a different tenant is refused (409 `tenant_mismatch`) and the cookie is expired.

Unauthenticated routes that need a tenant before any credential exists (sign-in options and finish, invite redemption, `/healthz` for one tenant) name it with `X-Mithridate-Tenant`. The console sends it from a tenant field on its sign-in page, shown only in platform mode. With neither a credential nor the header, `/v1/*` answers 400 `tenant_required`; `/healthz` answers for the process; static console files are served by the front.

Cross-tenant access is 404. A key is routed to its own tenant's app, which has no row for another tenant's id, so an id from another tenant answers like any unknown id. Unknown and cross-tenant ids look the same.

## The platform plane

Served by the front, not by a tenant app. Only a platform admin key (`mthp_<id>_<secret>`, made with `main.ts platform keys create`, stored in `platform.db` as a keyed hash with a seal made from the platform seed) is accepted. Tenant keys of every role get 401. A platform key sent to a tenant route is also 401: the key itself reads nothing in a tenant. What the operator can do through the plane is limited to a tenant's bootstrap, below.

`GET` and `POST /v1/platform/tenants`, `GET /v1/platform/tenants/:id`, `POST .../:id/suspend`, `.../resume`, `.../keys`, `.../people/invite`, `GET /v1/platform/ledger/verify`, and `GET /v1/platform/mode` (public: says platform mode is on, so the console can ask for a tenant).

- **The platform operator is trusted to bootstrap a tenant, and only that.** While a tenant is in its bootstrap phase (no person exists in it yet; where the identity feature is off, no active admin key) the plane may make `sensor`, `viewer` and `analyst` keys and the first admin's invite. A viewer or analyst key reads or changes what that role does in the tenant, so during bootstrap the operator can read that tenant's data through a key it makes, and it receives the first admin's invite ticket, which it must hand to that admin (whoever redeems it first becomes the admin). After the first person exists the plane refuses both with 409 `bootstrap_over`. From then on a tenant's own admins make their keys, and the host operator can still use the tenant CLI on the host (`main.ts platform tenant-key <id> --role <role> --label <name>`), which needs the tenant's signing key file on disk. Keys the plane made earlier keep working until a tenant admin revokes them.
- Keys made on the plane are tenant-scoped, never platform-scoped, and limited to `sensor`, `viewer` and `analyst`. Approver and admin keys need the tenant's own authority. The caller cannot choose the key's person: it is the reserved name `platform-<label>`, and a name that belongs to an existing person is refused.
- Every key the plane makes (and the short-lived key behind the invite) is recorded in the tenant's own ledger as `key.created` with `created_by` naming the platform actor (`platform:<platform key label>`), and it shows in the tenant's key list. The tenant's `key.revoked` entry follows when it is revoked. No secret is written.
- The first admin's invite goes through the tenant's own `POST /v1/admin/people`, using a short-lived admin key that is revoked straight after, so the tenant's rule applies unchanged (a key may make the first person only, an admin). The returned link carries `&tenant=<id>` so the console knows where to redeem it.
- Every platform action is appended to the platform ledger: the core ledger's mechanism (hash chain, every entry signed with a key derived from the platform seed) on its own table. No token or secret is written to it.

## Suspend and resume

Suspend marks the tenant, writes the ledger entry, then stops its app. Every key and session of that tenant answers 403 `tenant_suspended` from the front (also the header-only routes), and the app is not running. Resume starts the app again from the same files.

## What it costs

Each tenant app starts its own engine, analysis worker threads, response workers and jobs. Measured on this Mac with the default settings, the full corpus and ruleset, no traffic:

```
ps -o rss= -p <pid of main.ts serve>
0 tenants   123,968 KB (about 121 MB)
1 tenant    220,768 KB (about 216 MB)
2 tenants   250,704 KB (about 245 MB)
```

The first tenant adds about 95 MB (it loads the engine module and the baseline); the second added about 29 MB. Under load a tenant grows with its worker threads (`MITHRIDATE_ANALYSIS_WORKERS`, default 2). One run, idle, not a benchmark. This is why the default cap is 20 tenants per process.

## Limits

- Job lanes: the external jobs (intel runs, algebra, exports, EVTX imports) have a lane per tenant, five slots each, and one job per caller within a tenant, so one tenant cannot fill another's lane. They still share the host's CPU.
- Feature jobs (alerts, correlation, entities, health, transparency, coverage snapshots) use the instance's tenant id (`ctx.tenantId`), the same one the routes read.

- Herd immunity across tenants is out of scope. No data crosses a tenant boundary, so one tenant's novel behaviour never helps another.
- Transparency: in single-tenant mode the witness is a separate process. In platform mode each tenant runs without a witness unless one is configured for it, and the tenant's transparency log is then unwitnessed.
- All tenants share one process, one host, one `platform.db` writer and one set of environment settings (corpus, rules, relying-party id). A crash of the process stops every tenant. The isolation is of data and keys, not of failure or of CPU.
- The credential index is rebuilt for a tenant's key ids at every tenant start, so a key made by the tenant's own CLI while the process was down works after a restart. A key made while it is running needs `platform tenant-key` (which indexes it) or a restart.
- A person who can write `platform.db` can edit tenant status rows. Platform keys are sealed against that; tenant rows are not.
- Features that write files (exports, git) use the paths in the shared environment, not a per-tenant folder. Set per-tenant paths inside the tenant if you enable them.
