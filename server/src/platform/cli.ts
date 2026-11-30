/** `main.ts platform ...` and the platform serve loop. Secrets are shown once and never logged. */
import fs from "node:fs";
import path from "node:path";
import { createKey, registerKeySealer, ROLES, type Role } from "../auth.ts";
import { isLoopback, type Config } from "../config.ts";
import { openDb } from "../db.ts";
import { KeyRing, loadSigningSeed } from "../signing.ts";
import { createFront } from "./front.ts";
import { PlatformError, TenantHost } from "./host.ts";
import { PlatformStore, TENANT_ID } from "./store.ts";

export async function servePlatform(cfg: Config): Promise<void> {
  const dir = cfg.tenantsDir!;
  const tls = cfg.tlsCertFile && cfg.tlsKeyFile ? { cert: fs.readFileSync(cfg.tlsCertFile), key: fs.readFileSync(cfg.tlsKeyFile) } : undefined;
  if (!tls && !isLoopback(cfg.host) && !cfg.allowPlaintext) {
    console.error(`Not started. Listening on ${cfg.host} without TLS would send keys in clear text. Set MITHRIDATE_TLS_CERT_FILE and MITHRIDATE_TLS_KEY_FILE, or set MITHRIDATE_ALLOW_PLAINTEXT=1 when a TLS proxy or a loopback-only port mapping is in front.`);
    process.exit(2);
  }
  const line = (level: "info" | "warn" | "error") => (o: object, m: string) => console.error(JSON.stringify({ level, msg: m, ...o }));
  const host = new TenantHost({ dir, max: cfg.tenantsMax, log: { info: line("info"), warn: line("warn"), error: line("error") } });
  await host.startAll();
  const front = await createFront(host, cfg, tls ? { https: tls } : {});
  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    await front.close();
    await host.close();
    process.exit(0);
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
  const port = await front.listen(cfg.host, cfg.port);
  console.error(JSON.stringify({ level: "info", msg: "Platform mode.", tenants: host.store.tenantCount(), running: host.runningCount(), host: cfg.host, port }));
}

/** platform keys create|list|revoke  and  platform tenant-key <id> --role <r> --label <l> */
export function platformCli(cfg: Config, args: string[]): void {
  const opt = (n: string) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : undefined; };
  if (!cfg.tenantsDir) {
    console.error("Platform commands need MITHRIDATE_TENANTS_DIR.");
    process.exit(2);
  }
  const [what, sub] = args;
  const store = new PlatformStore(cfg.tenantsDir);
  try {
    if (what === "keys" && sub === "create") {
      const label = opt("label");
      if (!label) throw new Error("Usage: platform keys create --label <name>   (a platform admin key: manages tenants and bootstraps them: see server/src/platform/README.md)");
      const k = store.createPlatformKey(label);
      console.log(`Created platform admin key "${label}" (ref ${k.ref}). Shown once:\n${k.token}`);
    } else if (what === "keys" && sub === "list") {
      for (const k of store.listPlatformKeys()) console.log(`${k.ref}  ${k.label.padEnd(28)}  ${k.revoked_at ? `revoked ${k.revoked_at}` : "active"}`);
    } else if (what === "keys" && sub === "revoke") {
      const which = args[2];
      if (!which) throw new Error("Usage: platform keys revoke <ref or label>");
      const n = store.revokePlatformKey(which);
      console.log(n ? `Revoked ${n} platform key${n === 1 ? "" : "s"}.` : "No active platform key with that ref or label.");
    } else if (what === "tenant-key") {
      const id = args[1] ?? "";
      const role = opt("role") as Role | undefined;
      const label = opt("label");
      const person = opt("person");
      if (!TENANT_ID.test(id) || !store.tenant(id)) throw new Error("Usage: platform tenant-key <tenant id> --role <role> --label <name> [--person <identity>]   (the tenant must exist)");
      if (!role || !label || !(ROLES as readonly string[]).includes(role)) throw new Error("Usage: platform tenant-key <tenant id> --role <sensor|viewer|analyst|approver|admin> --label <name> [--person <identity>]");
      const tdir = path.join(cfg.tenantsDir, "tenants", id);
      const seed = loadSigningSeed(path.join(tdir, "keys", "signing.key"), { create: false }).seedHex;
      const db = openDb(path.join(tdir, "mithridate.db"));
      try {
        const ring = new KeyRing(seed);
        registerKeySealer(db, (m) => ring.keyRowMac(m));
        const k = createKey(db, role, label, { ...(person ? { person } : {}) });
        store.indexKey(/^mth_([0-9a-f]{10})_/.exec(k.token)![1]!, id);
        store.append("cli", "platform.tenant_key_created", id, { ref: k.ref, role, label });
        console.log(`Created ${role} key "${label}" for tenant ${id} (ref ${k.ref}). Shown once:\n${k.token}`);
      } finally {
        db.close();
      }
    } else {
      throw new Error("Usage: platform <keys create|keys list|keys revoke|tenant-key>");
    }
  } catch (err) {
    console.error(err instanceof PlatformError ? err.message : (err as Error).message);
    process.exitCode = 1;
  } finally {
    store.close();
  }
}

export { TenantHost };
