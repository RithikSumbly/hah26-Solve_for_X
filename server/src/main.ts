import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildApp } from "./app.ts";
import { bindHosts, createKey, listKeys, registerKeySealer, revokeAllKeys, revokeKey, sealExisting, type Role } from "./auth.ts";
import { isLoopback, loadConfig } from "./config.ts";
import { openDb } from "./db.ts";
import { ledgerKindsText } from "./generate.ts";
import { runFeatureSeeds } from "./features/seed.ts";
import { platformCli, servePlatform } from "./platform/cli.ts";
import { PLATFORM_PATHS } from "./platform/openapi.ts";
import { createSigningSeed, KeyRing, loadLegacyWindow, loadSigningSeed, loadTrustedKeys, publicKeyHexOf, keyIdOf, SigningKeyError } from "./signing.ts";

const [cmd = "serve", ...args] = process.argv.slice(2);

function opt(name: string): string | undefined {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
}

async function serve(): Promise<void> {
  const cfg = loadConfig();
  // Platform mode (MITHRIDATE_TENANTS_DIR): one app per tenant behind a front server. Without it, everything below is as ever.
  if (cfg.tenantsDir) return servePlatform(cfg);
  const tls = cfg.tlsCertFile && cfg.tlsKeyFile ? { cert: fs.readFileSync(cfg.tlsCertFile), key: fs.readFileSync(cfg.tlsKeyFile) } : undefined;
  if (!tls && !isLoopback(cfg.host) && !cfg.allowPlaintext) {
    console.error(
      `Not started. Listening on ${cfg.host} without TLS would send keys in clear text. Set MITHRIDATE_TLS_CERT_FILE and MITHRIDATE_TLS_KEY_FILE, ` +
        "or set MITHRIDATE_ALLOW_PLAINTEXT=1 when a TLS proxy or a loopback-only port mapping is in front.",
    );
    process.exit(2);
  }
  let seed: string | null = null;
  let seedReason: string | null = null;
  let created = false;
  try {
    const k = loadSigningSeed(cfg.signingKeyFile, { create: !cfg.requireSigningKey });
    seed = k.seedHex;
    created = k.created;
  } catch (err) {
    if (!(err instanceof SigningKeyError)) throw err;
    if (cfg.requireSigningKey) {
      console.error(err.message);
      process.exit(2);
    }
    seedReason = err.message;
  }
  const db = openDb(cfg.dbPath);
  const trustedKeys = loadTrustedKeys(cfg.trustedKeysFile);
  let legacy: ReturnType<typeof loadLegacyWindow> = null;
  if (seed) {
    // F7: when the ledger already records the window, a missing file is never a reason to grant a new one (the service reads the ledger's record).
    const recorded = !!db.prepare("SELECT 1 FROM ledger WHERE json_extract(json,'$.kind')='signing_key.legacy_window' LIMIT 1").get();
    const hasCerts = (db.prepare("SELECT COUNT(*) c FROM certificates").get() as { c: number }).c > 0 && !recorded;
    legacy = loadLegacyWindow(path.join(path.dirname(cfg.signingKeyFile), "legacy-certificate-key.json"), seed, hasCerts, cfg.legacyCertKeyDays);
  }
  const { app, svc } = await buildApp({ db, cfg, signingKey: seed, signingKeyReason: seedReason, trustedKeys, ...(legacy ? { legacyCertKey: { notAfter: legacy.notAfter } } : {}), ...(tls ? { https: tls } : {}) });
  // F7: the signed ledger, not the file, is the authority for the legacy window. Reconciled before the service starts.
  svc.reconcileLegacyWindow(legacy ? { notAfter: legacy.notAfter } : null);
  if (legacy?.created && svc.ledger && seed) {
    const pub = publicKeyHexOf(seed);
    app.log.warn({ key_id: keyIdOf(pub), not_after: legacy.notAfter }, "Certificates are now signed by a certificate-only key. The root seed's own key stays trusted for the certificates it already issued until not_after.");
    svc.ledger.append("service", "signing_key.legacy_window", null, { key_id: keyIdOf(pub), not_after: legacy.notAfter, reason: "Round 5: the root seed no longer signs certificates; its public key is trusted for existing certificates until not_after." });
  }
  if (created && svc.ledger && seed) {
    const pub = publicKeyHexOf(seed);
    app.log.warn({ key_id: keyIdOf(pub) }, "Created a new signing key (no key file existed). Certificates from an earlier key will not verify unless it is listed as trusted.");
    svc.ledger.append("service", "signing_key.created", null, { key_id: keyIdOf(pub), public_key_hex: pub });
  }
  if (!tls && !isLoopback(cfg.host)) app.log.warn({ host: cfg.host }, "Plain HTTP on a non-loopback address: MITHRIDATE_ALLOW_PLAINTEXT says a TLS proxy or loopback-only port mapping is in front.");
  let stopping = false;
  const stop = async (code = 0) => {
    if (stopping) return;
    stopping = true;
    await app.close();
    db.close();
    process.exit(code);
  };
  // The public sandbox with a full database: exit with 75, which the demo launcher treats as a planned reset (a fresh database and keys).
  if (cfg.sandbox) svc.onSandboxFull = () => { void stop(75); };
  process.on("SIGTERM", () => void stop());
  process.on("SIGINT", () => void stop());
  await app.listen({ host: cfg.host, port: cfg.port });
}

/**
 * First-run convenience: a sensor key (a machine identity) and one admin key for one operator. Never
 * keys for two roles of one person: the two-person rule compares people, and one person holds one key.
 * A second person gets their own key with `keys create`. Shown once, stored hashed.
 */
async function seedKeys(): Promise<void> {
  const cfg = loadConfig();
  const db = openDb(cfg.dbPath);
  useSealer(cfg, db, true);
  const have = (db.prepare("SELECT COUNT(*) c FROM api_keys WHERE revoked_at IS NULL").get() as { c: number }).c;
  const rotate = args.includes("--rotate");
  if (have > 0 && !rotate) {
    console.log("Keys already exist. They are stored hashed and cannot be shown again. Run `seed --rotate` to revoke them and issue new ones, or `keys create` for one more.");
    await runFeatureSeeds(db, cfg);
    db.close();
    return;
  }
  if (rotate) revokeAllKeys(db);
  console.log("First keys: one sensor key for forwarders and one admin key for you. Shown once. Stored only as hashes. Do not commit them.");
  console.log("Enforce needs a second person: they get their own key, for example");
  console.log("  npm run keys -- create --role approver --label bob@example.com\n");
  console.log(`sensor    ${createKey(db, "sensor", "local-sensor").token}`);
  console.log(`admin     ${createKey(db, "admin", "local-operator", { person: "local-operator" }).token}`);
  await runFeatureSeeds(db, cfg);
  db.close();
}

/**
 * F3: approver and admin keys are sealed with a key derived from the signing seed, so the CLI loads the seed to
 * create them. It never prints it. Without the file, only sensor, viewer and analyst keys can be created here.
 */
function useSealer(cfg: ReturnType<typeof loadConfig>, db: ReturnType<typeof openDb>, create: boolean): void {
  try {
    const k = loadSigningSeed(cfg.signingKeyFile, { create: create && !cfg.requireSigningKey });
    const ring = new KeyRing(k.seedHex);
    registerKeySealer(db, (m) => ring.keyRowMac(m));
  } catch {
    /* createKey refuses a privileged key without a sealer, with a message that says why */
  }
}

function keys(): void {
  const [sub] = args;
  const cfg = loadConfig();
  if (sub === "init-signing") {
    try {
      const seed = createSigningSeed(cfg.signingKeyFile);
      const pub = publicKeyHexOf(seed);
      console.log(`Created a signing key at ${cfg.signingKeyFile} (mode 0600). Public key ${pub}, key id ${keyIdOf(pub)}. The secret was not printed.`);
    } catch (err) {
      console.error((err as Error).message);
      process.exit(1);
    }
    return;
  }
  const db = openDb(cfg.dbPath);
  useSealer(cfg, db, false);
  try {
    if (sub === "create") {
      const role = opt("role") as Role | undefined;
      const label = opt("label");
      const days = opt("expires-days");
      const person = opt("person");
      const hostsArg = opt("hosts");
      if (!role || !label) throw new Error("Usage: keys create --role <sensor|viewer|analyst|approver|admin> --label <name> [--person <identity>] [--expires-days <n>] [--hosts <a,b>]");
      const expiresAt = days ? new Date(Date.now() + Number(days) * 86_400_000).toISOString() : null;
      if (days && !(Number(days) > 0)) throw new Error("--expires-days must be above 0.");
      const k = createKey(db, role, label, { expiresAt, ...(person ? { person } : {}), ...(hostsArg ? { hosts: hostsArg.split(",") } : {}) });
      console.log(`Created ${role} key "${label}" (ref ${k.ref}${k.person ? `, person ${k.person}` : ""}${expiresAt ? `, expires ${expiresAt}` : ""}${hostsArg ? `, hosts ${hostsArg}` : ""}). Shown once:\n${k.token}`);
    } else if (sub === "list") {
      for (const k of listKeys(db)) {
        const state = k.revoked_at ? `revoked ${k.revoked_at}` : k.expires_at && Date.parse(k.expires_at) <= Date.now() ? `expired ${k.expires_at}` : "active";
        console.log(`${k.ref}  ${k.role.padEnd(8)}  ${k.label.padEnd(28)}  ${(k.person ?? "-").padEnd(28)}  ${state}${k.sealed ? "  sealed" : k.role === "approver" || k.role === "admin" ? "  UNSEALED (refused)" : ""}${k.hosts ? `  hosts ${JSON.parse(k.hosts).length}` : ""}`);
      }
    } else if (sub === "revoke") {
      const which = args[1];
      if (!which) throw new Error("Usage: keys revoke <ref or label>");
      const n = revokeKey(db, which);
      console.log(n ? `Revoked ${n} key${n === 1 ? "" : "s"}. It is refused from the next request.` : "No active key with that ref or label.");
    } else if (sub === "bind") {
      const which = args[1];
      const hostsArg = opt("hosts");
      if (!which || !hostsArg) throw new Error("Usage: keys bind <ref or label> --hosts <a,b>   (registers a sensor key for the hosts it forwards for; replaces its list)");
      const n = bindHosts(db, which, hostsArg.split(","));
      console.log(n ? `Registered ${n} sensor key for ${hostsArg}.` : "No active sensor key with that ref or label.");
    } else if (sub === "seal") {
      const which = args[1];
      if (!which) throw new Error("Usage: keys seal <ref or label>   (seals an existing approver or admin key after you have checked it is yours; needs the signing key)");
      const n = sealExisting(db, which);
      console.log(n ? `Sealed ${n} key.` : "No active key with that ref or label.");
    } else {
      throw new Error("Usage: keys <create|list|revoke|bind|seal|init-signing>");
    }
  } catch (err) {
    console.error((err as Error).message);
    process.exitCode = 1;
  } finally {
    db.close();
  }
}

/** The generated files describe the production feature set, whatever the operator's environment says. */
async function generatedApp() {
  const cfg = loadConfig({ dbPath: ":memory:", features: null, featuresOff: [], featuresExample: false, consoleDir: null });
  // The real engine module and a throwaway key that lives only in memory for this run, so the in-memory audit ledger
  // exists and can sign and every feature starts. Without them each feature with a migration is held (fail closed) and
  // its routes would be missing from openapi.json. Nothing is written to disk.
  const app = await buildApp({ db: openDb(":memory:"), cfg, signingKey: randomBytes(32).toString("hex"), logger: false });
  await app.app.ready();
  return app;
}

async function openapi(): Promise<void> {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const { app } = await generatedApp();
  const doc = (app as unknown as { openapiDoc: () => { paths: Record<string, unknown>; components?: { securitySchemes?: Record<string, unknown> }; tags?: object[] } }).openapiDoc();
  // The platform plane is served by the front server, so the generator cannot see it: add its description (platform mode only).
  Object.assign(doc.paths, PLATFORM_PATHS);
  doc.components = { ...doc.components, securitySchemes: { ...doc.components?.securitySchemes, platformBearer: { type: "http", scheme: "bearer", description: "Platform admin key (mthp_...), made with `platform keys create`. Only the platform plane accepts it." } } };
  doc.tags = [...(doc.tags ?? []), { name: "platform" }];
  const out = path.resolve(here, "..", "openapi.json");
  fs.writeFileSync(out, JSON.stringify(doc, null, 2) + "\n");
  console.log(`Wrote ${out}`);
  await app.close();
}

/**
 * server/ledger-kinds.txt: every ledger kind, from the code and the feature registry. Core kinds are the string literals
 * passed to `ledger.append` in src/*.ts plus every security kind; feature kinds are the ones each feature declares.
 */
async function ledgerKinds(): Promise<void> {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const { app } = await generatedApp();
  const rt = (app as unknown as { features: { declared: Map<string, { feature: string; security: boolean }> } }).features;
  const out = path.resolve(here, "..", "ledger-kinds.txt");
  fs.writeFileSync(out, ledgerKindsText(here, rt.declared));
  console.log(`Wrote ${out}`);
  await app.close();
}

if (cmd === "serve") await serve();
else if (cmd === "seed") await seedKeys();
else if (cmd === "keys") keys();
else if (cmd === "platform") platformCli(loadConfig(), args);
else if (cmd === "openapi") await openapi();
else if (cmd === "ledger-kinds") await ledgerKinds();
else {
  console.error("Unknown command. Use serve, seed, keys, platform, openapi or ledger-kinds.");
  process.exit(2);
}
