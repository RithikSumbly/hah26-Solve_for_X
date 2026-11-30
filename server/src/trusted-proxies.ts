/**
 * Which immediate peers may speak for a client (security pass 9, S1). With MITHRIDATE_TRUST_PROXY=1 the X-Forwarded-For header is
 * read only when the socket's peer is in the trusted list; the client is then the right-most entry that is not itself a trusted
 * proxy (so a chain of two proxies still names the visitor, and entries a client wrote on the left are never used). A peer outside the
 * list is the client, whatever the header says: reaching the port directly gains nothing.
 */
import { BlockList, isIP } from "node:net";

/** Private, loopback and link-local ranges: where a hosting proxy or a sidecar sits. The default list. */
export const PRIVATE_PROXY_RANGES = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"] as const;

/** Parses MITHRIDATE_TRUSTED_PROXIES (comma-separated addresses or CIDR ranges). Throws, naming the entry, on anything else. */
export function parseProxyList(raw: string): string[] {
  const out: string[] = [];
  for (const part of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    const [addr, bits, extra] = part.split("/");
    const v = addr ? isIP(addr) : 0;
    const max = v === 4 ? 32 : 128;
    if (!v || extra !== undefined || (bits !== undefined && (!/^\d{1,3}$/.test(bits) || Number(bits) > max))) throw new Error(`MITHRIDATE_TRUSTED_PROXIES: ${JSON.stringify(part)} is not an address or a CIDR range such as 10.0.0.0/8.`);
    out.push(part);
  }
  return out;
}

/** A function Fastify takes as `trustProxy`: true for an address that is one of the listed proxies. */
export function trustFunction(ranges: readonly string[]): (addr: string) => boolean {
  const list = new BlockList();
  for (const r of ranges) {
    const [addr, bits] = r.split("/") as [string, string | undefined];
    const type = isIP(addr) === 4 ? "ipv4" : "ipv6";
    if (bits === undefined) list.addAddress(addr, type); else list.addSubnet(addr, Number(bits), type);
  }
  return (addr: string) => {
    const a = addr.replace(/^::ffff:/i, "");
    const v = isIP(a);
    return v ? list.check(a, v === 4 ? "ipv4" : "ipv6") : false;
  };
}
