// Entry point: stdio transport. Configuration errors stop the process before the protocol starts.
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ApiClient } from "./api.ts";
import { loadConfig } from "./config.ts";
import { assertNoApproverKey, createServer, log } from "./server.ts";

async function main(): Promise<void> {
  const cfg = loadConfig(process.env, process.argv.slice(2));
  const client = new ApiClient({ url: cfg.url, keyFile: cfg.keyFile });
  await assertNoApproverKey(client);
  const server = createServer({ client });
  await server.connect(new StdioServerTransport());
  log(`ready, talking to ${cfg.url}`);
}

main().catch((e) => {
  log(e instanceof Error ? e.message : "failed to start");
  process.exit(1);
});
