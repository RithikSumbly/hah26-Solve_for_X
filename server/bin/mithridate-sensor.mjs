#!/usr/bin/env node
// Runs on Node's built-in TypeScript type stripping (Node 24 and later); no transpiler at run time.
const { main } = await import("../src/sensor.ts");
main(process.argv.slice(2));
