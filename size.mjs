// The TLS wasm a browser tab downloads, against the budget it has to fit in.
//
// The number is a decision, not a measurement: when it has to grow, change it
// here in a commit that says why, so growth is argued for instead of drifting in
// with a dependency.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const BUDGET = 640 * 1024;

const wasm = fileURLToPath(
  new URL("./target/wasm32-unknown-unknown/release/wtls.wasm", import.meta.url),
);

const kib = (bytes) => `${(bytes / 1024).toFixed(1)} KiB`;

const size = readFileSync(wasm).length;
if (size > BUDGET) {
  console.error(`wtls.wasm is ${kib(size)}, ${kib(size - BUDGET)} over the ${kib(BUDGET)} budget`);
  process.exit(1);
}
console.log(`wtls.wasm ${kib(size)} of ${kib(BUDGET)}`);
