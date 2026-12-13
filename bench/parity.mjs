// Runs the original TypeScript CLI and the Rust CLI on the same directories and requires
// byte-identical stdout (both --json and human output) and identical exit codes.
// usage: node parity.mjs <dir>...
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const TS = path.join(here, "ts-baseline", "dist", "src", "cli.js");
const RS = path.join(here, "..", "target", "release", process.platform === "win32" ? "mcp-guard.exe" : "mcp-guard");

let bad = 0;
for (const dir of process.argv.slice(2)) {
  for (const flags of [["--json"], []]) {
    const a = spawnSync("node", [TS, dir, ...flags], { encoding: "utf8", maxBuffer: 1 << 30 });
    const b = spawnSync(RS, [dir, ...flags], { encoding: "utf8", maxBuffer: 1 << 30 });
    const same = a.stdout === b.stdout && a.status === b.status;
    if (!same) bad++;
    console.log(`${same ? "MATCH   " : "MISMATCH"} ${flags[0] ?? "text"} exit ts=${a.status} rs=${b.status} bytes ts=${a.stdout.length} rs=${b.stdout.length}  ${dir}`);
    if (!same) {
      const x = a.stdout.split("\n"), y = b.stdout.split("\n");
      const i = x.findIndex((l, k) => l !== y[k]);
      console.log(`  first diff at line ${i + 1}:\n   ts: ${x[i]}\n   rs: ${y[i]}`);
    }
  }
}
process.exit(bad ? 1 : 0);
