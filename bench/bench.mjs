// Wall-clock benchmark: spawns each CLI as a fresh process (what a user actually pays),
// output piped and discarded. Interleaves tools per iteration to spread system noise.
// usage: node bench.mjs <runs> <dir>...
import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const TS = path.join(here, "ts-baseline", "dist", "src", "cli.js");
const RS = path.join(here, "..", "target", "release", process.platform === "win32" ? "mcp-guard.exe" : "mcp-guard");
const [runsArg, ...dirs] = process.argv.slice(2);
const RUNS = Number(runsArg), WARM = 3;

const tools = {
  "node (TypeScript original)": (d) => ["node", [TS, d]],
  "rust (this rewrite)": (d) => [RS, [d]],
};
const stat = (xs) => {
  const s = [...xs].sort((a, b) => a - b), n = s.length;
  return { min: s[0], median: s[n >> 1], mean: xs.reduce((a, b) => a + b, 0) / n, p95: s[Math.min(n - 1, Math.ceil(n * 0.95) - 1)] };
};
console.log(`${os.cpus()[0].model.trim()} | ${os.cpus().length} logical CPUs | ${os.platform()} ${os.release()} | node ${process.version} | runs=${RUNS} (+${WARM} warmup)`);

for (const dir of dirs) {
  const times = Object.fromEntries(Object.keys(tools).map((k) => [k, []]));
  for (let i = 0; i < RUNS + WARM; i++) {
    for (const [name, mk] of Object.entries(tools)) {
      const [cmd, args] = mk(dir);
      const t0 = process.hrtime.bigint();
      spawnSync(cmd, args, { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 30 });
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      if (i >= WARM) times[name].push(ms);
    }
  }
  console.log(`\n${dir}`);
  const res = {};
  for (const [name, xs] of Object.entries(times)) {
    res[name] = stat(xs);
    const r = res[name];
    console.log(`  ${name.padEnd(28)} min ${r.min.toFixed(1).padStart(8)} ms  median ${r.median.toFixed(1).padStart(8)} ms  mean ${r.mean.toFixed(1).padStart(8)} ms  p95 ${r.p95.toFixed(1).padStart(8)} ms`);
  }
  const a = res["node (TypeScript original)"], b = res["rust (this rewrite)"];
  console.log(`  speedup (median/median): ${(a.median / b.median).toFixed(2)}x   (min/min): ${(a.min / b.min).toFixed(2)}x`);
}
