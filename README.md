# mcp-guard

Fast CLI security auditor for Model Context Protocol (MCP) server configurations, AI agent rule files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`), and local `.env` leaks. Written in Rust.

```bash
cargo build --release
./target/release/mcp-guard [path] [--json] [--strict]
```

Exit code is `1` if any CRITICAL/HIGH finding exists (or any finding with `--strict`), else `0`.

## Rewrite status

v2 is a rewrite of the original TypeScript tool. The original is kept unchanged in `bench/ts-baseline/` so the comparison below can be reproduced.

**Behavior is intended to be identical**, including quirks of the original (e.g. `MCP-001` only fires when `-y` is in `args`; the `.cursor/rules/` test runs on the absolute path). Differences:

- Directory entries are visited in sorted-name order, so output is deterministic (Node used OS order).
- Not zero-dependency anymore: `regex`, `serde_json`, `rayon` (all compiled into one static binary; no runtime needed).
- Non-object top-level JSON in an MCP file (e.g. `null`) yields no findings; the TS version crashed on `null`.

Verified by `bench/parity.mjs`: byte-identical stdout (`--json` and text) and exit codes vs. the TypeScript build on 4 trees (200 / 20,000 / 200,000 synthetic files, plus this repo). Real-world trees I tried produced zero findings, so finding-level parity is only exercised by the synthetic fixtures and `tests/scanner.rs`.

## Measured performance

Wall-clock time of a fresh process per run (spawn → exit), output piped, 30 runs after 3 warm-ups, tools interleaved. Windows 11, i7-13650HX (20 logical CPUs), Node v26.13.0, warm file cache, SSD. Raw output: `bench/results-win11-i7-13650HX.txt`.

| Tree | Node (TS) median | Rust median | Speedup |
|---|---:|---:|---:|
| 200 files (synthetic) | 126.5 ms | 30.2 ms | 4.2x |
| 20,000 files (synthetic) | 762.0 ms | 81.9 ms | 9.3x |
| 200,000 files (synthetic) | 4805.7 ms | 387.8 ms | 12.4x |
| this repo incl. `target/` | 91.3 ms | 18.6 ms | 4.9x |

Caveats, so the numbers are not over-read:

- Small-tree results are dominated by process startup (Node's runtime boot vs. a native exe), not scanning.
- Large-tree gains come from a parallel directory walk and parallel file audit (rayon) plus a one-pass regex prefilter per file. A single-threaded Rust build measured only ~2.3x on the 20k/200k trees; most of the large-tree win is parallel I/O.
- One machine, one OS, warm cache. Cold-cache and Linux/macOS numbers are not measured. Fixtures are synthetic (`bench/gen-fixtures.mjs`), with 1 in 25 files being a config/rule file.

Reproduce:

```bash
cargo build --release
node node_modules/typescript/bin/tsc -p bench/ts-baseline   # needs typescript + @types/node installed
node bench/gen-fixtures.mjs /tmp/medium 400 50 25
node bench/parity.mjs /tmp/medium
node bench/bench.mjs 30 /tmp/medium
```

## Tests

`cargo test --release` (the 3 original test cases, ported, plus 7 edge-case tests).
