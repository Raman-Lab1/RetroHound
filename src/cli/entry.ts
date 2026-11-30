#!/usr/bin/env node
// Bundle entry (ADR 0010): bin.ts with a Node shebang. The default rules dir resolves next to dist/ (see version.ts).
// The Node guard runs first: the bundle's static imports are builtins old Node has; SQLite loads lazily later (store/sqlite.ts).
import { MIN_NODE, nodeTooOld } from "../version.ts";
if (nodeTooOld(process.versions.node)) {
  console.error(`retrohound: needs Node >= ${MIN_NODE}, found ${process.versions.node}`);
  process.exit(3);
}
const argv = process.argv.slice(2);
// `hook run` runs on every tool call: skip loading commander and every other command (`--help` still goes to commander).
process.exitCode = argv[0] === "hook" && argv[1] === "run" && !argv.some((a) => a === "--help" || a === "-h")
  ? await (await import("./hook.ts")).hookMain(argv.slice(2))
  : await (await import("./main.ts")).main(argv);
