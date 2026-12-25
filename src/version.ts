// Constants the hook path needs without loading scan.ts (collectors, store).
import { fileURLToPath } from "node:url";

export const TOOL_VERSION = "0.4.0";
export const MIN_NODE = "22.13"; // package.json engines; Node's built-in SQLite is unflagged from here
/** True when Node `found` (process.versions.node) is older than major.minor `min`. */
export const nodeTooOld = (found: string, min = MIN_NODE): boolean => {
  const [a = 0, b = 0] = found.split(".").map(Number), [c = 0, d = 0] = min.split(".").map(Number);
  return a < c || (a === c && b < d);
};
/** npx runs packages from its cache (`<npm cache>/_npx/<hash>/...`), which `npm cache clean` deletes. */
export const inNpxCache = (entry: string): boolean => /(^|[\\/])_npx([\\/]|$)/.test(entry);
/** How this run was started, for commands the user copies: after `npx retrohound scan` there is no `retrohound` to call. */
export const self = (entry = process.argv[1] ?? ""): string => (inNpxCache(entry) ? "npx retrohound" : "retrohound");
// src/version.ts and the bundle dist/cli.mjs both sit one level below the repo/package root.
export const DEFAULT_RULES_DIR = fileURLToPath(new URL("../rules/ai_coding_agent", import.meta.url));
export const PIPELINES_DIR = fileURLToPath(new URL("../integrations/pysigma", import.meta.url));
