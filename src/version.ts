// Constants the hook path needs without loading scan.ts (collectors, store).
import { fileURLToPath } from "node:url";

export const TOOL_VERSION = "0.3.3";
export const MIN_NODE = "22.13"; // package.json engines; Node's built-in SQLite is unflagged from here
/** True when Node `found` (process.versions.node) is older than major.minor `min`. */
export const nodeTooOld = (found: string, min = MIN_NODE): boolean => {
  const [a = 0, b = 0] = found.split(".").map(Number), [c = 0, d = 0] = min.split(".").map(Number);
  return a < c || (a === c && b < d);
};
// src/version.ts and the bundle dist/cli.mjs both sit one level below the repo/package root.
export const DEFAULT_RULES_DIR = fileURLToPath(new URL("../rules/ai_coding_agent", import.meta.url));
export const PIPELINES_DIR = fileURLToPath(new URL("../integrations/pysigma", import.meta.url));
