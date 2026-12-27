import { homedir } from "node:os";
import { join } from "node:path";
import type { Collector } from "../index.ts";
import { discover, groupKey } from "./discover.ts";
import { parseFile } from "./v1.ts";

export const antigravity: Collector = {
  agent: "antigravity",
  parserVersion: "antigravity/v7", // v7: encoded secrets are found, and a script written and run in one call stays in the command line; v6: more heredoc bodies written to a file are content; v5: keyed kind/fp secret fingerprints; v4: a bad line no longer drops the file
  defaultRoot: () => join(homedir(), ".gemini", "antigravity-cli"),
  discover,
  parseFile,
  groupKey,
};
