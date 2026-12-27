// The Codex collector. Registered in src/collectors/index.ts as COLLECTORS.codex.
import { homedir } from "node:os";
import { join } from "node:path";
import type { Collector } from "../index.ts";
import { discover } from "./discover.ts";
import { groupKey, parseFile } from "./v1.ts";

export const codex: Collector = {
  agent: "codex",
  parserVersion: "codex/v13", // v13: encoded secrets are found, and a script written and run in one call stays in the command line; v12: prompts and replies of older rollouts; v11: viewed images, declined approvals; v10: the project is where the session started, not the last cwd, and more heredoc bodies written to a file are content; v9: every query of a web search, cmd.exe command lines; v8: keyed kind/fp secret fingerprints; v4: MCP tool calls; v5: file changes; v6: a bad line no longer drops the file; v7: ids hash the file name, not the path
  defaultRoot: () => process.env.CODEX_HOME || join(homedir(), ".codex"),
  discover,
  parseFile,
  groupKey: (p) => groupKey(p),
};
