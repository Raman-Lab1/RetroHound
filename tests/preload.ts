// Every test runs against a temp HOME and managed-settings dir, so no scan reads (or writes) the machine's agent config.
import { mock } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import * as os from "node:os";
import { join } from "node:path";

const base = mkdtempSync(join(os.tmpdir(), "rh-test-env-"));
process.env.HOME = mkdtempSync(join(base, "home-"));
process.env.USERPROFILE = process.env.HOME; // what homedir() reads on Windows, where HOME is ignored
// Bun on macOS reads HOME once, at startup: without this, homedir() in the test process is still the machine's own.
const real = { ...os }, homedir = () => process.env.HOME!;
mock.module("node:os", () => ({ ...real, homedir, default: { ...real, homedir } }));
process.env.RETROHOUND_MANAGED_DIR = mkdtempSync(join(base, "managed-"));
delete process.env.CLAUDE_CONFIG_DIR;
delete process.env.CODEX_HOME;
process.on("exit", () => rmSync(base, { recursive: true, force: true }));
