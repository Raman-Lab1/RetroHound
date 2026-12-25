// A fixture that a machine's antivirus removes can be marked `git update-index --skip-worktree`: it stays in git and CI
// still requires it, but outside CI its absence is not a failure.
import { spawnSync } from "node:child_process";

const marked = process.env.CI ? "" : (spawnSync("git", ["ls-files", "-v", "rules/tests"], { encoding: "utf8" }).stdout ?? "");
export const required = (path: string): boolean => !marked.split("\n").includes(`S ${path}`);
