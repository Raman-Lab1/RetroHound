// Step hits (ADR 0004, project-scoped correlations): where a session fired a rule that a cross-session rule joins. Kept
// so a scan can join a changed session with unchanged ones without reading those again. Used by the store only.
import { mask } from "../normalize/mask.ts";
import { toStored } from "../normalize/stored.ts";
import type { AgentEvent } from "../normalize/types.ts";
import type { Db, Row } from "./sqlite.ts";

/** One firing, inside one session; `at` is the event it completed on, and has a project_path. */
export type StepHit = { rule_id: string; at: AgentEvent; events: AgentEvent[] };

export function stepHits(db: Db, rowToEvent: (row: Row) => AgentEvent) {
  const insert = db.prepare(`INSERT INTO step_hits (session_id, rule_id, project_path, event_id, events) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT DO NOTHING`);
  const projectsOf = db.prepare("SELECT DISTINCT project_path FROM step_hits WHERE session_id = ?");
  const remove = db.prepare(`DELETE FROM step_hits WHERE session_id = ? AND NOT EXISTS
    (SELECT 1 FROM json_each(step_hits.events) WHERE value IN (SELECT value FROM json_each(?)))`);
  const inProjects = "project_path IN (SELECT value FROM json_each(?))";
  const hits = db.prepare(`SELECT rule_id, event_id, events FROM step_hits WHERE ${inProjects}`);
  const events = db.prepare(`SELECT * FROM events WHERE id IN
    (SELECT j.value FROM step_hits h, json_each(h.events) j WHERE h.${inProjects})`);
  return {
    /** Stores hits and returns the projects they are in. */
    write: (list: StepHit[]): string[] =>
      list.map((h) => {
        const at = toStored(h.at);
        insert.run(at.session_id, mask(h.rule_id), at.project_path!, at.id, JSON.stringify(h.events.map((e) => mask(e.id))));
        return at.project_path!;
      }),
    /** Deletes a session's hits, but for those with an event in `old`, and returns the projects of all of them. */
    remove(sessionId: string, old: string[]): string[] {
      const id = mask(sessionId);
      const projects = projectsOf.all(id).map((r) => r.project_path as string);
      remove.run(id, JSON.stringify(old));
      return projects;
    },
    /** Every hit in `projects`, an event in several of them being one object. A hit whose events are gone is left out. */
    read(projects: string[]): StepHit[] {
      const list = JSON.stringify(projects);
      const byId = new Map(events.all(list).map((r) => [r.id as string, rowToEvent(r)]));
      return hits.all(list).flatMap((r) => {
        const own = (JSON.parse(r.events as string) as string[]).map((id) => byId.get(id));
        return own.every((e) => e !== undefined) ? [{ rule_id: r.rule_id as string, at: byId.get(r.event_id as string)!, events: own }] : [];
      });
    },
  };
}
