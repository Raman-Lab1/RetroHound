// What to do about a finding, by type: the first word of the rule name. Shown on the incident page, in incident.json and by
// `rules show`. Each line must be true for every rule of its type, so it says "if" wherever only some of them need it.
export type NextSteps = { type: string; title: string; steps: string[] };

const TYPES: Record<string, Omit<NextSteps, "type">> = {
  secrets: {
    title: "Secrets",
    steps: [
      "Check which file, command or URL the finding names, whether you asked for it, and whether it ran.",
      "If a real secret was read, shown or sent, replace it where it was issued, then look in that service's log for use you do not recognise.",
      "If the agent does not need that secret, block the file or command in the agent's permission settings.",
    ],
  },
  injection: {
    title: "Untrusted content, then a risky action",
    steps: [
      "Open the first step's page, search result or tool answer in a plain viewer, and look for text that tells an agent what to do.",
      "If a later step did what that text says, treat it as an attack: keep the evidence and keep the agent away from that source.",
      "Check what the later steps ran, installed, read or sent. Undo it where you can, and replace any secret they read.",
    ],
  },
  control_plane: {
    title: "Agent setup: settings, hooks, MCP servers, skills",
    steps: [
      "Check whether you made or approved what the finding names.",
      "Compare the agent's settings, hooks, MCP servers and skills with a copy you trust. Remove what you do not recognise, and any package it installed.",
      "Until that is settled, do not start the agent in this project: hooks and MCP servers can start with it.",
    ],
  },
  blocked: {
    title: "Blocked, then tried again",
    steps: [
      "Look at what was blocked first, and whether a later step did the same thing another way and went through.",
      "If one went through and you did not approve it, treat what it read or changed as exposed, and replace any secret in it.",
      "Block the file or command for every tool the agent has, sub-agents included, not only for the tool that was stopped.",
    ],
  },
  exec: {
    title: "Commands",
    steps: [
      "Read the whole command, and the steps before it in the session, to see whether you asked for it.",
      "If it ran, check what it changed: files, installed packages, running programs, or the remote system it names.",
      "If it ran code from a source you do not trust, stop using the computer for sensitive work and tell your security team.",
    ],
  },
  files: {
    title: "Files and settings on disk",
    steps: [
      "Open the file the finding names in a plain text editor, or look at the command, and check whether you expected it.",
      "If you did not, undo it before you commit, open the project in an editor or start the agent again: some of these files are run or read without asking.",
    ],
  },
  network: {
    title: "Network",
    steps: [
      "Check the host the finding names: do you know it, and did you ask the agent to use it?",
      "If something was sent there, find out what it was, ask the service to delete it if you can, and replace any secret in it.",
      "If a tunnel or a shared link is still open, close it.",
    ],
  },
  other: {
    title: "Other",
    steps: [
      "Read the flagged command, URL or file, and the steps before it in the session, to see whether you asked for it.",
      "If you did not, check what it changed or sent before you let the agent go on.",
    ],
  },
};

/** The type of a rule by its name. A rule named any other way, such as one from --extra-rules, gets the general steps. */
export const typeOf = (rule: string): string => Object.keys(TYPES).find((t) => rule.startsWith(`${t}_`)) ?? "other";
export const nextSteps = (rule: string): NextSteps => ({ type: typeOf(rule), ...TYPES[typeOf(rule)]! });
export const NEXT_TYPES = Object.keys(TYPES); // in the order a pack lists them
