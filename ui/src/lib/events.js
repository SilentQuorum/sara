/** How each kind of agent event is labelled, coloured and worded in the activity feed. */
import { plural } from "./format.js";

export const EVENT_LABELS = {
  plan: "Plan",
  thought: "Thought",
  action: "Action",
  observation: "Observation",
  reflection: "Reflection",
  report: "Report",
  steer: "Your guidance",
  question: "Agent question",
  answered: "Answered",
  sandbox: "Sandbox",
  iteration: "Pass",
  iteration_done: "Pass complete",
  warning: "Warning",
  error: "Error",
  recall: "Recall",
  status: "Status",
  cve: "CVE lookup",
  tactics: "Techniques",
  tool_saved: "Tool saved",
  tool_log: "Tool output",
  orchestration: "Orchestrator",
  objective: "Objective",
  plan_of_action: "Plan of action",
  saved: "Saved",
  replan: "Plan changed",
  control: "Your control",
  item_state: "Your control",
  run: "Run",
  review: "Review",
  run_saved: "Run saved",
  operator_note: "Your note",
  operator_ask: "You asked",
  agent_reply: "Agent",
  followup: "Follow-up",
  finding_added: "Findings",
  approval_request: "Approval needed",
  approval_decision: "Approval",
  usage: "Usage",
};

export const EVENT_TONES = {
  error: "bad",
  warning: "warn",
  cve: "warn",
  question: "warn",
  approval_request: "warn",
  review: "warn",
  steer: "op",
  control: "op",
  operator_note: "op",
  operator_ask: "op",
  answered: "op",
  approval_decision: "op",
};

/** Kinds whose text is markdown. */
export const MARKDOWN_KINDS = new Set([
  "plan", "thought", "reflection", "report", "agent_reply", "operator_note", "review", "replan",
]);

/** Kinds kept by the "Key steps only" filter. */
export const KEY_KINDS = new Set([
  "run", "plan", "orchestration", "objective", "replan", "observation", "cve", "finding_added",
  "plan_of_action", "report", "error", "warning", "question", "answered", "review",
  "approval_request", "approval_decision", "iteration", "iteration_done", "steer", "control", "item_state",
  "operator_note", "operator_ask", "agent_reply", "run_saved",
]);

/** Tool arguments on one line. Code and long text are in the tool output. */
function formatArgs(args) {
  const short = {};
  Object.entries(args || {}).forEach(([key, value]) => {
    if (typeof value === "string" && key === "code") {
      short[key] = `<${plural(value.split("\n").length, "line")} of code>`;
    } else if (typeof value === "string" && value.length > 100) {
      short[key] = `<${value.length} characters>`;
    } else {
      short[key] = value;
    }
  });
  return JSON.stringify(short);
}

const names = (items) => (items || []).map((item) => item.name).join(", ");

function objectiveText(ev) {
  const prefix = `${ev.index} of ${ev.total}, ${ev.name}: `;
  if (ev.status === "running") return `${prefix}started. ${ev.focus || ""}`;
  if (ev.status === "skipped") return `${prefix}skipped by operator`;
  if (ev.status === "requeued") return `${prefix}queued again by operator`;
  const tools = ev.tools && ev.tools.length ? ` (${ev.tools.join(", ")})` : "";
  return `${prefix}done, ${plural(ev.findings || 0, "new finding")}${tools}`;
}

function orchestrationText(ev) {
  if (ev.phase === "start") {
    const count = plural((ev.objectives || []).length, "objective");
    return `Split into ${count}, up to ${ev.max_parallel || 1} at once: ${names(ev.objectives)}`;
  }
  if (ev.phase === "wave") return `Wave ${(ev.wave || 0) + 1} started: ${(ev.names || []).join(", ")}`;
  return "All objectives complete";
}

function controlText(ev) {
  if ("paused" in ev) return ev.paused ? "Run paused" : "Run resumed";
  return (ev.command === "skip" ? "Skip requested: " : "Run again requested: ") + ev.objective;
}

function replanText(ev) {
  return [
    ev.added && ev.added.length && `Added ${names(ev.added)}`,
    ev.dropped && ev.dropped.length && `Dropped ${ev.dropped.join(", ")}`,
    ev.reason,
  ].filter(Boolean).join(". ");
}

function cveText(ev) {
  return `${ev.query}: ${plural(ev.count, "CVE")}`
    + (ev.kev ? `, ${ev.kev} known exploited (KEV)` : "")
    + (ev.exploit ? `, ${ev.exploit} with exploit references` : "")
    + (ev.top && ev.top.length ? `. ${ev.top.join(", ")}` : "");
}

function runText(ev) {
  const model = ev.model ? `:${ev.model}` : "";
  const remote = ev.remote ? ", cloud model" : "";
  return `${ev.target} with ${ev.provider}${model}, ${ev.mode}${remote}, scope file ${ev.scope_file}`;
}

const TEXT = {
  plan: (ev) => ev.plan,
  thought: (ev) => ev.text,
  action: (ev) => `${ev.tool} ${formatArgs(ev.args)}`,
  observation: (ev) => `${ev.tool}${ev.target ? ` on ${ev.target}` : ""}: ${ev.summary}`,
  report: (ev) => `${ev.consolidated ? "Consolidated report. " : ""}${(ev.text || "").slice(0, 300)}…`,
  question: (ev) => ev.question,
  sandbox: (ev) => (ev.enabled ? "Sandbox enabled" : "Sandbox disabled by operator"),
  iteration: (ev) => `Pass ${ev.n} of ${ev.total} starting`,
  iteration_done: (ev) => `Pass ${ev.n}: ${plural(ev.new_facts, "new fact")}, ${plural(ev.mistakes, "mistake")}`,
  recall: (ev) => `${ev.query}: ${plural((ev.hits || []).length, "match", "matches")}`,
  tactics: (ev) => (ev.names || []).join(", "),
  orchestration: orchestrationText,
  objective: objectiveText,
  control: controlText,
  item_state: (ev) => `${ev.name}: ${ev.state || "resumed"}`,
  plan_of_action: (ev) => `${plural(ev.count, "prioritized action")}. See the report.`,
  replan: replanText,
  run: runText,
  saved: (ev) => `Wrote ${ev.text}`,
  review: (ev) => ev.text || "Paused for operator review.",
  run_saved: (ev) => `Archived ${ev.run_id} (${ev.status})`,
  tool_saved: (ev) => `Saved custom tool ${ev.name} (${ev.origin}): ${ev.description || ""}`,
  finding_added: (ev) => `${plural(ev.count || 0, "new finding")} recorded`,
  cve: cveText,
};

/** One event as text. An unknown kind falls back to its own text, then to its raw data. */
export function eventText(ev) {
  if (TEXT[ev.kind]) return TEXT[ev.kind](ev);
  return ev.text || JSON.stringify(ev);
}
