/** Assessment status -> [tone, label]. */
export const RUN_STATUS = {
  idle: ["mut", "Idle"],
  starting: ["brand", "Starting"],
  running: ["brand", "Running"],
  enriching: ["brand", "Looking up CVEs"],
  concluding: ["brand", "Writing report"],
  assessed: ["brand", "Assessed"],
  review: ["warn", "Waiting for your review"],
  paused: ["warn", "Paused"],
  done: ["good", "Complete"],
  halted: ["bad", "Stopped"],
  error: ["bad", "Failed"],
  interrupted: ["bad", "Interrupted"],
};

/** Statuses in which no assessment is in progress. */
export const ENDED = ["done", "halted", "idle", "error"];

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export const FINDING_STATUSES = [
  "pending", "in_progress", "confirmed", "resolved",
  "false_positive", "ignored", "duplicate", "risk_accepted",
];
const CLOSED = new Set(["resolved", "false_positive", "ignored", "duplicate", "risk_accepted"]);
export const isOpen = (finding) => !CLOSED.has(finding.status);
