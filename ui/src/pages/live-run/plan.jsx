import { Severity } from "../../components/status.jsx";
import { Empty, Panel, State } from "../../components/ui.jsx";
import { api, ignore, jsonPost } from "../../lib/api.js";
import { plural } from "../../lib/format.js";
import { usePolling } from "../../lib/hooks.js";
import { planFromEvents, planWaves } from "../../lib/plan.js";

const { useState } = React;

const control = (action, name) => jsonPost("/control", { action, name }).catch(ignore);

const item = (verb, name) => jsonPost(`/workers/${verb}`, { intent_id: name }).catch(ignore);
const wave = (action) => jsonPost("/workers/wave", { action }).catch(ignore);

function objectiveState(progress, dropped, running) {
  if (dropped) return ["mut", "Dropped"];
  if (progress.control === "paused") return ["warn", "Paused"];
  if (progress.control === "stopped") return ["mut", "Stopped"];
  if (progress.control === "skipped") return ["mut", "Skipped"];
  switch (progress.status) {
    case "done": return ["good", `Done, ${plural(progress.findings || 0, "finding")}`];
    case "running": return running ? ["brand", "Running"] : ["mut", "Not finished"];
    case "skipped": return ["mut", "Skipped"];
    case "requeued": return ["warn", "Queued again"];
    default: return ["mut", "Pending"];
  }
}

function Objective({ objective, progress, dropped, running }) {
  const { name, number, focus, deps = [], addedDuringRun } = objective;
  const [tone, label] = objectiveState(progress, dropped, running);
  const ended = ["done", "skipped"].includes(progress.status)
    || ["stopped", "skipped"].includes(progress.control);
  const off = dropped || progress.status === "skipped" || progress.control === "skipped";
  return (
    <div className={off ? "phase off" : "phase"}>
      <div className="grow">
        <b>{number}. {name}</b>
        {addedDuringRun && <span className="chip" style={{ marginLeft: 8 }}>Added during run</span>}
        <div className="mut small">
          {focus || progress.focus || ""}
          {deps.length > 0 && ` Waits for ${plural(deps.length, "phase")}.`}
        </div>
        {progress.status === "done" && (progress.tools || []).length > 0 && (
          <div className="mut small">Tools: {progress.tools.join(", ")}</div>
        )}
        {typeof dropped === "string" && <div className="mut small">{dropped}</div>}
      </div>
      <div className="end">
        <State tone={tone}>{label}</State>
        {running && !dropped && !ended && (
          <React.Fragment>
            {progress.control === "paused"
              ? <button className="btn sm" onClick={() => item("resume", name)}>Resume</button>
              : <button className="btn sm" onClick={() => item("pause", name)}>Pause</button>}
            <button className="btn sm" title="Stop here and keep what it found"
              onClick={() => item("cancel", name)}>Stop</button>
            <button className="btn sm" title="Leave it out and discard what it found"
              onClick={() => control("skip", name)}>Skip</button>
          </React.Fragment>
        )}
        {running && ended && (
          <button className="btn sm" onClick={() => control("rerun", name)}>Run again</button>
        )}
      </div>
    </div>
  );
}

const PlanOfAction = ({ actions }) => (
  <Panel
    title="Plan of action"
    text={`${plural(actions.count, "prioritized action")}. Full detail is in the report. Nothing was exploited.`}
  >
    <div className="rows">
      {(actions.items || []).map((item, i) => (
        <div key={i}>
          <span className="sevcol"><Severity level={item.severity} /></span>
          <span className="grow">{item.title}</span>
        </div>
      ))}
    </div>
  </Panel>
);

function planSummary(plan) {
  return `${plan.target || "No target"}. ${plural(plan.objectives.length, "objective")}`
    + (plan.added ? `, ${plan.added} added during the run` : "")
    + (plan.dynamic ? ", adjusted as results come in." : ".");
}

function ParallelLimit() {
  const [limit, setLimit] = useState(0);
  usePolling(() => api("/workers").then((d) => setLimit(d.parallel)).catch(ignore), 5000);
  return (
    <label className="line mut small">
      At once
      <select value={limit || 2} onChange={(e) =>
        jsonPost("/workers/parallel", { limit: Number(e.target.value) })
          .then((d) => setLimit(d.parallel)).catch(ignore)}>
        {[1, 2, 3, 4, 5, 6, 7, 8].map((n) => <option key={n} value={n}>{n}</option>)}
      </select>
    </label>
  );
}

function WaveControls({ objectives, progress }) {
  const open = objectives.map((o) => progress[o.name] || {})
    .filter((p) => !["done", "skipped"].includes(p.status));
  if (!open.length || !open.some((p) => p.status === "running")) return null;
  const paused = open.some((p) => p.control === "paused");
  return (
    <span className="line">
      <button className="btn sm" onClick={() => wave(paused ? "resume" : "pause")}>
        {paused ? "Resume wave" : "Pause wave"}
      </button>
      <button className="btn sm" title="Stop its objectives and run them all again"
        onClick={() => wave("restart")}>Restart wave</button>
      <button className="btn sm" onClick={() => wave("stop")}>Stop wave</button>
    </span>
  );
}

export function Plan({ events, paused, running }) {
  const plan = planFromEvents(events);
  if (!plan) {
    return (
      <Panel>
        <Empty title="No plan yet">
          Orchestrated assessments show their objectives here, including ones added or dropped as
          results come in.
        </Empty>
      </Panel>
    );
  }
  return (
    <div className="stack">
      <Panel
        title={plan.done ? "Plan complete" : "Plan"}
        text={planSummary(plan)}
        actions={running && (
          <div className="line">
            <ParallelLimit />
            <button
              className="btn sm"
              title="Holds before the next wave"
              onClick={() => control(paused ? "resume" : "pause")}
            >
              {paused ? "Resume run" : "Pause run"}
            </button>
          </div>
        )}
      >
        {paused && (
          <div className="in">
            <div className="note warn">Paused. The next wave starts when you resume.</div>
          </div>
        )}
        {planWaves(plan).map(([wave, objectives]) => (
          <div key={wave}>
            <div className="wave">
              Wave {wave + 1}
              {objectives.length > 1 && <span> · {objectives.length} objectives</span>}
              {running && <WaveControls objectives={objectives} progress={plan.progress} />}
            </div>
            {objectives.map((objective) => (
              <Objective
                key={objective.name}
                objective={objective}
                progress={plan.progress[objective.name] || {}}
                dropped={plan.dropped[objective.name]}
                running={running}
              />
            ))}
          </div>
        ))}
      </Panel>
      {plan.actions && <PlanOfAction actions={plan.actions} />}
    </div>
  );
}
