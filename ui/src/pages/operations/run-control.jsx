/** Workers, the queue, the running assessment's budget and hints, and the heartbeat. */
import { Field, Panel, State } from "../../components/ui.jsx";
import { send, Table, useData } from "./shared.jsx";

const { useState } = React;
const TONE = { running: "brand", paused: "warn", done: "good", cancelled: "mut", failed: "bad", pending: "mut" };

function Workers() {
  const [data, load] = useData("/workers", 2000);
  const [text, setText] = useState("");
  const act = (verb, id, done, extra) =>
    send(`/workers/${verb}`, { intent_id: id, ...extra }, done, load);
  const rows = (data.workers || []).map((w) => {
    const live = ["pending", "running", "paused"].includes(w.state);
    return [
      w.intent_id,
      <State tone={TONE[w.state]}>{w.state}</State>,
      live && (
        <div className="r nowrap">
          <button className="btn sm" disabled={!text.trim()}
            onClick={() => act("steer", w.intent_id, "Instruction sent", { message: text.trim() })}>Send</button>{" "}
          {w.state === "paused"
            ? <button className="btn sm" onClick={() => act("resume", w.intent_id, "Resumed")}>Resume</button>
            : <button className="btn sm" onClick={() => act("pause", w.intent_id, "Paused")}>Pause</button>}{" "}
          <button className="btn sm" onClick={() => act("cancel", w.intent_id, "Cancelled")}>Cancel</button>
        </div>
      ),
    ];
  });
  return (
    <Panel title="Workers" text="Changes apply before the worker's next step."
      actions={<button className="btn sm" onClick={() => send("/workers/clear", {}, "Cleared", load)}>Clear finished</button>}>
      <div className="in">
        <Field label="Instruction to send">
          <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Focus on the login pages" />
        </Field>
      </div>
      <Table head={["Worker", "State", ""]} rows={rows} empty="No workers yet" />
    </Panel>
  );
}

function Queue() {
  const [data, load] = useData("/queue", 5000);
  const rows = (data.queued || []).map((q) => [
    q.target,
    q.mode,
    <button className="btn sm" onClick={() => send("/queue/remove", { id: q.id }, "Removed", load)}>Remove</button>,
  ]);
  return (
    <Panel title="Waiting to start" text="Runs start in order. Halting a run empties the queue.">
      <Table head={["Target", "Mode", ""]} rows={rows} empty="Nothing queued" />
    </Panel>
  );
}

function ThisRun({ session }) {
  const [runs] = useData("/runs", 5000);
  const [data, load] = useData("/settlement", 5000);
  const [minutes, setMinutes] = useState(30);
  const [hint, setHint] = useState("");
  const id = session.running ? runs.current : "";
  const budget = (data.budgets || []).find((b) => b.assessment_id === id);
  return (
    <Panel title="Running assessment" text={id || "Nothing is running."}>
      <div className="in">
        {budget && (
          <p className="mut">
            {Math.round(budget.elapsed_seconds / 60)} of {Math.round(budget.max_seconds / 60)} minutes used.
          </p>
        )}
        <Field label="Time budget (minutes from now)">
          <input type="number" min="1" value={minutes} onChange={(e) => setMinutes(e.target.value)} />
        </Field>
        <div className="line">
          <button className="btn" disabled={!id}
            onClick={() => send("/settlement", { assessment_id: id, max_seconds: Number(minutes) * 60 }, "Budget set", load)}>
            Set budget
          </button>
          <button className="btn" disabled={!budget}
            onClick={() => send("/settlement/delete", { assessment_id: id }, "Budget removed", load)}>
            Remove limit
          </button>
        </div>
        <Field label="Hint for this assessment">
          <input value={hint} onChange={(e) => setHint(e.target.value)} placeholder="Staging shares this login" />
        </Field>
        <div>
          <button className="btn" disabled={!id || !hint.trim()}
            onClick={() => send("/crosstask/hint", { from_id: "operator", to_id: id, hint: hint.trim() }, "Hint added", () => setHint(""))}>
            Add hint
          </button>
        </div>
      </div>
    </Panel>
  );
}

function Heartbeat() {
  const [data, load] = useData("/heartbeat", 10000);
  const [minutes, setMinutes] = useState("");
  return (
    <Panel title="Heartbeat" text="Nudges a worker that has produced nothing new since the last check.">
      <div className="in">
        <p className="mut">Every {Math.round((data.interval_seconds || 600) / 60)} minutes.</p>
        <Field label="New interval (minutes)">
          <input type="number" min="1" value={minutes} onChange={(e) => setMinutes(e.target.value)} />
        </Field>
        <div>
          <button className="btn" disabled={!minutes}
            onClick={() => send("/heartbeat", { interval: Number(minutes) * 60 }, "Interval saved", load)}>
            Save
          </button>
        </div>
      </div>
    </Panel>
  );
}

export function RunTab({ session }) {
  return (
    <div className="two">
      <div><Workers /><Queue /></div>
      <div><ThisRun session={session} /><Heartbeat /></div>
    </div>
  );
}
