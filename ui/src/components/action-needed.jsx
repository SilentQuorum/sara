/** Things that wait for the operator. Shown at the top of every page. */
import { api, ignore, jsonPost } from "../lib/api.js";
import { useEventRefresh, usePolling } from "../lib/hooks.js";
import { Field } from "./ui.jsx";

const { useState } = React;

function Approvals({ events }) {
  const [pending, setPending] = useState([]);
  const load = () => api("/status").then((s) => setPending(s.approvals || [])).catch(ignore);
  usePolling(load);
  useEventRefresh(events, ["approval_request", "approval_decision"], load);
  const decide = (id, allow) => jsonPost("/approve", { id, allow }).then(load).catch(load);

  return pending.map((request) => (
    <div key={request.id} className="ask" role="alert">
      <h2>Approve this tool call?</h2>
      <div><code>{request.tool}</code> on <b>{request.target}</b></div>
      <div className="line">
        <button className="btn pri" onClick={() => decide(request.id, true)}>Approve</button>
        <button className="btn" onClick={() => decide(request.id, false)}>Refuse</button>
      </div>
    </div>
  ));
}

function AgentQuestion({ question }) {
  const [text, setText] = useState("");
  if (!question) return null;
  const answer = (e) => {
    e.preventDefault();
    jsonPost("/answer", { id: question.id, text }).then(() => setText("")).catch(ignore);
  };
  return (
    <form className="ask" onSubmit={answer}>
      <h2>The agent has a question</h2>
      <div>{question.question}</div>
      <textarea
        value={text}
        onChange={(e) => setText(e.target.value)}
        aria-label="Your answer"
        placeholder="Your answer"
      />
      <div><button className="btn pri">Send answer</button></div>
    </form>
  );
}

function ReviewReminder({ onOpen }) {
  return (
    <div className="ask">
      <div className="line">
        <div className="grow">
          <h2>Assessment is waiting for your review</h2>
          <div className="mut">Conclude it to generate the final report.</div>
        </div>
        <button className="btn pri" onClick={onOpen}>Review now</button>
      </div>
    </div>
  );
}

function Review({ savedNotes }) {
  const [notes, setNotes] = useState("");
  const [instructions, setInstructions] = useState("");
  const conclude = (action, extra) => jsonPost("/conclude", { action, notes, ...extra })
    .then(() => {
      setNotes("");
      if (action === "continue") setInstructions("");
    })
    .catch(ignore);

  return (
    <div className="ask">
      <div>
        <h2>Review before closing</h2>
        <p className="mut">
          Add notes, ask for one more check, or conclude to generate the final report.
        </p>
      </div>
      {savedNotes.length > 0 && (
        <ul style={{ margin: 0, paddingLeft: 20 }}>
          {savedNotes.map((note, i) => <li key={i}>{note}</li>)}
        </ul>
      )}
      <Field label="Notes for the report">
        <textarea value={notes} onChange={(e) => setNotes(e.target.value)} />
      </Field>
      <Field label="Investigate something else">
        <textarea
          value={instructions}
          onChange={(e) => setInstructions(e.target.value)}
          placeholder="For example: check the admin login, run nuclei again"
        />
      </Field>
      <div className="line">
        <button className="btn pri" onClick={() => conclude("close")}>
          Conclude and generate report
        </button>
        <button className="btn" disabled={!notes.trim()} onClick={() => conclude("note")}>
          Add note
        </button>
        <button
          className="btn"
          disabled={!instructions.trim()}
          onClick={() => conclude("continue", { instructions })}
        >
          Investigate more
        </button>
      </div>
    </div>
  );
}

/** showReview: the full review form, for the live run page. Other pages link to it. */
export function ActionNeeded({ session, showReview, onOpenReview }) {
  const reviewing = session.status === "review";
  return (
    <React.Fragment>
      <Approvals events={session.events} />
      <AgentQuestion question={session.question} />
      {reviewing && (showReview
        ? <Review savedNotes={session.notes} />
        : <ReviewReminder onOpen={onOpenReview} />)}
    </React.Fragment>
  );
}
