import { ignore, jsonPost } from "../lib/api.js";
import { Panel } from "./ui.jsx";

const { useState } = React;

/** Another pass on the finished assessment. Hidden while one runs, or before a report exists. */
export function FollowUp({ session, onStarted }) {
  const [instructions, setInstructions] = useState("");
  if (session.running || !session.report) return null;
  const run = (e) => {
    e.preventDefault();
    jsonPost("/followup", { instructions })
      .then(() => {
        setInstructions("");
        onStarted();
      })
      .catch(ignore);
  };
  return (
    <Panel
      title="Run a follow-up"
      text="Another pass on the same target. Results are added to the report."
    >
      <form className="in" onSubmit={run}>
        <textarea
          value={instructions}
          onChange={(e) => setInstructions(e.target.value)}
          aria-label="Follow-up instructions"
          placeholder="For example: also enumerate subdomains and check their TLS"
        />
        <div><button className="btn" disabled={!instructions.trim()}>Run follow-up</button></div>
      </form>
    </Panel>
  );
}
