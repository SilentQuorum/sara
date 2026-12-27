import { PageHeader, Panel } from "../components/ui.jsx";
import { ignore, jsonPost } from "../lib/api.js";

const { useState } = React;

export function LabPage() {
  const [target, setTarget] = useState("http://127.0.0.1:8000");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const run = (e) => {
    e.preventDefault();
    setBusy(true);
    setResult(null);
    jsonPost("/lab/sqli", { target }).then(setResult).catch(ignore).finally(() => setBusy(false));
  };
  return (
    <div>
      <PageHeader
        title="Training lab"
        text="A SQL injection exercise against the bundled demo server only."
      />
      <Panel title="SQL injection probe">
        <form className="in" onSubmit={run}>
          <div className="note">
            This always probes the endpoint built into <code>demo/vuln_target.py</code>, which holds
            placeholder rows in memory. It refuses anything that is not that exact local process,
            including targets in scope. The agent cannot run it.
          </div>
          <div className="line">
            <input
              className="grow"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              aria-label="Lab target, loopback only"
            />
            <button className="btn pri" disabled={busy}>{busy ? "Running…" : "Run probe"}</button>
          </div>
          {result && result.refused && (
            <div className="note bad" role="alert">{result.refused}</div>
          )}
          {result && !result.refused && <pre className="out full">{result.report}</pre>}
        </form>
      </Panel>
    </div>
  );
}
