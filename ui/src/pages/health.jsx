import { Empty, Loading, PageHeader, Panel, State } from "../components/ui.jsx";
import { api, ignore } from "../lib/api.js";
import { human } from "../lib/format.js";
import { usePolling } from "../lib/hooks.js";

const { useState } = React;

/** [title, metric name, text when empty] */
const TIMINGS = [
  ["Assessments", "sara_run_seconds", "No assessment has finished yet"],
  ["Tools", "sara_tool_seconds", "No tool has run yet"],
  ["Model calls", "sara_llm_seconds", "No model calls yet"],
  ["Background refresh", "sara_enrich_seconds", "No refresh yet"],
  ["Dashboard requests", "sara_http_request_seconds", "No requests yet"],
];

const labelText = (labels) => Object.values(labels).join(", ") || "All";

function uptimeText(seconds) {
  return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min`;
}

function TimingPanel({ title, timings, empty }) {
  const rows = timings.slice().sort((a, b) => b.total_seconds - a.total_seconds);
  return (
    <Panel title={title}>
      {rows.length === 0 ? <Empty title={empty} /> : (
        <div className="scroll">
          <table className="tbl num">
            <thead>
              <tr><th>Name</th><th className="r">Count</th><th className="r">Average</th><th className="r">Total</th></tr>
            </thead>
            <tbody>
              {rows.map((row, i) => (
                <tr key={i}>
                  <td>{labelText(row.labels)}</td>
                  <td className="r">{row.count}</td>
                  <td className="r">{row.avg_seconds} s</td>
                  <td className="r">{row.total_seconds} s</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function Counters({ counters }) {
  return (
    <Panel title="Counters">
      {counters.length === 0 ? <Empty title="Nothing refused, cached or failed over yet" /> : (
        <table className="tbl num">
          <tbody>
            {counters.map((counter, i) => (
              <tr key={i}>
                <td>{human(counter.name.replace(/^sara_|_total$/g, ""))}</td>
                <td className="mut">{labelText(counter.labels)}</td>
                <td className="r">{counter.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  );
}

export function HealthPage() {
  const [metrics, setMetrics] = useState(null);
  usePolling(() => api("/metrics.json").then(setMetrics).catch(ignore), 5000);
  if (!metrics) return <Loading />;
  return (
    <div>
      <PageHeader
        title="System health"
        text={`Version ${metrics.version}, running for ${uptimeText(metrics.uptime_seconds)}. `
          + "Counts reset on restart. Point Prometheus at /metrics to keep history."}
      />
      <div className="stack">
        <Panel title="Checks">
          <div className="rows">
            {Object.entries(metrics.checks).map(([name, problem]) => (
              <div key={name}>
                <span className="grow">{human(name)}</span>
                <State tone={problem ? "bad" : "good"}>{problem || "OK"}</State>
              </div>
            ))}
          </div>
        </Panel>
        {TIMINGS.map(([title, name, empty]) => (
          <TimingPanel
            key={name}
            title={title}
            empty={empty}
            timings={metrics.timings.filter((t) => t.name === name)}
          />
        ))}
        <Counters
          counters={metrics.counters.filter((c) => !c.name.startsWith("sara_http_requests"))}
        />
      </div>
    </div>
  );
}
