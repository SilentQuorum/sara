import { RunState } from "../components/status.jsx";
import { Empty, Loading, PageHeader, Panel, State } from "../components/ui.jsx";
import { api, ignore } from "../lib/api.js";
import { dateTime, human, plural } from "../lib/format.js";
import { usePolling } from "../lib/hooks.js";

const { useEffect, useState } = React;

function ToolResults({ runId }) {
  const [rows, setRows] = useState(null);
  useEffect(() => {
    let shown = true;
    api(`/runs/${runId}/findings`)
      .then((d) => shown && setRows(d.findings || []))
      .catch(() => shown && setRows([]));
    return () => { shown = false; };
  }, [runId]);
  if (!rows) return <Loading />;
  if (!rows.length) return <p className="mut">No tool results were recorded for this assessment.</p>;
  return (
    <table className="tbl">
      <thead><tr><th>Tool</th><th>Target</th><th>Result</th><th>Summary</th></tr></thead>
      <tbody>
        {rows.map((row, i) => (
          <tr key={i}>
            <td>{row.tool}</td>
            <td className="wrap">{row.target}</td>
            <td><State tone={row.ok ? "good" : "bad"}>{row.ok ? "OK" : "Failed"}</State></td>
            <td>
              {row.summary || "No summary"}
              {row.detail && (
                <details>
                  <summary>Detail</summary>
                  <pre className="out">{row.detail}</pre>
                </details>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function RunRow({ run, current, openRun }) {
  const [open, setOpen] = useState(false);
  const notes = run.notes && run.notes.length ? `, ${plural(run.notes.length, "note")}` : "";
  return (
    <React.Fragment>
      <tr>
        <td>
          <button className="rowbtn" onClick={() => openRun(run.id)}>{run.target || "No target"}</button>
          {current && <span className="chip" style={{ marginLeft: 8 }}>Current</span>}
          <div className="mut small">{human(run.mode) + notes}</div>
        </td>
        <td className="mut nowrap">{dateTime(run.started)}</td>
        <td className="mut">{run.provider}{run.model ? `:${run.model}` : ""}</td>
        <td className="mut">
          {run.findings && (
            <React.Fragment>
              {run.findings.ok} of {run.findings.observations} OK
              <div className="small">{plural(run.findings.plan_of_action, "action")}</div>
            </React.Fragment>
          )}
        </td>
        <td><RunState status={run.status} /></td>
        <td className="r nowrap">
          <button className="btn sm" onClick={() => openRun(run.id)}>Open report</button>{" "}
          <button className="btn sm" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? "Hide results" : "Tool results"}
          </button>
        </td>
      </tr>
      {open && <tr className="sub"><td colSpan="6"><ToolResults runId={run.id} /></td></tr>}
    </React.Fragment>
  );
}

const statsText = (stats) =>
  `${plural(stats.observations, "tool result")}, ${stats.ok_observations} successful, `
  + `${plural(stats.findings, "finding")}. Stored in sara.db and exported to runs/<id>.`;

export function ReportsPage({ session, openRun, newAssessment }) {
  const [runs, setRuns] = useState(null);
  const [current, setCurrent] = useState(null);
  const [stats, setStats] = useState(null);
  const load = () => {
    api("/runs").then((d) => {
      setRuns(d.runs || []);
      setCurrent(d.current);
    }).catch(() => setRuns([]));
    api("/db/stats").then(setStats).catch(ignore);
  };
  usePolling(load, 0, [session.status]);

  return (
    <div>
      <PageHeader title="Reports" text="Every assessment, with its report and raw tool results.">
        <button className="btn" onClick={load}>Refresh</button>
      </PageHeader>
      <Panel
        title={stats ? plural(stats.assessments, "assessment") : "Assessments"}
        text={stats && statsText(stats)}
      >
        {runs && runs.length === 0 && (
          <Empty title="No assessments yet">
            <button className="btn" onClick={newAssessment}>New assessment</button>
          </Empty>
        )}
        {runs && runs.length > 0 && (
          <div className="scroll">
            <table className="tbl">
              <thead>
                <tr><th>Target</th><th>Started</th><th>Model</th><th>Results</th><th>Status</th><th /></tr>
              </thead>
              <tbody>
                {runs.map((run) => (
                  <RunRow key={run.id} run={run} current={run.id === current} openRun={openRun} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
