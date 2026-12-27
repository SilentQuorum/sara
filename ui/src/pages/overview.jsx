import { Coverage, RunState, Severity, SeveritySummary } from "../components/status.jsx";
import { Empty, Loading, PageHeader, Panel } from "../components/ui.jsx";
import { api } from "../lib/api.js";
import { dateTime, human, plural } from "../lib/format.js";
import { useEventRefresh, usePolling } from "../lib/hooks.js";
import { isOpen } from "../lib/status.js";

const { useState } = React;
const PREVIEW_ROWS = 6;

/** Each part falls back to empty, so one failing call does not blank the page. */
const loadOverview = () => Promise.all([
  api("/graph/findings").catch(() => ({})),
  api("/runs").catch(() => ({})),
  api("/graph/coverage?company=default").catch(() => ({ total: 0, tested: 0, percent: 0 })),
  api("/scope").catch(() => ({})),
]).then(([findings, runs, coverage, scope]) => ({
  open: (findings.findings || []).filter(isOpen),
  runs: runs.runs || [],
  coverage,
  allowed: (scope.allow_hosts || []).length + (scope.allow_cidrs || []).length,
}));

const OpenFindings = ({ findings, go }) => (
  <Panel
    title="Open findings"
    actions={<button className="btn sm" onClick={() => go("findings")}>View all</button>}
  >
    <SeveritySummary findings={findings} />
    {findings.length > 0 && (
      <div className="rows topline">
        {findings.slice(0, PREVIEW_ROWS).map((f) => (
          <div key={f.fp || f.id}>
            <span className="sevcol"><Severity level={f.severity} /></span>
            <span className="grow">
              {f.title}
              <div className="mut small">{f.target}</div>
            </span>
            <span className="mut small">{human(f.status)}</span>
          </div>
        ))}
      </div>
    )}
  </Panel>
);

const RecentRuns = ({ runs, go, openRun }) => (
  <Panel
    title="Recent assessments"
    actions={<button className="btn sm" onClick={() => go("reports")}>View all</button>}
  >
    {runs.length === 0 ? (
      <Empty title="No assessments yet">Start one to see its progress and report here.</Empty>
    ) : (
      <div className="scroll">
        <table className="tbl">
          <thead><tr><th>Target</th><th>Started</th><th>Status</th></tr></thead>
          <tbody>
            {runs.slice(0, PREVIEW_ROWS).map((run) => (
              <tr key={run.id}>
                <td>
                  <button className="rowbtn" onClick={() => openRun(run.id)}>
                    {run.target || "No target"}
                  </button>
                </td>
                <td className="mut">{dateTime(run.started)}</td>
                <td><RunState status={run.status} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )}
  </Panel>
);

export function OverviewPage({ session, active, go, openRun, newAssessment }) {
  const [data, setData] = useState(null);
  const load = () => loadOverview().then(setData);
  usePolling(load, 0, [session.status]);
  useEventRefresh(session.events, ["finding_added"], load);
  if (!data) return <Loading />;

  return (
    <div>
      <PageHeader title="Overview" text="Open findings, recent assessments and asset coverage." />
      <div className="two">
        <div className="stack">
          <OpenFindings findings={data.open} go={go} />
          <RecentRuns runs={data.runs} go={go} openRun={openRun} />
        </div>
        <div className="stack">
          <Panel title="Current run">
            <div className="in">
              <RunState status={session.status} />
              <div>
                <button className="btn" onClick={active ? () => go("live") : newAssessment}>
                  {active ? "Open live run" : "New assessment"}
                </button>
              </div>
            </div>
          </Panel>
          <Panel title="Asset coverage">
            <div className="in">
              <Coverage coverage={data.coverage} />
              <div><button className="btn sm" onClick={() => go("assets")}>View assets</button></div>
            </div>
          </Panel>
          <Panel title="Scope">
            <div className="in">
              {data.allowed ? (
                <div>{plural(data.allowed, "target")} allowed. Everything else is refused.</div>
              ) : (
                <div className="note warn">
                  No targets are allowed yet. Add one before starting an assessment.
                </div>
              )}
              <div><button className="btn sm" onClick={() => go("scope")}>Manage scope</button></div>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
