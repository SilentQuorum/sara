import { Icon } from "../components/icon.jsx";
import { LiveBadge, Severity, SeveritySummary } from "../components/status.jsx";
import { Empty, Loading, Options, PageHeader, Panel, State } from "../components/ui.jsx";
import { api, ignore, jsonPost } from "../lib/api.js";
import { dateTime, human, plural } from "../lib/format.js";
import { useEventRefresh, usePolling } from "../lib/hooks.js";
import { FINDING_STATUSES, SEVERITIES, isOpen } from "../lib/status.js";
import { toast } from "../lib/toast.js";

const { useState } = React;

const EXPORTS = [["csv", "CSV"], ["md", "Markdown"], ["json", "JSON"]];

function FindingDetail({ finding, openRun }) {
  const rows = [
    ["Summary", finding.summary],
    ["Evidence", finding.evidence && <code>{finding.evidence}</code>],
    ["Note", finding.note],
    ["First seen", dateTime(finding.first_seen)],
    ["Last seen", dateTime(finding.last_seen)],
    ["Reopened", dateTime(finding.reopened)],
    ["Assessments", finding.assessments.map((id) => (
      <div key={id}><button className="btn link" onClick={() => openRun(id)}>{id}</button></div>
    ))],
  ].filter(([, value]) => value);
  return (
    <dl className="kv">
      {rows.map(([label, value]) => (
        <React.Fragment key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

function FindingRow({ finding, onStatus, openRun }) {
  const [open, setOpen] = useState(false);
  return (
    <React.Fragment>
      <tr>
        <td><Severity level={finding.severity} /></td>
        <td style={{ minWidth: 240 }}>
          <button className="rowbtn" aria-expanded={open} onClick={() => setOpen(!open)}>
            {finding.title}
          </button>
          {finding.reopened && (
            <div><State tone="warn">Came back after being resolved</State></div>
          )}
          {finding.confirmed_count > 1 && (
            <div className="mut small">Seen in {finding.confirmed_count} assessments</div>
          )}
        </td>
        <td className="wrap">{finding.target}</td>
        <td className="mut">{human(finding.vulnclass)}</td>
        <td className="mut">{human(finding.confidence)}</td>
        <td>
          <select
            value={finding.status}
            onChange={(e) => onStatus(finding, e.target.value)}
            aria-label={`Status of ${finding.title}`}
          >
            <Options options={FINDING_STATUSES} />
          </select>
        </td>
      </tr>
      {open && <tr className="sub"><td colSpan="6"><FindingDetail finding={finding} openRun={openRun} /></td></tr>}
    </React.Fragment>
  );
}

function Comparison({ diff }) {
  if (diff.ok === false) return <div className="note">{diff.error}</div>;
  const titles = (findings) => findings.map((f) => f.title).join(", ") || "None";
  return (
    <dl className="kv">
      <dt>Compared</dt>
      <dd>{diff.older} with {diff.newer}</dd>
      <dt>New ({diff.new.length})</dt>
      <dd>{titles(diff.new)}</dd>
      <dt>Resolved ({diff.resolved.length})</dt>
      <dd>{titles(diff.resolved)}</dd>
      <dt>Unchanged ({diff.unchanged.length})</dt>
      <dd>{titles(diff.unchanged)}</dd>
    </dl>
  );
}

function CompareRuns() {
  const [target, setTarget] = useState("");
  const [diff, setDiff] = useState(null);
  const compare = (e) => {
    e.preventDefault();
    api(`/graph/findings/diff?target=${encodeURIComponent(target)}`)
      .then(setDiff)
      .catch((error) => toast(error.message));
  };
  return (
    <Panel
      title="Compare with the previous assessment"
      text="See what is new, resolved or unchanged. Enter the target exactly as it was assessed."
    >
      <form className="in" onSubmit={compare}>
        <div className="line">
          <input
            className="grow"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            aria-label="Target to compare"
            placeholder="https://example.com"
          />
          <button className="btn" disabled={!target.trim()}>Compare</button>
        </div>
        {diff && <Comparison diff={diff} />}
      </form>
    </Panel>
  );
}

export function FindingsPage({ session, openRun }) {
  const [findings, setFindings] = useState(null);
  const [status, setStatus] = useState("open");
  const [severity, setSeverity] = useState("");
  const [target, setTarget] = useState("");
  const load = () => api("/graph/findings")
    .then((d) => setFindings(d.findings || []))
    .catch(() => setFindings([]));
  usePolling(load);
  useEventRefresh(session.events, ["finding_added"], load);
  if (!findings) return <Loading>Loading findings…</Loading>;

  const changeStatus = (finding, newStatus) =>
    jsonPost("/graph/findings/status", { id: finding.id, status: newStatus, note: finding.note || "" })
      .then(load)
      .catch(ignore);
  const targets = [...new Set(findings.map((f) => f.target))].filter(Boolean).sort();
  const matching = findings.filter((f) =>
    (!target || f.target === target)
    && (status === "all" || (status === "open" ? isOpen(f) : f.status === status)));
  const shown = matching.filter((f) => !severity || f.severity === severity);

  return (
    <div>
      <PageHeader title="Findings" text="Each finding once per target, however many assessments saw it.">
        {session.running && <LiveBadge />}
        {EXPORTS.map(([format, label]) => (
          <a key={format} className="btn" href={`/graph/findings/export?format=${format}`}>
            <Icon name="download" />
            {label}
          </a>
        ))}
      </PageHeader>
      <div className="stack">
        <Panel><SeveritySummary findings={matching} /></Panel>
        <Panel
          title={plural(shown.length, "finding")}
          actions={(
            <div className="line">
              {targets.length > 1 && (
                <select
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  aria-label="Filter by target"
                >
                  <option value="">All targets</option>
                  {targets.map((name) => <option key={name} value={name}>{name}</option>)}
                </select>
              )}
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
                aria-label="Filter by severity"
              >
                <option value="">Any severity</option>
                <Options options={SEVERITIES} />
              </select>
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value)}
                aria-label="Filter by status"
              >
                <option value="open">Open</option>
                <option value="all">All statuses</option>
                <Options options={FINDING_STATUSES} />
              </select>
              <button className="btn" onClick={load}>Refresh</button>
            </div>
          )}
        >
          {shown.length === 0 ? (
            <Empty title="No findings match">Change the filters, or run an assessment.</Empty>
          ) : (
            <div className="scroll">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Target</th>
                    <th>Class</th>
                    <th>Confidence</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((f) => (
                    <FindingRow
                      key={f.fp || f.id}
                      finding={f}
                      onStatus={changeStatus}
                      openRun={openRun}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
        <CompareRuns />
      </div>
    </div>
  );
}
