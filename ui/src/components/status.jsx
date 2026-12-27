import { human, plural } from "../lib/format.js";
import { RUN_STATUS, SEVERITIES } from "../lib/status.js";
import { State } from "./ui.jsx";

export function RunState({ status }) {
  const [tone, label] = RUN_STATUS[status] || ["mut", human(status)];
  return <State tone={tone}>{label}</State>;
}

export const Severity = ({ level }) => <span className={`sev s-${level}`}>{human(level)}</span>;

export function SeveritySummary({ findings }) {
  const count = (level) => findings.filter((f) => f.severity === level).length;
  return (
    <div className="in">
      <div className="sevkey">
        {SEVERITIES.map((level) => (
          <div key={level}>
            <b className="num">{count(level)}</b>
            <Severity level={level} />
          </div>
        ))}
      </div>
      <div className="sevbar" aria-hidden="true">
        {SEVERITIES.filter(count).map((level) => (
          <i key={level} className={`s-${level}`} style={{ flex: count(level) }} />
        ))}
      </div>
    </div>
  );
}

export const Coverage = ({ coverage }) => (
  <React.Fragment>
    <div>
      <b className="num" style={{ fontSize: 22 }}>{coverage.percent || 0}%</b>{" "}
      <span className="mut">{coverage.tested} of {plural(coverage.total, "asset")} tested</span>
    </div>
    <div className="bar"><i style={{ width: `${coverage.percent || 0}%` }} /></div>
  </React.Fragment>
);

export const LiveBadge = () => <State tone="good">Updating live</State>;
