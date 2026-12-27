/** Generic building blocks with no knowledge of assessments. */
import { human } from "../lib/format.js";

export const PageHeader = ({ title, text, children }) => (
  <div className="head">
    <div>
      <h1>{title}</h1>
      {text && <p>{text}</p>}
    </div>
    {children && <div className="line noprint">{children}</div>}
  </div>
);

export const Panel = ({ title, text, actions, children }) => (
  <section className="panel">
    {title && (
      <header>
        <div>
          <h2>{title}</h2>
          {text && <p>{text}</p>}
        </div>
        {actions}
      </header>
    )}
    {children}
  </section>
);

export const Field = ({ label, hint, children }) => (
  <label className="field">
    <span>{label}</span>
    {children}
    {hint && <small>{hint}</small>}
  </label>
);

export const Checkbox = ({ checked, onChange, label, hint }) => (
  <label className="check">
    <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
    <span>
      {label}
      {hint && <small>{hint}</small>}
    </span>
  </label>
);

/** options: a list of values, or of [value, label] pairs */
export const Options = ({ options }) =>
  options.map((option) => {
    const [value, label] = Array.isArray(option) ? option : [option, human(option)];
    return <option key={value} value={value}>{label}</option>;
  });

export const Empty = ({ title, children }) => (
  <div className="empty">
    <b>{title}</b>
    {children}
  </div>
);

export const Loading = ({ children = "Loading…" }) => <p className="mut">{children}</p>;

/** A dot and a label. tone: good, warn, bad, brand or mut */
export const State = ({ tone, children }) => <span className={`state t-${tone}`}>{children}</span>;

/** tabs: [[id, label], ...] */
export const Tabs = ({ tabs, value, onChange }) => (
  <div className="seg noprint" role="tablist">
    {tabs.map(([id, label]) => (
      <button key={id} role="tab" aria-selected={value === id} onClick={() => onChange(id)}>
        {label}
      </button>
    ))}
  </div>
);
