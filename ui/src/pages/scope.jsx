import { Checkbox, Empty, PageHeader, Panel } from "../components/ui.jsx";
import { api, ignore, jsonPost } from "../lib/api.js";
import { usePolling } from "../lib/hooks.js";

const { useState } = React;

const looksLikeRange = (text) => /\/\d+$/.test(text.trim()) && !text.includes("://");

function AddTarget({ onAdd }) {
  const [value, setValue] = useState("");
  const isRange = looksLikeRange(value);
  const add = (kind) => {
    onAdd(kind, value.trim());
    setValue("");
  };
  const submit = (e) => {
    e.preventDefault();
    if (value.trim()) add(isRange ? "cidr" : "host");
  };
  const button = (kind, label, suggested) => (
    <button
      type="button"
      className={suggested ? "btn pri" : "btn"}
      disabled={!value.trim()}
      onClick={() => add(kind)}
    >
      {label}
    </button>
  );
  return (
    <Panel title="Add a target" text="Add only systems you are authorized to test.">
      <form className="in" onSubmit={submit}>
        <div className="line">
          <input
            className="grow"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            aria-label="Host or network range"
            placeholder="example.com or 10.0.0.0/24"
          />
          {button("host", "Add host", !isRange)}
          {button("cidr", "Add network range", isRange)}
        </div>
      </form>
    </Panel>
  );
}

export function ScopePage() {
  const [scope, setScope] = useState({ allow_hosts: [], allow_cidrs: [], resolve_dns: true, file: "" });
  usePolling(() => api("/scope").then(setScope).catch(ignore));
  const change = (body) => jsonPost("/scope", body)
    .then((r) => setScope((s) => ({ ...s, ...r.scope })))
    .catch(ignore);
  const targets = [
    ...(scope.allow_hosts || []).map((value) => ["host", value]),
    ...(scope.allow_cidrs || []).map((value) => ["cidr", value]),
  ];

  return (
    <div>
      <PageHeader
        title="Scope"
        text="The only systems that can be assessed. The agent has no way to change this list."
      />
      <div className="stack">
        <AddTarget onAdd={(kind, value) => change({ action: "add", kind, value })} />
        <Panel title="Allowed targets" text={scope.file && `Saved in config/${scope.file}`}>
          {targets.length === 0 && (
            <Empty title="No targets allowed yet">Add one before starting an assessment.</Empty>
          )}
          <div className="rows">
            {targets.map(([kind, value]) => (
              <div key={kind + value}>
                <span className="grow">{value}</span>
                <span className="mut small">{kind === "host" ? "Host" : "Network range"}</span>
                <button
                  className="btn sm"
                  aria-label={`Remove ${value}`}
                  onClick={() => change({ action: "remove", kind, value })}
                >
                  Remove
                </button>
              </div>
            ))}
          </div>
        </Panel>
        <Panel title="Name resolution">
          <div className="in">
            <Checkbox
              checked={!!scope.resolve_dns}
              onChange={(resolve_dns) => change({ resolve_dns })}
              label="Resolve DNS when checking scope"
              hint="Lets a host name match an allowed network range by its IP address."
            />
          </div>
        </Panel>
      </div>
    </div>
  );
}
