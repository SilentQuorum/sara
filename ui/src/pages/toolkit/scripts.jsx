import { Empty, Field, Panel } from "../../components/ui.jsx";
import { jsonPost } from "../../lib/api.js";
import { human } from "../../lib/format.js";
import { toastOk } from "../../lib/toast.js";

const { useState } = React;
const BLANK = { name: "", description: "", code: "" };
const EXAMPLE = "for f in findings:\n    print(f['summary'])";

function AddScript({ onChanged }) {
  const [form, setForm] = useState(BLANK);
  const [error, setError] = useState("");
  const setField = (name) => (e) => setForm({ ...form, [name]: e.target.value });
  const submit = (e) => {
    e.preventDefault();
    jsonPost("/script", form).then((r) => {
      if (!r.ok) throw new Error(r.error || "Rejected");
      setForm(BLANK);
      setError("");
      onChanged();
      toastOk("Script saved");
    }).catch((problem) => setError(problem.message));
  };
  return (
    <Panel title="Add a script" text="The agent can also save its own with save_tool.">
      <form className="in" onSubmit={submit}>
        <Field label="Name" hint="Lowercase letters, digits and underscores">
          <input required value={form.name} onChange={setField("name")} />
        </Field>
        <Field label="What it does">
          <input value={form.description} onChange={setField("description")} />
        </Field>
        <Field label="Python code" hint="Reads the findings list and prints results">
          <textarea
            required
            className="code"
            value={form.code}
            onChange={setField("code")}
            placeholder={EXAMPLE}
          />
        </Field>
        {error && <div className="note bad">{error}</div>}
        <div><button className="btn pri">Save script</button></div>
      </form>
    </Panel>
  );
}

export const Scripts = ({ scripts, onChanged }) => (
  <div className="two">
    <Panel
      title="Custom scripts"
      text="Written by you or the agent. They run over collected results in a sandbox with no network access, and follow the sandbox setting under Policies."
      actions={(
        <button className="btn sm" onClick={() => window.open("/customtools/export", "_blank")}>
          Export
        </button>
      )}
    >
      {scripts.length === 0 && <Empty title="No custom scripts yet" />}
      <div className="rows">
        {scripts.map((script) => (
          <div key={script.name}>
            <div className="grow">
              <span className="name">{script.name}</span>{" "}
              <span className="chip">{human(script.origin)}</span>
              <div className="mut">{script.description || "No description"}</div>
              <pre className="out">{script.code}</pre>
            </div>
          </div>
        ))}
      </div>
    </Panel>
    <AddScript onChanged={onChanged} />
  </div>
);
