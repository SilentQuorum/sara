import { Field, Panel } from "../../components/ui.jsx";
import { ignore, jsonPost } from "../../lib/api.js";
import { human, splitList } from "../../lib/format.js";
import { toastOk } from "../../lib/toast.js";

const { useState } = React;
const BLANK = { name: "", when: "", steps: "", tools: "", tags: "" };

const Technique = ({ technique }) => (
  <div>
    <div className="grow">
      <span className="name">{technique.name}</span>{" "}
      <span className="chip">{human(technique.origin)}</span>
      <div className="mut">When {technique.when}</div>
      <ol className="steps">
        {(technique.steps || []).map((step, i) => <li key={i}>{step}</li>)}
      </ol>
      <div className="mut small">
        Tools: {(technique.tools || []).join(", ") || "none"}
        {(technique.tags || []).length > 0 && `. Tags: ${technique.tags.join(", ")}`}
      </div>
    </div>
  </div>
);

function AddTechnique({ onChanged }) {
  const [form, setForm] = useState(BLANK);
  const setField = (name) => (e) => setForm({ ...form, [name]: e.target.value });
  const submit = (e) => {
    e.preventDefault();
    jsonPost("/technique", {
      name: form.name,
      when: form.when,
      steps: splitList(form.steps, "\n"),
      tools: splitList(form.tools),
      tags: splitList(form.tags),
    }).then(() => {
      setForm(BLANK);
      onChanged();
      toastOk("Technique added");
    }).catch(ignore);
  };
  return (
    <Panel title="Add a technique">
      <form className="in" onSubmit={submit}>
        <Field label="Name"><input required value={form.name} onChange={setField("name")} /></Field>
        <Field label="When to use it"><input value={form.when} onChange={setField("when")} /></Field>
        <Field label="Steps" hint="One per line">
          <textarea value={form.steps} onChange={setField("steps")} />
        </Field>
        <Field label="Tools" hint="Separated by commas">
          <input value={form.tools} onChange={setField("tools")} />
        </Field>
        <Field label="Tags" hint="Separated by commas">
          <input value={form.tags} onChange={setField("tags")} />
        </Field>
        <div><button className="btn pri">Add technique</button></div>
      </form>
    </Panel>
  );
}

function ImportPlaybook({ onChanged }) {
  const [data, setData] = useState("");
  const submit = (e) => {
    e.preventDefault();
    jsonPost("/playbook/import", { data }).then(() => {
      setData("");
      onChanged();
      toastOk("Playbook imported");
    }).catch(ignore);
  };
  return (
    <Panel title="Import a playbook">
      <form className="in" onSubmit={submit}>
        <textarea
          value={data}
          onChange={(e) => setData(e.target.value)}
          aria-label="Playbook JSON"
          placeholder={'{"techniques": […]}'}
        />
        <div><button className="btn" disabled={!data.trim()}>Import</button></div>
      </form>
    </Panel>
  );
}

export const Techniques = ({ techniques, onChanged }) => (
  <div className="two">
    <Panel
      title="Techniques"
      text="The agent brings relevant ones into its plan."
      actions={(
        <button className="btn sm" onClick={() => window.open("/playbook/export", "_blank")}>Export</button>
      )}
    >
      <div className="rows">
        {techniques.map((technique, i) => <Technique key={i} technique={technique} />)}
      </div>
    </Panel>
    <div className="stack">
      <AddTechnique onChanged={onChanged} />
      <ImportPlaybook onChanged={onChanged} />
    </div>
  </div>
);
