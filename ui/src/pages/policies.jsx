import { Field, Loading, PageHeader, Panel, State } from "../components/ui.jsx";
import { api, ignore, jsonPost } from "../lib/api.js";
import { usePolling } from "../lib/hooks.js";
import { toastOk } from "../lib/toast.js";

const { useState } = React;

/** Policy mode -> [tone, label] */
const MODES = { ask: ["warn", "Ask first"], deny: ["bad", "Blocked"], allow: ["good", "Allowed"] };
const Mode = ({ mode }) => {
  const [tone, label] = MODES[mode] || ["mut", mode];
  return <State tone={tone}>{label}</State>;
};

function ToolApproval({ policy, onChanged }) {
  const [tool, setTool] = useState(policy.available[0]);
  const [mode, setMode] = useState("ask");
  const apply = (name, newMode) =>
    jsonPost("/policy", { tool: name, mode: newMode }).then(onChanged).catch(ignore);
  const tools = Object.entries(policy.tools);
  return (
    <Panel
      title="Tool approval"
      text="Ask first waits for your approval before each call. Blocked refuses it. Every other tool is allowed."
    >
      <div className="in">
        <div className="line">
          <select value={tool} onChange={(e) => setTool(e.target.value)} aria-label="Tool">
            {policy.available.map((name) => <option key={name}>{name}</option>)}
          </select>
          <select value={mode} onChange={(e) => setMode(e.target.value)} aria-label="Approval mode">
            <option value="ask">Ask first</option>
            <option value="deny">Blocked</option>
          </select>
          <button className="btn" onClick={() => apply(tool, mode)}>Apply</button>
        </div>
      </div>
      {tools.length > 0 && (
        <div className="rows topline">
          {tools.map(([name, toolMode]) => (
            <div key={name}>
              <span className="grow">{name}</span>
              <Mode mode={toolMode} />
              <button
                className="btn sm"
                aria-label={`Remove rule for ${name}`}
                onClick={() => apply(name, "allow")}
              >
                Remove
              </button>
            </div>
          ))}
        </div>
      )}
    </Panel>
  );
}

function InterceptTable({ rules, onChanged }) {
  const toggle = (rule) =>
    jsonPost("/policy/intercept/toggle", { id: rule.id, enabled: !rule.enabled })
      .then(onChanged).catch(ignore);
  const remove = (rule) =>
    jsonPost("/policy/intercept/delete", { id: rule.id }).then(onChanged).catch(ignore);
  return (
    <div className="scroll">
      <table className="tbl">
        <thead>
          <tr><th>Action</th><th>Tool</th><th>Target</th><th>Priority</th><th>Reason</th><th /></tr>
        </thead>
        <tbody>
          {rules.map((rule) => (
            <tr key={rule.id} className={rule.enabled ? "" : "off"}>
              <td><Mode mode={rule.action} /></td>
              <td><code>{rule.tool_pattern}</code></td>
              <td><code>{rule.target_pattern}</code></td>
              <td className="num">{rule.priority}</td>
              <td className="mut">{rule.reason}</td>
              <td className="r nowrap">
                <button className="btn sm" onClick={() => toggle(rule)}>
                  {rule.enabled ? "Disable" : "Enable"}
                </button>{" "}
                <button className="btn sm" onClick={() => remove(rule)}>Delete</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function InterceptRules({ policy, onChanged }) {
  const [form, setForm] = useState({
    tool_pattern: "*", target_pattern: "*", action: "ask", reason: "", priority: 0,
  });
  const setField = (name) => (e) => setForm({ ...form, [name]: e.target.value });
  const rules = policy.intercepts || [];
  const add = (e) => {
    e.preventDefault();
    jsonPost("/policy/intercept", { ...form, priority: Number(form.priority) || 0 })
      .then(() => {
        setForm({ ...form, reason: "" });
        onChanged();
      })
      .catch(ignore);
  };
  return (
    <Panel
      title="Intercept rules"
      text="For finer control, such as asking before nuclei runs on staging hosts. Checked before tool approval, highest priority first. Use * for anything, or a regular expression."
    >
      {rules.length > 0 && <InterceptTable rules={rules} onChanged={onChanged} />}
      <form className={rules.length ? "in topline" : "in"} onSubmit={add}>
        <div className="fields">
          <Field label="Tool pattern">
            <input value={form.tool_pattern} onChange={setField("tool_pattern")} />
          </Field>
          <Field label="Target pattern">
            <input value={form.target_pattern} onChange={setField("target_pattern")} />
          </Field>
          <Field label="Action">
            <select value={form.action} onChange={setField("action")}>
              <option value="ask">Ask first</option>
              <option value="deny">Block</option>
              <option value="allow">Allow</option>
            </select>
          </Field>
          <Field label="Priority">
            <input type="number" value={form.priority} onChange={setField("priority")} />
          </Field>
        </div>
        <Field label="Reason" hint="Shown to the model when a call is refused">
          <input value={form.reason} onChange={setField("reason")} />
        </Field>
        <div><button className="btn">Add rule</button></div>
      </form>
    </Panel>
  );
}

function EngagementRules({ policy }) {
  const [text, setText] = useState((policy.rules || []).join("\n"));
  const save = () => jsonPost("/policy", { rules: text.split("\n") })
    .then(() => toastOk("Rules saved"))
    .catch(ignore);
  return (
    <Panel
      title="Rules of engagement"
      text="Guidance given to the model, one rule per line. Not enforced, so use scope and tool approval for hard limits."
    >
      <div className="in">
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          aria-label="Rules of engagement"
          placeholder="Do not scan /payments"
        />
        <div><button className="btn" onClick={save}>Save rules</button></div>
      </div>
    </Panel>
  );
}

const SANDBOX_WARNING = "Turn off the sandbox? Analysis code will have full network and file access "
  + "and will not be checked against scope.";

function Sandbox({ enabled, onChange }) {
  const flip = () => {
    if (!enabled || confirm(SANDBOX_WARNING)) onChange(!enabled);
  };
  return (
    <Panel
      title="Analysis sandbox"
      text="Controls the analyze tool and custom scripts. The agent cannot change this."
      actions={<State tone={enabled ? "good" : "bad"}>{enabled ? "Sandboxed" : "Not sandboxed"}</State>}
    >
      <div className="in">
        {!enabled && (
          <div className="note bad">
            Analysis code has full network and file access and is not checked against scope.
          </div>
        )}
        <div>
          <button className={enabled ? "btn danger" : "btn pri"} onClick={flip}>
            {enabled ? "Turn off sandbox" : "Turn on sandbox"}
          </button>
        </div>
      </div>
    </Panel>
  );
}

export function PoliciesPage({ session }) {
  const [policy, setPolicy] = useState(null);
  const load = () => api("/policy").then(setPolicy).catch(ignore);
  usePolling(load);
  if (!policy) return <Loading>Loading policies…</Loading>;
  return (
    <div>
      <PageHeader title="Policies" text="Limits on what the agent may do. Only you can change them." />
      <div className="stack">
        <ToolApproval policy={policy} onChanged={load} />
        <InterceptRules policy={policy} onChanged={load} />
        <EngagementRules policy={policy} />
        <Sandbox enabled={session.sandbox} onChange={session.setSandbox} />
      </div>
    </div>
  );
}
