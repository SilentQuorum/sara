/** External tool servers, prompt overrides, loaded tools and links between assessments. */
import { Field, Panel, State } from "../../components/ui.jsx";
import { send, Table, useData, useRun } from "./shared.jsx";

const { useState } = React;

function Servers() {
  const [data, load] = useData("/mcp");
  const [found] = useData("/mcp/tools");
  const [form, setForm] = useState({ name: "", url: "", token_env: "" });
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const act = (path, body, done) => send(path, body, done, load);
  const rows = (data.servers || []).map((s) => [
    <div>{s.name}<div className="mut small">{s.url}</div>{s.error && <div className="small t-bad">{s.error}</div>}</div>,
    <State tone={s.agent_access ? "warn" : "mut"}>{s.agent_access ? "Agent may call" : "Operator only"}</State>,
    <span className="small">{s.tools.join(", ") || "Not discovered"}</span>,
    <div className="r nowrap">
      <button className="btn sm" onClick={() => act("/mcp/agent-access", { name: s.name, allowed: !s.agent_access }, "Access changed")}>
        {s.agent_access ? "Block agent" : "Allow agent"}
      </button>{" "}
      <button className="btn sm" onClick={() => act(s.enabled ? "/mcp/disable" : "/mcp/enable", { name: s.name }, "Saved")}>
        {s.enabled ? "Disable" : "Enable"}
      </button>{" "}
      <button className="btn sm" onClick={() => act("/mcp/remove", { name: s.name }, "Removed")}>Remove</button>
    </div>,
  ]);
  return (
    <Panel title="MCP tool servers"
      text={`${Object.keys(found.tools || {}).length} tools found. Allow only servers you trust: their tools run outside this platform.`}
      actions={
        <div className="line">
          <button className="btn sm" onClick={() => act("/mcp/discover", {}, "Discovery finished")}>Discover tools</button>
          <button className="btn sm" onClick={() => act("/mcp/health", {}, "Checked")}>Check health</button>
        </div>
      }>
      <Table head={["Server", "Access", "Tools", ""]} rows={rows} empty="No servers added" />
      <form className="in" onSubmit={(e) => {
        e.preventDefault();
        act("/mcp", form, "Server added");
      }}>
        <Field label="Name"><input required value={form.name} onChange={set("name")} /></Field>
        <Field label="Endpoint URL"><input required value={form.url} onChange={set("url")} placeholder="https://host/mcp" /></Field>
        <Field label="Token environment variable" hint="The token stays in the server's environment.">
          <input value={form.token_env} onChange={set("token_env")} />
        </Field>
        <div><button className="btn">Add server</button></div>
      </form>
    </Panel>
  );
}

const EMPTY = { mode: "orchestrate", system_prompt: "", wrapup_prompt: "", wrapup_max_turns: 2 };

function Prompts() {
  const [data, load] = useData("/prompt-overrides");
  const [form, setForm] = useState(EMPTY);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const rows = (data.overrides || []).map((o) => [
    o.mode,
    <span className="small">{o.system_prompt.slice(0, 80)}</span>,
    <div className="r nowrap">
      <button className="btn sm" onClick={() => setForm({ ...EMPTY, ...o })}>Edit</button>{" "}
      <button className="btn sm" onClick={() => send("/prompt-overrides/delete", { mode: o.mode }, "Removed", load)}>Remove</button>
    </div>,
  ]);
  return (
    <Panel title="Prompt overrides" text="Replaces the built-in instructions. Scope is still enforced in code.">
      <Table head={["Mode", "Instructions", ""]} rows={rows} empty="Using the built-in prompts" />
      <form className="in" onSubmit={(e) => {
        e.preventDefault();
        send("/prompt-overrides", { ...form, wrapup_max_turns: Number(form.wrapup_max_turns) || 0 }, "Saved", load);
      }}>
        <Field label="Mode">
          <select value={form.mode} onChange={set("mode")}>
            <option value="orchestrate">Orchestrated</option>
            <option value="iterate">Iterative</option>
          </select>
        </Field>
        <Field label="System prompt" hint="Leave empty to keep the built-in one.">
          <textarea className="code" rows="5" value={form.system_prompt} onChange={set("system_prompt")} />
        </Field>
        <Field label="Wrap-up prompt">
          <textarea className="code" rows="3" value={form.wrapup_prompt} onChange={set("wrapup_prompt")} />
        </Field>
        <Field label="Send it this many steps before the limit">
          <input type="number" min="0" value={form.wrapup_max_turns} onChange={set("wrapup_max_turns")} />
        </Field>
        <div><button className="btn">Save</button></div>
      </form>
    </Panel>
  );
}

function Tools() {
  const [data, load] = useData("/deferred-tools");
  const [loaded] = useData("/deferred-tools/loaded");
  const unlock = (path, body) => send(path, body, "Loaded", load);
  const rows = Object.entries(data.groups || {}).map(([group, names]) => [
    group,
    <span className="small">{names.map((n) => ((data.loaded || []).includes(n) ? n : `(${n})`)).join(", ")}</span>,
    <button className="btn sm" onClick={() => unlock("/deferred-tools/unlock-group", { group })}>Load all</button>,
  ]);
  return (
    <Panel title="Tool loading"
      text={`${(loaded.tools || []).length} always sent to the model. Names in brackets load when a goal or the agent asks.`}>
      <div className="in line">
        <select aria-label="Load one tool" value="" onChange={(e) => e.target.value && unlock("/deferred-tools/unlock", { name: e.target.value })}>
          <option value="">Always send one more tool…</option>
          {(data.deferred || []).map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
      </div>
      <Table head={["Group", "Tools", ""]} rows={rows} empty="No tool groups" />
    </Panel>
  );
}

function Related() {
  const [data, load] = useData("/crosstask");
  const [current, picker] = useRun();
  const [parent, setParent] = useState("");
  const link = (path, body) => send(path, body, "Linked", load);
  const rows = [
    ...(data.spawned || []).map((s) => [s.child_id, "started from", s.parent_id]),
    ...Object.entries(data.inheritance || {}).map(([child, i]) => [child, "inherits from", i.parent_id]),
    ...(data.hints_sent || []).map((h) => [h.to_id, "was hinted", h.hint]),
  ];
  return (
    <Panel title="Related assessments" text="A running assessment can inherit another's findings.">
      <Table head={["Assessment", "Relation", "Detail"]} rows={rows} empty="No links between assessments" />
      <div className="in">
        <Field label="Assessment">{picker}</Field>
        <Field label="Parent assessment ID"><input value={parent} onChange={(e) => setParent(e.target.value.trim())} /></Field>
        <div className="line">
          <button className="btn" disabled={!parent || !current}
            onClick={() => link("/crosstask/inherit", { child_id: current, parent_id: parent })}>Inherit findings</button>
          <button className="btn" disabled={!parent || !current}
            onClick={() => link("/crosstask/spawn", { parent_id: parent, child_id: current, reason: "operator" })}>Record as follow-up</button>
        </div>
      </div>
    </Panel>
  );
}

export function SetupTab() {
  return (
    <div>
      <Servers />
      <div className="two"><Prompts /><div><Tools /><Related /></div></div>
    </div>
  );
}
