/** What the agent kept: requests, lineage, grouped findings and lessons from earlier runs. */
import { Field, Panel } from "../../components/ui.jsx";
import { api, ignore } from "../../lib/api.js";
import { send, Table, useData, useRun } from "./shared.jsx";

const { useState } = React;

function Traffic({ run }) {
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(null);
  const q = new URLSearchParams({ run, q: query });
  const [data, load] = useData(run ? `/traffic?${q}` : "");
  const [stats] = useData(run ? `/traffic/stats?run=${run}` : "");
  const rows = (data.exchanges || []).map((x) => [
    x.tool,
    x.method,
    <span className="small">{x.url}</span>,
    x.method === "EXEC" ? "" : x.status_code,
    <button className="btn sm" onClick={() => api(`/traffic/${x.id}`).then(setOpen).catch(ignore)}>View</button>,
  ]);
  return (
    <Panel title="Traffic" text={`${stats.exchange_count || 0} recorded. EXEC rows are output from external programs.`}
      actions={<button className="btn sm" onClick={() => send("/traffic/cleanup", { assessment_id: run }, "Deleted", load)}>Delete for this run</button>}>
      <div className="in">
        <Field label="Search"><input value={query} onChange={(e) => setQuery(e.target.value)} /></Field>
        {open && (
          <div>
            <pre className="scroll small">{[`${open.method} ${open.url}`, open.request_body, open.response_body].filter(Boolean).join("\n\n")}</pre>
            <button className="btn sm" onClick={() => setOpen(null)}>Close</button>
          </div>
        )}
      </div>
      <Table head={["Tool", "Method", "Address", "Status", ""]} rows={rows} empty="No traffic recorded" />
    </Panel>
  );
}

function Lineage({ run }) {
  const [data] = useData(run ? `/lineage?run=${run}` : "");
  const [counts] = useData(run ? `/lineage/counts?run=${run}` : "");
  const [trace, setTrace] = useState(null);
  const follow = (way, type, id) =>
    api(`/lineage/${way}?${new URLSearchParams({ run, type, id })}`)
      .then((d) => setTrace({ way, id, nodes: d.nodes || [] })).catch(ignore);
  const rows = (data.edges || []).map((e) => [
    `${e.source_type}: ${e.source_id}`,
    e.edge_type,
    `${e.target_type}: ${e.target_id}`,
    <div className="r nowrap">
      <button className="btn sm" onClick={() => follow("ancestors", e.source_type, e.source_id)}>Before</button>{" "}
      <button className="btn sm" onClick={() => follow("descendants", e.source_type, e.source_id)}>After</button>
    </div>,
  ]);
  const summary = Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(", ");
  return (
    <Panel title="Lineage" text={summary || "How objectives, tool calls and findings connect."}>
      {trace && (
        <div className="in mut small">
          {trace.way === "ancestors" ? "Leading to " : "Following from "}{trace.id}: {trace.nodes.length === 0
            ? "nothing" : trace.nodes.map((n) => n.id || n.source_id || JSON.stringify(n)).join(", ")}
        </div>
      )}
      <Table head={["From", "Link", "To", ""]} rows={rows} empty="No links recorded" />
    </Panel>
  );
}

function Groups({ run }) {
  const [by, setBy] = useState("by-severity");
  const [saved, load] = useData("/finding-groups");
  const custom = by.startsWith("apply/");
  const [data] = useData(run ? `/finding-groups/${by}?run=${run}` : "");
  const [form, setForm] = useState({ name: "", filter_severity: "", filter_vulnclass: "", filter_target: "" });
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const entries = custom ? [[by.slice(6), data.findings || []]] : Object.entries(data);
  const rows = entries
    .filter(([, list]) => Array.isArray(list) && list.length)
    .map(([name, list]) => [name, list.length, <span className="small">{list.slice(0, 4).map((f) => f.title).join("; ")}</span>]);
  return (
    <Panel title="Grouped findings"
      actions={
        <select value={by} onChange={(e) => setBy(e.target.value)}>
          <option value="by-severity">By severity</option>
          <option value="by-class">By vulnerability class</option>
          {(saved.groups || []).map((g) => <option key={g.name} value={`apply/${g.name}`}>{g.name}</option>)}
        </select>
      }>
      <Table head={["Group", "Count", "Examples"]} rows={rows} empty="No findings for this run" />
      <form className="in" onSubmit={(e) => { e.preventDefault(); send("/finding-groups", form, "Group saved", load); }}>
        <Field label="New group name"><input required value={form.name} onChange={set("name")} /></Field>
        <Field label="Severity"><input value={form.filter_severity} onChange={set("filter_severity")} placeholder="high" /></Field>
        <Field label="Vulnerability class"><input value={form.filter_vulnclass} onChange={set("filter_vulnclass")} /></Field>
        <Field label="Target contains"><input value={form.filter_target} onChange={set("filter_target")} /></Field>
        <div className="line">
          <button className="btn">Save group</button>
          {custom && (
            <button type="button" className="btn"
              onClick={() => send("/finding-groups/delete", { name: by.slice(6) }, "Deleted", () => { setBy("by-severity"); load(); })}>
              Delete this group
            </button>
          )}
        </div>
      </form>
    </Panel>
  );
}

function Lessons() {
  const [query, setQuery] = useState("");
  const [target, setTarget] = useState("");
  const path = target ? `/tradecraft/target/${target}` : `/tradecraft/search?q=${encodeURIComponent(query)}`;
  const [data, load] = useData(path);
  const [stats] = useData("/tradecraft");
  const [note, setNote] = useState({ target: "", content: "" });
  const set = (k) => (e) => setNote({ ...note, [k]: e.target.value });
  const rows = (data.memories || []).map((m) => [m.target, m.category, <span className="small">{m.content}</span>]);
  return (
    <Panel title="Lessons from earlier runs" text={`${stats.total_entries || 0} saved. The agent sees those for the same target.`}
      actions={<button className="btn sm" onClick={() => send("/tradecraft/prune", { max_age_days: 90 }, "Pruned", load)}>Prune over 90 days</button>}>
      <div className="in">
        <Field label="Search text"><input value={query} onChange={(e) => { setTarget(""); setQuery(e.target.value); }} /></Field>
        <Field label="Or exact target"><input value={target} onChange={(e) => setTarget(e.target.value.trim())} /></Field>
      </div>
      <Table head={["Target", "Kind", "Lesson"]} rows={rows} empty="No matching lessons" />
      <form className="in" onSubmit={(e) => {
        e.preventDefault();
        send("/tradecraft", { assessment_id: "operator", category: "pattern", ...note }, "Lesson saved",
          () => { setNote({ target: "", content: "" }); load(); });
      }}>
        <Field label="Target"><input required value={note.target} onChange={set("target")} /></Field>
        <Field label="Lesson"><input required value={note.content} onChange={set("content")} /></Field>
        <div><button className="btn">Add lesson</button></div>
      </form>
    </Panel>
  );
}

export function RecordsTab() {
  const [run, picker] = useRun();
  return (
    <div>
      <div className="line">{picker}</div>
      <Traffic run={run} />
      <Lineage run={run} />
      <div className="two"><Groups run={run} /><Lessons /></div>
    </div>
  );
}
