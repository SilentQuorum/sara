import { ProviderOptions } from "../components/provider-options.jsx";
import { Empty, Field, PageHeader, Panel, State } from "../components/ui.jsx";
import { api, ignore, jsonPost } from "../lib/api.js";
import { dateTime, plural } from "../lib/format.js";
import { usePolling } from "../lib/hooks.js";
import { providerInfo } from "../lib/providers.js";
import { toastOk } from "../lib/toast.js";

const { useState } = React;

function ScheduleRow({ job, onChanged }) {
  const toggle = () =>
    jsonPost("/schedule/toggle", { id: job.id, enabled: !job.enabled }).then(onChanged).catch(ignore);
  const remove = () => jsonPost("/schedule/delete", { id: job.id }).then(onChanged).catch(ignore);
  return (
    <tr>
      <td>
        {job.params.target}
        {job.last_result && <div className="mut small">Last: {job.last_result}</div>}
      </td>
      <td className="mut">Every {plural(job.interval_hours, "hour")}</td>
      <td className="mut">{dateTime(job.next_run) || "Not set"}</td>
      <td><State tone={job.enabled ? "good" : "mut"}>{job.enabled ? "Enabled" : "Disabled"}</State></td>
      <td className="r nowrap">
        <button className="btn sm" onClick={toggle}>{job.enabled ? "Disable" : "Enable"}</button>{" "}
        <button className="btn sm" onClick={remove}>Delete</button>
      </td>
    </tr>
  );
}

function AddSchedule({ allowRemote, onChanged }) {
  const [form, setForm] = useState({
    target: "", objective: "", interval_hours: 24, mode: "orchestrate", provider: "ollama", model: "",
  });
  const setField = (name) => (e) => setForm({ ...form, [name]: e.target.value });
  const submit = (e) => {
    e.preventDefault();
    jsonPost("/schedule", { ...form, interval_hours: Number(form.interval_hours) || 24, iterations: 1 })
      .then(() => {
        setForm({ ...form, target: "", objective: "" });
        onChanged();
        toastOk("Schedule added");
      })
      .catch(ignore);
  };
  return (
    <Panel title="Add a schedule">
      <form className="in" onSubmit={submit}>
        <Field label="Target">
          <input required value={form.target} onChange={setField("target")} placeholder="example.com" />
        </Field>
        <Field label="Objective (optional)">
          <input value={form.objective} onChange={setField("objective")} />
        </Field>
        <Field label="Repeat every (hours)">
          <input type="number" min="1" value={form.interval_hours} onChange={setField("interval_hours")} />
        </Field>
        <Field label="Mode">
          <select value={form.mode} onChange={setField("mode")}>
            <option value="orchestrate">Orchestrated</option>
            <option value="iterate">Iterative</option>
          </select>
        </Field>
        <Field label="Model provider">
          <select
            value={form.provider}
            onChange={(e) => setForm({ ...form, provider: e.target.value, model: "" })}
          >
            <ProviderOptions allowRemote={allowRemote} />
          </select>
        </Field>
        <Field label="Model">
          <input
            value={form.model}
            onChange={setField("model")}
            placeholder={providerInfo(form.provider).placeholder}
          />
        </Field>
        <div><button className="btn pri">Add schedule</button></div>
      </form>
    </Panel>
  );
}

export function SchedulesPage({ session }) {
  const [jobs, setJobs] = useState([]);
  const load = () => api("/schedule").then((d) => setJobs(d.jobs || [])).catch(ignore);
  usePolling(load, 15000);
  return (
    <div>
      <PageHeader
        title="Schedules"
        text="Repeat assessments automatically. Scope is checked every time, and a target removed from scope disables its schedule."
      />
      <div className="two">
        <Panel title={plural(jobs.length, "schedule")}>
          {jobs.length === 0 ? (
            <Empty title="Nothing scheduled">Add a target to check it regularly.</Empty>
          ) : (
            <div className="scroll">
              <table className="tbl">
                <thead><tr><th>Target</th><th>Repeats</th><th>Next run</th><th>Status</th><th /></tr></thead>
                <tbody>
                  {jobs.map((job) => <ScheduleRow key={job.id} job={job} onChanged={load} />)}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
        <AddSchedule allowRemote={session.allowRemote} onChanged={load} />
      </div>
    </div>
  );
}
