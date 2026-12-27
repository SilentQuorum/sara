import { api, ignore, jsonPost } from "../lib/api.js";
import { hostOf } from "../lib/format.js";
import { providerInfo, usesAgentCli } from "../lib/providers.js";
import { storage } from "../lib/storage.js";
import { toastOk } from "../lib/toast.js";
import { ProviderOptions } from "./provider-options.jsx";
import { Checkbox, Field } from "./ui.jsx";

const { useEffect, useRef, useState } = React;

const DEFAULT_OBJECTIVE = "Enumerate the target, fingerprint the app, find info disclosure and "
  + "misconfigurations, look up any matching CVEs, and report.";

function initialForm(allowRemote) {
  const saved = providerInfo(storage.get("provider", "ollama"));
  const provider = saved.remote && !allowRemote ? "ollama" : saved.id;
  return {
    target: storage.get("target", "http://127.0.0.1:8000"),
    objective: DEFAULT_OBJECTIVE,
    provider,
    model: storage.get(`model:${provider}`, ""),
    base_url: "",
    mode: "orchestrate",
    iterations: 1,
    validate_findings: false,
  };
}

/** Says whether the target is in scope, and lets the operator add it. */
function ScopeCheck({ host }) {
  const [scope, setScope] = useState(null);
  useEffect(() => {
    api("/scope").then(setScope).catch(ignore);
  }, []);
  if (!scope || !host) return null;
  if ((scope.allow_hosts || []).includes(host)) {
    return <div className="note good">{host} is in scope.</div>;
  }
  const add = () => jsonPost("/scope", { action: "add", kind: "host", value: host })
    .then((r) => {
      setScope(r.scope);
      toastOk(`${host} added to scope`);
    })
    .catch(ignore);
  return (
    <div className="note warn">
      <div style={{ marginBottom: 8 }}>
        {host} is not listed by name. The run is refused unless an allowed network range covers it.
      </div>
      <button type="button" className="btn sm" onClick={add}>
        I am authorized, add {host} to scope
      </button>
    </div>
  );
}

function RemoteWarning({ provider, allowRemote }) {
  if (!provider.remote) return null;
  if (!allowRemote) {
    return (
      <div className="note bad">
        Cloud models are not enabled. The operator must start the server with
        SARA_ALLOW_REMOTE_LLM=1, because they send target banners and findings off this machine.
      </div>
    );
  }
  return (
    <div className="note warn">
      {usesAgentCli(provider.id)
        ? "The agent calls a hosted model, so target banners and findings leave this machine. "
          + "It uses its own signed-in session."
        : "Target banners and findings leave this machine. The API key is read from the server's "
          + "environment, never from this page."}
    </div>
  );
}

function AdvancedOptions({ form, set, setField }) {
  return (
    <details>
      <summary>Advanced options</summary>
      <div className="stack" style={{ marginTop: 14 }}>
        <Field label="Mode">
          <select value={form.mode} onChange={setField("mode")}>
            <option value="orchestrate">Orchestrated: split into parallel sub-objectives</option>
            <option value="iterate">Iterative: repeat and learn from each pass</option>
          </select>
        </Field>
        {form.mode === "iterate" && (
          <Field label="Passes">
            <input type="number" min="1" max="6" value={form.iterations} onChange={setField("iterations")} />
          </Field>
        )}
        <Checkbox
          checked={form.validate_findings}
          onChange={(validate_findings) => set({ validate_findings })}
          label="Confirm findings with read-only checks"
          hint="Requests benign HTTP paths and headers again. No exploit or payload is run."
        />
      </div>
    </details>
  );
}

export function NewAssessment({ running, allowRemote, onClose, onStarted }) {
  const [form, setForm] = useState(() => initialForm(allowRemote));
  const [busy, setBusy] = useState(false);
  const dialog = useRef();
  useEffect(() => dialog.current.showModal(), []);

  const set = (change) => setForm((f) => ({ ...f, ...change }));
  const setField = (name) => (e) => set({ [name]: e.target.value });
  const setProvider = (e) => set({
    provider: e.target.value,
    model: storage.get(`model:${e.target.value}`, ""),
    base_url: "",
  });

  const provider = providerInfo(form.provider);
  const blocked = provider.remote && !allowRemote;
  const hasDefaultModel = provider.id === "ollama" || usesAgentCli(provider.id);

  const start = (e) => {
    e.preventDefault();
    setBusy(true);
    jsonPost("/start", { ...form, iterations: Number(form.iterations), queue: running })
      .then((data) => {
        storage.set("target", form.target);
        storage.set("provider", form.provider);
        storage.set(`model:${form.provider}`, form.model);
        if (!data.queued) return onStarted();
        toastOk("Added to the queue");
        return onClose();
      })
      .catch(() => setBusy(false));
  };

  return (
    <dialog
      ref={dialog}
      className="drawer"
      aria-labelledby="new-title"
      onClose={onClose}
      onMouseDown={(e) => e.target === dialog.current && onClose()}
    >
      <form onSubmit={start}>
        <header>
          <h2 id="new-title">New assessment</h2>
          <button type="button" className="btn sm" onClick={onClose}>Close</button>
        </header>
        <div className="in">
          <Field label="Target" hint="A URL, host or IP address you are authorized to test">
            <input autoFocus required value={form.target} onChange={setField("target")} />
          </Field>
          <ScopeCheck host={hostOf(form.target)} />
          <Field label="Objective" hint="What the agent should plan toward">
            <textarea rows="4" value={form.objective} onChange={setField("objective")} />
          </Field>
          <Field label="Model provider">
            <select value={form.provider} onChange={setProvider}>
              <ProviderOptions allowRemote={allowRemote} />
            </select>
          </Field>
          <Field
            label={provider.modelLabel || "Model"}
            hint={hasDefaultModel ? "Leave empty for the default" : "Required for this provider"}
          >
            <input value={form.model} onChange={setField("model")} placeholder={provider.placeholder} />
          </Field>
          {provider.base && (
            <Field label={provider.base.label} hint={provider.base.hint}>
              <input
                value={form.base_url}
                onChange={setField("base_url")}
                placeholder={provider.base.placeholder}
              />
            </Field>
          )}
          <RemoteWarning provider={provider} allowRemote={allowRemote} />
          <AdvancedOptions form={form} set={set} setField={setField} />
        </div>
        <footer>
          {running && <span className="mut small grow">An assessment is running; this one will wait.</span>}
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn pri" disabled={blocked || busy}>
            {busy ? "Starting…" : running ? "Add to queue" : "Start assessment"}
          </button>
        </footer>
      </form>
    </dialog>
  );
}
