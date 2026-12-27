import { ProviderOptions } from "../../components/provider-options.jsx";
import { Panel, State } from "../../components/ui.jsx";
import { api, ignore, jsonPost } from "../../lib/api.js";
import { plural } from "../../lib/format.js";
import { usePolling } from "../../lib/hooks.js";
import { providerInfo } from "../../lib/providers.js";

const { useState } = React;
const BLANK = { provider: "ollama", model: "", base_url: "" };

const Health = ({ backend }) => (
  <State tone={backend.in_cooldown ? "warn" : "good"}>
    {`${backend.label}: `}
    {backend.in_cooldown
      ? `retrying in ${backend.cooldown_remaining}s`
      : `healthy, ${plural(backend.fail_count, "recent failure")}`}
  </State>
);

export function BackupModels({ allowRemote }) {
  const [pool, setPool] = useState(null);
  const [form, setForm] = useState(BLANK);
  usePolling(() => api("/llm/pool").then(setPool).catch(ignore), 15000);
  if (!pool) return null;

  const fallbacks = pool.fallbacks || [];
  const save = (list) => jsonPost("/llm/pool", { fallbacks: list })
    .then((r) => setPool((p) => ({ ...p, fallbacks: r.fallbacks })));
  const add = (e) => {
    e.preventDefault();
    save([...fallbacks, form]).then(() => setForm(BLANK)).catch(ignore);
  };
  const remove = (index) => save(fallbacks.filter((_, i) => i !== index)).catch(ignore);

  return (
    <Panel
      title="Backup models"
      text="Tried in order if the model chosen for a run fails or becomes unreachable. Cloud models still need the operator's opt-in."
    >
      {fallbacks.length > 0 && (
        <div className="rows">
          {fallbacks.map((backup, i) => (
            <div key={i}>
              <span className="mut num">{i + 1}</span>
              <span className="grow">{backup.provider}{backup.model ? `: ${backup.model}` : ""}</span>
              <button
                className="btn sm"
                aria-label={`Remove backup ${backup.provider}`}
                onClick={() => remove(i)}
              >
                Remove
              </button>
            </div>
          ))}
        </div>
      )}
      <form className={fallbacks.length ? "in topline" : "in"} onSubmit={add}>
        <div className="line">
          <select
            value={form.provider}
            onChange={(e) => setForm({ ...form, provider: e.target.value })}
            aria-label="Backup provider"
          >
            <ProviderOptions allowRemote={allowRemote} />
          </select>
          <input
            className="grow"
            value={form.model}
            onChange={(e) => setForm({ ...form, model: e.target.value })}
            aria-label="Backup model"
            placeholder={providerInfo(form.provider).placeholder}
          />
          <button className="btn">Add backup</button>
        </div>
        {(pool.health || []).map((backend) => <Health key={backend.label} backend={backend} />)}
      </form>
    </Panel>
  );
}
