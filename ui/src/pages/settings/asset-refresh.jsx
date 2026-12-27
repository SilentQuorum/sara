import { Checkbox, Options, Panel } from "../../components/ui.jsx";
import { api, ignore, jsonPost } from "../../lib/api.js";
import { plural } from "../../lib/format.js";
import { usePolling } from "../../lib/hooks.js";
import { toastOk } from "../../lib/toast.js";

const { useState } = React;

const INTERVALS = [
  [900, "Every 15 minutes"],
  [1800, "Every 30 minutes"],
  [3600, "Every hour"],
  [21600, "Every 6 hours"],
  [86400, "Every day"],
];

const refreshSummary = (stats) =>
  `Last refresh: ${stats.probed || 0} of ${plural(stats.candidates || 0, "asset")} checked, `
  + `${stats.skipped_out_of_scope || 0} out of scope, ${stats.skipped_by_policy || 0} blocked by policy, `
  + `${plural(stats.errors || 0, "error")}.`;

export function AssetRefresh() {
  const [worker, setWorker] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = () => api("/enrich").then(setWorker).catch(ignore);
  usePolling(load, 15000);
  if (!worker) return null;

  const change = (body) => jsonPost("/enrich", body).then(setWorker).catch(ignore);
  const refreshNow = () => {
    setBusy(true);
    jsonPost("/enrich/tick", {})
      .then(() => {
        toastOk("Asset refresh finished");
        load();
      })
      .catch(ignore)
      .finally(() => setBusy(false));
  };
  return (
    <Panel
      title="Background asset refresh"
      text="Checks DNS and HTTP headers of known assets between assessments. Each asset is checked against scope first."
    >
      <div className="in">
        <Checkbox
          checked={!!worker.enabled}
          onChange={(enabled) => change({ enabled })}
          label="Refresh known assets automatically"
        />
        <div className="line">
          <select
            value={worker.interval_seconds}
            onChange={(e) => change({ interval_seconds: Number(e.target.value) })}
            aria-label="Refresh interval"
          >
            <Options options={INTERVALS} />
          </select>
          <button className="btn" disabled={busy} onClick={refreshNow}>
            {busy ? "Refreshing…" : "Refresh now"}
          </button>
        </div>
        {worker.last_tick && <div className="mut small">{refreshSummary(worker.last_stats || {})}</div>}
      </div>
    </Panel>
  );
}
