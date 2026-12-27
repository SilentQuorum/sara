import { Panel, State } from "../../components/ui.jsx";
import { api, ignore, jsonPost } from "../../lib/api.js";
import { usePolling } from "../../lib/hooks.js";
import { toastOk } from "../../lib/toast.js";

const { useState } = React;

export function Notifications() {
  const [config, setConfig] = useState({ configured: false, host: "" });
  const [url, setUrl] = useState("");
  usePolling(() => api("/notify").then(setConfig).catch(ignore));
  const save = (e) => {
    e.preventDefault();
    jsonPost("/notify", { webhook_url: url }).then((saved) => {
      setConfig(saved);
      setUrl("");
      toastOk(saved.configured ? "Webhook saved" : "Notifications turned off");
    }).catch(ignore);
  };
  return (
    <Panel
      title="Completion notification"
      text="Sends target, status and finding counts to a Slack-compatible webhook when an assessment ends. Never target content."
      actions={(
        <State tone={config.configured ? "good" : "mut"}>
          {config.configured ? `Sending to ${config.host}` : "Not configured"}
        </State>
      )}
    >
      <form className="in" onSubmit={save}>
        <div className="line">
          <input
            className="grow"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            aria-label="Webhook URL"
            placeholder="https://hooks.slack.com/services/…"
          />
          <button className="btn">Save</button>
        </div>
        {config.configured && <div className="mut small">Save an empty field to turn it off.</div>}
      </form>
    </Panel>
  );
}
