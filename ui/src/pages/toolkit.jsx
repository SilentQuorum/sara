import { PageHeader, Tabs } from "../components/ui.jsx";
import { api, ignore } from "../lib/api.js";
import { usePolling } from "../lib/hooks.js";
import { Scripts } from "./toolkit/scripts.jsx";
import { Techniques } from "./toolkit/techniques.jsx";
import { Tools } from "./toolkit/tools.jsx";

const { useState } = React;

export function ToolkitPage() {
  const [data, setData] = useState({ tools: [], techniques: [], scripts: [] });
  const [tab, setTab] = useState("tools");
  const load = () => api("/capabilities").then((d) => setData({ scripts: [], ...d })).catch(ignore);
  usePolling(load);

  const tabs = [
    ["tools", `Tools (${data.tools.length})`],
    ["techniques", `Techniques (${data.techniques.length})`],
    ["scripts", `Custom scripts (${data.scripts.length})`],
  ];
  return (
    <div>
      <PageHeader
        title="Toolkit"
        text="What the agent can use. Detection and enumeration only, with every tool checked against scope before it runs."
      />
      <Tabs tabs={tabs} value={tab} onChange={setTab} />
      {tab === "tools" && <Tools tools={data.tools} />}
      {tab === "techniques" && <Techniques techniques={data.techniques} onChanged={load} />}
      {tab === "scripts" && <Scripts scripts={data.scripts} onChanged={load} />}
    </div>
  );
}
