import { PageHeader, Tabs } from "../components/ui.jsx";
import { NetworkMap } from "./maps/network-map.jsx";
import { ReasoningMap } from "./maps/reasoning-map.jsx";

const { useState } = React;

export function MapsPage({ session }) {
  const [tab, setTab] = useState("network");
  return (
    <div>
      <PageHeader title="Maps" text="The target's surface, and the agent's reasoning." />
      <Tabs tabs={[["network", "Network"], ["reasoning", "Reasoning"]]} value={tab} onChange={setTab} />
      {tab === "network" ? <NetworkMap /> : <ReasoningMap running={session.running} />}
    </div>
  );
}
