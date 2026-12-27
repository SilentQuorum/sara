/** Controls and records for the agent: what is running, what it kept, and how it is set up. */
import { PageHeader, Tabs } from "../components/ui.jsx";
import { RecordsTab } from "./operations/records.jsx";
import { RunTab } from "./operations/run-control.jsx";
import { SetupTab } from "./operations/setup.jsx";

const { useState } = React;

const TABS = [["run", "Run control"], ["records", "Records"], ["setup", "Agent setup"]];
const VIEWS = { run: RunTab, records: RecordsTab, setup: SetupTab };

export function OperationsPage({ session }) {
  const [tab, setTab] = useState("run");
  const View = VIEWS[tab];
  return (
    <div>
      <PageHeader title="Operations" text="Steer a running assessment, review what was recorded, and configure the agent.">
        <Tabs tabs={TABS} value={tab} onChange={setTab} />
      </PageHeader>
      <View session={session} />
    </div>
  );
}
