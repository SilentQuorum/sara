import { FollowUp } from "../components/follow-up.jsx";
import { PageHeader, Tabs } from "../components/ui.jsx";
import { api, ignore } from "../lib/api.js";
import { toastOk } from "../lib/toast.js";
import { Activity } from "./live-run/activity.jsx";
import { AskAgent, GuideAgent } from "./live-run/agent-chat.jsx";
import { Plan } from "./live-run/plan.jsx";

const { useState } = React;

export function LiveRunPage({ session, go, openLatestReport }) {
  const [tab, setTab] = useState("activity");
  const { running, paused, report, runId, events } = session;
  const stop = () => api("/stop", { method: "POST", headers: { "Content-Type": "application/json" } })
    .then(() => toastOk("Stopping after the current step"))
    .catch(ignore);

  return (
    <div>
      <PageHeader
        title="Live run"
        text={runId ? `Assessment ${runId}` : "Follow and guide the assessment in progress."}
      >
        {report && <button className="btn" onClick={openLatestReport}>View report</button>}
        <button className="btn danger" disabled={!running} onClick={stop}>Stop run</button>
      </PageHeader>
      <Tabs tabs={[["activity", "Activity"], ["plan", "Plan"]]} value={tab} onChange={setTab} />
      <div className="two">
        {tab === "activity"
          ? <Activity events={events} />
          : <Plan events={events} paused={paused} running={running} />}
        <div className="stack">
          <AskAgent events={events} />
          <GuideAgent running={running} />
          <FollowUp session={session} onStarted={() => go("live")} />
        </div>
      </div>
    </div>
  );
}
