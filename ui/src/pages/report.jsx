import { COMPANY, LogoMark } from "../components/brand.jsx";
import { FollowUp } from "../components/follow-up.jsx";
import { Markdown } from "../components/markdown.jsx";
import { Empty, Loading, PageHeader, Panel, Tabs } from "../components/ui.jsx";
import { api } from "../lib/api.js";
import { storage } from "../lib/storage.js";

const { useEffect, useState } = React;

function ExecutiveSummary({ runId }) {
  const [text, setText] = useState(null);
  useEffect(() => {
    setText(null);
    api(`/graph/findings/summary?run=${encodeURIComponent(runId)}`)
      .then((d) => setText(d.text))
      .catch(() => setText("No summary is available."));
  }, [runId]);
  return text === null ? <Loading /> : <Markdown text={text} />;
}

/** Only on paper: the screen already shows the brand in the sidebar. */
const PrintHeader = ({ runId }) => (
  <div className="printhead">
    <LogoMark />
    <div>
      <b>{COMPANY}</b>
      <br />
      Security assessment report{runId && `, ${runId}`}
    </div>
  </div>
);

export function ReportPage({ session, storedRun, go, openLatestReport }) {
  const [saved, setSaved] = useState(storage.get("reportMode", "preview"));
  const report = storedRun ? storedRun.report : session.report;
  const runId = storedRun ? storedRun.id : session.runId;
  const view = saved === "summary" && !runId ? "preview" : saved;
  const setView = (value) => {
    setSaved(value);
    storage.set("reportMode", value);
  };
  const tabs = [
    ["preview", "Report"],
    ...(runId ? [["summary", "Executive summary"]] : []),
    ["raw", "Markdown source"],
  ];

  return (
    <div>
      <PageHeader
        title="Assessment report"
        text={runId && `${storedRun ? "Stored assessment" : "Assessment"} ${runId}`}
      >
        <button className="btn" onClick={() => go("reports")}>All reports</button>
        {storedRun && <button className="btn" onClick={openLatestReport}>Show latest run</button>}
        <button className="btn pri" disabled={!report} onClick={() => print()}>
          Print or save as PDF
        </button>
      </PageHeader>
      {!report ? (
        <Panel>
          <Empty title="No report yet">A report is generated when an assessment is concluded.</Empty>
        </Panel>
      ) : (
        <React.Fragment>
          <Tabs tabs={tabs} value={view} onChange={setView} />
          <div className="stack">
            <article className="panel report">
              <PrintHeader runId={runId} />
              {view === "preview" && <Markdown text={report} />}
              {view === "summary" && <ExecutiveSummary runId={runId} />}
              {view === "raw" && <pre className="source">{report}</pre>}
            </article>
            {!storedRun && (
              <div className="noprint reportwidth">
                <FollowUp session={session} onStarted={() => go("live")} />
              </div>
            )}
          </div>
        </React.Fragment>
      )}
    </div>
  );
}
