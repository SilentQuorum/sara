/** The page frame, and which page is shown. */
import { ActionNeeded } from "./components/action-needed.jsx";
import { NewAssessment } from "./components/new-assessment.jsx";
import { Sidebar } from "./components/sidebar.jsx";
import { TopBar } from "./components/top-bar.jsx";
import { api } from "./lib/api.js";
import { useSession } from "./lib/session.js";
import { toast } from "./lib/toast.js";
import { pageFromHash } from "./nav.js";
import { AssetsPage } from "./pages/assets.jsx";
import { FindingsPage } from "./pages/findings.jsx";
import { HealthPage } from "./pages/health.jsx";
import { KnowledgePage } from "./pages/knowledge.jsx";
import { LabPage } from "./pages/lab.jsx";
import { LiveRunPage } from "./pages/live-run.jsx";
import { MapsPage } from "./pages/maps.jsx";
import { OperationsPage } from "./pages/operations.jsx";
import { OverviewPage } from "./pages/overview.jsx";
import { PoliciesPage } from "./pages/policies.jsx";
import { ReportPage } from "./pages/report.jsx";
import { ReportsPage } from "./pages/reports.jsx";
import { SchedulesPage } from "./pages/schedules.jsx";
import { ScopePage } from "./pages/scope.jsx";
import { SettingsPage } from "./pages/settings.jsx";
import { ToolkitPage } from "./pages/toolkit.jsx";

const { useEffect, useState } = React;

/** Page id (see nav.js) -> component. Every page gets the same props. */
const PAGES = {
  overview: OverviewPage,
  live: LiveRunPage,
  findings: FindingsPage,
  reports: ReportsPage,
  operations: OperationsPage,
  report: ReportPage,
  assets: AssetsPage,
  maps: MapsPage,
  scope: ScopePage,
  policy: PoliciesPage,
  schedules: SchedulesPage,
  settings: SettingsPage,
  toolkit: ToolkitPage,
  knowledge: KnowledgePage,
  health: HealthPage,
  lab: LabPage,
};

export function App() {
  const session = useSession();
  const [page, setPage] = useState(pageFromHash);
  const [storedRun, setStoredRun] = useState(null); // { id, report } of an earlier assessment
  const [creating, setCreating] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    const update = () => setPage(pageFromHash());
    addEventListener("hashchange", update);
    return () => removeEventListener("hashchange", update);
  }, []);

  const go = (id) => {
    location.hash = id;
    setMenuOpen(false);
  };
  const openRun = (id) => api(`/runs/${id}`)
    .then((run) => {
      setStoredRun({ id, report: run.report || "" });
      go("report");
    })
    .catch((error) => toast(error.message));
  const openLatestReport = () => {
    setStoredRun(null);
    go("report");
  };
  const newAssessment = () => {
    setCreating(true);
    setMenuOpen(false);
  };
  const started = () => {
    setCreating(false);
    setStoredRun(null);
    go("live");
  };

  const active = session.running || session.status === "review";
  const Page = PAGES[page];
  return (
    <div className="app">
      <Sidebar page={page} active={active} open={menuOpen} onNavigate={go} onNew={newAssessment} />
      <div className="work">
        <TopBar
          session={session}
          active={active}
          menuOpen={menuOpen}
          onToggleMenu={() => setMenuOpen(!menuOpen)}
        />
        <main className="page" onClick={() => menuOpen && setMenuOpen(false)}>
          <ActionNeeded session={session} showReview={page === "live"} onOpenReview={() => go("live")} />
          <Page
            session={session}
            active={active}
            storedRun={storedRun}
            go={go}
            openRun={openRun}
            openLatestReport={openLatestReport}
            newAssessment={newAssessment}
          />
        </main>
      </div>
      {creating && (
        <NewAssessment
          running={session.running}
          allowRemote={session.allowRemote}
          onClose={() => setCreating(false)}
          onStarted={started}
        />
      )}
    </div>
  );
}
