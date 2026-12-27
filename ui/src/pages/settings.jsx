import { PageHeader } from "../components/ui.jsx";
import { AssetRefresh } from "./settings/asset-refresh.jsx";
import { BackupModels } from "./settings/backup-models.jsx";
import { Notifications } from "./settings/notifications.jsx";

export const SettingsPage = ({ session }) => (
  <div>
    <PageHeader title="Models and alerts" text="Backup models, background refresh and notifications." />
    <div className="stack">
      <BackupModels allowRemote={session.allowRemote} />
      <AssetRefresh />
      <Notifications />
    </div>
  </div>
);
