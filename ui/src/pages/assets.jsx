import { Coverage, LiveBadge } from "../components/status.jsx";
import { Empty, Loading, PageHeader, Panel, State } from "../components/ui.jsx";
import { api, ignore, jsonPost } from "../lib/api.js";
import { human, plural, splitList } from "../lib/format.js";
import { usePolling } from "../lib/hooks.js";
import { toastOk } from "../lib/toast.js";

const { useState } = React;
const COMPANY_ID = "default";

const tagsOf = (asset) => (asset.attrs && asset.attrs.tags) || [];

function AssetRow({ asset, onSaved }) {
  const [draft, setDraft] = useState(null); // null: show the saved tags
  const saveTags = () => {
    if (draft === null) return;
    jsonPost("/graph/assets/tags", { id: asset.id, tags: splitList(draft) })
      .then(onSaved)
      .then(() => setDraft(null))
      .catch(ignore);
  };
  return (
    <tr>
      <td className="mut">{human(asset.kind)}</td>
      <td className="wrap" style={{ minWidth: 170 }}>{asset.value}</td>
      <td>
        <State tone={asset.tested ? "good" : "mut"}>{asset.tested ? "Tested" : "Not tested"}</State>
      </td>
      <td style={{ minWidth: 140 }}>
        <input
          value={draft === null ? tagsOf(asset).join(", ") : draft}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={saveTags}
          aria-label={`Tags for ${asset.value}`}
          placeholder="prod, staging"
        />
      </td>
    </tr>
  );
}

function AssetList({ coverage, onSaved }) {
  const [tag, setTag] = useState("");
  const tags = [...new Set(coverage.assets.flatMap(tagsOf))].sort();
  const shown = tag ? coverage.assets.filter((a) => tagsOf(a).includes(tag)) : coverage.assets;
  const total = plural(coverage.assets.length, "asset");
  return (
    <Panel
      title={tag ? `${shown.length} of ${total}` : total}
      actions={tags.length > 0 && (
        <select
          className="short"
          value={tag}
          onChange={(e) => setTag(e.target.value)}
          aria-label="Filter assets by tag"
        >
          <option value="">All tags</option>
          {tags.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
      )}
    >
      {shown.length === 0 ? (
        <Empty title="No assets yet">Run an assessment or import a list.</Empty>
      ) : (
        <div className="scroll">
          <table className="tbl">
            <thead><tr><th>Type</th><th>Asset</th><th>Status</th><th>Tags</th></tr></thead>
            <tbody>
              {shown.map((asset) => <AssetRow key={asset.id} asset={asset} onSaved={onSaved} />)}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function ImportAssets({ onSaved }) {
  const [text, setText] = useState("");
  const submit = (e) => {
    e.preventDefault();
    jsonPost("/graph/import", { company: COMPANY_ID, assets: splitList(text, /[\s,]+/) })
      .then(() => {
        setText("");
        onSaved();
        toastOk("Assets imported");
      })
      .catch(ignore);
  };
  return (
    <Panel title="Import assets" text="Separate hosts, IPs or URLs with commas or spaces.">
      <form className="in" onSubmit={submit}>
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          aria-label="Assets to import"
          placeholder="a.example.com, 10.0.0.1, https://x.example.com"
        />
        <div><button className="btn" disabled={!text.trim()}>Import</button></div>
      </form>
    </Panel>
  );
}

function InventoryBoundary({ patterns, onSaved }) {
  const [pattern, setPattern] = useState("");
  const submit = (e) => {
    e.preventDefault();
    jsonPost("/graph/scope", { company: COMPANY_ID, pattern })
      .then(() => {
        setPattern("");
        onSaved();
      })
      .catch(ignore);
  };
  return (
    <Panel
      title="Inventory boundary"
      text="Which names belong in this inventory. The agent cannot change it. Permission to test is set under Scope."
    >
      <form className="in" onSubmit={submit}>
        <div>
          {patterns.map((p) => <span className="chip" key={p}>{p}</span>)}
          {patterns.length === 0 && <span className="mut">No patterns yet</span>}
        </div>
        <div className="line">
          <input
            className="grow"
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
            aria-label="Inventory pattern"
            placeholder="example.com"
          />
          <button className="btn" disabled={!pattern.trim()}>Add</button>
        </div>
      </form>
    </Panel>
  );
}

export function AssetsPage({ session }) {
  const [coverage, setCoverage] = useState(null);
  const load = () => api(`/graph/coverage?company=${COMPANY_ID}`)
    .then(setCoverage)
    .catch(() => setCoverage({ total: 0, tested: 0, percent: 0, assets: [], scope: [] }));
  usePolling(load, session.running ? 4000 : 0, [session.running]);
  if (!coverage) return <Loading>Loading assets…</Loading>;

  return (
    <div>
      <PageHeader
        title="Assets"
        text="Hosts, services and pages discovered so far, and which have been tested."
      >
        {session.running && <LiveBadge />}
        <button className="btn" onClick={load}>Refresh</button>
      </PageHeader>
      <div className="two">
        <AssetList coverage={coverage} onSaved={load} />
        <div className="stack">
          <Panel title="Coverage"><div className="in"><Coverage coverage={coverage} /></div></Panel>
          <ImportAssets onSaved={load} />
          <InventoryBoundary patterns={coverage.scope || []} onSaved={load} />
        </div>
      </div>
    </div>
  );
}
