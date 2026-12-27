import { Empty, PageHeader, Panel } from "../components/ui.jsx";
import { api, ignore } from "../lib/api.js";
import { human, plural } from "../lib/format.js";
import { usePolling } from "../lib/hooks.js";
import { toast } from "../lib/toast.js";

const { useState } = React;

const entryDetails = (entry) =>
  [entry.id && `#${entry.id}`, human(entry.kind), entry.target, entry.source].filter(Boolean).join(", ");

export function KnowledgePage() {
  const [entries, setEntries] = useState([]);
  const [query, setQuery] = useState("");
  const [results, setResults] = useState(null); // null: not searching
  usePolling(() => api("/kb/all").then((d) => setEntries(d.entries || [])).catch(ignore), 2500);

  const changeQuery = (e) => {
    setQuery(e.target.value);
    if (!e.target.value) setResults(null);
  };
  const search = (e) => {
    e.preventDefault();
    if (!query.trim()) return;
    api(`/kb/search?q=${encodeURIComponent(query)}`)
      .then((d) => setResults(d.results || []))
      .catch((error) => toast(error.message));
  };

  const shown = results || entries.slice().reverse();
  return (
    <div>
      <PageHeader
        title="Knowledge base"
        text="What the agent has learned. It carries over between assessments."
      />
      <Panel
        title={results ? plural(shown.length, "result") : plural(shown.length, "entry", "entries")}
        actions={(
          <form className="line" onSubmit={search}>
            <input
              type="search"
              className="grow"
              value={query}
              onChange={changeQuery}
              aria-label="Search the knowledge base"
              placeholder="Search"
            />
            <button className="btn">Search</button>
          </form>
        )}
      >
        {shown.length === 0 && <Empty title={results ? "No matches" : "Nothing learned yet"} />}
        <div className="rows">
          {shown.map((entry, i) => (
            <div key={entry.id || i}>
              <div className="grow">
                <div>{entry.text}</div>
                <div className="mut small">{entryDetails(entry)}</div>
              </div>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
