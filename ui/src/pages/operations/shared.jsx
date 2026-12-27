/** Small pieces used by the Operations tabs. */
import { Empty } from "../../components/ui.jsx";
import { api, ignore, jsonPost } from "../../lib/api.js";
import { usePolling } from "../../lib/hooks.js";
import { toastOk } from "../../lib/toast.js";

const { useEffect, useState } = React;

/** Post, confirm it to the operator, then reload. */
export const send = (path, body, done, after) =>
  jsonPost(path, body)
    .then((data) => {
      if (data.ok === false) return toastOk("Nothing changed");
      toastOk(done);
      if (after) after(data);
    })
    .catch(ignore);

/** A GET that repeats. Returns [data, reload]. */
export function useData(path, every = 10000) {
  const [data, setData] = useState({});
  const load = () => (path ? api(path).then(setData).catch(ignore) : setData({}));
  usePolling(load, every);
  useEffect(() => { load(); }, [path]);
  return [data, load];
}

export const Table = ({ head, rows, empty }) =>
  rows.length === 0 ? (
    <Empty title={empty} />
  ) : (
    <div className="scroll">
      <table className="tbl">
        <thead><tr>{head.map((title, i) => <th key={i}>{title}</th>)}</tr></thead>
        <tbody>
          {rows.map((cells, i) => <tr key={i}>{cells.map((cell, j) => <td key={j}>{cell}</td>)}</tr>)}
        </tbody>
      </table>
    </div>
  );

/** Choose an assessment; starts on the current or newest one. */
export function useRun() {
  const [data] = useData("/runs", 15000);
  const [chosen, setChosen] = useState("");
  const runs = data.runs || [];
  const id = chosen || data.current || (runs[0] && runs[0].id) || "";
  const picker = (
    <select className="long" aria-label="Assessment" value={id} onChange={(e) => setChosen(e.target.value)}>
      {runs.length === 0 && <option value="">No assessments yet</option>}
      {runs.map((run) => <option key={run.id} value={run.id}>{run.id}</option>)}
    </select>
  );
  return [id, picker];
}
