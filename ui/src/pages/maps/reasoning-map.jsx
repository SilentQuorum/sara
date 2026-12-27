import { LiveBadge } from "../../components/status.jsx";
import { Empty, Panel } from "../../components/ui.jsx";
import { useDrag } from "../../components/use-drag.js";
import { api } from "../../lib/api.js";
import { dateTime, human, plural } from "../../lib/format.js";
import { usePolling } from "../../lib/hooks.js";

const { useEffect, useState } = React;
const WIDTH = 880;
const HEIGHT = 520;
const PER_ROW = 6; // a crowded layer wraps, so labels do not collide

const EMPTY_GRAPH = { nodes: [], edges: [] };
const LAYERS = { goal: 0, intent: 1, fact: 2, hint: 2, finding: 3 };
const NODE_COLORS = {
  goal: "var(--brand)",
  intent: "var(--c-intent)",
  fact: "var(--c-fact)",
  finding: "var(--bad)",
  hint: "var(--warn)",
};
const EDGE_COLORS = {
  spawns: "var(--c-intent)",
  yields: "var(--c-fact)",
  derived_from: "var(--mut)",
  proves: "var(--bad)",
};

/** Goal at the top, findings at the bottom. Nodes already placed stay where they are. */
function layout(nodes, positions) {
  const next = {};
  const layers = [[], [], [], []];
  nodes.forEach((n) => layers[n.kind in LAYERS ? LAYERS[n.kind] : 2].push(n));
  layers.forEach((layer, depth) => {
    const top = 60 + depth * ((HEIGHT - 120) / 3);
    layer.forEach((n, i) => {
      const row = Math.floor(i / PER_ROW);
      const columns = Math.min(layer.length - row * PER_ROW, PER_ROW);
      next[n.id] = positions[n.id]
        || [(WIDTH / (columns + 1)) * ((i % PER_ROW) + 1), top + row * 46];
    });
  });
  return next;
}

function Legend({ nodes }) {
  const count = (kind) => nodes.filter((n) => n.kind === kind).length;
  return (
    <div className="line small legend">
      {Object.keys(NODE_COLORS).filter(count).map((kind) => (
        <span key={kind} className="state" style={{ "--t": NODE_COLORS[kind] }}>
          {plural(count(kind), kind)}
        </span>
      ))}
      {Object.entries(EDGE_COLORS).map(([relation, color]) => (
        <span key={relation} className="mut">
          <span className="dash" style={{ background: color }} />
          {human(relation)}
        </span>
      ))}
    </div>
  );
}

function MapNode({ node, position, selected, ...events }) {
  const radius = node.kind === "goal" ? 14 : 9;
  const label = node.label || node.kind;
  return (
    <g transform={`translate(${position})`} aria-label={label} {...events}>
      {selected && <circle r={radius + 5} fill="none" stroke="var(--fg)" strokeWidth="2" />}
      <circle r={radius} fill={NODE_COLORS[node.kind] || "var(--mut)"} />
      <text y={radius + 14} textAnchor="middle">{label.slice(0, 24)}</text>
    </g>
  );
}

function NodeDetail({ node, onClose }) {
  const anchors = (node.anchors || []).length;
  const hasData = node.data && Object.keys(node.data).length > 0;
  return (
    <Panel
      title={node.label || human(node.kind)}
      text={human(node.kind) + (anchors ? `, linked to ${plural(anchors, "asset")}` : "")}
      actions={<button className="btn sm" onClick={onClose}>Close</button>}
    >
      {hasData && (
        <div className="in"><pre className="out">{JSON.stringify(node.data, null, 2)}</pre></div>
      )}
    </Panel>
  );
}

export function ReasoningMap({ running }) {
  const [runs, setRuns] = useState([]);
  const [current, setCurrent] = useState(null);
  const [runId, setRunId] = useState("");
  const [graph, setGraph] = useState(EMPTY_GRAPH);
  const [positions, setPositions] = useState({});
  const [selected, setSelected] = useState(null);
  const toggle = (id) => setSelected((s) => (s === id ? null : id));
  const drag = useDrag(WIDTH, HEIGHT, setPositions, toggle);

  // follow the assessment in progress; otherwise start with the most recent one
  useEffect(() => {
    api("/runs").then(({ runs: list = [], current: id }) => {
      setRuns(list);
      setCurrent(id);
      setRunId((chosen) => (running && id) || chosen || id || (list[0] || {}).id || "");
    }).catch(() => setRuns([]));
  }, [running]);

  usePolling(() => {
    if (!runId) return;
    api(`/graph/exploration/${runId}`).then(setGraph).catch(() => setGraph(EMPTY_GRAPH));
  }, running ? 3000 : 0, [runId, running]);

  const nodeIds = graph.nodes.map((n) => n.id).join(",");
  useEffect(() => setPositions((p) => layout(graph.nodes, p)), [nodeIds]);

  const choose = (e) => {
    setRunId(e.target.value);
    setPositions({});
    setSelected(null);
  };
  const node = graph.nodes.find((n) => n.id === selected);
  return (
    <div className="stack">
      <Panel
        title="Reasoning map"
        text="How the agent got from its goal to each finding."
        actions={(
          <div className="line">
            {running && <LiveBadge />}
            <select className="long" value={runId} onChange={choose} aria-label="Assessment">
              {runs.length === 0 && <option value="">No assessments</option>}
              {runs.map((run) => (
                <option key={run.id} value={run.id}>
                  {`${run.target}, ${dateTime(run.started)}${run.id === current ? " (current)" : ""}`}
                </option>
              ))}
            </select>
          </div>
        )}
      >
        {!graph.nodes.length ? (
          <Empty title="Nothing to show for this assessment yet" />
        ) : (
          <React.Fragment>
            <Legend nodes={graph.nodes} />
            <svg {...drag.svg}>
              {graph.edges.map((edge, i) => {
                const from = positions[edge.src];
                const to = positions[edge.dst];
                if (!from || !to) return null;
                return (
                  <line
                    key={i}
                    x1={from[0]}
                    y1={from[1]}
                    x2={to[0]}
                    y2={to[1]}
                    stroke={EDGE_COLORS[edge.rel] || "var(--line2)"}
                    strokeWidth="1.5"
                    opacity=".6"
                  />
                );
              })}
              {graph.nodes.filter((n) => positions[n.id]).map((n) => (
                <MapNode
                  key={n.id}
                  node={n}
                  position={positions[n.id]}
                  selected={n.id === selected}
                  {...drag.node(n.id)}
                />
              ))}
            </svg>
          </React.Fragment>
        )}
      </Panel>
      {node && <NodeDetail node={node} onClose={() => setSelected(null)} />}
    </div>
  );
}
