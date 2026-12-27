import { Empty, Panel, State } from "../../components/ui.jsx";
import { useDrag } from "../../components/use-drag.js";
import { api, ignore } from "../../lib/api.js";
import { human, plural } from "../../lib/format.js";
import { usePolling } from "../../lib/hooks.js";

const { useState } = React;
const WIDTH = 760;
const HEIGHT = 460;
const CENTER = [WIDTH / 2, HEIGHT / 2];

/** Target in the middle, everything else on an ellipse. Placed nodes stay where they are. */
function layout(nodes, positions) {
  const next = { ...positions };
  const around = nodes.filter((n) => n.kind !== "target");
  nodes.filter((n) => n.kind === "target" && !next[n.id]).forEach((n) => { next[n.id] = CENTER; });
  around.forEach((n, i) => {
    if (next[n.id]) return;
    const angle = (2 * Math.PI * i) / around.length;
    next[n.id] = [CENTER[0] + 230 * Math.cos(angle), CENTER[1] + 165 * Math.sin(angle)];
  });
  return next;
}

function MapNode({ node, position, selected, ...events }) {
  const isTarget = node.kind === "target";
  const radius = isTarget ? 16 : 10;
  const exploited = node.kev > 0;
  const flagged = node.cve > 0;
  const alert = exploited ? "var(--bad)" : "var(--warn)";
  const ring = selected ? "var(--brand)" : exploited || flagged ? alert : null;
  const lines = (node.label || "").split("\n");
  return (
    <g transform={`translate(${position})`} aria-label={lines[0] || node.kind} {...events}>
      {ring && <circle r={radius + 5} fill="none" stroke={ring} strokeWidth="2.5" />}
      <circle r={radius} fill={isTarget ? "var(--brand)" : "var(--mut)"} />
      {flagged && (
        <g transform={`translate(${radius + 6},${-radius - 4})`}>
          <circle r="9" fill={alert} />
          <text y="4" textAnchor="middle" style={{ fill: "var(--surface)", fontWeight: 600 }}>
            {exploited ? node.kev : node.cve}
          </text>
        </g>
      )}
      {lines.map((line, i) => (
        <text key={i} y={radius + 16 + i * 13} textAnchor="middle">{line}</text>
      ))}
    </g>
  );
}

function cveSummary(node) {
  return plural(node.cve, "CVE candidate")
    + (node.kev ? `, ${node.kev} known exploited` : "")
    + (node.exploit ? `, ${node.exploit} with exploit references` : "")
    + (node.cves && node.cves.length ? `: ${node.cves.join(", ")}` : "");
}

function NodeDetail({ node, onClose }) {
  const findings = node.findings || [];
  return (
    <Panel
      title={(node.label || "").split("\n")[0] || human(node.kind)}
      text={human(node.kind)}
      actions={<button className="btn sm" onClick={onClose}>Close</button>}
    >
      <div className="in">
        {(node.cve > 0 || node.kev > 0) && (
          <div className={node.kev ? "note bad" : "note warn"}>{cveSummary(node)}</div>
        )}
        {findings.map((finding, i) => (
          <div key={i}>
            {finding.summary || "No summary"}
            {finding.detail && <pre className="out">{finding.detail}</pre>}
          </div>
        ))}
        {!findings.length && <p className="mut">No results recorded for this node yet.</p>}
      </div>
    </Panel>
  );
}

const Legend = () => (
  <div className="line small">
    <State tone="bad">Known exploited (KEV)</State>
    <State tone="warn">CVE candidate</State>
  </div>
);

export function NetworkMap() {
  const [graph, setGraph] = useState({ nodes: [], edges: [] });
  const [positions, setPositions] = useState({});
  const [selected, setSelected] = useState(null);
  const toggle = (id) => setSelected((current) => (current === id ? null : id));
  const drag = useDrag(WIDTH, HEIGHT, setPositions, toggle);
  usePolling(() => api("/graph").then((g) => {
    setGraph(g);
    setPositions((p) => layout(g.nodes, p));
  }).catch(ignore), 2500);

  const node = graph.nodes.find((n) => n.id === selected);
  return (
    <div className="stack">
      <Panel
        title="Network map"
        text="Drag to rearrange. Select a node to see its results."
        actions={graph.nodes.some((n) => n.cve > 0) && <Legend />}
      >
        {!graph.nodes.length ? (
          <Empty title="Nothing mapped yet">The map fills in as tools report results.</Empty>
        ) : (
          <svg {...drag.svg}>
            {graph.edges.map((edge, i) => {
              const from = positions[edge.from];
              const to = positions[edge.to];
              if (!from || !to) return null;
              return <line key={i} className="edge" x1={from[0]} y1={from[1]} x2={to[0]} y2={to[1]} />;
            })}
            {graph.nodes.map((n) => (
              <MapNode
                key={n.id}
                node={n}
                position={positions[n.id] || CENTER}
                selected={n.id === selected}
                {...drag.node(n.id)}
              />
            ))}
          </svg>
        )}
      </Panel>
      {node && <NodeDetail node={node} onClose={() => setSelected(null)} />}
    </div>
  );
}
