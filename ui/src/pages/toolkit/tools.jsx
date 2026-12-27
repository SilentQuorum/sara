import { Panel, State } from "../../components/ui.jsx";
import { plural } from "../../lib/format.js";

export function Tools({ tools }) {
  const ready = tools.filter((tool) => tool.available).length;
  return (
    <Panel title={`${ready} of ${plural(tools.length, "tool")} ready`}>
      <div className="scroll">
        <table className="tbl">
          <thead><tr><th>Tool</th><th>What it does</th><th>Status</th></tr></thead>
          <tbody>
            {tools.map((tool) => (
              <tr key={tool.name}>
                <td className="name">{tool.name}</td>
                <td className="mut">{tool.description || "No description"}</td>
                <td>
                  <State tone={tool.available ? "good" : "mut"}>
                    {tool.available ? "Ready" : "Not installed"}
                  </State>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}
