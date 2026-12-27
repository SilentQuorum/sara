/** Sidebar groups: [group title, [[page id, label], ...]]. Page ids are also URL hashes and icons. */
export const NAVIGATION = [
  ["", [["overview", "Overview"]]],
  ["Assess", [["live", "Live run"], ["findings", "Findings"], ["reports", "Reports"], ["operations", "Operations"]]],
  ["Inventory", [["assets", "Assets"], ["maps", "Maps"]]],
  ["Configure", [
    ["scope", "Scope"],
    ["policy", "Policies"],
    ["schedules", "Schedules"],
    ["settings", "Models and alerts"],
  ]],
  ["Agent", [["toolkit", "Toolkit"], ["knowledge", "Knowledge base"]]],
  ["System", [["health", "System health"], ["lab", "Training lab"]]],
];

// "report" is a page of its own, reached from Reports and Live run
const PAGES = new Set([...NAVIGATION.flatMap(([, items]) => items.map(([id]) => id)), "report"]);

export function pageFromHash() {
  const id = location.hash.slice(1);
  return PAGES.has(id) ? id : "overview";
}
