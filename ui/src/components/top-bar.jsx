import { storage } from "../lib/storage.js";
import { Icon } from "./icon.jsx";
import { RunState } from "./status.jsx";
import { State } from "./ui.jsx";

const { useState } = React;

function ThemeButton() {
  // index.html sets the first theme before the page is drawn
  const [theme, setTheme] = useState(document.documentElement.dataset.theme);
  const other = theme === "dark" ? "light" : "dark";
  const flip = () => {
    document.documentElement.dataset.theme = other;
    storage.set("theme", other);
    setTheme(other);
  };
  return (
    <button className="btn sm" onClick={flip} aria-label={`Use ${other} theme`} title={`Use ${other} theme`}>
      <Icon name="theme" />
    </button>
  );
}

function CurrentTarget({ active, target }) {
  if (!active) return <span className="mut">No assessment running</span>;
  if (!target) return <span className="mut">Assessment in progress</span>;
  return (
    <React.Fragment>
      <span className="mut opt">Assessing </span>
      <b style={{ fontWeight: 500 }}>{target}</b>
    </React.Fragment>
  );
}

export function TopBar({ session, active, menuOpen, onToggleMenu }) {
  return (
    <header className="top">
      <button className="btn sm menu" aria-label="Menu" aria-expanded={menuOpen} onClick={onToggleMenu}>
        <Icon name="menu" />
      </button>
      <div className="where"><CurrentTarget active={active} target={session.target} /></div>
      {!session.online && <State tone="bad">Reconnecting</State>}
      {!session.sandbox && <State tone="bad">Sandbox off</State>}
      <RunState status={session.paused && session.running ? "paused" : session.status} />
      <ThemeButton />
    </header>
  );
}
