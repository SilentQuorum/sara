import { NAVIGATION } from "../nav.js";
import { Brand } from "./brand.jsx";
import { Icon } from "./icon.jsx";

export function Sidebar({ page, active, open, onNavigate, onNew }) {
  const current = page === "report" ? "reports" : page;
  return (
    <nav className={open ? "rail open" : "rail"} aria-label="Main">
      <Brand />
      <button className="btn pri new" onClick={onNew}>
        <Icon name="plus" />
        New assessment
      </button>
      {NAVIGATION.map(([group, items]) => (
        <div key={group}>
          {group && <h2>{group}</h2>}
          {items.map(([id, label]) => (
            <button
              key={id}
              className="nav"
              aria-current={current === id ? "page" : undefined}
              onClick={() => onNavigate(id)}
            >
              <Icon name={id} />
              {label}
              {id === "live" && active && <span className="live" title="In progress" />}
            </button>
          ))}
        </div>
      ))}
      <footer>Detection and assessment only. Test systems you are authorized to test.<br />Built with love and Claude at SQRTech.</footer>
    </nav>
  );
}
