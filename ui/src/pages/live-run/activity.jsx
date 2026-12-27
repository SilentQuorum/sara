import { Markdown } from "../../components/markdown.jsx";
import { Empty, Panel } from "../../components/ui.jsx";
import { EVENT_LABELS, EVENT_TONES, KEY_KINDS, MARKDOWN_KINDS, eventText } from "../../lib/events.js";
import { clockTime, human, plural } from "../../lib/format.js";
import { storage } from "../../lib/storage.js";

const { useEffect, useRef, useState } = React;

const FILTERS = {
  all: () => true,
  key: (ev) => KEY_KINDS.has(ev.kind),
  logs: (ev) => ev.kind === "tool_log",
};

/** The commands a tool ran, with exit code, duration and output. */
function ToolLog({ ev }) {
  const entries = ev.entries || [];
  return (
    <details open>
      <summary>{ev.tool}, {plural(entries.length, "command")}</summary>
      {entries.map((entry, i) => (
        <React.Fragment key={i}>
          <div className="cmd">
            $ {entry.cmd}{" "}
            <span className="mut">
              {typeof entry.rc === "number" && (
                <span className={entry.rc === 0 ? "" : "failed"}>exit {entry.rc}</span>
              )}
              {entry.ms != null && ` in ${entry.ms} ms`}
            </span>
          </div>
          <pre className="out">{entry.out || "(no output)"}</pre>
        </React.Fragment>
      ))}
    </details>
  );
}

function EventBody({ ev }) {
  if (ev.kind === "tool_log") return <ToolLog ev={ev} />;
  if (MARKDOWN_KINDS.has(ev.kind)) return <Markdown className="t" text={eventText(ev)} />;
  return <div className="t">{eventText(ev)}</div>;
}

function EventRow({ ev }) {
  const failed = ev.kind === "observation" && !ev.ok;
  const label = failed ? "Failed" : EVENT_LABELS[ev.kind] || human(ev.kind);
  const step = ev.kind === "thought" && ev.step ? ` ${ev.step}` : "";
  return (
    <div className={`ev x-${failed ? "bad" : EVENT_TONES[ev.kind] || ""}`}>
      <time dateTime={ev.ts}>{clockTime(ev.ts)}</time>
      <div className="k">
        {label + step}
        {ev.worker && <small>{ev.worker}</small>}
      </div>
      <EventBody ev={ev} />
    </div>
  );
}

export function Activity({ events }) {
  const [filter, setFilter] = useState(storage.get("feedFilter", "all"));
  const feed = useRef();
  const following = useRef(true); // off while the operator has scrolled up to read

  useEffect(() => {
    if (following.current) feed.current.scrollTop = feed.current.scrollHeight;
  }, [events, filter]);
  const onScroll = () => {
    const { scrollHeight, scrollTop, clientHeight } = feed.current;
    following.current = scrollHeight - scrollTop - clientHeight < 60;
  };
  const changeFilter = (e) => {
    setFilter(e.target.value);
    storage.set("feedFilter", e.target.value);
  };

  const shown = events.filter((ev) => ev.kind !== "status" && (FILTERS[filter] || FILTERS.all)(ev));
  return (
    <Panel
      title="Activity"
      actions={(
        <select value={filter} onChange={changeFilter} className="short" aria-label="Filter activity">
          <option value="all">Everything</option>
          <option value="key">Key steps only</option>
          <option value="logs">Tool output only</option>
        </select>
      )}
    >
      <div className="feed" ref={feed} onScroll={onScroll}>
        {shown.map((ev, i) => <EventRow key={i} ev={ev} />)}
        {!shown.length && (
          <Empty title="No activity yet">Steps appear here while an assessment runs.</Empty>
        )}
      </div>
    </Panel>
  );
}
