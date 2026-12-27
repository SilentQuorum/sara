import { api, ignore, jsonPost } from "./api.js";
import { ENDED } from "./status.js";

const { useEffect, useState } = React;
const MAX_EVENTS = 600;

const INITIAL = {
  status: "idle",
  running: false,
  paused: false,
  sandbox: true,
  allowRemote: false,
  report: "",
  runId: "",
  target: "",
  question: null,
  notes: [],
  online: true,
};

/** What an event changes in the session, apart from being added to the feed. */
function applyEvent(state, ev) {
  switch (ev.kind) {
    case "status": {
      const ended = ENDED.includes(ev.status);
      return { ...state, status: ev.status, running: !ended, paused: ended ? false : state.paused };
    }
    case "control":
      return "paused" in ev ? { ...state, paused: ev.paused } : state;
    case "sandbox":
      return { ...state, sandbox: ev.enabled };
    case "question":
      return { ...state, question: { id: ev.id, question: ev.question } };
    case "answered":
      return { ...state, question: null };
    case "report":
      return { ...state, report: ev.text || "" };
    case "operator_note":
      return { ...state, notes: [...state.notes, ev.text] };
    case "run":
      return { ...state, notes: [], target: ev.target || "" };
    default:
      return state;
  }
}

/** Live state of the agent: a snapshot from /status, kept current by the event stream. */
export function useSession() {
  const [state, setState] = useState(INITIAL);
  const [events, setEvents] = useState([]);

  useEffect(() => {
    const loadSnapshot = () => api("/status").then((s) => setState((state) => ({
      ...state,
      status: s.status,
      running: s.running,
      paused: !!s.paused,
      sandbox: s.sandbox,
      allowRemote: !!s.allow_remote_llm,
      report: s.report || "",
      runId: s.run_id || "",
      question: s.pending_question,
      notes: s.operator_notes || [],
    }))).catch(ignore);
    const loadRunId = () => api("/status")
      .then((s) => setState((state) => ({ ...state, runId: s.run_id || "" })))
      .catch(ignore);

    const source = new EventSource("/events");
    source.onopen = () => {
      setEvents([]); // the server replays its history on every connection
      setState((state) => ({ ...state, online: true }));
      loadSnapshot();
    };
    source.onerror = () => setState((state) => ({ ...state, online: false }));
    source.onmessage = (message) => {
      const ev = JSON.parse(message.data);
      setEvents((events) => [...events, ev].slice(-MAX_EVENTS));
      setState((state) => applyEvent(state, ev));
      if (ev.kind === "run") setTimeout(loadRunId, 500);
    };
    loadSnapshot();
    return () => source.close();
  }, []);

  const setSandbox = (enabled) => jsonPost("/sandbox", { enabled })
    .then((d) => setState((state) => ({ ...state, sandbox: d.sandbox })))
    .catch(ignore);

  return { ...state, events, setSandbox };
}
