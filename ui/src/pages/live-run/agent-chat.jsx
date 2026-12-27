import { Markdown } from "../../components/markdown.jsx";
import { Panel } from "../../components/ui.jsx";
import { ignore, jsonPost } from "../../lib/api.js";
import { toastOk } from "../../lib/toast.js";

const { useState } = React;
const SHOWN_MESSAGES = 8;

const isChat = (ev) => ev.kind === "operator_ask" || ev.kind === "agent_reply";

export function AskAgent({ events }) {
  const [question, setQuestion] = useState("");
  const messages = events.filter(isChat).slice(-SHOWN_MESSAGES);
  const ask = () => {
    if (!question.trim()) return;
    jsonPost("/ask_agent", { question }).then(() => setQuestion("")).catch(ignore);
  };
  const onKeyDown = (e) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) ask();
  };
  return (
    <Panel title="Ask the agent" text="Answered without interrupting the run.">
      <div className="in">
        {messages.length > 0 && (
          <div className="chat">
            {messages.map((ev, i) => {
              const mine = ev.kind === "operator_ask";
              return (
                <div key={i} className={mine ? "you" : ""}>
                  <b>{mine ? "You" : "Agent"}</b>
                  {mine ? <div>{ev.text}</div> : <Markdown text={ev.text} />}
                </div>
              );
            })}
          </div>
        )}
        <textarea
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={onKeyDown}
          aria-label="Question for the agent"
          placeholder="What have you found so far?"
        />
        <div><button className="btn" onClick={ask} disabled={!question.trim()}>Ask</button></div>
      </div>
    </Panel>
  );
}

export function GuideAgent({ running }) {
  const [text, setText] = useState("");
  const send = () => jsonPost("/steer", { text })
    .then(() => {
      setText("");
      toastOk("Guidance sent");
    })
    .catch(ignore);
  return (
    <Panel title="Guide the agent" text="Applied before its next step.">
      <div className="in">
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          aria-label="Guidance for the agent"
          placeholder="Focus on the login form and skip subdomains"
        />
        <div>
          <button className="btn" onClick={send} disabled={!running || !text.trim()}>
            Send guidance
          </button>
        </div>
      </div>
    </Panel>
  );
}
