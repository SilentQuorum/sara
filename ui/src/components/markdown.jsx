/** Markdown from the agent. Sanitised, because it can quote text from a scanned target. */
export function Markdown({ text, className = "" }) {
  let html = "";
  try {
    html = DOMPurify.sanitize(marked.parse(String(text)));
  } catch (e) {
    /* library missing or text not parseable: show it as plain text */
  }
  if (!html) return <div className={className} style={{ whiteSpace: "pre-wrap" }}>{text}</div>;
  return <div className={`md ${className}`} dangerouslySetInnerHTML={{ __html: html }} />;
}
