/** "risk_accepted" -> "Risk accepted" */
export function human(value) {
  const text = String(value || "").replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export const plural = (count, word, words = word + "s") => `${count} ${count === 1 ? word : words}`;

export const dateTime = (iso) =>
  iso ? new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "";

export const clockTime = (iso) =>
  iso ? new Date(iso).toLocaleTimeString([], { hour12: false }) : "";

/** Split typed text into trimmed, non-empty items. */
export const splitList = (text, separator = ",") =>
  text.split(separator).map((item) => item.trim()).filter(Boolean);

/** Host name of a URL, "host:port" or "host/path". Empty when there is none. */
export function hostOf(target) {
  const text = (target || "").trim();
  if (!text.includes("://")) return text.split("/")[0].split(":")[0].toLowerCase();
  try {
    return new URL(text).hostname.toLowerCase();
  } catch (e) {
    return "";
  }
}
