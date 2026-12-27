import { toast } from "./toast.js";

/** Call the server. A refused POST (scope, auth, validation) is shown to the operator. */
export async function api(path, options) {
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (response.ok) return data;
  const message = data.error || `Request failed (HTTP ${response.status})`;
  if (options && options.method === "POST") toast(message);
  throw new Error(message);
}

export const jsonPost = (path, body) =>
  api(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

/** For calls whose failure needs no handling beyond the message `api` already shows. */
export const ignore = () => {};
