import { PROVIDERS } from "../lib/providers.js";

/** Options for a provider menu. Cloud ones stay disabled without the operator's opt-in. */
export const ProviderOptions = ({ allowRemote }) =>
  PROVIDERS.map((p) => {
    const suffix = !p.remote ? "" : allowRemote ? ", cloud" : ", cloud (not enabled)";
    return (
      <option key={p.id} value={p.id} disabled={p.remote && !allowRemote}>
        {p.label + suffix}
      </option>
    );
  });
