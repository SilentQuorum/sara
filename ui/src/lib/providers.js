/** Model providers. `remote` ones need the operator's opt-in when the server starts. */
export const PROVIDERS = [
  { id: "ollama", label: "Ollama (local)", remote: false, placeholder: "qwen2.5:3b" },
  {
    id: "host",
    label: "Host inference (agent CLIs on the Docker host)",
    remote: true,
    modelLabel: "Agent",
    placeholder: "claude, claude/<model> or copilot",
  },
  { id: "anthropic", label: "Anthropic / Claude", remote: true, placeholder: "a Claude model id" },
  { id: "openai", label: "OpenAI", remote: true, placeholder: "a model id" },
  { id: "grok", label: "xAI Grok", remote: true, placeholder: "grok-2" },
  { id: "bedrock", label: "AWS Bedrock", remote: true, placeholder: "a Bedrock model id / ARN" },
  {
    id: "openai-compatible",
    label: "OpenAI-compatible (gateway / vLLM)",
    remote: true,
    placeholder: "a model id",
    base: {
      label: "Base URL",
      hint: "Gateway endpoint, ending in /v1",
      placeholder: "https://gateway.example.com/v1",
    },
  },
  {
    id: "cli",
    label: "Local agent CLI (claude / copilot / cursor / antigravity)",
    remote: true,
    modelLabel: "CLI tool",
    placeholder: "claude, copilot, cursor or antigravity",
    base: {
      label: "Binary path (optional)",
      hint: "Overrides the program found on the server's PATH",
      placeholder: "/usr/local/bin/claude",
    },
  },
];

export const providerInfo = (id) => PROVIDERS.find((p) => p.id === id) || PROVIDERS[0];

/** Providers that run on a signed-in agent CLI and have a default model. */
export const usesAgentCli = (id) => id === "cli" || id === "host";
