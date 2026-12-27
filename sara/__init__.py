"""Local, scope-enforced security auditing agent.

This package drives standard scanning tools (nmap, httpx, nuclei) through a
local LLM (Ollama). Every tool invocation is checked against an explicit
in-scope allowlist BEFORE it runs, and every action is written to an
append-only evidence log. There is no built-in C2, persistence, or
exploitation — it inspects and reports only.
"""

__version__ = "0.2.0"
