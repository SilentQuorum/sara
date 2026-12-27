# Changelog

## 0.2.0 (unreleased)

### New
- The project is now SARA by SQRTech, under Apache 2.0. The Python package is
  `sara`, settings start with `SARA_` and the database is `sara.db`.
- Pause, resume, stop, skip and rerun for each objective, controls for a whole
  wave, and a live limit on how many run at once.
- An Operations page: run queue, budgets, traffic, lineage, lessons, finding
  groups, MCP servers and prompt overrides.
- MCP client. You decide which servers the agent may call.
- `tools/coverage_report.py` measures test coverage without extra packages.
- Operator settings that shape a run, over the API: constraints, an intercept
  judge, a guard audit log, model call recording, messages to workers, triggers
  and a source assessment to inherit findings from.
- Playwright tool for screenshots, page content and crawling.
- Probes for CORS, HTTP methods, open redirects, host headers, technology
  fingerprints, banners, SSH, SMB, SNMP and SMTP, plus `webpolicy`,
  `wellknown`, `apispec`, `mailsec`, `dnsaudit` and `takeover`.
- Deeper follow-up when findings suggest it, with a record of why.
- Metrics, readiness checks, JSON logs and a System health page.
- Docker stack with bundled scanners and Ollama, and host inference for agent
  CLIs.
- A redesigned SQRTech dashboard with light and dark themes and a phone layout.

### Security
- Fallback model backends follow the same checks as the run form.
- Background enrichment obeys the STOP switch and tool policy.
- An intercept rule with a broken pattern is refused.
- Failed logins and writes are rate limited.

### Fixed
- Follow-up chain probes no longer repeat the same findings.
- Findings are listed once per target, and a resolved one reopens if seen again.
- The Stop button works, and stopping also clears a pending question.
- Ollama gets a large enough context window.
- A scanner that times out keeps its partial results and says so.
