# Orchestration

In orchestrated mode a lead agent plans the job and workers carry it out. The
code is in `sara/orchestrator.py`.

## A run, step by step

1. **Split.** The goal becomes a few objectives, such as discovery and DNS,
   surface fingerprint, application and information disclosure, then
   correlation and CVE leads.
2. **Trim.** Anything that makes no sense for the target is dropped. A bare IP
   has no subdomains to find.
3. **Group into waves.** An objective waits for the ones it depends on. The rest
   of its wave runs side by side.
4. **Work.** Each worker gets its objective, a summary of earlier findings and
   the list of calls already made, so it doesn't scan the same thing twice. One
   failing worker doesn't take the wave down.
5. **Replan.** Between waves the lead may add an objective (an exposed `.git`
   leads to a closer look) or drop one (no version banner means nothing to look
   up). Added objectives come from a fixed list and are capped.
6. **Report.** The lead merges the results, then CVE data and a plan of action
   are added.

## Controlling a run

From the **Plan** tab you can pause, resume, stop, skip or rerun an objective,
and pause, resume, restart or stop a wave.

- **Stop** ends the objective and keeps what it found.
- **Skip** leaves it out and discards what it found.
- **Restart wave** stops its objectives and runs them again from scratch.
- **Pause run** holds before the next wave.

The parallel limit (1 to 8) applies while a wave is running. Lowering it lets
running objectives finish, and a paused objective still holds its place.

With a local model, parallel workers mostly overlap on tool time. Ollama
answers one request at a time unless `OLLAMA_NUM_PARALLEL` is above 1.

## Limits

Orchestration only decides the order of work. Workers have the same scope check,
kill switch, sandbox and read-only tools as a single agent. The plan of action
says what an exposure could allow so you can fix it first. It never tries it.
