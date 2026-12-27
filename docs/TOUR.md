# A tour of one assessment

What using SARA looks like, from the first form to the report.

These screenshots come from one assessment, started from the dashboard on
27 December 2026. The target was the deliberately weak practice server in
[demo/](../demo/vuln_target.py) and the model was Claude Opus 4.6. Nothing was
staged or edited.

**1. Say what to test.** The form tells you whether the target is in scope, and
warns you when a cloud model will receive what is found.

![New assessment form](images/new-assessment.png)

**2. Watch it work.** Each thought, tool call and result appears as it happens.

![Live activity feed](images/live-run.png)

**3. Follow the plan.** The run began with three objectives and added six as
results came in.

![Plan with objectives in waves](images/plan.png)

**4. Triage what it found.** Mark each finding, and the decision carries into
later runs.

![Findings table](images/findings.png)

**5. Hand over a report.** Read it on screen, print it, or take the Markdown.

![Assessment report](images/report.png)

A finding is a lead, not a verdict. This run also matched Laravel and
CodeIgniter templates against a server that runs neither, so confirm findings
before you act on them.
