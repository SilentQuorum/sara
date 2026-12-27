/** Rebuild the orchestrator's current plan from the event stream. Null when there is none. */
export function planFromEvents(events) {
  let plan = null;
  events.forEach((ev) => {
    if (ev.kind === "orchestration" && ev.phase === "start") {
      plan = {
        target: ev.target || "",
        objectives: (ev.objectives || []).slice(),
        added: 0,
        dropped: {}, // name -> reason, or true
        progress: {}, // name -> latest objective event
        maxParallel: ev.max_parallel || 1,
        dynamic: !!ev.dynamic,
        done: false,
        actions: null,
      };
    }
    if (!plan) return;
    if (ev.kind === "orchestration" && ev.phase === "done") plan.done = true;
    if (ev.kind === "objective") {
      const before = plan.progress[ev.name] || {};
      plan.progress[ev.name] = {
        control: ev.status === "requeued" ? "" : before.control,
        status: ev.status,
        findings: ev.findings,
        tools: ev.tools,
        focus: ev.focus || before.focus,
      };
    }
    if (ev.kind === "item_state") {
      plan.progress[ev.name] = { ...plan.progress[ev.name], control: ev.state };
    }
    if (ev.kind === "replan") {
      (ev.added || []).forEach((objective) => {
        if (plan.objectives.some((known) => known.name === objective.name)) return;
        plan.objectives.push({ ...objective, addedDuringRun: true });
        plan.added += 1;
      });
      (ev.dropped || []).forEach((name) => {
        plan.dropped[name] = ev.reason || true;
      });
    }
    if (ev.kind === "plan_of_action") plan.actions = ev;
  });
  return plan;
}

/** Objectives grouped by wave, numbered in plan order: [[wave, objectives], ...] */
export function planWaves(plan) {
  const waves = new Map();
  plan.objectives.forEach((objective, index) => {
    const wave = objective.wave || 0;
    if (!waves.has(wave)) waves.set(wave, []);
    waves.get(wave).push({ ...objective, number: index + 1 });
  });
  return [...waves].sort(([a], [b]) => a - b);
}
