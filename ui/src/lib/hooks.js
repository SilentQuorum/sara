const { useEffect, useRef } = React;

/** Run `load` now and whenever `deps` change; repeat every `ms` when it is set. */
export function usePolling(load, ms, deps = []) {
  useEffect(() => {
    load();
    if (!ms) return undefined;
    const timer = setInterval(load, ms);
    return () => clearInterval(timer);
  }, deps);
}

/** Call `refresh` when an event of one of `kinds` has arrived since the last render. */
export function useEventRefresh(events, kinds, refresh) {
  const seen = useRef(events[events.length - 1]);
  const last = events[events.length - 1];
  useEffect(() => {
    const fresh = events.slice(events.lastIndexOf(seen.current) + 1);
    seen.current = last;
    if (fresh.some((event) => kinds.includes(event.kind))) refresh();
  }, [last]);
}
