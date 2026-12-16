import { useEffect, useState } from "react";
import { fetchFullResult, fullResultKey, heldFullResult, type TranscriptEvent } from "@/data/serverSource";

/**
 * A tool event's result, whole: the preview the transcript carried until the
 * full one arrives. For an event that was never cut this is just its result.
 */
export function useFullResult(
  event: TranscriptEvent,
  enabled = true
): {
  result: unknown;
  loading: boolean;
  error: string | null;
} {
  const key = enabled ? fullResultKey(event) : null;
  const [state, setState] = useState<{ key: string | null; result?: unknown; error?: string }>(() => {
    const held = heldFullResult(event);
    return held.found ? { key, result: held.result } : { key: null };
  });

  useEffect(() => {
    if (!key || state.key === key) return;
    const held = heldFullResult(event);
    if (held.found) {
      setState({ key, result: held.result });
      return;
    }
    let live = true;
    fetchFullResult(event)
      .then((result) => live && setState({ key, result }))
      .catch((e) => live && setState({ key, error: e instanceof Error ? e.message : "Could not load the output." }));
    return () => {
      live = false;
    };
    // The key carries the event's URL and version; nothing else matters here.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  if (!key) return { result: event.data?.result, loading: false, error: null };
  if (state.key === key && state.error) return { result: event.data?.result, loading: false, error: state.error };
  if (state.key === key && "result" in state) return { result: state.result, loading: false, error: null };
  return { result: event.data?.result, loading: true, error: null };
}
