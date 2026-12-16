/**
 * Whether the server is answering, as seen by every request the UI makes.
 *
 * A request that cannot reach the server at all (it is restarting after an
 * update, the machine is down, a proxy in front answers 502/503/504) marks it
 * unreachable; any real answer marks it back. The banner reads this.
 */

export const CONNECTION_EVENT = "strix:connection";

let failures = 0;
let since: number | null = null;

export function connectionState(): { down: boolean; since: number | null } {
  // One failed poll is noise (a laptop waking up); two in a row is an outage.
  return { down: failures >= 2, since };
}

function changed(): void {
  window.dispatchEvent(new Event(CONNECTION_EVENT));
}

export function noteReachable(): void {
  if (failures === 0) return;
  failures = 0;
  since = null;
  changed();
}

export function noteUnreachable(): void {
  failures += 1;
  if (since === null) since = Date.now();
  if (failures === 2) changed();
}

export const UNREACHABLE_MESSAGE =
  "The server did not answer. It may be restarting; try again in a moment.";

const GATEWAY_DOWN = new Set([502, 503, 504]);

/** fetch, with "could not reach the server" turned into a plain message. */
export async function serverFetch(path: string, init?: RequestInit): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    noteUnreachable();
    throw new Error(UNREACHABLE_MESSAGE);
  }
  if (GATEWAY_DOWN.has(res.status) && !(res.headers.get("Content-Type") ?? "").includes("json")) {
    // A proxy answering for a server that is not there.
    noteUnreachable();
    throw new Error(UNREACHABLE_MESSAGE);
  }
  noteReachable();
  return res;
}

/** The server's own words for a failed answer, else its status. */
export async function failureMessage(res: Response, what: string): Promise<string> {
  try {
    const data = (await res.json()) as { error?: unknown };
    if (data && typeof data.error === "string" && data.error) return data.error;
  } catch {
    /* not JSON */
  }
  return `${what} failed (HTTP ${res.status}).`;
}
