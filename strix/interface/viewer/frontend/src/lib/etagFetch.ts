/**
 * GET JSON, but only download (and parse) it when it changed.
 *
 * The web server tags every JSON answer with an ETag. This keeps the last
 * answer per URL in memory, sends its tag back, and on "304 Not Modified"
 * returns the very same parsed object, so React sees nothing new and skips the
 * work downstream. Responses stay `no-store`: nothing lands in the browser's
 * disk cache.
 *
 * Values returned are shared between callers: treat them as read-only.
 */

import { failureMessage, serverFetch } from "@/lib/connection";

const MAX_ENTRIES = 64;
const cache = new Map<string, { etag: string; value: unknown }>();

export async function getJsonCached<T>(
  path: string,
  parse: (raw: unknown) => T,
  onResponse?: (res: Response) => void
): Promise<T> {
  const prev = cache.get(path);
  const res = await serverFetch(path, {
    cache: "no-store",
    headers: prev ? { "If-None-Match": prev.etag } : undefined,
  });
  onResponse?.(res);
  if (res.status === 304 && prev) {
    // Most recently used goes last, so the oldest is dropped first.
    cache.delete(path);
    cache.set(path, prev);
    return prev.value as T;
  }
  if (!res.ok) throw new Error(await failureMessage(res, path));
  const value = parse(await res.json());
  const etag = res.headers.get("ETag");
  cache.delete(path);
  if (etag) {
    cache.set(path, { etag, value });
    while (cache.size > MAX_ENTRIES) cache.delete(cache.keys().next().value as string);
  }
  return value;
}

/** Forget what is held for URLs starting with ``prefix`` (e.g. after a logout). */
export function forgetCached(prefix = ""): void {
  for (const key of [...cache.keys()]) if (key.startsWith(prefix)) cache.delete(key);
}
