import { failureMessage, serverFetch, UNREACHABLE_MESSAGE } from "@/lib/connection";
import { forgetCached, getJsonCached } from "@/lib/etagFetch";
import type { Vulnerability } from "@/types/issues";
import {
  parseRunJson,
  parseVulnerabilitiesJson,
  type ParsedRunSummary,
} from "@/lib/local-run-parser";

/**
 * Data seam for the local viewer: fetches against the local Python server's
 * JSON endpoints (same origin, relative URLs), producing the in-memory
 * `LoadedRun` shape the UI renders plus a `finished` flag driving live polling.
 *
 * The server serves a live in-progress run and a finished one identically; the
 * only signal is `run.finished`.
 */

/** A transcript agent as emitted by GET /api/transcript (already parsed). */
export interface TranscriptAgent {
  id: string;
  name: string;
  parent_id: string | null;
  status: string;
  created_at: string;
  updated_at: string;
}

/** Chat/tool event data as emitted by GET /api/transcript. */
export interface TranscriptEvent {
  id: string;
  /** ``thinking``: what the model thought before it acted (``data.content``). */
  type: "chat" | "tool" | "thinking";
  agent_id: string;
  timestamp: string;
  version: number;
  data: Record<string, unknown>;
}

export interface Transcript {
  agents: TranscriptAgent[];
  events: TranscriptEvent[];
  approval_history?: ApprovalHistoryEntry[];
  /** Web UI: pass back to get only what changed since this answer. */
  cursor?: string;
  /** Web UI: ``events`` holds only new or changed events. */
  delta?: boolean;
}

export interface ApprovalHistoryEntry {
  agent_id: string;
  content: string;
  timestamp: string;
  summary?: string;
}

export interface PendingApproval {
  approval_id: string;
  agent_id: string;
  agent_name: string;
  reason: string | null;
  summary: string;
  expires_at: string;
}

export interface ApprovalState {
  pending: PendingApproval[];
  can_decide: boolean;
  on_timeout?: string;
}

export async function fetchApprovals(runName?: string | null): Promise<ApprovalState> {
  return await getJson("/api/approvals" + runQuery(runName)) as ApprovalState;
}

export async function decideApproval(approvalId: string, approved: boolean, runName?: string | null) {
  return postJson("/api/approvals/decide", { approval_id: approvalId, approved, run: runName });
}

/**
 * One MCP connection's non-secret status, as persisted to run.json by the
 * engine under `mcp_connection_status` and surfaced verbatim by GET /api/run.
 * Only name / provider / tool_count / dead ride here; never config, url, or
 * token. `dead` means the connection's live session gave up reconnecting.
 */
export interface McpConnectionStatus {
  name: string;
  provider: string | null;
  toolCount: number;
  dead: boolean;
}

/**
 * Read the MCP connection roster out of a raw run record. Tolerates the field
 * being absent (older runs, or a run with no MCP) and any malformed entry,
 * yielding an empty list rather than throwing.
 */
export function parseMcpConnectionStatus(raw: Record<string, unknown>): McpConnectionStatus[] {
  const list = raw?.mcp_connection_status;
  if (!Array.isArray(list)) return [];
  return list.flatMap((entry) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) return [];
    const record = entry as Record<string, unknown>;
    const name = typeof record.name === "string" ? record.name.trim() : "";
    if (!name) return [];
    const provider = typeof record.provider === "string" && record.provider.trim() ? record.provider.trim() : null;
    const toolCount = typeof record.tool_count === "number" ? record.tool_count : 0;
    const dead = record.dead === true;
    return [{ name, provider, toolCount, dead }];
  });
}

export interface LoadedRun {
  summary: ParsedRunSummary;
  /** Whole raw run record (for llm_usage, targets_info details, etc.). */
  raw: Record<string, unknown>;
  finished: boolean;
  vulnerabilities: Vulnerability[];
  reportMarkdown: string | null;
  transcript: Transcript;
  /** The transcript is still on its way: the rest of the run is already shown. */
  transcriptPending?: boolean;
}

// The run the UI is looking at, for calls (like steering) made deep inside
// components that do not otherwise know it. Set by App on every run switch.
let currentRunName: string | null = null;
export function setCurrentRunName(name: string | null): void {
  currentRunName = name;
}

/** Fired when the web UI session has expired so the app can show the login. */
export const SESSION_EXPIRED_EVENT = "strix:session-expired";

function noteUnauthorized(res: Response): void {
  if (res.status === 401) {
    window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
  }
}

async function getJson(path: string): Promise<unknown> {
  const res = await serverFetch(path, { cache: "no-store" });
  noteUnauthorized(res);
  if (!res.ok) throw new Error(await failureMessage(res, path));
  return res.json();
}

/** Like getJson, but a poll whose answer did not change costs no download or parsing. */
function getJsonOnce<T>(path: string, parse: (raw: unknown) => T): Promise<T> {
  return getJsonCached(path, parse, noteUnauthorized);
}

/** Build a ``?run=<name>`` suffix for run-scoped data endpoints. */
function runQuery(runName?: string | null): string {
  return runName ? `?run=${encodeURIComponent(runName)}` : "";
}

export async function fetchRunSummary(runName?: string | null): Promise<{
  summary: ParsedRunSummary;
  raw: Record<string, unknown>;
  finished: boolean;
}> {
  return getJsonOnce("/api/run" + runQuery(runName), (value) => {
    const raw = value as Record<string, unknown>;
    // parseRunJson tolerates extra keys and takes raw TEXT.
    const summary = parseRunJson(JSON.stringify(raw));
    return { summary, raw, finished: raw.finished === true };
  });
}

export async function fetchVulnerabilities(
  runId: string | null,
  runName?: string | null,
  options?: { includeHidden?: boolean }
): Promise<Vulnerability[]> {
  const query = runQuery(runName);
  const hidden = options?.includeHidden ? (query ? "&hidden=1" : "?hidden=1") : "";
  // The run id is fixed per run, so the URL alone identifies the parsed list.
  return getJsonOnce(`/api/vulnerabilities${query}${hidden}`, (arr) =>
    parseVulnerabilitiesJson(JSON.stringify(arr), runId)
  );
}

export async function fetchReportMarkdown(runName?: string | null): Promise<string | null> {
  return getJsonOnce("/api/report" + runQuery(runName), (obj) => (obj as { markdown?: string })?.markdown ?? null);
}

export async function fetchTranscript(runName?: string | null, cursor?: string | null): Promise<Transcript> {
  let url = "/api/transcript" + runQuery(runName);
  if (cursor) url += (url.includes("?") ? "&" : "?") + `cursor=${encodeURIComponent(cursor)}`;
  const obj = (await getJson(url)) as Partial<Transcript>;
  return {
    agents: Array.isArray(obj?.agents) ? obj.agents : [],
    events: Array.isArray(obj?.events) ? obj.events : [],
    approval_history: Array.isArray(obj?.approval_history) ? obj.approval_history : [],
    cursor: typeof obj?.cursor === "string" ? obj.cursor : undefined,
    delta: obj?.delta === true,
  };
}

/**
 * A tool result the transcript sent only as a preview, whole. The server cuts
 * results over a size limit (a deep scan's would be tens of MB) and names in
 * ``data.full`` where the rest is; a row fetches it when it is opened. Kept by
 * URL and version, so opening the same row again costs nothing.
 */
const fullResults = new Map<string, unknown>();

export function fullResultKey(event: TranscriptEvent): string | null {
  const full = event.data?.full;
  return typeof full === "string" && full.startsWith("/api/transcript/event?") ? `${full}#${event.version}` : null;
}

export function heldFullResult(event: TranscriptEvent): { found: boolean; result?: unknown } {
  const key = fullResultKey(event);
  return key && fullResults.has(key) ? { found: true, result: fullResults.get(key) } : { found: false };
}

export async function fetchFullResult(event: TranscriptEvent): Promise<unknown> {
  const key = fullResultKey(event);
  if (!key) return event.data?.result;
  if (fullResults.has(key)) return fullResults.get(key);
  const data = (await getJson(String(event.data?.full))) as { result?: unknown };
  fullResults.set(key, data.result);
  // A long session opens hundreds of rows; keep the most recent ones.
  if (fullResults.size > 300) fullResults.delete(fullResults.keys().next().value as string);
  return data.result;
}

/**
 * Apply an answer to the transcript held so far. A delta replaces the events it
 * names and appends new ones; when nothing changed the old object is kept, so
 * views built from it are not recomputed on every poll.
 */
export function mergeTranscript(prev: Transcript | null | undefined, next: Transcript): Transcript {
  if (!next.delta || !prev) return next;
  const agentsSame = JSON.stringify(prev.agents) === JSON.stringify(next.agents);
  const historySame = JSON.stringify(prev.approval_history ?? []) === JSON.stringify(next.approval_history ?? []);
  if (next.events.length === 0 && agentsSame && historySame) {
    return prev.cursor === next.cursor ? prev : { ...prev, cursor: next.cursor };
  }
  let events = prev.events;
  if (next.events.length > 0) {
    const at = new Map(prev.events.map((e, i) => [e.id, i]));
    events = prev.events.slice();
    for (const e of next.events) {
      const i = at.get(e.id);
      if (i === undefined) events.push(e);
      else events[i] = e;
    }
  }
  return {
    agents: agentsSame ? prev.agents : next.agents,
    events,
    approval_history: historySame ? prev.approval_history : next.approval_history,
    cursor: next.cursor,
  };
}

/**
 * Everything about a run except its transcript, which on a long scan is by
 * far the biggest answer: the summary, findings and report are shown while it
 * is still coming.
 */
export async function fetchRunCore(runName?: string | null): Promise<LoadedRun> {
  const { summary, raw, finished } = await fetchRunSummary(runName);
  const [vulnerabilities, reportMarkdown] = await Promise.all([
    fetchVulnerabilities(summary.runId, runName).catch(() => [] as Vulnerability[]),
    fetchReportMarkdown(runName).catch(() => null),
  ]);
  return {
    summary,
    raw,
    finished,
    vulnerabilities,
    reportMarkdown,
    transcript: { agents: [], events: [] },
    transcriptPending: true,
  };
}

/** One-shot fetch of every endpoint (used on mount and on final settle). */
export async function fetchAll(runName?: string | null): Promise<LoadedRun> {
  const { summary, raw, finished } = await fetchRunSummary(runName);
  const [vulnerabilities, reportMarkdown, transcript] = await Promise.all([
    fetchVulnerabilities(summary.runId, runName).catch(() => [] as Vulnerability[]),
    fetchReportMarkdown(runName).catch(() => null),
    fetchTranscript(runName).catch(() => ({ agents: [], events: [] }) as Transcript),
  ]);
  return { summary, raw, finished, vulnerabilities, reportMarkdown, transcript };
}

// ---------------------------------------------------------------------------
// Run history + email auth + report send
//
// These endpoints back the "Your runs" sidebar section. Auth and report-send
// responses carry a meaningful JSON body on non-2xx statuses (an ``error``
// code), so they read the body regardless of status rather than throwing.
// ---------------------------------------------------------------------------

export interface RunSeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export type SeverityKey = "critical" | "high" | "medium" | "low";

/** The Dashboard's payload: every run on this instance, aggregated. */
export interface DashboardPayload {
  range: string;
  generated_at: string;
  /** 100 less what is still open, weighted by severity. */
  security_score: number;
  open_issues: number;
  open_by_severity: Record<SeverityKey, number>;
  issues_found: number;
  issues_fixed: number;
  /** null when nothing is resolvable yet, shown as a dash. */
  fix_rate: number | null;
  scans: number;
  scans_total: number;
  series: ({ date: string } & Record<SeverityKey, number>)[];
  activity: { from: string; to: string; max: number; days: { date: string; count: number }[] };
  recent: RunListEntry[];
}

export interface FeedPoc {
  name: string;
  url: string;
  stars: number;
}

export interface FeedItem {
  cve: string;
  title: string;
  summary: string;
  vendor: string;
  date: string;
  /** On CISA's known-exploited list. */
  kev: boolean;
  ransomware: boolean;
  /** A nuclei template exists, so it can be tested for right away. */
  nuclei: boolean;
  pocs: FeedPoc[];
  poc_count: number;
  severity: string;
  /** The vendor's headquarters, when known — the globe plots by this. */
  where?: { place: string; lat: number; lon: number } | null;
  /** KEV only: the US federal remediation deadline. */
  due?: string;
}

/** The exploit feed, fetched by the server from public sources on a timer. */
export interface FeedPayload {
  enabled: boolean;
  loading?: boolean;
  updated_at?: string;
  kev_version?: string;
  counts: {
    last_7_days?: number;
    last_30_days?: number;
    kev_total?: number;
    kev_last_30_days?: number;
    nuclei_templates?: number;
  };
  items: FeedItem[];
  sources: Record<string, { ok: boolean; error?: string; at?: string }>;
}

export async function fetchFeed(): Promise<FeedPayload> {
  return (await getJson("/api/feed")) as FeedPayload;
}

export async function fetchDashboard(range: string): Promise<DashboardPayload> {
  return (await getJson("/api/dashboard?range=" + encodeURIComponent(range))) as DashboardPayload;
}

/** The Overview: what happened while nobody was watching. */
export interface OverviewSpend {
  unit: "usd" | "tokens";
  period: string;
  period_total: number;
  period_by_mode: Record<string, number>;
  month_total: number;
  limit: { amount: number; unit: string } | null;
  remaining: number | null;
  reached: boolean;
  projection: number;
}

export interface OverviewMode {
  running: number;
  runs: number;
  cost: number;
  tokens: number;
  findings?: number;
  reproduced?: number;
  reopened?: number;
}

export interface OverviewFinding {
  id: string;
  title: string;
  severity: string;
  classes: string[];
  target: string;
  status: string;
  mode: string;
  bypass_of: string;
  path: string;
  at: string;
  /** Set for an active scan's finding: the run it belongs to. */
  run?: string;
  reported?: boolean;
  possible_duplicate_of?: string[];
}

/** A deployment the lab took down by itself. */
export interface TakenDown {
  project: string;
  name: string;
  slot: string;
  reason: string;
  at: string;
}

export interface NeedsYou {
  kind: string;
  tone: string;
  title: string;
  detail: string;
  count?: number;
  project?: string;
  action?: string;
  /** Set when the item can be put away; it stays away until it happens again. */
  key?: string;
  run?: string;
  cve?: string;
  resumable?: boolean;
}

export async function dismissNeedsYou(key: string): Promise<ActionResult> {
  return toResult(await postJson("/api/overview/dismiss", { key }), "save_failed");
}

export interface ComingUp {
  what: string;
  every: string;
  at: string;
  project?: string;
}

export interface OverviewPayload {
  taken_down?: TakenDown[];
  now: string;
  since: string;
  prefs: { unit: "usd" | "tokens"; period: string };
  spend: OverviewSpend;
  modes: Record<string, OverviewMode>;
  findings: OverviewFinding[];
  needs_you: NeedsYou[];
  coming_up: ComingUp[];
}

export async function fetchOverview(): Promise<OverviewPayload> {
  return (await getJson("/api/overview")) as OverviewPayload;
}

export interface OverviewPrefs {
  unit: "usd" | "tokens";
  period: string;
  limit: { amount: number; unit: string } | null;
}

export async function saveOverviewPrefs(changes: {
  unit?: string;
  period?: string;
  limit?: number | null;
  limit_unit?: string;
}): Promise<OverviewPrefs> {
  const res = await postJson("/api/overview/prefs", changes);
  if (!res.ok) throw new Error(String(res.data.error ?? "Could not save that."));
  return res.data as unknown as OverviewPrefs;
}

export interface RunListEntry {
  name: string;
  /** Web UI only: a process for this run is alive. */
  active?: boolean;
  /** Web UI only: the run stopped before completing and can be resumed. */
  resumable?: boolean;
  /** Web UI only: display title given at launch (e.g. the program name). */
  title?: string | null;
  /** Web UI only: set when the research lab launched this run. */
  lab?: LabRunMeta | null;
  target: string | null;
  scan_mode: string | null;
  status: string | null;
  start_time: string | null;
  end_time: string | null;
  finished: boolean;
  severity_counts: RunSeverityCounts;
  /** When this scan last filed a finding; the server orders the list by it. */
  last_finding_at?: string | null;
  /** Web UI only: what this scan must reach before it is allowed to stop. */
  goals?: GoalStatus | null;
}

export interface Goal {
  id: string;
  text: string;
  met: boolean;
  waived: boolean;
  evidence: string[];
  missing: string;
}

export interface GoalLead {
  id: string;
  goal: string;
  /** Ids of the findings, coverage rows or notes this lead was built on. */
  from: string[];
  /** What was found. */
  lead: string;
  /** The action that follows from it. */
  test: string;
  /** open | confirmed | refuted | blocked */
  status: string;
  evidence: string[];
  note: string;
  /** Whether the agents have been handed it yet. */
  sent: boolean;
  opened_at?: string;
  closed_at?: string;
}

export interface GoalStatus {
  /** pursuing | judging | reached | paused | stopped */
  state: string;
  round: number;
  max_rounds: number;
  progress: string;
  error: string;
  met: number;
  total: number;
  goals: Goal[];
  /** Follow-up work the review derived from what the scan filed, newest first. */
  leads: GoalLead[];
  leads_open: number;
  leads_answered: number;
  updated_at: string | null;
  /** "auto": the goals were written for the operator from the targets and instruction. */
  written?: string;
}

export interface LabRunMeta {
  project: string;
  project_name: string;
  repo_url: string;
  kind: string;
  slots: Record<string, string>;
  urls: Record<string, string | null>;
  deployed: boolean;
}

export interface PendingJob {
  title?: string | null;
  error?: string | null;
  lab?: LabRunMeta | null;
  name: string;
  target: string | null;
  scan_mode: string | null;
  state: string | null;
  active: boolean;
  exit_code: number | null;
  started_at: string | null;
}

export interface RunsPayload {
  locked: boolean;
  count: number;
  runs: RunListEntry[];
  /** Web UI only: launched scans that have not written run.json (yet). */
  pending?: PendingJob[];
  /** Web UI only: a newer strix web commit is available (Settings -> Version). */
  update_available?: boolean;
}

export interface AuthStatus {
  verified: boolean;
  email: string | null;
}

export type OtpStartResult = { ok: true } | { ok: false; error: string };
export type OtpVerifyResult =
  | { verified: true; email: string }
  | { verified: false; error: string };
export type SendReportResult =
  | { ok: true; password: string; filename: string }
  | { ok: false; error: string };

async function postJson(
  path: string,
  body: Record<string, unknown>
): Promise<{ ok: boolean; status: number; data: Record<string, unknown> }> {
  let res: Response;
  try {
    res = await serverFetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
    });
  } catch (err) {
    // Every caller already handles a failed reply; a thrown one would leave
    // its button busy and the reason unseen.
    return { ok: false, status: 0, data: { error: (err as Error).message || UNREACHABLE_MESSAGE } };
  }
  if (!path.startsWith("/api/web/")) noteUnauthorized(res);
  let data: Record<string, unknown> = {};
  try {
    const parsed = await res.json();
    if (parsed && typeof parsed === "object") data = parsed as Record<string, unknown>;
  } catch {
    /* empty or non-JSON body */
  }
  return { ok: res.ok, status: res.status, data };
}

export async function fetchRuns(): Promise<RunsPayload> {
  return getJsonOnce("/api/runs", (value) => {
    const obj = value as Partial<RunsPayload>;
    return {
      locked: obj?.locked ?? true,
      count: typeof obj?.count === "number" ? obj.count : 0,
      runs: Array.isArray(obj?.runs) ? (obj.runs as RunListEntry[]) : [],
      pending: Array.isArray(obj?.pending) ? (obj.pending as PendingJob[]) : [],
      update_available: obj?.update_available === true,
    };
  });
}

export interface Capabilities {
  can_steer: boolean;
  mode?: "viewer" | "web";
}

/** ``delivery`` says how it got there: to a running scan, or by restarting it. */
export type SteerResult =
  | { ok: true; delivery: "steered" | "resumed" }
  | { ok: false; error: string };

/** GET /api/capabilities. can_steer is true only inside a live in-TUI scan. */
export async function fetchCapabilities(): Promise<Capabilities> {
  const obj = (await getJson("/api/capabilities")) as Partial<Capabilities>;
  return { can_steer: obj?.can_steer === true, mode: obj?.mode === "web" ? "web" : "viewer" };
}

/**
 * POST /api/agents/steer. Sends an instruction to one agent of a running scan.
 * A scan that has stopped is resumed with the message instead, which only its
 * root agent can receive.
 */
export async function steerAgent(agentId: string, message: string): Promise<SteerResult> {
  const { ok, data } = await postJson("/api/agents/steer", {
    agent_id: agentId,
    message,
    // The web UI serves many runs; the single-run viewer ignores this.
    ...(currentRunName ? { run: currentRunName } : {}),
  });
  if (ok && data.ok === true) {
    return { ok: true, delivery: data.delivery === "resumed" ? "resumed" : "steered" };
  }
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export type SubmitFeedbackResult = { ok: true } | { ok: false; error: string };

/**
 * POST /api/feedback. Sends a feedback message plus a work email (no
 * verification) to the local server, which relays it to Strix.
 */
export async function submitFeedback(
  message: string,
  email: string
): Promise<SubmitFeedbackResult> {
  const { ok, data } = await postJson("/api/feedback", { message, email });
  if (ok && data.ok === true) return { ok: true };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export async function fetchAuthStatus(): Promise<AuthStatus> {
  const obj = (await getJson("/api/auth/status")) as Partial<AuthStatus>;
  return { verified: obj?.verified === true, email: obj?.email ?? null };
}

export async function otpStart(email: string): Promise<OtpStartResult> {
  const { ok, data } = await postJson("/api/auth/otp/start", { email });
  if (ok && data.ok === true) return { ok: true };
  return { ok: false, error: String(data.error ?? "unavailable") };
}

export async function otpVerify(email: string, code: string): Promise<OtpVerifyResult> {
  const { ok, data } = await postJson("/api/auth/otp/verify", { email, code });
  if (ok && data.verified === true) {
    return { verified: true, email: String(data.email ?? email) };
  }
  return { verified: false, error: String(data.error ?? "invalid_code") };
}

export async function forgetAuth(): Promise<void> {
  await postJson("/api/auth/forget", {});
}

export async function sendReport(runName?: string | null): Promise<SendReportResult> {
  const { ok, data } = await postJson("/api/report/send", runName ? { run: runName } : {});
  if (ok && data.ok === true) {
    return {
      ok: true,
      password: String(data.password ?? ""),
      filename: String(data.filename ?? "strix-report.pdf"),
    };
  }
  return { ok: false, error: String(data.error ?? "unavailable") };
}

// ---------------------------------------------------------------------------
// Web UI (`strix web`): session, scan lifecycle, settings, downloads.
// These endpoints exist only on the persistent web server, never on the
// single-run viewer that `strix view` starts.
// ---------------------------------------------------------------------------

export interface WebSession {
  /** false when the server is the single-run viewer (no web endpoints). */
  web: boolean;
  authenticated: boolean;
  username: string | null;
}

/**
 * Which server this is, and who is signed in. ``null`` when the server could
 * not be reached (restarting, down): the caller retries rather than guessing,
 * since only a server that answers "no such route" is the single-run viewer.
 */
export async function fetchWebSession(): Promise<WebSession | null> {
  let res: Response;
  try {
    res = await fetch("/api/web/session", { cache: "no-store" });
  } catch {
    return null;
  }
  if (res.status === 404) return { web: false, authenticated: false, username: null };
  if (!res.ok) return null;
  try {
    const data = (await res.json()) as Partial<WebSession>;
    return {
      web: true,
      authenticated: data.authenticated === true,
      username: typeof data.username === "string" ? data.username : null,
    };
  } catch {
    // A proxy's HTML error page, say: not an answer from this server.
    return null;
  }
}

export type ActionResult = { ok: true; data: Record<string, unknown> } | { ok: false; error: string };

function toResult(res: { ok: boolean; data: Record<string, unknown> }, fallback: string): ActionResult {
  if (res.ok && res.data.ok !== false) return { ok: true, data: res.data };
  return { ok: false, error: String(res.data.error ?? fallback) };
}

export async function login(username: string, password: string): Promise<ActionResult> {
  return toResult(await postJson("/api/web/login", { username, password }), "invalid_credentials");
}

export async function logout(): Promise<void> {
  await postJson("/api/web/logout", {});
  forgetCached();
}

export interface LaunchParams {
  targets: string[];
  scan_mode: "quick" | "standard" | "deep";
  instruction?: string;
  max_budget_usd?: number | null;
  max_turns?: number | null;
  scope_mode?: "auto" | "diff" | "full";
  diff_base?: string | null;
  skills?: string[];
  run_name?: string | null;
  title?: string | null;
  mcp_servers?: string[];
  /** The scan is resumed until these are met with evidence (see goals.py). */
  goals?: string[];
  goal_rounds?: number | null;
  /** With no goals typed: goals are written from the targets and instruction after launch. */
  auto_goals?: boolean;
  /** Off: the scan does not hear what earlier scans of the same host found. */
  use_memory?: boolean;
}

export async function launchScan(params: LaunchParams): Promise<ActionResult> {
  return toResult(await postJson("/api/scans", params as unknown as Record<string, unknown>), "launch_failed");
}

export async function stopScan(run: string): Promise<ActionResult> {
  return toResult(await postJson("/api/scans/stop", { run }), "stop_failed");
}

export async function resumeScan(run: string, maxBudgetUsd?: number | null): Promise<ActionResult> {
  return toResult(
    await postJson("/api/scans/resume", { run, ...(maxBudgetUsd ? { max_budget_usd: maxBudgetUsd } : {}) }),
    "resume_failed"
  );
}

/** Run the same scan again from scratch; resolves to the new run's name. */
export async function retryScan(run: string): Promise<ActionResult> {
  return toResult(await postJson("/api/scans/retry", { run }), "retry_failed");
}

export async function renameScan(run: string, title: string): Promise<ActionResult> {
  return toResult(await postJson("/api/scans/rename", { run, title }), "rename_failed");
}

// -- Workspace files and shells, inside the run's own sandbox --------------------

export interface FileEntry {
  name: string;
  path: string;
  dir: boolean;
  size: number;
  mtime: number;
}

export interface FileListing {
  path: string;
  parent: string | null;
  entries: FileEntry[];
}

export interface FileContent {
  path: string;
  text: string;
  binary: boolean;
  truncated: boolean;
}

export interface ShellInfo {
  id: string;
  alive: boolean;
}

export interface ShellChunk {
  id: string;
  data: string;
  /** Byte offset to ask from next time. */
  offset: number;
  alive: boolean;
}

async function sandboxGet(path: string): Promise<Record<string, unknown>> {
  const res = await serverFetch(path, { cache: "no-store" });
  noteUnauthorized(res);
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) throw new Error(String(data?.error ?? `responded ${res.status}`));
  return data;
}

async function sandboxPost(path: string, body: Record<string, unknown>) {
  const reply = await postJson(path, body);
  if (!reply.ok) throw new Error(String(reply.data?.error ?? "that did not go through"));
  return reply.data;
}

export async function fetchFiles(run: string, path: string): Promise<FileListing> {
  return (await sandboxGet(
    `/api/files?run=${encodeURIComponent(run)}&path=${encodeURIComponent(path)}`
  )) as unknown as FileListing;
}

export async function fetchFileContent(run: string, path: string): Promise<FileContent> {
  return (await sandboxGet(
    `/api/files/content?run=${encodeURIComponent(run)}&path=${encodeURIComponent(path)}`
  )) as unknown as FileContent;
}

export async function fetchShells(run: string): Promise<ShellInfo[]> {
  const data = await sandboxGet(`/api/terminal?run=${encodeURIComponent(run)}`);
  return Array.isArray(data.shells) ? (data.shells as ShellInfo[]) : [];
}

export async function readShell(run: string, shell: string, since: number): Promise<ShellChunk> {
  return (await sandboxGet(
    `/api/terminal/read?run=${encodeURIComponent(run)}&shell=${encodeURIComponent(shell)}&since=${since}`
  )) as unknown as ShellChunk;
}

export async function openShell(run: string): Promise<{ id: string }> {
  return (await sandboxPost("/api/terminal/open", { run })) as unknown as { id: string };
}

export async function writeShell(run: string, shell: string, data: string): Promise<void> {
  await sandboxPost("/api/terminal/input", { run, shell, data });
}

/** Tell the pty how big the browser's terminal is, so programs draw to fit. */
export async function resizeShell(
  run: string,
  shell: string,
  rows: number,
  cols: number
): Promise<void> {
  await sandboxPost("/api/terminal/resize", { run, shell, rows, cols });
}

export async function closeShell(run: string, shell: string): Promise<void> {
  await sandboxPost("/api/terminal/close", { run, shell });
}

// -- The CVE tracker --------------------------------------------------------------

export interface CveAffected {
  vendor: string;
  product: string;
  versions: string;
}

export interface CveEpss {
  /** Probability of exploitation in the next 30 days, 0-1. */
  score: number;
  percentile: number;
}

export interface CveKev {
  added: string;
  due: string;
  vendor: string;
  product: string;
  title: string;
  ransomware: boolean;
}

export interface CvePlace {
  /** The vendor's headquarters, never where anything happened. */
  place: string;
  lat: number;
  lon: number;
}

export interface CveRow {
  cve: string;
  published: string;
  severity: string;
  score: number | null;
  description: string;
  vendor: string;
  kev: boolean;
  nuclei: boolean;
  /** In Exploit-DB, Metasploit or Vulhub. */
  exploit?: boolean;
  /** At least one proof-of-concept repository on GitHub. */
  poc?: boolean;
  epss: CveEpss | null;
}

export interface CveOneDay {
  repo: string;
  fix: string;
  advisory: string;
  alternatives: { repo: string; fix: string }[];
}

export interface CveDetail extends Omit<CveRow, "kev"> {
  modified: string;
  status: string;
  vector: string;
  weaknesses: string[];
  affected: CveAffected[];
  references: { url: string; tags: string[] }[];
  osv: { id: string; aliases: string[]; packages: { ecosystem: string; name: string }[] } | null;
  /** Whether OSV has been asked yet; the 1-day panel asks lazily when not. */
  osv_checked: boolean;
  kev: CveKev | null;
  one_day: CveOneDay | null;
  where: CvePlace | null;
}

/** How complete the local copy of NVD is. */
export interface CveSyncStatus {
  state: "idle" | "building" | "updating" | "failed" | "off";
  built: boolean;
  synced_at: string | null;
  feeds_done?: number;
  feeds_total?: number;
  current?: string | null;
  written?: number;
  error?: string | null;
  counts: { cves: number; kev: number; nuclei: number; epss: number };
}

/** A one-click 1-day: where it has got to. */
export interface CveHunt {
  cve: string;
  /** "vendor": a closed-source product run from its image; ``repo`` is then the image. */
  kind?: "source" | "vendor";
  state: "working" | "running" | "failed" | "stopped";
  stage: "queued" | "cloning" | "downloading" | "deploying" | "launching" | "running";
  /** A vendor build fetched from the vendor's own downloads rather than pulled as an image. */
  downloads?: boolean;
  repo: string;
  fix: string;
  advisory: string;
  project_id: string | null;
  project_name?: string;
  vulnerable?: string;
  deployed: boolean | null;
  run: string | null;
  error: string | null;
  notes: { at: string; text: string }[];
  started_at: string;
  updated_at: string;
  /** When the current stage began, so the card can say how long it has been there. */
  stage_at?: string;
  /** What the setup agent is doing, while a deployment is being built. */
  setup?: {
    state?: string | null;
    attempts?: number | null;
    started_at?: string | null;
    log?: string | null;
  } | null;
}

/** Every filter the tracker offers. All optional, and they compose. */
export interface CveFilters {
  q?: string;
  vendor?: string;
  product?: string;
  version?: string;
  severity?: string;
  cwe?: string;
  days?: number;
  kev?: boolean;
  ransomware?: boolean;
  nuclei?: boolean;
  /** Any published exploit: curated indexes or a GitHub PoC. */
  exploit?: boolean;
  since?: string;
  minScore?: number;
  minEpss?: number;
  start?: number;
}

export const CVE_PAGE = 40;

export async function searchCves(f: CveFilters): Promise<{ total: number; rows: CveRow[] }> {
  const qs = new URLSearchParams();
  const put = (key: string, value: string | number | boolean | undefined) => {
    if (value === undefined || value === "" || value === false || value === 0) return;
    qs.set(key, value === true ? "1" : String(value));
  };
  put("q", f.q);
  put("vendor", f.vendor);
  put("product", f.product);
  put("version", f.version);
  put("severity", f.severity);
  put("cwe", f.cwe);
  put("days", f.days);
  put("kev", f.kev);
  put("ransomware", f.ransomware);
  put("nuclei", f.nuclei);
  put("exploit", f.exploit);
  put("since", f.since);
  put("min_score", f.minScore);
  put("min_epss", f.minEpss);
  put("start", f.start);
  put("size", CVE_PAGE);
  const data = (await sandboxGet(`/api/cve/search?${qs}`)) as unknown as {
    total: number;
    rows: CveRow[];
  };
  return { total: data.total ?? 0, rows: data.rows ?? [] };
}

export async function fetchCve(cve: string): Promise<CveDetail> {
  return (await sandboxGet(`/api/cve?cve=${encodeURIComponent(cve)}`)) as unknown as CveDetail;
}

export async function fetchCveStatus(): Promise<CveSyncStatus> {
  return (await sandboxGet("/api/cve/status")) as unknown as CveSyncStatus;
}

/** OSV's fixing commit, asked the first time a CVE is opened. */
export async function fetchCveOneDay(
  cve: string
): Promise<{ checked: boolean; one_day: CveOneDay | null }> {
  return (await sandboxGet(`/api/cve/osv?cve=${encodeURIComponent(cve)}`)) as unknown as {
    checked: boolean;
    one_day: CveOneDay | null;
  };
}

export async function fetchCveHunt(cve: string): Promise<CveHunt | null> {
  const data = (await sandboxGet(`/api/cve/hunt?cve=${encodeURIComponent(cve)}`)) as unknown as {
    hunt: CveHunt | null;
  };
  return data.hunt ?? null;
}

/** Every hunt still going, whoever started it and whenever. */
export interface CuratedExploit {
  source: "metasploit" | "exploitdb" | "vulhub";
  ref: string;
  title: string;
  url: string;
  raw: string;
  kind: string;
  rank: number;
  rank_label?: string;
  published: string;
}

export interface PocRepo {
  name: string;
  url: string;
  summary: string;
  stars: number;
  created: string;
  pushed: string;
  sources?: string[];
}

export interface CveExploits {
  cve: string;
  nuclei: { path: string; url: string } | null;
  curated: CuratedExploit[];
  pocs: {
    repos: PocRepo[];
    /** Exploit files inside other repositories (GitHub code search, with a token). */
    files: { repo: string; path: string; url: string }[];
    /** Sources that could not be asked this time. */
    notes: string[];
    fetched: string;
    /** False when the lookup did not happen: offline, or the index was down. */
    asked: boolean;
  };
  references: { url: string; tags: string[] }[];
}

/** Where a closed-source product can be had, and the two versions a 1-day runs. */
export interface CveVendor {
  cve: string;
  vendor?: string;
  product: string | null;
  bounds?: string[];
  references: { url: string; tag: string }[];
  vulhub: { url: string; ref: string } | null;
  image?: { name: string; url: string; official: boolean; pulls: number } | null;
  vulnerable?: string;
  fixed?: string;
  ai?: {
    vendor_site?: string;
    download_page?: string;
    docker_image?: string;
    install?: string;
    licence?: string;
    notes?: string;
  } | null;
  /** "", "working", "done", "failed: …" or "skipped: …". */
  ai_state?: string;
  checked?: string;
  /** No image: the vendor's own archives of the two versions, when the lab found them. */
  downloads?: CveDownloads | null;
}

export interface CveDownload {
  version: string;
  url: string;
  /** Bytes; 0 when the vendor's server did not say. */
  size: number;
}

export interface CveDownloads {
  /** "ofbiz", "wordpress-plugin", "vendor-site" (from the model's link) … */
  source: string;
  page: string;
  notes: string;
  /** How many versions the vendor lists; 0 when they were guessed from NVD's ranges. */
  listed: number;
  vulnerable: CveDownload | null;
  fixed: CveDownload | null;
}

export async function fetchCveVendor(cve: string): Promise<CveVendor> {
  return (await getJson("/api/cve/vendor?cve=" + encodeURIComponent(cve))) as CveVendor;
}

/** A vendor-build lab project for this CVE, set up from the lookup. */
export async function createCveVendorProject(cve: string): Promise<{ project: string; created: boolean }> {
  const reply = await postJson("/api/cve/vendor/project", { cve });
  if (!reply.ok) throw new Error(String((reply.data as { error?: string }).error ?? "Could not create the project."));
  return reply.data as { project: string; created: boolean };
}

/** What somebody has already written for this CVE: a template, PoCs, links. */
export async function fetchCveExploits(cve: string): Promise<CveExploits> {
  return (await getJson("/api/cve/exploits?cve=" + encodeURIComponent(cve))) as CveExploits;
}

export async function fetchCveHunts(): Promise<CveHunt[]> {
  const data = (await sandboxGet("/api/cve/hunts")) as unknown as { hunts?: CveHunt[] };
  return data.hunts ?? [];
}

export async function startCveHunt(cve: string): Promise<CveHunt> {
  return (await sandboxPost("/api/cve/hunt", { cve })) as unknown as CveHunt;
}

/** Stop a hunt. What it built stays; nothing further is started. */
export async function stopCveHunt(cve: string): Promise<CveHunt> {
  return (await sandboxPost("/api/cve/hunt/stop", { cve })) as unknown as CveHunt;
}

/** Give up on deploying and let the agents work from the source instead. */
export async function skipCveHuntDeploy(cve: string): Promise<CveHunt> {
  return (await sandboxPost("/api/cve/hunt/skip-deploy", { cve })) as unknown as CveHunt;
}

// -- Goals (what the scan must reach before it may stop) ------------------------

type GoalsReply = { ok: true; goals: GoalStatus | null } | { ok: false; error: string };

async function goalAction(action: string, body: Record<string, unknown>): Promise<GoalsReply> {
  // postJson wraps the server's JSON in `data`: the goals and the server's own
  // error message are there, not on the wrapper.
  const reply = await postJson("/api/goals/" + action, body);
  if (reply.ok && reply.data.ok !== false) return { ok: true, goals: (reply.data.goals as GoalStatus) ?? null };
  return { ok: false, error: String(reply.data.error ?? action + "_failed") };
}

export async function setGoals(run: string, goals: string[], rounds?: number | null): Promise<GoalsReply> {
  return goalAction("set", { run, goals, ...(rounds ? { goal_rounds: rounds } : {}) });
}

/**
 * Have goals written for a run that has none, from its targets and instruction.
 * The server answers at once with `goals: null`; the goals show up on a later
 * runs refresh.
 */
export async function writeGoals(run: string): Promise<GoalsReply> {
  return goalAction("write", { run });
}

/** Pursue the goals again after a pause or a limit: another stretch of rounds. */
export async function continueGoals(run: string): Promise<GoalsReply> {
  return goalAction("continue", { run });
}

export async function pauseGoals(run: string): Promise<GoalsReply> {
  return goalAction("pause", { run });
}

/** Settle a goal that cannot be met, so it stops holding the scan open. */
export async function waiveGoal(run: string, goal: string): Promise<GoalsReply> {
  return goalAction("waive", { run, goal });
}

/** Take a waive back: the goal and its leads are open again. */
export async function unwaiveGoal(run: string, goal: string): Promise<GoalsReply> {
  return goalAction("unwaive", { run, goal });
}

// -- Traffic (the scan's recorded HTTP exchanges) -------------------------------

export interface TrafficSummary {
  ref: string;
  session: number;
  id: number;
  created_at: string | null;
  method: string | null;
  host: string;
  port: number | null;
  tls: boolean;
  path: string;
  query: string;
  url: string;
  status: number | null;
  resp_len: number | null;
  req_len: number | null;
  roundtrip_ms: number | null;
  findings: { id: string; title: string; severity: string }[];
}

export interface TrafficMessage {
  present: boolean;
  /** 0 whole, 1 cut at the size limit, 2 not kept (the traffic file was full). */
  cut: number;
  size?: number;
  head?: string;
  body?: string;
  body_size?: number;
  binary?: boolean;
}

export interface TrafficExchange extends TrafficSummary {
  request: TrafficMessage;
  response: TrafficMessage;
}

export interface TrafficList {
  items: TrafficSummary[];
  total: number;
  sessions: { session: number; started_at: string }[];
  hosts: string[];
  recorded: boolean;
}

export interface TrafficQuery {
  q?: string;
  method?: string;
  status?: string;
  host?: string;
  finding?: string;
  limit?: number;
  offset?: number;
}

export async function fetchTraffic(run: string, query: TrafficQuery = {}): Promise<TrafficList> {
  const params = new URLSearchParams({ run });
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== "") params.set(key, String(value));
  }
  return getJsonOnce(`/api/traffic?${params}`, (raw) => raw as TrafficList);
}

export async function fetchTrafficItem(run: string, ref: string): Promise<TrafficExchange> {
  const params = new URLSearchParams({ run, ref });
  return (await getJson(`/api/traffic/item?${params}`)) as TrafficExchange;
}

export function trafficRawUrl(run: string, ref: string, part: "request" | "response"): string {
  return `/api/traffic/raw?${new URLSearchParams({ run, ref, part })}`;
}

export function evidenceUrl(run: string, file: string): string {
  return `/api/evidence?${new URLSearchParams({ run, file })}`;
}

export async function linkTraffic(
  run: string,
  issueId: string,
  ref: string,
  linked: boolean
): Promise<ActionResult> {
  return toResult(await postJson("/api/issues/traffic", { run, id: issueId, ref, linked }), "link_failed");
}

export async function uploadScreenshot(
  run: string,
  issueId: string,
  file: Blob,
  caption: string
): Promise<ActionResult> {
  const data = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(",", 2)[1] ?? "");
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
  return toResult(
    await postJson("/api/issues/screenshot-upload", { run, id: issueId, data, caption }),
    "upload_failed"
  );
}

export async function removeScreenshot(run: string, issueId: string, file: string): Promise<ActionResult> {
  return toResult(await postJson("/api/issues/screenshot-remove", { run, id: issueId, file }), "remove_failed");
}

export async function deleteScan(run: string): Promise<ActionResult> {
  return toResult(await postJson("/api/scans/delete", { run }), "delete_failed");
}

export async function stopAgent(run: string | null, agentId: string): Promise<ActionResult> {
  return toResult(await postJson("/api/agents/stop", { run, agent_id: agentId }), "stop_failed");
}

export interface JobStatus {
  state: string | null;
  active: boolean;
  exit_code: number | null;
  started_at: string | null;
  ended_at: string | null;
  request: Record<string, unknown> | null;
  /** Display title: a rename, else the one given at launch. */
  title: string | null;
  /** Set when this run retests or escalates a finding of another run. */
  follow_up: { of: string; issue: string; kind: string } | null;
  /** Set when this run is a re-run of another. */
  retry_of: string | null;
  /** The run that replaced this one, if it was restarted from scratch. */
  superseded_by?: string | null;
  /** Why a lab run could not start (its app did not come up). */
  error?: string | null;
  /** Set when the research lab launched this run. */
  lab?: LabRunMeta | null;
  has_log: boolean;
}

/**
 * The process log. With ``from`` (the ``offset`` of the last answer) only the
 * text written since; ``reset`` means start over with this text.
 */
export async function fetchScanLog(
  run: string,
  from?: number | null
): Promise<{ log: string; job: JobStatus | null; offset: number; reset: boolean }> {
  const since = from != null ? `&from=${from}` : "";
  const obj = (await getJson("/api/scans/log?run=" + encodeURIComponent(run) + since)) as {
    log?: string;
    job?: JobStatus | null;
    offset?: number;
    reset?: boolean;
  };
  return {
    log: obj.log ?? "",
    job: obj.job ?? null,
    offset: typeof obj.offset === "number" ? obj.offset : 0,
    reset: obj.reset !== false,
  };
}

export interface SettingField {
  key: string;
  group: string;
  group_label: string;
  field: string;
  kind: "text" | "number" | "bool" | "choice" | "json" | "list";
  choices: string[] | null;
  secret: boolean;
  default: unknown;
  description: string | null;
  essential: boolean;
  is_set: boolean;
  value: unknown;
  env_override: boolean;
}

export async function fetchSettings(): Promise<{ path: string; fields: SettingField[]; models_saved?: boolean }> {
  return (await getJson("/api/settings")) as { path: string; fields: SettingField[]; models_saved?: boolean };
}

export async function saveSettings(
  values: Record<string, unknown>
): Promise<{ ok: boolean; errors: Record<string, string> }> {
  const { data } = await postJson("/api/settings", { values });
  return {
    ok: data.ok === true,
    errors: (data.errors as Record<string, string> | undefined) ?? {},
  };
}

// -- Settings -> Version ---------------------------------------------------------

export interface VersionCommit {
  sha: string;
  title: string;
  date?: string | null;
}

export interface VersionStatus {
  running: {
    commit: string | null;
    repo: string | null;
    built_at?: string | null;
    engine_version: string;
    sandbox_image: string;
    source?: string;
  };
  config: { mode: "off" | "check" | "auto"; repo: string | null; branch: string; token_set: boolean };
  checked_at: string | null;
  errors: string[];
  web: {
    repo?: string;
    branch?: string;
    head?: string;
    relation?: "ahead" | "behind" | "diverged" | "identical" | null;
    ahead_by?: number;
    commits?: VersionCommit[];
    engine_version?: string;
    update_available?: boolean;
  };
  engine: {
    latest?: string;
    latest_version?: string;
    published_at?: string | null;
    url?: string | null;
    in_repo?: boolean;
    update_available?: boolean;
  };
  updater: {
    available: boolean;
    reason?: string;
    checkout?: string;
    mode?: "checkout" | "compose";
    busy: boolean;
    last: {
      state: "running" | "ok" | "failed" | "lost";
      step?: string;
      reason?: string;
      from?: string | null;
      to?: string;
      target?: string;
      started_at?: string;
      finished_at?: string;
      error?: string;
      stopped_scans?: string[];
    } | null;
  };
  log?: string;
}

export async function fetchVersion(withLog = false): Promise<VersionStatus> {
  return (await getJson("/api/version" + (withLog ? "?log=1" : ""))) as VersionStatus;
}

/** POST a Settings -> Version action; on success the answer is the new status. */
export async function versionAction(
  action: "check" | "config" | "update",
  body: Record<string, unknown> = {}
): Promise<{ ok: boolean; status: number; data: VersionStatus & { error?: string; scans?: string[] } }> {
  const res = await postJson(`/api/version/${action}`, body);
  return { ...res, data: res.data as unknown as VersionStatus & { error?: string; scans?: string[] } };
}

export type DownloadFormat = "pdf" | "md" | "json" | "sarif";

export function downloadUrl(run: string | null, format: DownloadFormat): string {
  const params = new URLSearchParams({ format });
  if (run) params.set("run", run);
  return "/api/report/download?" + params.toString();
}

/** The `web` block the web server adds to GET /api/run. */
export interface RunWebInfo {
  active: boolean;
  controllable: boolean;
  finished: boolean;
  stale: boolean;
  status: string | null;
  resumable: boolean;
  job: JobStatus | null;
  /** Why the run is not running, when the engine recorded a reason. */
  stop_reason: { title: string; detail: string } | null;
}

export function runWebInfo(raw: Record<string, unknown> | undefined | null): RunWebInfo | null {
  const web = raw?.web;
  if (!web || typeof web !== "object") return null;
  return web as RunWebInfo;
}

// -- scope import ---------------------------------------------------------------

export type AssetKind =
  | "url" | "domain" | "wildcard" | "ip" | "cidr" | "repository" | "api" | "mobile" | "other";

export interface ScopeAsset {
  asset: string;
  kind: AssetKind;
  note: string | null;
  /** Value passed to strix --target (wildcards become their base domain). */
  target: string;
  /** Strix can start from this asset as a target. */
  scannable: boolean;
  selected: boolean;
}

export interface ParsedScope {
  program_name: string | null;
  in_scope: ScopeAsset[];
  out_of_scope: { asset: string; note: string | null }[];
  rules: string[];
  focus: string[];
  method: "llm" | "heuristic";
  warning: string | null;
  instructions: string;
}

export async function parseScope(text: string): Promise<{ ok: true; scope: ParsedScope } | { ok: false; error: string }> {
  const { ok, data } = await postJson("/api/scope/parse", { text });
  if (ok) return { ok: true, scope: data as unknown as ParsedScope };
  return { ok: false, error: String(data.error ?? "Could not parse the scope.") };
}

export async function scopeInstructions(scope: ParsedScope): Promise<string | null> {
  const { ok, data } = await postJson("/api/scope/instructions", { scope: scope as unknown as Record<string, unknown> });
  return ok ? String(data.instructions ?? "") : null;
}

// -- MCP servers ----------------------------------------------------------------

export interface McpServer {
  name: string;
  transport?: "http" | "stdio";
  url?: string;
  auth?: { kind: "bearer"; token: string };
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  allowed_tools?: string[] | null;
  notes?: string;
  [key: string]: unknown;
}

export async function fetchMcp(): Promise<{ path: string; servers: McpServer[]; keep_secret: string }> {
  return (await getJson("/api/mcp")) as { path: string; servers: McpServer[]; keep_secret: string };
}

export async function saveMcp(servers: McpServer[]): Promise<{ ok: boolean; errors: Record<string, string> }> {
  const { data } = await postJson("/api/mcp", { servers });
  return { ok: data.ok === true, errors: (data.errors as Record<string, string> | undefined) ?? {} };
}

// -- models ---------------------------------------------------------------------------

/** One model the operator set up, and the jobs it does (see models_store.py). */
export interface ModelCard {
  name: string;
  model: string;
  api_base: string;
  /** The keep-secret sentinel for a stored key; "" for none. */
  api_key: string;
  api_type: "auto" | "chat_completions" | "responses";
  size: "small" | "medium" | "large";
  /** Sent with each request; "auto" leaves it to the model server. */
  thinking: "auto" | "off" | "low" | "medium" | "high" | "xhigh" | "max";
  uses: string[];
}

export interface ModelRole {
  id: string;
  label: string;
  hint: string;
  /** One model at most; "children" may run on several. */
  single: boolean;
}

export interface ModelsPage {
  path: string;
  models: ModelCard[];
  /** False until the operator saves: the cards then mirror the General settings. */
  saved: boolean;
  keep_secret: string;
  roles: ModelRole[];
}

export async function fetchModels(): Promise<ModelsPage> {
  return (await getJson("/api/models")) as ModelsPage;
}

export async function saveModels(models: ModelCard[]): Promise<{ ok: boolean; error: string }> {
  const { data } = await postJson("/api/models", { models });
  return { ok: data.ok === true, error: String(data.error ?? (data.ok === true ? "" : "The models could not be saved.")) };
}

export type ModelProbe = { ok: true; ms: number; reply: string } | { ok: false; error: string };

/** Sends one tiny prompt to the card as typed, and times the answer. */
export async function testModel(model: ModelCard): Promise<ModelProbe> {
  const { ok, data } = await postJson("/api/models/test", { model });
  if (ok && data.ok === true) return { ok: true, ms: Number(data.ms ?? 0), reply: String(data.reply ?? "") };
  return { ok: false, error: String(data.error ?? "The server did not answer.") };
}

// -- skills -----------------------------------------------------------------------

export interface SkillInfo {
  name: string;
  id: string;
  description: string;
  custom: boolean;
}

export interface SkillGroup {
  category: string;
  skills: SkillInfo[];
}

export async function fetchSkills(): Promise<{ directory: string; groups: SkillGroup[] }> {
  return (await getJson("/api/skills")) as { directory: string; groups: SkillGroup[] };
}

export async function fetchSkillContent(id: string): Promise<{ id: string; custom: boolean; content: string }> {
  return (await getJson("/api/skills/content?id=" + encodeURIComponent(id))) as {
    id: string;
    custom: boolean;
    content: string;
  };
}

export async function saveSkill(category: string, name: string, content: string): Promise<ActionResult> {
  return toResult(await postJson("/api/skills/save", { category, name, content }), "save_failed");
}

export async function deleteSkill(id: string): Promise<ActionResult> {
  return toResult(await postJson("/api/skills/delete", { id }), "delete_failed");
}

// -- live agent roster (web UI) ---------------------------------------------------

export interface LiveAgent {
  agent_id: string;
  name: string;
  parent_id: string | null;
  status: string;
  /** False once no loop will ever read this agent's mailbox. */
  reachable: boolean;
}

/**
 * GET /api/agents. The scan's own view of its agents, so steering can offer
 * every agent a message still reaches -- not only the ones mid-turn. Empty
 * when the scan is not live.
 */
export async function fetchLiveAgents(runName?: string | null): Promise<LiveAgent[]> {
  const obj = (await getJson("/api/agents" + runQuery(runName ?? currentRunName))) as {
    agents?: LiveAgent[];
  };
  return Array.isArray(obj?.agents) ? obj.agents : [];
}

// -- issue triage -----------------------------------------------------------------

export const ISSUE_STATUSES = [
  "open",
  "confirmed",
  "in_progress",
  "retesting",
  "fixed",
  "duplicate",
  "false_positive",
  "accepted",
] as const;
export type IssueStatus = (typeof ISSUE_STATUSES)[number];

export const ISSUE_STATUS_LABELS: Record<IssueStatus, string> = {
  open: "Open",
  confirmed: "Confirmed",
  in_progress: "In progress",
  retesting: "Retesting",
  fixed: "Fixed",
  duplicate: "Duplicate",
  false_positive: "False positive",
  accepted: "Accepted risk",
};

/** One entry of a finding's history: an edit, a comment, or work handed to the scan. */
export interface IssueActivity {
  id: string;
  at: string;
  kind: "edit" | "comment" | "dismissed" | "restored" | "task";
  text?: string;
  changes?: Record<string, [unknown, unknown]>;
  task?: string;
  delivery?: string;
}

export const ISSUE_PRIORITIES = ["none", "low", "medium", "high", "urgent"] as const;
export const ISSUE_CONFIDENCES = ["tentative", "firm", "certain"] as const;

export interface IssueChanges {
  severity?: string;
  status?: IssueStatus;
  title?: string;
  priority?: string;
  confidence?: string;
  tags?: string[];
  description?: string;
  impact?: string;
  technical_analysis?: string;
  remediation_steps?: string;
}

export async function updateIssue(
  run: string | null,
  id: string,
  changes: IssueChanges
): Promise<ActionResult> {
  return toResult(await postJson("/api/issues/update", { run, id, changes }), "update_failed");
}

export async function hideIssue(
  run: string | null,
  id: string,
  hidden: boolean
): Promise<ActionResult> {
  return toResult(await postJson("/api/issues/hide", { run, id, hidden }), "hide_failed");
}

/**
 * Hand more work on one finding to the scan that found it: a live scan is
 * steered, a finished one resumed with the task. Never starts a second scan.
 */
export async function followUpIssue(
  run: string | null,
  id: string,
  kind: "retest" | "escalate",
  instruction?: string
): Promise<ActionResult> {
  return toResult(
    await postJson("/api/issues/follow-up", { run, id, kind, instruction }),
    "follow_up_failed"
  );
}

export async function commentOnIssue(
  run: string | null,
  id: string,
  text: string
): Promise<ActionResult> {
  return toResult(await postJson("/api/issues/comment", { run, id, text }), "comment_failed");
}

export async function deleteIssueComment(
  run: string | null,
  id: string,
  entry: string
): Promise<ActionResult> {
  return toResult(
    await postJson("/api/issues/comment-delete", { run, id, entry }),
    "delete_failed"
  );
}

// -- Research lab (web UI) ------------------------------------------------------

export type LabDeployMode = "compose" | "image" | "auto" | "none";

/** A deployment the setup agent wrote (or the operator edited). */
export interface LabRecipe {
  compose: string;
  notes?: string;
  credentials?: string;
  for_sha?: string;
  model?: string;
  generated_at?: string;
  /** It deployed and answered at least once. */
  verified: boolean;
  edited?: boolean;
}

export interface LabSetupStatus {
  state?: "running" | "done" | "failed" | "stopped";
  ref?: string;
  sha?: string;
  started_at?: string;
  finished_at?: string | null;
  error?: string | null;
  attempts?: number;
  hint?: string | null;
  log: string;
}

export interface LabDeployment {
  slot?: string;
  sha: string;
  tree?: string;
  state: "deploying" | "up" | "failed" | "stopping" | string;
  error: string | null;
  url: string | null;
  notes?: string[];
  started_at?: string;
  /** When a run last wanted it: where the idle clock starts. */
  used_at?: string;
  /** Pinned by the operator, so the reaper leaves it up. */
  keep?: boolean;
  /** The lab host it runs on; absent on this machine. */
  host?: string | null;
  containers?: { service: string; state: string; health: string | null; status: string; exit_code: number | null }[];
}

export interface LabWatchEntry {
  at: string;
  status: "launched" | "reviewed" | "idle" | "skipped" | string;
  message: string;
  base?: string;
  head?: string;
  runs: string[];
  suspects?: { sha: string; subject: string }[];
}

/**
 * What the software is, which decides how a hunt reaches it: a service is
 * deployed and attacked over HTTP, while a library and a local binary get a
 * bench built inside the scan's own sandbox instead.
 */
export type LabSoftware = "service" | "library" | "local";

export interface LabProject {
  id: string;
  name: string;
  repo_url: string;
  /** "product" is a vendor build: no source, versions are tags or archives. */
  kind?: "source" | "product";
  /** Absent on every project made before the lab knew about kinds: a service. */
  software?: LabSoftware;
  dists?: Record<string, LabDist>;
  tags?: Record<string, string>;
  install_notes?: string;
  docs?: LabDoc[];
  key_files?: LabKeyFile[];
  state: "cloning" | "ready" | "error";
  error: string | null;
  default_branch: string | null;
  created: string;
  deploy: {
    mode: LabDeployMode;
    compose_file: string | null;
    entry_service: string | null;
    port: number | null;
    image: string | null;
    env: Record<string, string>;
    /** Test accounts and data the operator set up for the agents to use. */
    fixtures?: string;
    /** Re-run each finding's exploit in a separate run before teardown. */
    verify_findings?: boolean;
    /** Point the app's resolver at the lab listener, for DNS-only callbacks. */
    oob_dns?: boolean;
    auto_teardown?: boolean;
    /** Read from the image when no port is set. */
    detected_port?: number | null;
    /** A lab host to run on instead of this machine. */
    host?: string | null;
    detected_for?: string | null;
    exposed_ports?: string[];
    recipe?: LabRecipe | null;
  };
  setup?: Omit<LabSetupStatus, "log">;
  deployments: Record<string, LabDeployment>;
  watch: {
    enabled: boolean;
    interval_hours: number;
    branch: string | null;
    last_reviewed: string | null;
    last_checked: string | null;
    security_only: boolean;
    per_scan_budget: number;
    daily_budget: number;
    deploy: boolean;
    history: LabWatchEntry[];
  };
  /** How this project is tested, set for each kind of bug on its own. */
  testing?: {
    zero_day?: TestingPolicy;
    one_day?: TestingPolicy;
  };
}

export type TestingPolicy = {
  mode?: "off" | "commit" | "timer";
  every_days?: number;
  budget?: number;
  last_run?: string;
};

/** What earlier hunts in this lab covered, found and left open. */
export interface LabMemory {
  summary: {
    surfaces: number;
    open_leads: number;
    findings: number;
    runs: number;
    updated_at?: string | null;
    last?: { run: string; sha: string; kind: string; at: string } | null;
  };
  memory: {
    surfaces: { surface: string; risk_area: string; outcome: string; evidence: string; run?: string }[];
    findings: { title: string; severity: string; file: string; run?: string; at?: string }[];
    runs: { run: string; sha: string; kind: string; at: string }[];
  };
  advisories: { id: string; cve: string; severity: string; summary: string; published: string; fixed_in: string }[];
}

/** The lab's own collaborator: what the target called back to. */
export interface LabOob {
  host: string;
  running: boolean;
  hits: { at: string; kind: string; method?: string; path?: string; name?: string; source?: string; body?: string }[];
}

/** A 0-day hunt run as map -> review (parallel) -> verify. */
export interface LabCampaign {
  id: string;
  project: string;
  project_name: string;
  ref: string;
  sha: string;
  focus: string;
  parallel: number;
  budget: number | null;
  state: "working" | "done" | "failed" | "stopped";
  phase: "map" | "review" | "verify" | "done";
  note: string;
  runs: { name: string; phase: string; area: string; at?: string }[];
  areas: { name: string; detail: string }[];
  created_at: string;
  updated_at?: string;
  phase_at?: string;
}

export interface LabProjectSummary {
  id: string;
  name: string;
  repo_url: string;
  /** "product" is a vendor build: no source, versions are image tags. */
  kind?: "source" | "product";
  image?: string | null;
  dists?: LabDist[];
  state: LabProject["state"];
  error: string | null;
  default_branch: string | null;
  deploy_mode: LabDeployMode;
  host?: string | null;
  deployments: Record<string, Pick<LabDeployment, "state" | "sha" | "url" | "error">>;
  watch: { enabled: boolean; branch: string | null; last_reviewed: string | null; last_checked: string | null };
  runs: number;
  active_runs: number;
  created: string;
}

export interface LabRun {
  run: string;
  title: string | null;
  kind: "one_day" | "zero_day" | "watch_diff" | "silent_fix" | string;
  state: string | null;
  active: boolean;
  error: string | null;
  started_at: string | null;
  slots: Record<string, string> | null;
  advisory_id: string | null;
}

export interface LabDisk {
  free: number;
  minimum: number;
}

export interface LabAdvisory {
  source: "osv" | "commit";
  id: string | null;
  summary: string | null;
  details: string | null;
  aliases: string[];
  cwes: string[];
  severity: { type: string; score: string }[];
  published?: string;
  packages: { ecosystem: string | null; name: string | null; ranges: { type: string; introduced: string | null; fixed: string | null }[] }[];
  references: { type: string; url: string }[];
  fixes: { repo_url: string; sha: string }[];
  projects: { id: string; name: string }[];
}

export interface LabComposeCandidate {
  file: string;
  services: { name: string; ports: number[]; image: string | null; build: boolean; infra?: boolean }[];
}

export interface LabRef {
  name: string;
  sha: string;
  date: string;
}

export async function fetchLab(): Promise<{ projects: LabProjectSummary[]; disk: LabDisk }> {
  return (await getJson("/api/lab")) as { projects: LabProjectSummary[]; disk: LabDisk };
}

export async function fetchLabProject(
  id: string
): Promise<{ project: LabProject; summary: LabProjectSummary; runs: LabRun[]; disk: LabDisk }> {
  return (await getJson("/api/lab/project?id=" + encodeURIComponent(id))) as {
    project: LabProject;
    summary: LabProjectSummary;
    runs: LabRun[];
    disk: LabDisk;
  };
}

export async function fetchLabRefs(
  id: string
): Promise<{ default_branch: string | null; tags: LabRef[]; branches: LabRef[] }> {
  return (await getJson("/api/lab/refs?id=" + encodeURIComponent(id))) as {
    default_branch: string | null;
    tags: LabRef[];
    branches: LabRef[];
  };
}

export async function fetchLabCompose(
  id: string,
  ref?: string
): Promise<{ sha: string; candidates: LabComposeCandidate[] }> {
  const q = `?id=${encodeURIComponent(id)}${ref ? `&ref=${encodeURIComponent(ref)}` : ""}`;
  return (await getJson("/api/lab/compose" + q)) as { sha: string; candidates: LabComposeCandidate[] };
}

export async function fetchLabDeployLog(
  id: string,
  slot: string,
  app = false
): Promise<{ log: string; app_log: string | null }> {
  const q = `?id=${encodeURIComponent(id)}&slot=${encodeURIComponent(slot)}${app ? "&app=1" : ""}`;
  return (await getJson("/api/lab/deploy-log" + q)) as { log: string; app_log: string | null };
}

export async function createLabProject(repoUrl: string, name?: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/projects/create", { repo_url: repoUrl, name }), "create_failed");
}

/** A vendor document the lab has read: a manual page, a PDF, a release note. */
export interface LabDoc {
  id: string;
  title: string;
  origin: string;
  chars: number;
}

export interface LabKeyFile {
  path: string;
  added: string;
}

export async function saveLabNotes(id: string, notes: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/install/notes", { id, notes }), "save_failed");
}

export async function addLabDocUrl(id: string, url: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/install/doc-url", { id, url }), "fetch_failed");
}

export async function deleteLabDoc(id: string, doc: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/install/doc-delete", { id, doc }), "delete_failed");
}

export async function saveLabKeyFile(id: string, path: string, content: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/install/key", { id, path, content }), "save_failed");
}

/** Key material exactly as the vendor gave it: a file, sent as it is. */
export async function uploadLabKey(id: string, file: File): Promise<ActionResult> {
  return uploadBinary("/api/lab/key/upload", id, file);
}

export async function deleteLabKeyFile(id: string, path: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/install/key-delete", { id, path }), "delete_failed");
}

/** What a version is called where its file's name does not say, and how it is installed. */
export interface LabVersionDetails {
  version?: string;
  note?: string;
}

/** Have the server download a file the vendor publishes, as a version. */
export async function fetchLabDistFromUrl(
  id: string,
  url: string,
  details: LabVersionDetails = {}
): Promise<ActionResult> {
  return toResult(
    await postJson("/api/lab/install/fetch-dist", { id, url, ...details }),
    "fetch_failed"
  );
}

/** A version that is a name and instructions and no file: the installer is fetched while building. */
export async function addLabVersion(
  id: string,
  version: string,
  note: string
): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/dist/add", { id, version, note }), "save_failed");
}

/** Change what a version says about installing it; nothing else about it moves. */
export async function describeLabDist(
  id: string,
  dist: string,
  note: string
): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/dist/describe", { id, dist, note }), "save_failed");
}

/** Send a document (manual, release note, PDF) for the setup agent to read. */
export async function uploadLabDoc(id: string, file: File): Promise<ActionResult> {
  return uploadBinary("/api/lab/doc/upload", id, file);
}

/** One version of a vendor build that arrived as a file, or as a name, rather than a tag. */
export interface LabDist {
  id: string;
  /** The file's name; for a version with no file, the version's name. */
  name: string;
  /** What the operator calls it, where the file's own name does not say. */
  version?: string;
  /** What the operator says about installing this version. */
  note?: string;
  file: string;
  size: number;
  added: string;
}

export interface UploadProgress {
  /** 0..1 of the file on the server. */
  fraction: number;
  /** Bytes per second over the last few seconds. */
  rate: number;
  /** "sending", "checking" (the server is taking it in), or a retry note. */
  phase: "sending" | "checking" | "resuming";
  note: string;
}

interface UploadStatus {
  upload: string;
  size: number;
  piece: number;
  pieces: number;
  have: number[];
  state: "receiving" | "checking" | "done" | "failed";
  error?: string;
  dist?: Record<string, unknown>;
}

const PARALLEL_PIECES = 4;

function resumeKey(id: string, file: File): string {
  return `strix-upload:${id}:${file.name}:${file.size}:${file.lastModified}`;
}

/**
 * Send an archive as a version of a vendor build.
 *
 * Agreed first (name, project, free disk: refused before a byte is sent),
 * then sent as pieces, several at once. The server keeps which pieces it has,
 * so a failed piece is sent again, and picking the same file after a reload
 * or a restart carries on where it stopped. When the last piece lands the
 * server checks the archive in the background; this waits for that.
 */
export async function uploadLabDist(
  id: string,
  file: File,
  onProgress?: (progress: UploadProgress) => void,
  details: LabVersionDetails = {}
): Promise<ActionResult> {
  const key = resumeKey(id, file);
  let status: UploadStatus | null = null;
  const saved = localStorage.getItem(key);
  if (saved) {
    const found = await getUploadStatus(id, saved);
    if (found && (found.state === "receiving" || found.state === "checking")) status = found;
    else localStorage.removeItem(key);
  }
  if (!status) {
    const begin = await postJson("/api/lab/dist/begin", {
      id,
      name: file.name,
      size: file.size,
      ...details,
    });
    if (!begin.ok) {
      return { ok: false, error: String(begin.data.error ?? "The server refused the upload.") };
    }
    status = begin.data as unknown as UploadStatus;
    localStorage.setItem(key, status.upload);
  }
  const token = status.upload;
  const piece = status.piece;
  const url = (index: number) =>
    `/api/lab/dist/upload?id=${encodeURIComponent(id)}&upload=${token}&piece=${index}`;

  // Bytes on the server, plus what is in flight, for the progress bar and rate.
  const done = new Set(status.have);
  const pieceBytes = (i: number) => Math.min(piece, file.size - i * piece);
  let confirmed = [...done].reduce((sum, i) => sum + pieceBytes(i), 0);
  const inFlight = new Map<number, number>();
  const samples: [number, number][] = [];
  let note = done.size ? "Carrying on from where it stopped." : "";
  const report = (phase: UploadProgress["phase"]) => {
    const total = confirmed + [...inFlight.values()].reduce((a, b) => a + b, 0);
    const now = performance.now();
    samples.push([now, total]);
    while (samples.length > 2 && now - samples[0][0] > 5000) samples.shift();
    const [t0, b0] = samples[0];
    const rate = now > t0 ? ((total - b0) * 1000) / (now - t0) : 0;
    onProgress?.({ fraction: total / file.size, rate, phase, note });
  };
  report(done.size ? "resuming" : "sending");

  const queue = Array.from({ length: status.pieces }, (_, i) => i).filter((i) => !done.has(i));
  let fatal: string | null = null;
  let finished: UploadStatus | null = status.state === "checking" ? status : null;

  const worker = async () => {
    while (queue.length && !fatal) {
      const index = queue.shift()!;
      let failures = 0;
      for (;;) {
        const start = index * piece;
        const reply = await sendPiece(url(index), file.slice(start, start + pieceBytes(index)), (loaded) => {
          inFlight.set(index, loaded);
          report("sending");
        });
        inFlight.delete(index);
        if (reply.status === 200) {
          confirmed += pieceBytes(index);
          note = "";
          report("sending");
          const state = reply.data.state;
          if (state === "checking" || state === "done" || state === "failed") {
            finished = reply.data as unknown as UploadStatus;
          }
          break;
        }
        const retryable = reply.status === 0 || reply.status >= 500;
        if (!retryable || reply.status === 507 || ++failures > 8) {
          fatal = uploadFailure(reply.status, reply.data, reply.text, failures);
          return;
        }
        const wait = Math.min(2 ** failures, 30);
        note = `${uploadFailure(reply.status, reply.data, reply.text, 0)} Retrying in ${wait}s…`;
        report("sending");
        await new Promise((r) => setTimeout(r, wait * 1000));
      }
    }
  };
  await Promise.all(Array.from({ length: PARALLEL_PIECES }, worker));
  // Set inside the workers, which the compiler cannot follow.
  const failure = fatal as string | null;
  if (failure) {
    if (failure.includes("expired")) localStorage.removeItem(key);
    return { ok: false, error: failure };
  }

  // The server checks and takes the file in; large archives take a while.
  let last = finished as UploadStatus | null;
  for (let tries = 0; tries < 2400; tries++) {
    if (last?.state === "done") {
      localStorage.removeItem(key);
      return { ok: true, data: { dist: last.dist } };
    }
    if (last?.state === "failed") {
      localStorage.removeItem(key);
      return { ok: false, error: last.error || "The server could not take the archive in." };
    }
    note = "";
    onProgress?.({ fraction: 1, rate: 0, phase: "checking", note });
    await new Promise((r) => setTimeout(r, 1500));
    last = (await getUploadStatus(id, token)) ?? last;
  }
  return { ok: false, error: "The server is still checking the archive; reload in a while to see it." };
}

async function getUploadStatus(id: string, token: string): Promise<UploadStatus | null> {
  try {
    const res = await serverFetch(
      `/api/lab/dist/status?id=${encodeURIComponent(id)}&upload=${encodeURIComponent(token)}`,
      { cache: "no-store" }
    );
    if (!res.ok) return null;
    return (await res.json()) as UploadStatus;
  } catch {
    return null;
  }
}

export interface InboxFile {
  name: string;
  size: number;
  modified: number;
}

/** Files copied onto the server (scp, rsync) waiting to be imported. */
export async function fetchLabInbox(): Promise<{ dir: string; files: InboxFile[] }> {
  return (await getJson("/api/lab/dist/inbox")) as { dir: string; files: InboxFile[] };
}

/** Take a file from the inbox in as a version; resolves once the server has checked it. */
export async function importLabDist(
  id: string,
  file: string,
  details: LabVersionDetails = {}
): Promise<ActionResult> {
  const reply = await postJson("/api/lab/dist/import", { id, file, ...details });
  if (!reply.ok) return { ok: false, error: String(reply.data.error ?? "Could not import it.") };
  const token = String(reply.data.upload ?? "");
  for (let tries = 0; tries < 2400; tries++) {
    const status = await getUploadStatus(id, token);
    if (status?.state === "done") return { ok: true, data: { dist: status.dist } };
    if (status?.state === "failed") return { ok: false, error: status.error || "Could not import it." };
    await new Promise((r) => setTimeout(r, 1500));
  }
  return { ok: false, error: "Still checking the archive; reload in a while to see it." };
}

function sendPiece(
  url: string,
  blob: Blob,
  onLoaded: (bytes: number) => void
): Promise<{ status: number; data: Record<string, unknown>; text: string }> {
  return new Promise((resolve) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (e) => onLoaded(e.loaded);
    xhr.onload = () => {
      let data: Record<string, unknown> = {};
      try {
        const parsed = JSON.parse(xhr.responseText || "{}");
        if (parsed && typeof parsed === "object") data = parsed as Record<string, unknown>;
      } catch {
        /* a proxy's HTML page */
      }
      resolve({ status: xhr.status, data, text: xhr.responseText.slice(0, 200) });
    };
    xhr.onerror = () => resolve({ status: 0, data: {}, text: "" });
    xhr.ontimeout = () => resolve({ status: 0, data: {}, text: "" });
    xhr.send(blob);
  });
}

/** Why an upload stopped, in words, from what came back. */
function uploadFailure(
  status: number,
  data: Record<string, unknown>,
  text: string,
  attempts: number
): string {
  if (typeof data.error === "string" && data.error && data.error !== "piece out of place") {
    return data.error;
  }
  const tried = attempts > 1 ? ` (tried ${attempts} times)` : "";
  if (status === 0) {
    return `The connection to the server dropped${tried}. Check the network or VPN; the part already sent is kept for a day.`;
  }
  if (status === 413) {
    return "Something in front of the server (a reverse proxy) refused a request this large (HTTP 413). Allow at least 64 MB per request, e.g. nginx `client_max_body_size 128m;`.";
  }
  if (status === 401) return "Your session expired; sign in again and retry.";
  if (status === 502 || status === 503 || status === 504 || status === 524) {
    return `The server did not answer (HTTP ${status}${tried}); it may be restarting.`;
  }
  const detail = text && !text.trimStart().startsWith("<") ? `: ${text}` : "";
  return `The upload failed with HTTP ${status}${detail}${tried}.`;
}

function uploadBinary(
  route: string,
  id: string,
  file: File,
  onProgress?: (fraction: number) => void
): Promise<ActionResult> {
  const query = `?id=${encodeURIComponent(id)}&name=${encodeURIComponent(file.name)}`;
  // XHR rather than fetch: a vendor distribution is big enough that an
  // upload with no progress to show is an upload that looks frozen.
  return new Promise((resolve) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", route + query);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress?.(e.loaded / e.total);
    };
    xhr.onload = () => {
      let parsed: unknown = {};
      try {
        parsed = JSON.parse(xhr.responseText || "{}");
      } catch {
        parsed = {};
      }
      const data = (parsed ?? {}) as { error?: string };
      if (xhr.status === 200) resolve({ ok: true, data: data as Record<string, unknown> });
      else resolve({ ok: false, error: data.error || "upload_failed" });
    };
    xhr.onerror = () => resolve({ ok: false, error: "upload_failed" });
    xhr.send(file);
  });
}

export async function deleteLabDist(id: string, dist: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/dist/delete", { id, dist }), "delete_failed");
}

/** A project with no source: a vendor's published image, versions as tags. */
export async function createLabProduct(image: string, name?: string): Promise<ActionResult> {
  return toResult(
    await postJson("/api/lab/projects/create", { kind: "product", image, name }),
    "create_failed"
  );
}

export async function updateLabProject(id: string, changes: Record<string, unknown>): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/projects/update", { id, ...changes }), "save_failed");
}

export async function labProjectAction(
  action: "delete" | "reclone" | "fetch",
  id: string
): Promise<ActionResult> {
  return toResult(await postJson(`/api/lab/projects/${action}`, { id }), `${action}_failed`);
}

export async function deployLab(id: string, slot: string, ref: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/deploy", { id, slot, ref }), "deploy_failed");
}

export async function fetchLabSetup(id: string): Promise<LabSetupStatus> {
  return (await getJson(`/api/lab/setup?id=${encodeURIComponent(id)}`)) as LabSetupStatus;
}

export async function startLabSetup(
  id: string,
  options: { ref?: string; hint?: string; repair?: boolean }
): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/setup/start", { id, ...options }), "setup_failed");
}

export async function stopLabSetup(id: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/setup/stop", { id }), "stop_failed");
}

/** Hold a deployment up, or let it be swept when it goes idle. */
export async function pinLab(id: string, slot: string, keep: boolean): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/pin", { id, slot, keep }), "pin_failed");
}

export async function teardownLab(id: string, slot: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/teardown", { id, slot }), "teardown_failed");
}

export interface LabHost {
  name: string;
  user: string;
  host: string;
  port: number;
  /** "ssh-ed25519 SHA256:..." per key the host offered when it was added. */
  fingerprints: string[];
  trusted: boolean;
  created: string;
  checked_at: string | null;
  error: string | null;
  /** What the password set-up did, right after it ran. */
  setup?: string[];
  caps: {
    home: string | null;
    arch: string | null;
    cpus: number | null;
    mem_gb: number | null;
    free_bytes: number | null;
    docker: string | null;
    compose: string | null;
    kvm: boolean;
    kvm_device: boolean;
  } | null;
}

export interface LabHostsPayload {
  hosts: LabHost[];
  /** For the login user's authorized_keys. */
  public_key: string;
  /** For authorized_keys behind command="/bin/false",restrict,port-forwarding: tunnels only. */
  relay_public_key: string;
  users: Record<string, string[]>;
}

export async function fetchLabHosts(): Promise<LabHostsPayload> {
  return (await getJson("/api/lab/hosts")) as LabHostsPayload;
}

export async function addLabHost(body: { name: string; user: string; host: string; port: number }): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/hosts/add", body), "add_failed");
}

/** The host's admin login, used once to prepare it; the server keeps none of it. */
export interface HostSetup {
  login: string;
  password: string;
  install_docker: boolean;
}

export async function setUpLabHost(name: string, setup: HostSetup): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/hosts/set-up", { name, ...setup }), "setup_failed");
}

export async function labHostAction(action: "trust" | "check" | "remove", name: string): Promise<ActionResult> {
  return toResult(await postJson(`/api/lab/hosts/${action}`, { name }), `${action}_failed`);
}

export async function resolveLabAdvisory(query: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/advisory", { query }), "lookup_failed");
}

export interface LabLaunchParams {
  id: string;
  kind: "one_day" | "zero_day";
  /** A commit for a repository; for a vendor build, the fixed version's tag. */
  fix?: string;
  /** Vendor builds only: the vulnerable version's tag. */
  vulnerable?: string;
  patched_ref?: string;
  reproduce?: boolean;
  advisory?: LabAdvisory | { id: string; aliases: string[]; cwes: string[]; summary: string } | null;
  ref?: string;
  focus?: string;
  instruction?: string;
  scan_mode?: "quick" | "standard" | "deep";
  max_budget_usd?: number | null;
  skills?: string[];
  /** map/review/verify, for one phase of a campaign. */
  phase?: string;
}

export async function launchLab(params: LabLaunchParams): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/launch", params as unknown as Record<string, unknown>), "launch_failed");
}

export async function fetchLabMemory(id: string): Promise<LabMemory> {
  return (await getJson("/api/lab/memory?id=" + encodeURIComponent(id))) as LabMemory;
}

export async function fetchLabOob(id: string): Promise<LabOob> {
  return (await getJson("/api/lab/oob?id=" + encodeURIComponent(id))) as LabOob;
}

export async function clearLabOob(id: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/oob/clear", { id }), "clear_failed");
}

export async function forgetLabMemory(id: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/memory/forget", { id }), "forget_failed");
}

export async function fetchLabCampaigns(id: string): Promise<{ campaigns: LabCampaign[] }> {
  return (await getJson("/api/lab/campaigns?id=" + encodeURIComponent(id))) as { campaigns: LabCampaign[] };
}

export async function startLabCampaign(params: {
  id: string;
  ref?: string;
  focus?: string;
  parallel?: number;
  max_budget_usd?: number | null;
}): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/campaign/start", params as unknown as Record<string, unknown>), "campaign_failed");
}

export async function stopLabCampaign(id: string, campaign: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/campaign/stop", { id, campaign }), "stop_failed");
}

export async function setLabWatch(id: string, enabled: boolean): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/watch", { id, enabled }), "watch_failed");
}

export async function checkLabWatch(id: string): Promise<ActionResult> {
  return toResult(await postJson("/api/lab/watch/check", { id }), "check_failed");
}

// -- what to hunt next, and the lab's research repository ----------------------

export type TargetCandidate = {
  id: string;
  kind: "one_day" | "zero_day";
  score: number;
  reasons: string[];
  /** What class of bug, as the lab reads the advisory. Server-side only. */
  classes?: string[];
  /** How the lab suggests running this one, and how often. */
  testing?: { mode: "once" | "timer" | "watch"; every_hours?: number; priority?: string; why: string };
  stars?: number;
  archived?: boolean;
  history?: string[];
  /** Set when this candidate is a project already in the lab. */
  project?: string;
  // 1-day
  cve?: string;
  title?: string;
  /** A repository URL; for a vendor candidate, the Docker Hub image. */
  repo?: string;
  /** The fix commit; for a vendor candidate, the fixed version's tag (may be empty). */
  fix?: string;
  /** Closed source, run from the vendor's image. */
  vendor?: boolean;
  /** Run from the vendor's own downloads; ``repo`` is then their downloads page. */
  download?: boolean;
  vulnerable?: string;
  severity?: string;
  cvss?: number | null;
  epss?: number | null;
  kev?: boolean;
  published?: string;
  // 0-day
  name?: string;
  in_lab?: boolean;
  bounty?: boolean;
  security_policy?: boolean;
};

export type ResearchTargets = {
  one_day: TargetCandidate[];
  zero_day: TargetCandidate[];
  dismissed: string[];
  refreshed_at?: string;
  error?: string;
};

export type ResearchFile = { path: string; size: number; modified: string };
export type ResearchCommit = { sha: string; at: string; subject: string };

export async function fetchResearchTargets(): Promise<ResearchTargets> {
  return (await getJson("/api/research/targets")) as ResearchTargets;
}

export async function refreshResearchTargets(): Promise<ActionResult> {
  return toResult(await postJson("/api/research/targets/refresh", {}), "refresh_failed");
}

export async function dismissTarget(id: string): Promise<ActionResult> {
  return toResult(await postJson("/api/research/targets/dismiss", { id }), "dismiss_failed");
}

export async function huntTarget(id: string): Promise<ActionResult> {
  return toResult(await postJson("/api/research/targets/hunt", { id }), "hunt_failed");
}

/** Put a suggested cadence into effect for a project already in the lab. */
export async function scheduleTarget(id: string): Promise<ActionResult> {
  return toResult(await postJson("/api/research/targets/schedule", { id }), "schedule_failed");
}

export async function fetchResearchFiles(under = ""): Promise<{ files: ResearchFile[] }> {
  return (await getJson(`/api/research/files?under=${encodeURIComponent(under)}`)) as { files: ResearchFile[] };
}

export async function fetchResearchFile(path: string): Promise<{ path: string; text: string }> {
  return (await getJson(`/api/research/file?path=${encodeURIComponent(path)}`)) as { path: string; text: string };
}

export async function fetchResearchLog(): Promise<{ commits: ResearchCommit[] }> {
  return (await getJson("/api/research/log")) as { commits: ResearchCommit[] };
}

export type PocEntry = {
  id: string;
  kind: "one_day" | "zero_day";
  path: string;
  title: string;
  target: string;
  severity: string;
  cvss?: number | null;
  classes: string[];
  status: "unverified" | "reproduced" | "failed";
  status_detail?: string;
  run: string;
  advisory: string;
  recorded_at: string;
  bypass_of?: string;
  reported_at?: string;
  report_ref?: string;
  possible_duplicate_of?: string[];
};

/** Mark an exploit as sent to the vendor or a programme, or take that back. */
export async function markPocReported(id: string, reported: boolean, ref = ""): Promise<ActionResult> {
  return toResult(await postJson("/api/research/pocs/reported", { id, reported, ref }), "save_failed");
}

export type PocRegister = {
  entries: PocEntry[];
  summary: { total: number; zero_day: number; one_day: number; reproduced: number; by_class: Record<string, number> };
  classes: string[];
};

export async function fetchPocs(filters: { kind?: string; class?: string; status?: string } = {}): Promise<PocRegister> {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) if (value) query.set(key, value);
  const suffix = query.toString();
  return (await getJson(`/api/research/pocs${suffix ? `?${suffix}` : ""}`)) as PocRegister;
}

// -- notifications -----------------------------------------------------------

export type NotifyKind = "webhook" | "telegram" | "slack" | "discord" | "ntfy";
export type NotifyEvent = "finding" | "attention" | "digest";

export interface NotifyChannel {
  id: string;
  kind: NotifyKind;
  name: string;
  events: NotifyEvent[];
  /** The URL or token, as its last characters only. */
  target: string;
  chat_id: string;
  last_error: string;
  last_sent_at: string;
}

export interface NotifySettings {
  base_url: string;
  digest_hour: number;
  channels: NotifyChannel[];
}

type NotifyReply = { ok: true; settings: NotifySettings } | { ok: false; error: string };

export async function fetchNotify(): Promise<NotifySettings> {
  return (await getJson("/api/notify")) as NotifySettings;
}

async function notifyPost(action: string, body: Record<string, unknown>): Promise<NotifyReply> {
  const reply = await postJson("/api/notify/" + action, body);
  if (reply.ok) return { ok: true, settings: reply.data as unknown as NotifySettings };
  return { ok: false, error: String(reply.data.error ?? "Could not save.") };
}

export const saveNotifyChannel = (channel: Record<string, unknown>) => notifyPost("save", channel);
export const deleteNotifyChannel = (id: string) => notifyPost("delete", { id });
export const testNotifyChannel = (id: string) => notifyPost("test", { id });
export const saveNotifySettings = (changes: { base_url?: string; digest_hour?: number }) =>
  notifyPost("settings", changes);

// -- what the lab may start by itself -------------------------------------------

export interface AutoRule {
  enabled: boolean;
  min_score: number;
  per_day: number;
  kev_only: boolean;
}

export interface AutomationSettings {
  /** 0 means no cap. */
  max_auto_runs: number;
  auto_approve: { one_day: AutoRule; zero_day: AutoRule };
  running: number;
  approved_today: { one_day: number; zero_day: number };
  history: { at: string; kind: string; what: string; ok: boolean; error?: string; score?: number }[];
}

export async function fetchAutomation(): Promise<AutomationSettings> {
  return (await getJson("/api/automation")) as AutomationSettings;
}

export async function saveAutomation(
  changes: Partial<{ max_auto_runs: number; auto_approve: Partial<Record<"one_day" | "zero_day", Partial<AutoRule>>> }>
): Promise<{ ok: true; settings: AutomationSettings } | { ok: false; error: string }> {
  const reply = await postJson("/api/automation/save", changes as Record<string, unknown>);
  if (reply.ok) return { ok: true, settings: reply.data as unknown as AutomationSettings };
  return { ok: false, error: String(reply.data.error ?? "Could not save.") };
}
