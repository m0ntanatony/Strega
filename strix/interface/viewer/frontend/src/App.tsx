import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  AlertCircle,
  Bot,
  Mail,
  ChevronDown,
  Radar,
  Rocket,
  ArrowUpRight,
  Building2,
  History,
  Plus,
  RotateCw,
  ScrollText,
  Square,
  Trash2,
} from "lucide-react";
import type { Vulnerability, VulnerabilitySeverity } from "@/types/issues";
import { SEVERITY_COLORS } from "@/types/issues";
import { getSeverityDot } from "@/lib/vulnerability-utils";
import VulnerabilityDetail from "@/components/vulnerability/VulnerabilityDetail";
import { ContentSection } from "@/components/vulnerability/ContentSection";
import { IssueSeveritySummary } from "@/components/IssueSeveritySummary";
import AgentGraph from "@/components/live/AgentGraph";
import { buildGraphAgents } from "@/components/live/AgentTranscript";
import AgentDetailModal from "@/components/live/AgentDetailModal";
import { ActionApprovalsProvider, ActionApprovalBanner } from "@/components/live/ActionApprovals";
import { ScanPromptComposer } from "@/components/live/ScanPromptComposer";
import { readParam, writeParams } from "@/lib/urlState";
import { severityCounts, type ParsedRunSummary } from "@/lib/local-run-parser";
import {
  fetchRunCore,
  fetchAuthStatus,
  fetchCapabilities,
  fetchRunSummary,
  fetchRuns,
  fetchTranscript,
  mergeTranscript,
  fetchVulnerabilities,
  hideIssue,
  forgetAuth,
  parseMcpConnectionStatus,
  runWebInfo,
  setCurrentRunName,
  logout,
  SESSION_EXPIRED_EVENT,
  deleteScan,
  retryScan,
  stopScan,
  type ActionResult,
  type AuthStatus,
  type LoadedRun,
  type PendingJob,
  type RunsPayload,
} from "@/data/serverSource";
import { cn } from "@/lib/utils";
import { SIGNUP_URL, DEMO_URL, ctaUrl, trackCta } from "@/lib/cta";
import { runTitle } from "@/lib/target-utils";
import Sidebar from "@/components/Sidebar";
import PastRunsView from "@/components/PastRunsView";
import EmailReportView from "@/components/EmailReportView";
import { RunDetails } from "@/components/RunDetails";
import { TrustToast } from "@/components/TrustToast";
import FeedbackView from "@/components/FeedbackView";
import { ProInlineCta } from "@/components/ProCta";
import { useWebMode } from "@/lib/web-mode";
import { ScanLogView } from "@/components/web/RunControls";
import { GoalsPanel } from "@/components/web/GoalsPanel";
import { AddGoalsBar } from "@/components/web/AddGoalsBar";
import { ScanHeader, ScanTabs } from "@/components/web/ScanHeader";
import "@/components/web/motion.css";
import WebSidebar from "@/components/web/WebSidebar";
import { ConnectionBanner } from "@/components/web/ConnectionBanner";
import { ErrorBoundary } from "@/components/web/ErrorBoundary";
import { ActivityView } from "@/components/web/activity/ActivityView";

// Views off the first screen load on first use, keeping the initial bundle small.
const LaunchScanView = lazy(() => import("@/components/web/LaunchScanView"));
const SettingsView = lazy(() => import("@/components/web/SettingsView"));
const LabView = lazy(() => import("@/components/lab/LabView"));
const OverviewView = lazy(() => import("@/components/web/OverviewView"));
const CveView = lazy(() => import("@/components/web/CveView"));
const TrafficView = lazy(() => import("@/components/web/TrafficView"));
const FilesView = lazy(() => import("@/components/web/FilesView"));
const TerminalView = lazy(() => import("@/components/web/TerminalView"));

function ViewLoading() {
  return <p className="py-10 text-center text-sm text-[#666]">Loading…</p>;
}

export type View =
  | "overview"
  | "issues"
  | "agents"
  // Web UI scan page: what the agents are doing.
  | "activity"
  | "history"
  | "email"
  | "feedback"
  // Web UI (`strix web`) only:
  | "launch"
  | "settings"
  | "lab"
  // The CVE tracker: the world's vulnerabilities, and 1-days built from them.
  | "cves"
  | "log"
  | "dashboard"
  // Web UI: the scan's recorded HTTP traffic.
  | "traffic"
  // Run-scoped, and only ever the open run: its sandbox workspace and a shell.
  | "files"
  | "terminal";

/** Views that do not render the active run's data. */
const STANDALONE_VIEWS: ReadonlySet<View> = new Set(["history", "email", "feedback", "launch", "settings", "lab", "log", "dashboard", "cves"]);

const TRUST_BANNER =
  "Your findings stay on your machine. They're rendered here locally in your browser and never uploaded or stored by Strix.";

const SEVERITY_ORDER: VulnerabilitySeverity[] = ["critical", "high", "medium", "low"];
// A live scan's data. The transcript comes as deltas, but every poll still
// costs the server a look at the run's files, and two live scans in a few tabs
// add up; 1.5s is still live to read.
const POLL_MS = 1500;

/**
 * Whether a run is done changing, so polling can stop. Finished is not enough:
 * the engine writes it before its process exits (and cleanup can take
 * minutes), and a page that stopped then would keep showing the scan as
 * still running (a Stop button, no hint box) until reloaded.
 */
function settled(raw: Record<string, unknown>, finished: boolean): boolean {
  const web = raw.web as { active?: unknown } | undefined;
  return finished && web?.active !== true;
}

const VIEWS: ReadonlySet<string> = new Set<View>([
  "overview", "issues", "agents", "activity", "history", "email", "feedback", "launch", "settings", "lab", "log",
  "traffic", "dashboard", "files", "terminal", "cves",
]);

/** Where the web UI's address bar says to be, so a reload lands back there. */
function viewFromUrl(): View | null {
  const raw = readParam("view");
  return raw && VIEWS.has(raw) ? (raw as View) : null;
}

export default function App() {
  const { web, username } = useWebMode();
  const [activeRun, setActiveRun] = useState<string | null>(() => (web ? readParam("run") : null));
  // Bumped to restart run polling after a web action (resume) revives a run.
  const [reloadKey, setReloadKey] = useState(0);
  const [run, setRun] = useState<LoadedRun | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(() => (web ? readParam("issue") : null));
  const [view, setView] = useState<View>(() => (web ? viewFromUrl() : null) ?? "overview");
  // Which CVE the tracker has open; in the URL so a reload lands back on it.
  const [openCve, setOpenCveState] = useState<string | null>(() => (web ? readParam("cve") : null));
  // A finding the operator clicked on the Overview: the lab opens its folder
  // in the repository rather than making them find it in a list.
  const [openFinding, setOpenFinding] = useState<string | null>(null);
  const setOpenCve = useCallback((id: string | null) => {
    setOpenCveState(id);
    writeParams({ cve: id });
  }, []);
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [runs, setRuns] = useState<RunsPayload | null>(null);
  const [emailPurpose, setEmailPurpose] = useState<"report" | "verify">("report");
  const [emailSkipDisclosure, setEmailSkipDisclosure] = useState(false);
  // Whether this viewer can steer a live scan (true only inside the in-TUI
  // launcher that shares the running scan's coordinator + event loop).
  const [canSteer, setCanSteer] = useState(false);

  const refreshAuth = useCallback(async () => {
    try {
      setAuth(await fetchAuthStatus());
    } catch {
      /* auth status is best-effort; the launched run stays viewable */
    }
  }, []);

  const refreshRuns = useCallback(async () => {
    try {
      setRuns(await fetchRuns());
    } catch {
      /* history list is best-effort */
    }
  }, []);

  useEffect(() => {
    void refreshAuth();
    void refreshRuns();
    // Capabilities never change over a session, so fetch once on mount.
    fetchCapabilities()
      .then((caps) => setCanSteer(caps.can_steer))
      .catch(() => {
        /* absence of steering is the safe default */
      });
  }, [refreshAuth, refreshRuns]);

  // The web UI lists many runs whose state changes underneath it (scans start,
  // finish, get stopped), so keep the run list fresh.
  useEffect(() => {
    if (!web) return;
    const id = setInterval(() => {
      if (!document.hidden) void refreshRuns();
    }, 4000);
    return () => clearInterval(id);
  }, [web, refreshRuns]);

  // Live polling, scoped to the active run. Re-runs when the active run changes
  // so switching to a past run (?run=<name>) reloads its data; a finished run
  // does a single full fetch and stops.
  const finishedRef = useRef(false);
  // Where the held transcript is up to, so a poll asks only for what changed.
  const cursorRef = useRef<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // Consecutive failed polls: a run that has not written its data yet (a
    // research-lab run waits minutes for its app) is polled less and less often.
    let failures = 0;
    finishedRef.current = false;
    cursorRef.current = null;

    const schedule = () => {
      timer = setTimeout(tick, Math.min(POLL_MS * 2 ** failures, 5000));
    };

    const tick = async () => {
      if (cancelled) return;
      // A background tab does not need the scan live; it catches up on return.
      if (document.hidden) {
        schedule();
        return;
      }
      try {
        const { summary, raw, finished } = await fetchRunSummary(activeRun);
        if (cancelled) return;
        if (settled(raw, finished) && !finishedRef.current) {
          finishedRef.current = true;
          // The last word on everything, but the transcript only from where
          // this page is up to: asking for all of it again re-sends the run.
          const [core, transcript] = await Promise.all([
            fetchRunCore(activeRun),
            fetchTranscript(activeRun, cursorRef.current).catch(() => null),
          ]);
          if (!cancelled) {
            setRun((prev) => ({
              ...core,
              transcriptPending: false,
              transcript: transcript
                ? mergeTranscript(prev?.transcript, transcript)
                : (prev?.transcript ?? { agents: [], events: [] }),
            }));
          }
          return; // stop polling
        }
        const [transcript, vulnerabilities] = await Promise.all([
          fetchTranscript(activeRun, cursorRef.current).catch(() => null),
          fetchVulnerabilities(summary.runId, activeRun).catch(() => [] as Vulnerability[]),
        ]);
        if (cancelled) return;
        setRun((prev) => ({
          summary,
          raw,
          finished,
          transcript: transcript
            ? mergeTranscript(prev?.transcript, transcript)
            : (prev?.transcript ?? { agents: [], events: [] }),
          vulnerabilities,
          reportMarkdown: prev?.reportMarkdown ?? null,
        }));
        if (transcript?.cursor) cursorRef.current = transcript.cursor;
        failures = 0;
        schedule();
      } catch (e) {
        if (cancelled) return;
        setError(e instanceof Error ? e.message : "Could not load run data.");
        failures += 1;
        schedule();
      }
    };

    (async () => {
      try {
        // The run shows as soon as its small parts are in; the transcript,
        // the one big answer, fills the activity tab when it arrives.
        const core = await fetchRunCore(activeRun);
        if (cancelled) return;
        setRun(core);
        const transcript = await fetchTranscript(activeRun).catch(() => null);
        if (cancelled) return;
        setRun((prev) =>
          prev ? { ...prev, transcript: transcript ?? prev.transcript, transcriptPending: false } : prev
        );
        cursorRef.current = transcript?.cursor ?? null;
        if (settled(core.raw, core.finished)) {
          finishedRef.current = true;
        } else {
          schedule();
        }
      } catch (e) {
        if (cancelled) return;
        setError(e instanceof Error ? e.message : "Could not load run data.");
        failures += 1;
        schedule();
      }
    })();

    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [activeRun, reloadKey]);

  // The run deep components (steering) act on. In the web UI "no explicit run"
  // means the newest run, so fall back to the name of the run actually shown.
  const shownRunName = activeRun ?? (typeof run?.raw.run_name === "string" ? run.raw.run_name : null);
  useEffect(() => {
    setCurrentRunName(shownRunName);
  }, [shownRunName]);
  const webInfo = useMemo(() => (web ? runWebInfo(run?.raw) : null), [web, run]);

  const counts = useMemo(
    () => (run ? severityCounts(run.vulnerabilities) : null),
    [run]
  );
  const selected = run?.vulnerabilities.find((v) => v.id === selectedId) ?? null;
  const agentCount = run?.transcript.agents.length ?? 0;
  const verified = auth?.verified === true;

  // The run's persisted MCP roster (from run.json via /api/run), plus the set of
  // connections with a tool call currently in flight. "In use" is derived here
  // from the connection-tagged tool events rather than carried on the roster:
  // an MCP dispatch event carries its connection name and a status that moves
  // running -> completed, so a connection is in use while one of its events is
  // still running. This mirrors the terminal UI's MCP panel exactly.
  const mcpConnections = useMemo(
    () => (run ? parseMcpConnectionStatus(run.raw) : []),
    [run]
  );
  const mcpInUse = useMemo(() => {
    const inUse = new Set<string>();
    for (const event of run?.transcript.events ?? []) {
      if (event.type !== "tool") continue;
      const connection = event.data?.mcp_connection;
      if (typeof connection !== "string" || !connection) continue;
      if (event.data?.status === "running") inUse.add(connection);
    }
    return inUse;
  }, [run]);

  // Per-run guard for the default view: land on Agents while a scan is live,
  // Overview once it finishes. Applied at most once per run and never once the
  // user has navigated manually (userSetView flips the guard).
  // The operator moved (rather than a default applying): the address bar
  // change becomes a history entry.
  const navigatedRef = useRef(false);
  const activeRunRef = useRef(activeRun);
  activeRunRef.current = activeRun;

  // A view named in the address bar (a reload) is the operator's own choice.
  const initialViewAppliedRef = useRef(web && viewFromUrl() !== null);

  // Reset the guard whenever the active run changes so the newly selected run
  // gets its own default; not on mount, where the address bar may have one.
  const guardRunRef = useRef(activeRun);
  useEffect(() => {
    if (guardRunRef.current === activeRun) return;
    guardRunRef.current = activeRun;
    initialViewAppliedRef.current = false;
  }, [activeRun]);

  // A fresh web install has no runs: land on the new-scan form.
  useEffect(() => {
    if (!web || initialViewAppliedRef.current || activeRun || !runs) return;
    if (runs.count === 0 && (runs.pending?.length ?? 0) === 0) {
      initialViewAppliedRef.current = true;
      setView("launch");
    }
  }, [web, runs, activeRun]);

  useEffect(() => {
    if (initialViewAppliedRef.current || !run) return;
    if (web) {
      // The web UI's scan page is its activity, finished or not.
      initialViewAppliedRef.current = true;
      setView("activity");
    } else if (run.finished) {
      initialViewAppliedRef.current = true;
      setView("overview");
    } else if (agentCount > 0) {
      // Live and agents have appeared: default to the agent graph. If it is
      // live but no agents exist yet, wait (do not apply, do not set the flag).
      initialViewAppliedRef.current = true;
      setView("agents");
    }
  }, [run, agentCount, web]);

  // User-initiated navigation: mark the default guard applied so the per-run
  // default effect never yanks the user off the view they chose.
  const userSetView = useCallback((v: View) => {
    initialViewAppliedRef.current = true;
    navigatedRef.current = true;
    setView(v);
  }, []);

  // "Back to the Overview": shown on a page reached from the Overview (one of
  // its cards or rows), until the operator goes back or picks a new path in
  // the sidebar, which has its own Overview entry.
  const [fromOverview, setFromOverview] = useState(false);
  const sidebarNavRef = useRef(false);
  const lastViewRef = useRef(view);
  useEffect(() => {
    const previous = lastViewRef.current;
    lastViewRef.current = view;
    if (view === "dashboard") setFromOverview(false);
    else if (sidebarNavRef.current) setFromOverview(false);
    else if (previous === "dashboard") setFromOverview(true);
    sidebarNavRef.current = false;
  }, [view, activeRun]);
  const viaSidebar = useCallback(<A extends unknown[]>(fn: (...args: A) => void) => {
    return (...args: A) => {
      sidebarNavRef.current = true;
      fn(...args);
    };
  }, []);

  const selectRun = useCallback((name: string) => {
    navigatedRef.current = true;
    setActiveRun(name);
    setSelectedId(null);
    setRun(null);
    setError(null);
    // Reset the guard so the per-run default applies to the newly selected run.
    initialViewAppliedRef.current = false;
  }, []);

  const goEmail = useCallback((skipDisclosure: boolean, surface: string) => {
    trackCta("email_report", surface);
    setEmailPurpose("report");
    setEmailSkipDisclosure(skipDisclosure);
    userSetView("email");
  }, [userSetView]);

  // Sidebar entry keeps the disclosure (first place those users see it);
  const openEmail = useCallback(() => goEmail(false, "sidebar"), [goEmail]);
  // the Overview CTA already states the tradeoff, so it starts the flow directly.
  const openEmailFromOverview = useCallback(() => goEmail(true, "overview"), [goEmail]);

  const openHistory = useCallback(() => {
    void refreshRuns();
    userSetView("history");
  }, [refreshRuns, userSetView]);

  const onPastRunsVerified = useCallback(async () => {
    await refreshAuth();
    await refreshRuns();
  }, [refreshAuth, refreshRuns]);

  const onForget = useCallback(async () => {
    if (web) {
      await logout();
      window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
      return;
    }
    await forgetAuth();
    await refreshAuth();
    await refreshRuns();
  }, [web, refreshAuth, refreshRuns]);

  const onLaunched = useCallback(
    (name: string) => {
      setActiveRun(name);
      setSelectedId(null);
      setRun(null);
      setError(null);
      initialViewAppliedRef.current = true;
      navigatedRef.current = true;
      setView("log");
      void refreshRuns();
    },
    [refreshRuns]
  );

  // Web sidebar: open a scan like a conversation. Scans that are still starting
  // have no run data yet, so they open on their process log.
  const openRunFromList = useCallback(
    (name: string) => {
      const pending = runs?.pending?.some((p) => p.name === name) ?? false;
      if (name !== shownRunName || activeRun !== name) selectRun(name);
      setSelectedId(null);
      userSetView(pending ? "log" : "activity");
    },
    [runs, shownRunName, activeRun, selectRun, userSetView]
  );
  const pendingTitle = runs?.pending?.find((p) => p.name === shownRunName)?.title ?? null;
  const runListTitle = runs?.runs.find((r) => r.name === shownRunName)?.title ?? null;
  // What this scan must reach before it may stop (web UI only; see goals.py).
  const runGoals = runs?.runs.find((r) => r.name === shownRunName)?.goals ?? null;
  // A listed run with no goals gets the "Add goals" bar instead.
  const runListed = !!shownRunName && (runs?.runs.some((r) => r.name === shownRunName) ?? false);
  // Launched with "write goals" ticked: the server is still writing them, so the
  // bar says so instead of offering to write them again. Bounded in time, so a
  // write that never lands leaves the buttons usable.
  const job = run?.raw.run_name === shownRunName ? webInfo?.job : null;
  const goalsBeingWritten =
    job?.request?.auto_goals === true &&
    !!job.started_at &&
    Date.now() - Date.parse(job.started_at) < 3 * 60_000;

  const onRunChanged = useCallback(() => {
    void refreshRuns();
    setReloadKey((k) => k + 1);
  }, [refreshRuns]);

  // Keep the address bar on the open scan, view and issue. Moving to another
  // scan, view or issue is a history entry, so Back returns to it.
  useEffect(() => {
    if (!web) return;
    const perRun = view === "log" || !STANDALONE_VIEWS.has(view);
    const params: Record<string, string | null> = {
      run: perRun ? activeRun : null,
      view,
      issue: view === "issues" ? selectedId : null,
    };
    // Sub-state of a view goes when the view does.
    if (view !== "lab") Object.assign(params, { project: null, labtab: null });
    if (view !== "settings") params.tab = null;
    if (view !== "activity") Object.assign(params, { agents: null, agent: null });
    if (view !== "traffic") Object.assign(params, { req: null, tmethod: null, tstatus: null, thost: null, tfinding: null });
    // Only the operator's own moves are history entries; the view a run
    // opens on by default just replaces the address.
    const moved =
      navigatedRef.current &&
      readParam("view") !== null &&
      (readParam("run") !== params.run || readParam("view") !== params.view || readParam("issue") !== params.issue);
    navigatedRef.current = false;
    writeParams(params, moved);
  }, [web, activeRun, view, selectedId]);

  // Back/Forward: go where the address bar now says.
  useEffect(() => {
    if (!web) return;
    const onPop = () => {
      const nextRun = readParam("run");
      const nextView = viewFromUrl() ?? "activity";
      initialViewAppliedRef.current = true;
      guardRunRef.current = nextRun;
      if (activeRunRef.current !== nextRun) {
        setActiveRun(nextRun);
        setRun(null);
        setError(null);
      }
      setView(nextView);
      setSelectedId(readParam("issue"));
      setOpenCveState(readParam("cve"));
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, [web]);

  // The open scan is running again but this page last saw it finished, so it
  // stopped following it: a resume from another tab, a follow-up, or a hint
  // that restarted it. The run list (polled every few seconds) notices.
  // Once per snapshot this page holds: the reload replaces it, and bumping
  // again before it lands would cancel that reload.
  const revivedRef = useRef<LoadedRun | null>(null);
  useEffect(() => {
    if (!web || !run?.finished || !shownRunName || revivedRef.current === run) return;
    const entry = runs?.runs.find((r) => r.name === shownRunName);
    if (!entry || entry.finished !== false) return;
    revivedRef.current = run;
    setReloadKey((k) => k + 1);
  }, [web, run, runs, shownRunName]);

  // The open scan was deleted from the sidebar: show the newest one instead.
  const onScanGone = useCallback(() => {
    setActiveRun(null);
    setRun(null);
    setError(null);
    setSelectedId(null);
    initialViewAppliedRef.current = false;
    setReloadKey((k) => k + 1);
  }, []);

  const onRunDeleted = useCallback(() => {
    setActiveRun(null);
    setRun(null);
    setError(null);
    setSelectedId(null);
    void refreshRuns();
    setReloadKey((k) => k + 1);
    // The page that lists runs, in web mode, is the sidebar itself; the old
    // "history" page has no entry there and stranded whoever landed on it.
    userSetView(web ? "dashboard" : "history");
  }, [refreshRuns, userSetView, web]);

  return (
    <ActionApprovalsProvider key={activeRun ?? "current"} runName={activeRun} enabled={!!run && !run.finished} transcript={run?.transcript}>
    <div className="min-h-screen bg-black text-white flex">
      {web && <ConnectionBanner />}
      {web ? (
        <WebSidebar
          runs={runs}
          activeRun={STANDALONE_VIEWS.has(view) ? null : shownRunName}
          newScanActive={view === "launch"}
          settingsActive={view === "settings"}
          labActive={view === "lab"}
          cvesActive={view === "cves"}
          onCves={viaSidebar(() => {
            setSelectedId(null);
            userSetView("cves");
          })}
          dashboardActive={view === "dashboard"}
          onDashboard={() => {
            setSelectedId(null);
            userSetView("dashboard");
          }}
          onLab={viaSidebar(() => {
            setSelectedId(null);
            userSetView("lab");
          })}
          username={username}
          onSelectRun={viaSidebar(openRunFromList)}
          onNewScan={viaSidebar(() => {
            setSelectedId(null);
            userSetView("launch");
          })}
          onSettings={viaSidebar(() => {
            setSelectedId(null);
            userSetView("settings");
          })}
          onLogout={() => void onForget()}
          onChanged={onRunChanged}
          onOpenLog={viaSidebar((name: string) => {
            if (name !== shownRunName || activeRun !== name) selectRun(name);
            userSetView("log");
          })}
          onDeleted={(name) => {
            if (name === shownRunName) onScanGone();
          }}
        />
      ) : (
      <Sidebar
        view={view}
        onSelectView={(v) => {
          // Clicking a sidebar view always lands on that section's top level,
          // so leaving a specific issue's detail view and clicking "Issues"
          // returns to the full findings list.
          setSelectedId(null);
          if (v === "history") openHistory();
          else userSetView(v);
        }}
        issuesCount={run?.vulnerabilities.length ?? 0}
        agentCount={agentCount}
        mcpConnections={mcpConnections}
        mcpInUse={mcpInUse}
        runCount={runs?.count ?? 0}
        finished={run?.finished ?? false}
        verified={verified}
        email={auth?.email ?? null}
        onOpenEmail={openEmail}
        onOpenHistory={openHistory}
        onForget={() => void onForget()}
      />
      )}

      <div className="flex-1 min-w-0">
        {/* Top bar */}
        <div className={web ? "border-b border-[#222] lg:hidden" : "border-b border-[#222]"}>
          <div className="max-w-[88rem] mx-auto px-3 sm:px-6 py-4 flex items-center gap-1.5">
            <a
              href={ctaUrl("https://app.strix.ai", "logo")}
              target="_blank"
              rel="noopener noreferrer"
              onClick={() => trackCta("logo", "topbar")}
              className="flex items-center gap-1.5 opacity-90 transition-opacity hover:opacity-100 lg:hidden"
              title="Open Strix Cloud"
            >
              <img src="./logo.png" alt="Strix" className="w-10 h-8 object-cover" />
              <div className="text-base text-white font-medium tracking-tight">Strix</div>
            </a>
            {run && !STANDALONE_VIEWS.has(view) && <LiveIndicator finished={run.finished} />}
            <div className="ml-auto flex min-w-0 items-center gap-3">
              {verified && runs && !runs.locked && runs.runs.length > 0 && (
                <RunSwitcher
                  runs={runs}
                  activeRun={activeRun}
                  launchedName={runTitle(run?.summary.targets[0] ?? null, run?.summary.runName ?? run?.summary.runId ?? "Current run")}
                  onSelect={selectRun}
                />
              )}
              {web ? (
                <button
                  onClick={() => {
                    setSelectedId(null);
                    userSetView("launch");
                  }}
                  className="inline-flex items-center gap-1 rounded-lg bg-white px-3 py-1.5 text-xs font-semibold text-black transition-opacity hover:opacity-90"
                >
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  New scan
                </button>
              ) : (
                <a
                  href={ctaUrl(SIGNUP_URL, "run_in_cloud")}
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={() => trackCta("run_in_cloud", "topbar")}
                  className="inline-flex items-center gap-1 rounded-lg bg-white px-3 py-1.5 text-xs font-semibold text-black transition-opacity hover:opacity-90"
                >
                  Run in the cloud
                  <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
            </div>
          </div>
        </div>

        {/* The Overview lays itself out to the screen (one viewport on a wide
            one); every other page reads in the centred column. */}
        <div
          className={
            web && view === "dashboard"
              ? "w-full"
              : "max-w-[88rem] mx-auto px-3 sm:px-6 py-8 sm:py-12 space-y-6"
          }
        >
          <ErrorBoundary scope="page" resetKey={`${view}:${activeRun ?? ""}:${selectedId ?? ""}`}>
          {web && fromOverview && view !== "dashboard" && (
            <button
              type="button"
              onClick={() => {
                sidebarNavRef.current = true;
                setSelectedId(null);
                userSetView("dashboard");
              }}
              className="-mb-2 inline-flex items-center gap-1.5 rounded-md py-1 pr-2 text-[12px] text-[#888] transition-colors hover:text-white"
              title="Back to the Overview"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              Overview
            </button>
          )}
          {error && !run && !STANDALONE_VIEWS.has(view) && (
            web ? (
              <WebNoRunData
                activeRun={activeRun}
                pending={!!activeRun && !!runs?.pending?.some((p) => p.name === activeRun)}
                onOpenLog={() => userSetView("log")}
                onLaunch={() => userSetView("launch")}
              />
            ) : (
              <div className="rounded-lg px-4 py-3 flex gap-3 items-start border border-red-500/30 bg-red-500/5">
                <AlertCircle className="w-5 h-5 flex-shrink-0 mt-0.5 text-red-400" aria-hidden="true" />
                <p className="text-sm text-red-300">{error}</p>
              </div>
            )
          )}

          {/* Keyed wrapper: re-mounts so the page-in transition replays. In the
              web UI the tabs are one workspace over a single scan, so only a
              change of scan replays it -- keying on the view made every tab
              click flash the whole pane. */}
          <div
            key={web ? (activeRun ?? "launched") : `${activeRun ?? "launched"}:${view}:${selectedId ?? ""}`}
            className={cn("animate-page-in", web ? "space-y-4" : "space-y-6")}
          >
          {view === "cves" && web ? (
            <Suspense fallback={<ViewLoading />}>
              <CveView cve={openCve} onOpenCve={setOpenCve} onOpenRun={openRunFromList} />
            </Suspense>
          ) : view === "dashboard" && web ? (
            <Suspense fallback={<ViewLoading />}>
              <OverviewView
                onOpenResearch={() => {
                  setSelectedId(null);
                  setOpenFinding(null);
                  userSetView("lab");
                }}
                onOpenFinding={(path) => {
                  setSelectedId(null);
                  setOpenFinding(path);
                  userSetView("lab");
                }}
                onOpenCves={(id) => {
                  setSelectedId(null);
                  if (id) setOpenCve(id);
                  userSetView("cves");
                }}
                onOpenSettings={() => {
                  setSelectedId(null);
                  userSetView("settings");
                }}
                onOpenProject={(id) => {
                  setSelectedId(null);
                  // The lab reads its open project from the address; put it
                  // there before the lab mounts, so it opens on that project
                  // rather than on the list the Overview just named it from.
                  writeParams({ project: id });
                  userSetView("lab");
                }}
                onOpenRun={(name, finding) => {
                  selectRun(name);
                  setSelectedId(finding ?? null);
                  userSetView(finding ? "issues" : "activity");
                }}
              />
            </Suspense>
          ) : view === "launch" && web ? (
            <Suspense fallback={<ViewLoading />}>
              <LaunchScanView onLaunched={onLaunched} />
            </Suspense>
          ) : view === "settings" && web ? (
            <Suspense fallback={<ViewLoading />}>
              <SettingsView />
            </Suspense>
          ) : view === "lab" && web ? (
            <Suspense fallback={<ViewLoading />}>
              <LabView
                onOpenRun={openRunFromList}
                onLaunched={onLaunched}
                openFinding={openFinding}
                onFindingShown={() => setOpenFinding(null)}
              />
            </Suspense>
          ) : view === "log" && web && !run ? (
            shownRunName ? (
              <div className="space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h1 className="text-2xl font-semibold text-white">{pendingTitle ?? shownRunName}</h1>
                    <p className="mt-1 font-mono text-sm text-[#888]">{shownRunName}</p>
                  </div>
                  <PendingActions
                    job={runs?.pending?.find((p) => p.name === shownRunName) ?? null}
                    onChanged={onRunChanged}
                    onRetried={(name) => openRunFromList(name)}
                    onDeleted={onScanGone}
                  />
                </div>
                <WorkspaceTabs
                  view={view}
                  onSelect={userSetView}
                  issues={0}
                  agents={0}
                  hasLog
                  logOnly
                />
                <ScanLogView run={shownRunName} embedded />
              </div>
            ) : (
              <p className="text-sm text-[#888]">Select a scan to see its process log.</p>
            )
          ) : view === "email" ? (
            <EmailReportView
              activeRun={activeRun}
              auth={auth}
              purpose={emailPurpose}
              skipDisclosure={emailSkipDisclosure}
              onAuthChanged={() => {
                void refreshAuth();
                void refreshRuns();
              }}
              onExit={(dest) => setView(dest === "history" ? "history" : "overview")}
            />
          ) : view === "feedback" ? (
            <FeedbackView
              defaultEmail={auth?.email ?? null}
              onExit={(dest) => setView(dest)}
            />
          ) : view === "history" ? (
            <div className="space-y-4">
              <div className="flex items-center gap-2">
                <History className="w-5 h-5 text-[#888]" aria-hidden="true" />
                <h1 className="text-2xl font-semibold text-white">Past runs</h1>
              </div>
              <PastRunsView
                runs={runs}
                activeRun={activeRun}
                onSelectRun={(name) => {
                  selectRun(name);
                  if (web) userSetView("overview");
                }}
                onSelectPending={(name) => {
                  selectRun(name);
                  userSetView("log");
                }}
                onVerified={() => void onPastRunsVerified()}
              />
            </div>
          ) : !run && !error ? (
            <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-10 text-center">
              <div className="w-6 h-6 mx-auto mb-3 rounded-full border-2 border-[#333] border-t-white animate-spin" />
              <p className="text-sm text-[#888]">Loading run data…</p>
            </div>
          ) : run && counts ? (
            <>
              {web && shownRunName ? (
                <ScanHeader
                  run={shownRunName}
                  title={
                    runListTitle ||
                    runTitle(run.summary.targets[0] ?? null, run.summary.runName ?? run.summary.runId ?? shownRunName)
                  }
                  targets={run.summary.targets}
                  facts={[
                    run.summary.scanMode,
                    formatDuration(run.summary.durationSeconds),
                    run.summary.status,
                  ].filter((f): f is string => !!f)}
                  info={webInfo}
                  finished={run.finished}
                  status={run.summary.status ?? null}
                  onChanged={onRunChanged}
                  onDeleted={onRunDeleted}
                  onOpenRun={openRunFromList}
                  tabs={
                    <WorkspaceTabs
                      view={view}
                      onSelect={(v) => {
                        setSelectedId(null);
                        userSetView(v);
                      }}
                      issues={run.vulnerabilities.length}
                      agents={agentCount}
                      hasLog={!!webInfo?.job?.has_log}
                      live={!!webInfo?.active && !run.finished}
                    />
                  }
                />
              ) : (
                <SummaryHeader summary={run.summary} title={null} />
              )}
              <ActionApprovalBanner />

              {web && shownRunName && runGoals ? (
                <GoalsPanel run={shownRunName} goals={runGoals} onChanged={onRunChanged} />
              ) : web && shownRunName && runListed ? (
                <AddGoalsBar
                  key={shownRunName}
                  run={shownRunName}
                  onChanged={onRunChanged}
                  writing={goalsBeingWritten}
                />
              ) : null}

              {web ? null : (
              /* Tab strip: shown on small screens where the sidebar is hidden. */
              <div className="flex gap-5 border-b border-[#2a2a2a] lg:hidden">
                <TabButton active={view === "overview"} onClick={() => userSetView("overview")}>
                  Pentest Overview
                </TabButton>
                <TabButton active={view === "issues"} onClick={() => userSetView("issues")}>
                  Issues{run.vulnerabilities.length > 0 ? ` (${run.vulnerabilities.length})` : ""}
                </TabButton>
                {agentCount > 0 && (
                  <TabButton active={view === "agents"} onClick={() => userSetView("agents")}>
                    Agents ({agentCount})
                  </TabButton>
                )}
              </div>
              )}

              {/* Web: each tab's content settles in (the header above stays put). */}
              <div key={web ? `${view}:${selectedId ?? ""}` : "upstream"} className={web ? "animate-view-in" : "contents"}>
              {view === "log" && web && shownRunName ? (
                <ScanLogView run={shownRunName} embedded />
              ) : view === "files" && web && shownRunName ? (
                <Suspense fallback={<p className="py-10 text-center text-sm text-[#666]">Loading…</p>}>
                  <FilesView run={shownRunName} />
                </Suspense>
              ) : view === "terminal" && web && shownRunName ? (
                <Suspense fallback={<p className="py-10 text-center text-sm text-[#666]">Loading…</p>}>
                  <TerminalView run={shownRunName} />
                </Suspense>
              ) : view === "traffic" && web && shownRunName ? (
                <Suspense fallback={<p className="py-10 text-center text-sm text-[#666]">Loading…</p>}>
                  <TrafficView
                    run={shownRunName}
                    live={!!webInfo?.active && !run.finished}
                    findings={run.vulnerabilities}
                    onOpenFinding={(id) => {
                      navigatedRef.current = true;
                      setSelectedId(id);
                      userSetView("issues");
                    }}
                    onFindingsChanged={() => setReloadKey((k) => k + 1)}
                  />
                </Suspense>
              ) : web && (view === "activity" || view === "agents") ? (
                <ActivityView
                  run={run}
                  runName={shownRunName}
                  live={!!webInfo?.active && !run.finished}
                  steerable={!!webInfo?.controllable && !run.finished}
                  resumable={!webInfo?.active}
                  onResumed={onRunChanged}
                  onOpenFinding={(title) => {
                    const match = run.vulnerabilities.find((v) => v.title === title);
                    setSelectedId(match?.id ?? null);
                    userSetView("issues");
                  }}
                />
              ) : view === "overview" ? (
                <OverviewTab
                  summary={run.summary}
                  counts={counts}
                  total={run.vulnerabilities.length}
                  reportMarkdown={run.reportMarkdown}
                  raw={run.raw}
                  finished={run.finished}
                  onOpenEmail={openEmailFromOverview}
                />
              ) : view === "agents" ? (
                agentCount > 0 ? (
                  <AgentsTab
                    run={run}
                    canSteer={web ? !!webInfo?.controllable : canSteer}
                    resumable={web && !webInfo?.active}
                    onResumed={onRunChanged}
                  />
                ) : (
                  <p className="text-sm text-[#888]">
                    No agents ran in this scan.{" "}
                    {webInfo?.job?.has_log ? "The process log may say why." : ""}
                  </p>
                )
              ) : selected ? (
                <div className="space-y-4">
                  {!web && (
                    <button
                      onClick={() => setSelectedId(null)}
                      className="cursor-pointer inline-flex items-center gap-1.5 text-sm text-[#888] hover:text-white transition-colors"
                    >
                      <ArrowLeft className="w-4 h-4" /> Back to all findings
                    </button>
                  )}
                  <VulnerabilityDetail
                    vulnerability={selected}
                    run={shownRunName}
                    onTriaged={() => setReloadKey((k) => k + 1)}
                    onBack={() => setSelectedId(null)}
                  />
                </div>
              ) : (
                <FindingsList
                  vulnerabilities={run.vulnerabilities}
                  finished={run.finished}
                  onSelect={(id) => {
                    navigatedRef.current = true;
                    setSelectedId(id);
                  }}
                  run={shownRunName}
                  onChanged={() => setReloadKey((k) => k + 1)}
                />
              )}
              </div>
            </>
          ) : null}
          </div>
          </ErrorBoundary>
        </div>
      </div>
      {!web && <TrustToast message={TRUST_BANNER} />}
    </div>
    </ActionApprovalsProvider>
  );
}

function RunSwitcher({
  runs,
  activeRun,
  launchedName,
  onSelect,
}: {
  runs: RunsPayload;
  activeRun: string | null;
  launchedName: string;
  onSelect: (name: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const activeEntry = runs.runs.find((r) => r.name === activeRun);
  const current = activeEntry ? runTitle(activeEntry.target, activeEntry.name) : launchedName;
  return (
    <div className="relative min-w-0">
      <button
        onClick={() => setOpen((o) => !o)}
        onBlur={() => setTimeout(() => setOpen(false), 150)}
        aria-label="Switch pentest"
        className="flex min-w-0 max-w-full items-center gap-2 rounded-lg border border-[#3a3a3a] bg-[rgba(255,255,255,0.05)] px-3 py-2 text-sm text-white transition-colors hover:border-[#555] hover:bg-[rgba(255,255,255,0.09)]"
      >
        <History className="h-4 w-4 flex-shrink-0 text-[#888]" aria-hidden="true" />
        {/* The icon says the same thing when there is no room for the word. */}
        <span className="hidden flex-shrink-0 text-[#888] sm:inline">Pentest</span>
        <span className="min-w-0 max-w-[260px] truncate font-medium">{current}</span>
        <ChevronDown className="h-4 w-4 flex-shrink-0 text-[#aaa]" aria-hidden="true" />
      </button>
      {open && (
        <div
          className="animate-pop-in absolute right-0 z-50 mt-2 max-h-96 w-96 overflow-y-auto rounded-xl py-1.5 shadow-2xl"
          style={{ border: "1px solid #3a3a3a", background: "#0a0a0a" }}
        >
          <div className="border-b border-[#222] px-3 py-2 text-[11px] font-semibold uppercase tracking-wide text-[#666]">
            Switch pentest
          </div>
          {runs.runs.map((r) => {
            const active = r.name === activeRun;
            return (
              <button
                key={r.name}
                onMouseDown={() => onSelect(r.name)}
                className={`flex w-full items-center gap-2 px-3 py-2.5 text-left text-sm transition-colors hover:bg-[rgba(255,255,255,0.06)] ${
                  active ? "bg-[rgba(255,255,255,0.04)] text-white" : "text-[#aaa]"
                }`}
              >
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{runTitle(r.target, r.name)}</span>
                  {r.target && <span className="block truncate font-mono text-xs text-[#666]">{r.target}</span>}
                </span>
                {active && <span className="h-2 w-2 flex-shrink-0 rounded-full bg-emerald-400" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

function LiveIndicator({ finished }: { finished: boolean }) {
  if (finished) {
    return (
      <span className="ml-3 inline-flex items-center gap-1.5 text-xs text-[#888]">
        <span className="w-1.5 h-1.5 rounded-full bg-[#555]" />
        Complete
      </span>
    );
  }
  return (
    <span className="ml-3 inline-flex items-center gap-1.5 text-xs text-emerald-400">
      <span className="relative flex h-1.5 w-1.5">
        <span className="absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75 animate-ping" />
        <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-emerald-400" />
      </span>
      Live
    </span>
  );
}

function formatDuration(seconds: number | null): string | null {
  if (seconds == null) return null;
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

function SummaryHeader({ summary, title }: { summary: ParsedRunSummary; title?: string | null }) {
  const duration = formatDuration(summary.durationSeconds);
  return (
    <div>
      <h1 className="text-2xl font-semibold text-white">
        {title || runTitle(summary.targets[0] ?? null, summary.runName ?? summary.runId ?? "Pentest results")}
      </h1>
      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-[#888]">
        {summary.targets.length > 0 && (
          <span className="font-mono text-[#aaa]">
            {summary.targets.slice(0, 3).join(", ")}
            {summary.targets.length > 3 ? ` +${summary.targets.length - 3} more` : ""}
          </span>
        )}
        {summary.scanMode && <Meta label={summary.scanMode} />}
        {duration && <Meta label={duration} />}
        {summary.status && <Meta label={summary.status} />}
      </div>
    </div>
  );
}

function Meta({ label }: { label: string }) {
  return (
    <>
      <span className="text-[#333]">·</span>
      <span className="capitalize">{label}</span>
    </>
  );
}

function FindingsList({
  vulnerabilities,
  finished,
  onSelect,
  run,
  onChanged,
}: {
  vulnerabilities: Vulnerability[];
  finished: boolean;
  onSelect: (id: string) => void;
  run?: string | null;
  onChanged?: () => void;
}) {
  const { web } = useWebMode();
  // Findings the operator dismissed, fetched only when they ask to see them.
  const [hidden, setHidden] = useState<Vulnerability[] | null>(null);
  const [loadingHidden, setLoadingHidden] = useState(false);
  const showHidden = async () => {
    setLoadingHidden(true);
    try {
      const all = await fetchVulnerabilities(null, run ?? null, { includeHidden: true });
      setHidden(all.filter((v) => v.web?.hidden));
    } catch {
      setHidden([]);
    }
    setLoadingHidden(false);
  };
  const sorted = [...vulnerabilities].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
  );
  const hiddenPanel = web ? (
    <div className="pt-2">
      {hidden === null ? (
        <button
          onClick={() => void showHidden()}
          className="text-xs text-[#666] transition-colors hover:text-white"
        >
          {loadingHidden ? "Loading…" : "Show dismissed findings"}
        </button>
      ) : hidden.length === 0 ? (
        <p className="text-xs text-[#666]">Nothing dismissed in this run.</p>
      ) : (
        <div className="space-y-2">
          <p className="text-xs font-medium text-[#999]">Dismissed ({hidden.length})</p>
          {hidden.map((v) => (
            <div
              key={v.id}
              className="flex items-center gap-3 rounded-lg border border-[#1d1d1d] px-4 py-2.5 opacity-70"
            >
              <span className="min-w-0 flex-1 truncate text-sm text-[#bbb]">{v.title}</span>
              <button
                onClick={async () => {
                  await hideIssue(run ?? null, v.id, false);
                  setHidden((list) => (list ?? []).filter((h) => h.id !== v.id));
                  onChanged?.();
                }}
                className="flex-shrink-0 text-xs text-[#888] transition-colors hover:text-white"
              >
                Restore
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  ) : null;
  if (sorted.length === 0) {
    return (
      <div className="space-y-4">
        <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-8 text-center text-sm text-[#888]">
          {finished ? "No findings in this run." : "No findings yet. The pentest is still running…"}
        </div>
        {finished && !web && (
          <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5">
            <p className="text-sm font-medium text-white">Stay ahead of new exposures</p>
            <p className="mt-0.5 mb-3 text-xs text-[#666]">
              Attack surface monitoring catches new exposures for your org over time.
            </p>
            <ProInlineCta
              label="Attack surface monitoring"
              desc="Continuous coverage for your whole org."
              slug="asm"
              surface="empty_state"
              icon={Radar}
            />
          </div>
        )}
        {hiddenPanel}
      </div>
    );
  }
  return (
    <div className="space-y-2">
      {sorted.map((v) => (
        <button
          key={v.id}
          onClick={() => onSelect(v.id)}
          className="animate-card-in cursor-pointer w-full text-left rounded-lg border border-[#222] hover:border-[#444] bg-[rgba(255,255,255,0.02)] px-4 py-3 transition-colors flex items-center gap-3"
        >
          <span className={`w-2.5 h-2.5 rounded-full flex-shrink-0 ${getSeverityDot(v.severity)}`} aria-hidden="true" />
          <span className="flex-1 min-w-0">
            <span className="block text-sm font-medium text-white truncate">{v.title}</span>
            {v.target && (
              <span className="block text-xs text-[#666] font-mono truncate">{v.target}</span>
            )}
            {v.tags && v.tags.length > 0 && (
              <span className="mt-1 flex flex-wrap gap-1">
                {v.tags.slice(0, 5).map((t) => (
                  <span key={t} className="rounded border border-[#2a2a2a] px-1.5 text-[10px] text-[#999]">
                    {t}
                  </span>
                ))}
                {v.tags.length > 5 && <span className="text-[10px] text-[#666]">+{v.tags.length - 5}</span>}
              </span>
            )}
          </span>
          {(v.priority === "high" || v.priority === "urgent") && (
            <span className="flex-shrink-0 rounded-full border border-red-500/30 px-2 py-0.5 text-[11px] capitalize text-red-300">
              {v.priority} priority
            </span>
          )}
          {v.triage_status && v.triage_status !== "open" && (
            <span className="flex-shrink-0 rounded-full border border-[#333] px-2 py-0.5 text-[11px] capitalize text-[#aaa]">
              {v.triage_status.replace(/_/g, " ")}
            </span>
          )}
          <span
            className={`text-xs font-semibold px-2 py-0.5 rounded-full border capitalize ${SEVERITY_COLORS[v.severity]}`}
          >
            {v.severity}
          </span>
        </button>
      ))}
      {hiddenPanel}
    </div>
  );
}

/** Strip a single leading markdown heading (report sections embed their own). */
function stripLeadingHeading(md: string): string {
  return md.replace(/^\s*#{1,6}[ \t]+.*(?:\r?\n)+/, "").trimStart();
}

function dedupeHeadings(md: string): string {
  const out: string[] = [];
  let lastHeading: string | null = null;
  for (const line of md.split("\n")) {
    const m = line.match(/^#{1,6}\s+(.*)$/);
    if (m) {
      const norm = m[1].trim().toLowerCase();
      if (norm === lastHeading) continue;
      lastHeading = norm;
    } else if (line.trim() !== "") {
      lastHeading = null;
    }
    out.push(line);
  }
  return out.join("\n");
}

/** Primary local CTA: email an encrypted PDF. Verify-email affordance, no lock. */
function EmailReportCta({ onOpenEmail }: { onOpenEmail: () => void }) {
  return (
    <button
      onClick={onOpenEmail}
      className="group w-full cursor-pointer rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] p-4 text-left transition-colors hover:border-emerald-500/40"
    >
      <div className="flex items-center gap-3">
        <div
          className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-lg"
          style={{ border: "1px solid rgba(16,185,129,0.3)", background: "rgba(16,185,129,0.08)" }}
        >
          <Mail className="h-4 w-4 text-emerald-400" aria-hidden="true" />
        </div>
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold text-white">Email an encrypted PDF report of this run</p>
          <p className="mt-0.5 text-xs text-[#888]">
            Encrypted with a key only you can see, email verified with a one-time code before sending.
          </p>
        </div>
        <span className="flex-shrink-0 rounded-lg bg-white px-3 py-1.5 text-xs font-semibold text-black transition-opacity group-hover:opacity-90">
          Export report to PDF
        </span>
      </div>
    </button>
  );
}

function OverviewTab({
  summary,
  counts,
  total,
  reportMarkdown,
  raw,
  finished,
  onOpenEmail,
}: {
  summary: ParsedRunSummary;
  counts: Record<VulnerabilitySeverity, number>;
  total: number;
  reportMarkdown: string | null;
  raw: Record<string, unknown>;
  finished: boolean;
  onOpenEmail: () => void;
}) {
  const { web } = useWebMode();
  const sections = (
    [
      ["Executive Summary", summary.executiveSummary],
      ["Technical Analysis", summary.technicalAnalysis],
      ["Methodology", summary.methodology],
      ["Recommendations", summary.recommendations],
    ] as const
  )
    .filter(([, content]) => !!content)
    .map(([title, content]) => ({ title, content: stripLeadingHeading(content as string) }));

  return (
    <div className="space-y-6">
      <div className="animate-card-in">
        <RunDetails
          raw={raw}
          durationSeconds={summary.durationSeconds}
          folded={!!summary.executiveSummary}
        />
      </div>

      {total > 0 && (
        <div className="animate-card-in rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5">
          <IssueSeveritySummary findings={{ total, ...counts }} />
        </div>
      )}

      {/* Primary CTA: the one primary on Overview. Hidden until the run is
          finished, since a live scan would only email a partial report. */}
      {finished && !web && (
        <div className="animate-card-in">
          <EmailReportCta onOpenEmail={onOpenEmail} />
        </div>
      )}

      {finished && !web && (
        <div className="animate-card-in rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5">
          <p className="text-sm font-semibold text-white">Strix Cloud</p>
          <p className="mt-0.5 text-xs text-[#666]">Run your next pentest in Strix Cloud.</p>
          <div className="mt-3 flex flex-wrap gap-2.5">
            <ProInlineCta
              label="Run a pentest in Strix Cloud"
              desc="Validated findings, autofix, and PR reviews."
              slug="overview_cloud"
              surface="overview"
              icon={Rocket}
              primary
            />
            <ProInlineCta
              label="Try Strix Enterprise"
              desc="SSO, compliance-ready reports, VPC or self-hosted deployment."
              slug="book_demo"
              surface="overview"
              icon={Building2}
              href={DEMO_URL}
            />
          </div>
        </div>
      )}

      {sections.length > 0 ? (
        <div className="animate-card-in rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5 space-y-8">
          {sections.map((s) => (
            <ContentSection key={s.title} title={s.title} content={s.content} />
          ))}
        </div>
      ) : reportMarkdown ? (
        <div className="animate-card-in rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5">
          <ContentSection content={dedupeHeadings(reportMarkdown)} />
        </div>
      ) : (
        total === 0 && (
          <p className="text-sm text-[#888]">No summary available for this run yet.</p>
        )
      )}

    </div>
  );
}

/**
 * Why a scan is not running any more.
 *
 * A quiet scan looks the same as a finished one, which leaves the operator
 * guessing; this says which it was, in the engine's own terms. The note about
 * allowances answers the usual follow-up: an allowance belongs to one run of
 * the process, so resuming hands the scan a full one again and it runs until
 * it reaches that one too -- which reads as a scan that keeps stopping.
 */
function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      className={`cursor-pointer relative pb-2.5 text-sm font-semibold transition-colors ${
        active ? "text-white" : "text-[#666] hover:text-white"
      }`}
    >
      {children}
      {active && <span className="absolute bottom-0 inset-x-0 h-0.5 bg-white rounded-full" />}
    </button>
  );
}

function AgentsTab({
  run,
  canSteer,
  resumable,
  onResumed,
}: {
  run: LoadedRun;
  canSteer: boolean;
  /** Web UI: the scan is not running, so a message restarts it with that task. */
  resumable?: boolean;
  /** A message restarted the scan: follow it live again. */
  onResumed?: () => void;
}) {
  const { web } = useWebMode();
  const { agents, events } = run.transcript;
  const graphAgents = useMemo(() => buildGraphAgents(agents, events), [agents, events]);
  // Clicking a graph node opens the agent's transcript in a modal; no node selected means no modal.
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selectedAgent = selectedId ? (agents.find((a) => a.id === selectedId) ?? null) : null;

  // Live steering needs the running scan's control channel. In the web UI a
  // scan that has stopped is not a dead end: a message picks it back up as its
  // next instruction, so the composer stays, with the wording changed.
  const steerable = canSteer && !run.finished;
  const offline = !steerable && !!resumable;

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5">
        <div className="flex items-center gap-2">
          <Bot className="w-4 h-4 text-[#888]" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-white">Agent graph</h2>
          <span className="text-xs text-[#666]">
            {agents.length} agent{agents.length === 1 ? "" : "s"}
          </span>
        </div>
        <p className="mt-1 mb-4 text-xs text-[#666]">
          Click an agent to open its full transcript.
        </p>
        <div className="h-[480px] rounded-lg border border-[#1a1a1a] overflow-hidden">
          <AgentGraph
            agents={graphAgents}
            selectedAgentId={selectedId}
            onSelectAgent={(id) => setSelectedId(id)}
            eventsLoaded
            eventsEmpty={graphAgents.size === 0}
            scanCompleted={run.finished}
          />
        </div>
      </div>

      {/* Live steering: only in-process while the scan runs. Otherwise omitted. */}
      {(steerable || offline) && (
        <ScanPromptComposer
          agents={agents}
          offline={offline}
          runName={typeof run.raw.run_name === "string" ? run.raw.run_name : null}
          events={events}
          onSent={(delivery) => {
            if (delivery === "resumed") onResumed?.();
          }}
        />
      )}

      {/* Re-run always routes to Strix Cloud (local viewer only). */}
      {!web && (
      <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5">
        <p className="text-sm font-semibold text-white">Run this pentest with more depth</p>
        <p className="mt-0.5 text-xs text-[#666]">Run this pentest again in Strix Cloud.</p>
        <div className="mt-3 flex flex-wrap gap-2.5">
          <ProInlineCta
            label="Re-run in Strix Pro with more depth"
            desc="More depth, validated findings, and autofix."
            slug="live_scan"
            surface="agents"
            icon={Rocket}
            primary
          />
          <ProInlineCta
            label="Try Strix Enterprise"
            desc="SSO, compliance-ready reports, VPC or self-hosted deployment."
            slug="book_demo"
            surface="agents"
            icon={Building2}
            href={DEMO_URL}
          />
        </div>
      </div>
      )}

      <AgentDetailModal
        open={selectedAgent !== null}
        agent={selectedAgent}
        events={events}
        approvalHistory={run.transcript.approval_history}
        steerable={steerable}
        onClose={() => setSelectedId(null)}
      />
    </div>
  );
}

/** Web UI: a scan with only a process log (still starting, or failed to start). */
function PendingActions({
  job,
  onChanged,
  onRetried,
  onDeleted,
}: {
  job: PendingJob | null;
  onChanged: () => void;
  onRetried: (name: string) => void;
  onDeleted: () => void;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  if (!job) return null;
  const act = async (name: string, fn: () => Promise<ActionResult>, after?: (r: ActionResult) => void) => {
    setBusy(name);
    setProblem(null);
    const result = await fn();
    setBusy(null);
    if (!result.ok) {
      setProblem(result.error.replace(/_/g, " "));
      return;
    }
    after?.(result);
    onChanged();
  };
  const button =
    "inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-[#333] px-3 py-1.5 text-xs text-[#ddd] transition-colors hover:border-[#555] disabled:opacity-40";
  return (
    <div className="flex flex-col items-end gap-1.5">
      <div className="flex gap-2">
        {job.active ? (
          <button className={button} disabled={busy !== null} onClick={() => void act("stop", () => stopScan(job.name))}>
            <Square className="h-3.5 w-3.5" /> Cancel
          </button>
        ) : (
          <>
            <button
              className={button}
              disabled={busy !== null}
              onClick={() =>
                void act("retry", () => retryScan(job.name), (r) => {
                  if (r.ok && typeof r.data.run === "string") onRetried(r.data.run);
                })
              }
            >
              <RotateCw className="h-3.5 w-3.5" /> Retry
            </button>
            <button
              className={cn(button, "hover:border-red-500/50 hover:text-red-300")}
              disabled={busy !== null}
              onClick={() => {
                if (window.confirm("Delete this scan and its log?")) void act("delete", () => deleteScan(job.name), onDeleted);
              }}
            >
              <Trash2 className="h-3.5 w-3.5" /> Delete
            </button>
          </>
        )}
      </div>
      {problem && <p className="text-xs text-red-400">{problem}</p>}
    </div>
  );
}

/** Web UI: the selected run has no run.json yet (starting) or there are no runs. */
function WebNoRunData({
  activeRun,
  pending,
  onOpenLog,
  onLaunch,
}: {
  activeRun: string | null;
  pending: boolean;
  onOpenLog: () => void;
  onLaunch: () => void;
}) {
  return (
    <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-10 text-center">
      {activeRun ? (
        <>
          {pending && <div className="w-6 h-6 mx-auto mb-3 rounded-full border-2 border-[#333] border-t-white animate-spin" />}
          <p className="text-sm text-white font-medium">
            {pending ? "The scan is starting…" : "No data for this run."}
          </p>
          <p className="mt-1 text-xs text-[#666]">
            Results appear here once the scan writes its first state. Watch its progress in the process log.
          </p>
          <button
            onClick={onOpenLog}
            className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-[#333] px-3 py-1.5 text-xs font-medium text-[#ddd] hover:border-[#555]"
          >
            <ScrollText className="h-3.5 w-3.5" /> Process log
          </button>
        </>
      ) : (
        <>
          <p className="text-sm text-white font-medium">No scans yet</p>
          <p className="mt-1 text-xs text-[#666]">Start your first scan to see results here.</p>
          <button
            onClick={onLaunch}
            className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-white px-4 py-2 text-sm font-semibold text-black hover:opacity-90"
          >
            <Plus className="h-4 w-4" /> New scan
          </button>
        </>
      )}
    </div>
  );
}

/** Web UI tabs of one scan's workspace. */
function WorkspaceTabs({
  view,
  onSelect,
  issues,
  agents,
  hasLog,
  logOnly = false,
  live = false,
}: {
  view: View;
  onSelect: (view: View) => void;
  issues: number;
  agents: number;
  hasLog: boolean;
  logOnly?: boolean;
  live?: boolean;
}) {
  const tabs: { id: View; label: string; count?: number; live?: boolean }[] = logOnly
    ? [{ id: "log", label: "Log" }]
    : [
        { id: "activity", label: "Activity", count: agents > 1 ? agents : undefined, live },
        { id: "overview", label: "Overview" },
        { id: "issues", label: "Issues", count: issues },
        { id: "traffic", label: "Traffic" },
        { id: "files", label: "Files" },
        { id: "terminal", label: "Terminal" },
        ...(hasLog ? [{ id: "log" as View, label: "Log" }] : []),
      ];
  const active: View = view === "agents" ? "activity" : view;
  return <ScanTabs tabs={tabs} active={active} onSelect={onSelect} />;
}
