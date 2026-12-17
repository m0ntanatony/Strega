import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, ChevronRight, Loader2, Network } from "lucide-react";
import type { LoadedRun } from "@/data/serverSource";
import { settlePendingHints } from "@/data/pendingHints";
import { readParam, writeParams } from "@/lib/urlState";
import AgentGraph from "@/components/live/AgentGraph";
import { buildGraphAgents } from "@/components/live/AgentTranscript";
import { ScanPromptComposer } from "@/components/live/ScanPromptComposer";
import { cn } from "@/lib/utils";
import { AgentFeed, type DetailLevel } from "./AgentFeed";
import { AgentPanel } from "./AgentPanel";
import { StatusIcon } from "./AgentCard";
import { buildAgentIndex, isLive, type AgentIndex } from "./model";
import { DragHandle, usePersisted } from "./Resizable";

const LEVELS: { id: DetailLevel; label: string; hint: string }[] = [
  { id: "detailed", label: "Detailed", hint: "Every tool call (1)" },
  { id: "compact", label: "Compact", hint: "Tool calls folded into runs (2)" },
  { id: "minimal", label: "Minimal", hint: "Only narration, sub-agents, findings and results (3)" },
];

function duration(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  const m = Math.round(ms / 60000);
  if (m < 1) return "under a minute";
  if (m < 60) return `${m}m`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

/**
 * The scan page in the web UI: the agent graph on top, the root agent's
 * activity below it, sub-agents opened in tabs on the side, and the operator's
 * hint box under the feed.
 */
export function ActivityView({
  run,
  runName,
  live,
  steerable,
  resumable,
  onOpenFinding,
  onResumed,
}: {
  run: LoadedRun;
  runName: string | null;
  /** A process for the scan is alive. */
  live: boolean;
  /** Its control channel answers (hints and stopping agents work). */
  steerable: boolean;
  /** Stopped, and a hint would start it back up. */
  resumable: boolean;
  onOpenFinding: (title: string) => void;
  /** A hint started the stopped scan back up: follow it live again. */
  onResumed?: () => void;
}) {
  const { agents, events } = run.transcript;
  // Hints the transcript now shows stop being drawn as waiting.
  useEffect(() => settlePendingHints(runName, events), [runName, events]);
  const index = useMemo(() => buildAgentIndex(agents, events), [agents, events]);
  const graphAgents = useMemo(() => buildGraphAgents(agents, events), [agents, events]);
  const root = index.root;

  const [level, setLevel] = usePersisted<DetailLevel>("strix.activity.level", "compact");
  const [graphHeight, setGraphHeight] = usePersisted("strix.activity.graphHeight", 220);
  const [graphHidden, setGraphHidden] = usePersisted("strix.activity.graphHidden", false);
  const [panelWidth, setPanelWidth] = usePersisted("strix.activity.panelWidth", 560);
  const [fullscreen, setFullscreen] = useState(false);
  // The open agent tabs live in the address bar, so a reload reopens them.
  const [tabs, setTabs] = useState<string[]>(() =>
    (readParam("agents") ?? "").split(",").filter((id) => index.byId.has(id) && id !== root?.id)
  );
  const [active, setActive] = useState<string | null>(() => {
    const id = readParam("agent");
    return id && tabs.includes(id) ? id : (tabs[tabs.length - 1] ?? null);
  });
  useEffect(() => {
    writeParams({ agents: tabs.length ? tabs.join(",") : null, agent: active });
  }, [tabs, active]);

  // A different scan: start over (not on mount, where the address bar may
  // have reopened tabs).
  const shownRun = useRef(runName);
  useEffect(() => {
    if (shownRun.current === runName) return;
    shownRun.current = runName;
    setTabs([]);
    setActive(null);
    setFullscreen(false);
  }, [runName]);

  const openAgent = useCallback(
    (id: string) => {
      if (!index.byId.has(id) || id === root?.id) {
        setActive(null);
        return;
      }
      setTabs((t) => (t.includes(id) ? t : [...t, id]));
      setActive(id);
    },
    [index, root]
  );
  /** From a card: a second click on the open agent closes it. */
  const toggleAgent = useCallback(
    (id: string) => {
      if (id === active) closeTab(id);
      else openAgent(id);
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [active, openAgent]
  );
  const closeTab = (id: string) => {
    setTabs((t) => {
      const next = t.filter((x) => x !== id);
      if (active === id) setActive(next[Math.max(0, t.indexOf(id) - 1)] ?? null);
      if (next.length === 0) setFullscreen(false);
      return next;
    });
  };
  const closeAll = () => {
    setTabs([]);
    setActive(null);
    setFullscreen(false);
  };

  // 1 / 2 / 3 switch the detail level; Escape closes the panel.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      if (el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable)) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const level = LEVELS[Number(e.key) - 1];
      if (level) setLevel(level.id);
      if (e.key === "Escape" && fullscreen) setFullscreen(false);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [setLevel, fullscreen]);

  // Fill the window below where the view starts. Measured again when the
  // frame first appears: it is not there while the transcript loads (or
  // before a live run's first agent), and a measure on mount finds nothing.
  const frame = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState(640);
  const framed = root != null;
  useLayoutEffect(() => {
    const measure = () => {
      const el = frame.current;
      if (!el) return;
      const top = el.getBoundingClientRect().top + window.scrollY;
      setHeight(Math.max(520, window.innerHeight - top - 16));
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(document.body);
    window.addEventListener("resize", measure);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [framed]);

  const drag = useRef(0);
  const panelOpen = active != null && tabs.length > 0;
  const showGraph = index.byId.size > 1;
  const running = [...index.byId.values()].filter((a) => isLive(a.status)).length;

  if (!root && run.transcriptPending) {
    return (
      <p className="flex items-center justify-center gap-2 rounded-xl border border-[#222] p-8 text-sm text-[#888]">
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> Loading the agents&rsquo; activity…
      </p>
    );
  }
  if (!root) {
    return (
      <p className="rounded-xl border border-[#222] p-8 text-center text-sm text-[#888]">
        {live ? "Waiting for the first agent to start…" : "No agent activity was recorded for this scan."}
      </p>
    );
  }

  return (
    <div ref={frame} style={{ height }} className="flex flex-col overflow-hidden rounded-xl border border-[#1f1f1f] bg-black">
      {/* Agent graph */}
      {showGraph && (
        <div className="flex-shrink-0 border-b border-[#1a1a1a]">
          <button
            onClick={() => setGraphHidden(!graphHidden)}
            aria-expanded={!graphHidden}
            className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-xs text-[#888] hover:text-white"
          >
            {graphHidden ? <ChevronRight className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            <Network className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="font-medium">Agents</span>
            <span className="text-[#555]">
              {index.byId.size} · {running > 0 ? `${running} working` : "none working"}
            </span>
            {!graphHidden && <span className="ml-auto text-[#444]">Click an agent to open its activity</span>}
          </button>
          {!graphHidden && (
            <>
              <div style={{ height: graphHeight }} className="relative">
                <AgentGraph
                  agents={graphAgents}
                  selectedAgentId={active}
                  onSelectAgent={(id) => id && openAgent(id)}
                  eventsLoaded
                  eventsEmpty={graphAgents.size === 0}
                  scanCompleted={run.finished}
                  compact
                  fitKey={graphHeight}
                />
              </div>
              <DragHandle
                axis="y"
                label="Drag to resize the agent graph"
                onStart={() => (drag.current = graphHeight)}
                onDrag={(d) => setGraphHeight(Math.min(Math.max(120, drag.current + d), Math.round(height * 0.6)))}
              />
            </>
          )}
        </div>
      )}

      <div className="relative flex min-h-0 flex-1">
        {/* Root feed with the hint box */}
        <div className={cn("flex min-w-0 flex-1 flex-col", panelOpen && fullscreen && "hidden")}>
          <FeedToolbar level={level} onLevel={setLevel} />
          <AgentFeed
            agentId={root.id}
            events={events}
            index={index}
            level={level}
            openAgents={new Set(active ? [active] : [])}
            onOpenAgent={toggleAgent}
            onOpenFinding={onOpenFinding}
            live={live && isLive(root.status)}
            run={runName}
            before={<RunHeader run={run} index={index} live={live} />}
          />
          {live && !steerable && !resumable && (
            // Between Resume (or launch) and the scan's control channel coming
            // up: say why there is no hint box yet rather than show nothing.
            <div className="flex-shrink-0 border-t border-[#161616] px-3 pb-3 pt-2">
              <p className="mx-auto flex max-w-[56rem] items-center gap-2 rounded-xl border border-white/[0.06] px-4 py-3 text-sm text-[#777]">
                <Loader2 className="h-4 w-4 animate-spin" /> The scan is starting; hints open once it is up.
              </p>
            </div>
          )}
          {(steerable || resumable) && (
            <div className="flex-shrink-0 border-t border-[#161616] px-3 pb-3 pt-2">
              <ScanPromptComposer
                agents={agents}
                offline={!steerable && resumable}
                targetAgentId={active}
                hint
                runName={runName}
                events={events}
                onSent={(delivery) => {
                  if (delivery === "resumed") onResumed?.();
                }}
                className="mx-auto mt-0 max-w-[56rem] rounded-xl px-4 py-2.5"
              />
            </div>
          )}
        </div>

        {/* Side panel */}
        {panelOpen && (
          <>
            {!fullscreen && (
              <DragHandle
                axis="x"
                label="Drag to resize the agent panel"
                className="max-lg:hidden"
                onStart={() => (drag.current = panelWidth)}
                onDrag={(d) => setPanelWidth(Math.min(Math.max(360, drag.current - d), 1100))}
              />
            )}
            <div
              style={fullscreen ? undefined : { width: panelWidth }}
              className={cn(
                "animate-panel-in min-h-0 border-l border-[#1a1a1a]",
                fullscreen ? "flex-1" : "max-lg:absolute max-lg:inset-0 max-lg:z-20 max-lg:!w-auto lg:flex-shrink-0"
              )}
            >
              <AgentPanel
                tabs={tabs}
                active={active!}
                index={index}
                events={events}
                level={level}
                run={runName}
                canStop={steerable}
                fullscreen={fullscreen}
                onSelect={setActive}
                onClose={closeTab}
                onCloseAll={closeAll}
                onCloseOthers={(id) => setTabs([id])}
                onOpenAgent={openAgent}
                onOpenFinding={onOpenFinding}
                onToggleFullscreen={() => setFullscreen(!fullscreen)}
              />
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function FeedToolbar({ level, onLevel }: { level: DetailLevel; onLevel: (l: DetailLevel) => void }) {
  return (
    <div className="flex flex-shrink-0 items-center gap-2 border-b border-[#141414] px-3 py-1.5">
      <span className="text-xs font-medium text-[#888]">Activity</span>
      <span className="flex-1" />
      <div role="radiogroup" aria-label="Detail" className="flex rounded-md border border-[#222] p-0.5">
        {LEVELS.map((l) => (
          <button
            key={l.id}
            role="radio"
            aria-checked={level === l.id}
            title={l.hint}
            onClick={() => onLevel(l.id)}
            className={cn(
              "rounded px-2 py-0.5 text-[11px] transition-colors",
              level === l.id ? "bg-white/[0.12] text-white" : "text-[#777] hover:text-[#ccc]"
            )}
          >
            {l.label}
          </button>
        ))}
      </div>
    </div>
  );
}

/** What the whole scan has done so far: one line, unfolding to the brief. */
function RunHeader({ run, index, live }: { run: LoadedRun; index: AgentIndex; live: boolean }) {
  const [open, setOpen] = useState(false);
  const root = index.root!;
  const agents = [...index.byId.values()];
  const start = Math.min(...agents.map((a) => Date.parse(a.createdAt)).filter(Number.isFinite));
  const end = live ? Date.now() : Math.max(...agents.map((a) => Date.parse(a.updatedAt)).filter(Number.isFinite));
  const status = run.finished ? "completed" : live ? "running" : "stopped";
  const label = run.finished ? "Scan complete" : live ? "Scan running" : "Scan stopped";
  const took = duration(end - start);
  return (
    <div className="mb-2 rounded-lg border border-[#1f1f1f] bg-[#070707]">
      <button
        onClick={() => setOpen(!open)}
        aria-expanded={open}
        className="flex w-full flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-left"
      >
        <StatusIcon status={status} />
        <span className="text-[13px] font-medium text-white">{label}</span>
        <span className="text-xs text-[#777]">
          {index.totalTools} tool call{index.totalTools === 1 ? "" : "s"} · {index.byId.size} agent
          {index.byId.size === 1 ? "" : "s"}
          {run.vulnerabilities.length > 0 && ` · ${run.vulnerabilities.length} finding${run.vulnerabilities.length === 1 ? "" : "s"}`}
          {took && ` · ${took}`}
        </span>
        {root.task && (
          <span className="ml-auto flex items-center gap-1 text-xs text-[#666]">
            Brief <ChevronRight className={cn("h-3 w-3 transition-transform", open && "rotate-90")} />
          </span>
        )}
      </button>
      {open && root.task && (
        <pre className="animate-expand-in max-h-80 overflow-auto whitespace-pre-wrap break-words border-t border-[#1a1a1a] px-3 py-2 font-sans text-xs leading-relaxed text-[#999]">
          {root.task}
        </pre>
      )}
    </div>
  );
}
