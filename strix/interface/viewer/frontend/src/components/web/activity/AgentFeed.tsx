import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ArrowDown, ChevronRight, Flag, Loader2, MessageSquareQuote, ShieldAlert } from "lucide-react";
import type { TranscriptEvent } from "@/data/serverSource";
import { usePendingHints, type PendingHint } from "@/data/pendingHints";
import Markdown from "@/components/live/tool-renderers/Markdown";
import { asRecord, coerce } from "@/components/live/AgentTranscript";
import { getSeverityDot } from "@/lib/vulnerability-utils";
import { cn } from "@/lib/utils";
import { AgentCard } from "./AgentCard";
import { agentEvents, buildFeed, itemText, itemThoughts, reuseFeed, type AgentIndex, type FeedItem } from "./model";
import { LoneThought, ThoughtGlyph, WithThought, type ThoughtMode } from "./Thought";
import { clock, ToolDetail, ToolRow, toolStatus } from "./ToolRow";
import { toolTally } from "./toolSummary";

export type DetailLevel = "detailed" | "compact" | "minimal";

/** Items rendered at first; older ones come back with "Show earlier". */
const WINDOW = 200;

/**
 * What one agent did, in order: its narration, its tool calls (one line each,
 * folded into runs), the sub-agents it started, the findings it filed, hints
 * from the operator and its closing summary. Follows the newest activity while
 * scrolled to the bottom.
 */
export function AgentFeed({
  agentId,
  events,
  index,
  level,
  openAgents,
  onOpenAgent,
  onOpenFinding,
  search = "",
  before,
  live,
  run = null,
}: {
  agentId: string;
  events: TranscriptEvent[];
  index: AgentIndex;
  level: DetailLevel;
  /** Agents open in the side panel (their cards show as selected). */
  openAgents: ReadonlySet<string>;
  onOpenAgent: (id: string) => void;
  onOpenFinding?: (title: string) => void;
  search?: string;
  /** Rendered above the items, inside the scrolling area. */
  before?: ReactNode;
  /** The agent is still working: show a "working" line at the end. */
  live: boolean;
  /** The run, for the hints sent to this agent that it has not read yet. */
  run?: string | null;
}) {
  const allPending = usePendingHints(run);
  const pending = useMemo(() => allPending.filter((h) => h.agentId === agentId), [allPending, agentId]);
  const mine = useMemo(() => agentEvents(events, agentId), [events, agentId]);
  const previous = useRef<FeedItem[]>([]);
  const items = useMemo(() => {
    const next = reuseFeed(previous.current, buildFeed(mine, index));
    previous.current = next;
    return next;
  }, [mine, index]);
  const query = search.trim().toLowerCase();
  const visible = useMemo(() => {
    let list = items;
    if (level === "minimal") list = list.filter((i) => i.kind !== "tools" && i.kind !== "thought");
    if (query) list = list.filter((i) => itemText(i).toLowerCase().includes(query));
    return list;
  }, [items, level, query]);

  const [limit, setLimit] = useState(WINDOW);
  const shown = query ? visible : visible.slice(Math.max(0, visible.length - limit));
  const hiddenCount = visible.length - shown.length;

  // Open/closed overrides, by item or event id; they survive polling.
  const [toggles, setToggles] = useState<Record<string, boolean>>({});
  const flip = useCallback(
    (id: string, fallback: boolean) => setToggles((t) => ({ ...t, [id]: !(t[id] ?? fallback) })),
    []
  );
  // The parent's handlers, reached through a ref so the rows can stay memoized.
  const handlers = useRef({ onOpenAgent, onOpenFinding });
  handlers.current = { onOpenAgent, onOpenFinding };
  const openAgent = useCallback((id: string) => handlers.current.onOpenAgent(id), []);
  const openFinding = useCallback((title: string) => handlers.current.onOpenFinding?.(title), []);

  // Follow the bottom while it is in view.
  const scroller = useRef<HTMLDivElement>(null);
  const content = useRef<HTMLDivElement>(null);
  const pinned = useRef(true);
  const [away, setAway] = useState(false);
  const toBottom = (smooth = false) => {
    const el = scroller.current;
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: smooth ? "smooth" : "auto" });
  };
  useLayoutEffect(() => {
    pinned.current = true;
    setAway(false);
    toBottom();
  }, [agentId]);
  useEffect(() => {
    const el = content.current;
    if (!el) return;
    const observer = new ResizeObserver(() => {
      if (pinned.current) toBottom();
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const onScroll = () => {
    const el = scroller.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
    pinned.current = atBottom;
    setAway(!atBottom);
  };

  const groupOpenByDefault = level === "detailed";
  const thinking: ThoughtMode = level === "minimal" ? "off" : level === "detailed" ? "preview" : "mark";

  // Entries that arrive while the feed is open slide in; what was there when
  // it first filled (or when the agent changed) just shows.
  const known = useRef<{ agent: string | null | undefined; ids: Set<string> } | null>(null);
  if (known.current === null || known.current.agent !== agentId) {
    known.current = shown.length > 0 ? { agent: agentId, ids: new Set(shown.map((i) => i.id)) } : null;
  }
  // Arrivals keep the class, so a re-render mid-animation does not cut it off.
  const arrived = useRef(new Set<string>());
  const entryClass = (id: string) => {
    const k = known.current;
    if (k && !k.ids.has(id)) {
      k.ids.add(id);
      arrived.current.add(id);
    }
    return arrived.current.has(id) ? "animate-entry-in" : undefined;
  };

  return (
    <div className="relative min-h-0 flex-1">
      <div ref={scroller} onScroll={onScroll} className="absolute inset-0 overflow-y-auto overscroll-contain">
        <div ref={content} className="mx-auto max-w-[56rem] space-y-1.5 px-4 pb-6 pt-3">
          {before}
          {hiddenCount > 0 && (
            <button
              onClick={() => {
                pinned.current = false;
                setLimit((l) => l + WINDOW);
              }}
              className="mx-auto block rounded-full border border-[#2a2a2a] px-3 py-1 text-xs text-[#888] hover:border-[#444] hover:text-white"
            >
              Show {Math.min(hiddenCount, WINDOW)} earlier of {hiddenCount}
            </button>
          )}
          {shown.length === 0 && pending.length === 0 && (
            <p className="py-8 text-center text-sm text-[#666]">
              {query ? "Nothing here matches that search." : live ? "Starting up…" : "No recorded activity."}
            </p>
          )}
          {shown.map((item) => (
            // Off-screen entries skip layout and paint; the size hint is
            // replaced by the real one once an entry has been shown.
            <div
              key={item.id}
              // The box spans the side padding too: content-visibility clips
              // paint to it, and the thought marks live in that margin.
              className={cn(
                "-mx-4 px-4 [contain-intrinsic-size:auto_40px] [content-visibility:auto]",
                entryClass(item.id)
              )}
            >
              <FeedEntry
                item={item}
                index={index}
                groupOpen={toggles[item.id] ?? groupOpenByDefault}
                toggles={toggles}
                flip={flip}
                openAgents={openAgents}
                onOpenAgent={openAgent}
                onOpenFinding={onOpenFinding ? openFinding : undefined}
                compact={level !== "detailed"}
                thinking={thinking}
              />
            </div>
          ))}
          {!query && pending.map((hint) => <PendingHintBubble key={hint.id} hint={hint} />)}
          {live && shown.length > 0 && !query && (
            <p className="flex items-center gap-2 px-2 pt-1 text-xs text-[#666]">
              <Loader2 className="h-3 w-3 animate-spin" /> Working…
            </p>
          )}
        </div>
      </div>
      {away && (
        <button
          onClick={() => {
            pinned.current = true;
            setAway(false);
            toBottom(true);
          }}
          aria-label="Scroll to the newest activity"
          className="animate-pop-in absolute bottom-3 left-1/2 flex h-8 w-8 -translate-x-1/2 items-center justify-center rounded-full border border-[#333] bg-[#111] text-[#ccc] shadow-lg shadow-black/60 hover:text-white"
        >
          <ArrowDown className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}

/** A hint sent to this agent that it has not read yet: shown so it is not mistaken for lost. */
function PendingHintBubble({ hint }: { hint: PendingHint }) {
  return (
    <div className="animate-entry-in flex justify-end py-1.5">
      <div className="max-w-[85%] rounded-xl rounded-tr-sm border border-dashed border-sky-500/30 bg-sky-500/[0.04] px-3.5 py-2">
        <p className="mb-1 flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wide text-sky-300/70">
          <MessageSquareQuote className="h-3 w-3" /> Operator hint
          <span className="font-normal normal-case tracking-normal text-[#666]">{clock(hint.at)}</span>
        </p>
        <p className="whitespace-pre-wrap break-words text-[13px] text-[#bbb]">{hint.text}</p>
        <p className="mt-1.5 flex items-center gap-1.5 text-[11px] text-[#777]">
          <Loader2 className="h-3 w-3 animate-spin" />
          {hint.delivery === "resumed"
            ? "Sent · starting the scan back up with it"
            : "Sent · the agent reads it at its next step"}
        </p>
      </div>
    </div>
  );
}

/** Ids an entry's open state depends on: its own and its tool calls'. */
function toggleIds(item: FeedItem): string[] {
  const own = item.kind === "tools" ? [item.id, ...item.events.map((e) => e.id)] : [item.id];
  return [...own, ...itemThoughts(item).map((t) => t.id)];
}

/**
 * An entry re-renders when its item changed (reuseFeed keeps unchanged ones),
 * when one of its own toggles flipped, or, for agent cards, when the agents did.
 */
const FeedEntry = memo(FeedEntryView, (a, b) => {
  if (a.item !== b.item || a.groupOpen !== b.groupOpen || a.compact !== b.compact) return false;
  if (a.thinking !== b.thinking) return false;
  if (a.flip !== b.flip || a.onOpenAgent !== b.onOpenAgent || a.onOpenFinding !== b.onOpenFinding) return false;
  if (a.toggles !== b.toggles && toggleIds(a.item).some((id) => a.toggles[id] !== b.toggles[id])) return false;
  if (a.item.kind === "agent" && (a.index !== b.index || a.openAgents !== b.openAgents)) return false;
  return true;
});

type EntryProps = {
  item: FeedItem;
  index: AgentIndex;
  groupOpen: boolean;
  toggles: Readonly<Record<string, boolean>>;
  flip: (id: string, fallback: boolean) => void;
  openAgents: ReadonlySet<string>;
  onOpenAgent: (id: string) => void;
  onOpenFinding?: (title: string) => void;
  compact: boolean;
  thinking: ThoughtMode;
};

/** An entry, with the thought that led to it hanging off it. */
function FeedEntryView(props: EntryProps) {
  const { item, toggles, flip, thinking } = props;
  const thought = item.thought;
  if (item.kind === "thought") {
    return thought ? (
      <LoneThought thought={thought} open={toggles[thought.id] ?? false} onToggle={() => flip(thought.id, false)} />
    ) : null;
  }
  return (
    <WithThought
      thought={thought}
      mode={thinking}
      open={thought ? (toggles[thought.id] ?? false) : false}
      onToggle={() => thought && flip(thought.id, false)}
    >
      <EntryBody {...props} />
    </WithThought>
  );
}

function EntryBody({
  item,
  index,
  groupOpen,
  toggles,
  flip,
  openAgents,
  onOpenAgent,
  onOpenFinding,
  compact,
  thinking,
}: EntryProps) {
  const isOpen = (id: string) => toggles[id] ?? false;
  switch (item.kind) {
    case "narration":
      return <Narration id={item.id} texts={item.texts} at={item.at} open={isOpen(item.id)} onToggle={() => flip(item.id, false)} />;
    case "tools": {
      if (item.events.length === 1) {
        const e = item.events[0];
        return <ToolRow event={e} open={isOpen(e.id)} onToggle={() => flip(e.id, false)} />;
      }
      const running = item.events.some((e) => toolStatus(e) === "running");
      const errors = item.events.filter((e) => ["failed", "error"].includes(toolStatus(e))).length;
      const inside = thinking === "off" ? 0 : Object.keys(item.thoughts ?? {}).length;
      return (
        <div>
          <button
            onClick={() => flip(item.id, !compact)}
            aria-expanded={groupOpen}
            className="group flex w-full items-center gap-2 rounded-md px-2 py-1 text-left text-xs text-[#777] hover:bg-white/[0.04] hover:text-[#bbb]"
          >
            <ChevronRight className={cn("h-3.5 w-3.5 flex-shrink-0 transition-transform", groupOpen && "rotate-90")} />
            <span className="flex-shrink-0 font-medium">{item.events.length} tool calls</span>
            <span className="min-w-0 flex-1 truncate text-[#555]">{toolTally(item.events.map((e) => String(e.data?.tool_name ?? "")))}</span>
            {!groupOpen && inside > 0 && (
              <span
                className="flex flex-shrink-0 items-center gap-1 text-[#a99bd1]/70"
                title={`${inside} thought${inside === 1 ? "" : "s"} between these calls`}
              >
                <ThoughtGlyph className="h-2.5 w-2.5" />
                {inside}
              </span>
            )}
            {errors > 0 && <span className="flex-shrink-0 text-red-400/80">{errors} failed</span>}
            {running && <Loader2 className="h-3 w-3 flex-shrink-0 animate-spin text-blue-400" />}
          </button>
          {groupOpen && (
            <div className="animate-expand-in ml-[15px] border-l border-[#1f1f1f] pl-2">
              {item.events.map((e) => {
                const thought = item.thoughts?.[e.id];
                return (
                  <WithThought
                    key={e.id}
                    thought={thought}
                    mode={thinking}
                    open={thought ? isOpen(thought.id) : false}
                    onToggle={() => thought && flip(thought.id, false)}
                  >
                    <ToolRow event={e} open={isOpen(e.id)} onToggle={() => flip(e.id, false)} />
                  </WithThought>
                );
              })}
            </div>
          )}
        </div>
      );
    }
    case "agent":
      return (
        <div className="py-1">
          <AgentCard
            event={item.event}
            childId={item.childId}
            index={index}
            selected={!!item.childId && openAgents.has(item.childId)}
            onOpen={onOpenAgent}
          />
        </div>
      );
    case "finding":
      return (
        <Finding
          event={item.event}
          open={isOpen(item.id)}
          onToggle={() => flip(item.id, false)}
          onOpenFinding={onOpenFinding}
        />
      );
    case "hint":
      return (
        <div className="flex justify-end py-1.5">
          <div className="max-w-[85%] rounded-xl rounded-tr-sm border border-sky-500/25 bg-sky-500/[0.07] px-3.5 py-2">
            <p className="mb-1 flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wide text-sky-300/80">
              <MessageSquareQuote className="h-3 w-3" /> Operator hint
              <span className="font-normal normal-case tracking-normal text-[#666]">{clock(item.at)}</span>
            </p>
            <p className="whitespace-pre-wrap break-words text-[13px] text-[#e5e5e5]">{item.text}</p>
          </div>
        </div>
      );
    case "result":
      return <Result event={item.event} open={isOpen(item.id)} onToggle={() => flip(item.id, false)} />;
    case "thought":
      return null; // FeedEntryView draws these
  }
}

/** The agent explaining what it is doing; long passages fold to a few lines. */
function Narration({
  texts,
  at,
  open,
  onToggle,
}: {
  id: string;
  texts: string[];
  at: string;
  open: boolean;
  onToggle: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [overflows, setOverflows] = useState(false);
  const text = texts.join("\n\n");
  useLayoutEffect(() => {
    const el = box.current;
    if (el) setOverflows(el.scrollHeight > el.clientHeight + 4);
  }, [text, open]);
  return (
    <div className="group relative px-2 pb-0.5 pt-2" title={clock(at)}>
      <div
        ref={box}
        className={cn(
          "text-[13.5px] leading-relaxed text-[#cfcfcf] [&_.prose-markdown_p]:my-1 [&_p]:my-1",
          !open && "max-h-[7.5rem] overflow-hidden"
        )}
      >
        <Markdown text={text} />
      </div>
      {!open && overflows && (
        <div className="pointer-events-none absolute inset-x-0 bottom-0 h-10 bg-gradient-to-t from-black to-transparent" />
      )}
      {(overflows || open) && (
        <button onClick={onToggle} className="relative mt-0.5 text-xs text-[#777] hover:text-white">
          {open ? "Show less" : "Show more"}
        </button>
      )}
    </div>
  );
}

function Finding({
  event,
  open,
  onToggle,
  onOpenFinding,
}: {
  event: TranscriptEvent;
  open: boolean;
  onToggle: () => void;
  onOpenFinding?: (title: string) => void;
}) {
  const args = asRecord(coerce(event.data?.args));
  const result = asRecord(coerce(event.data?.result));
  const severity = String(result.severity ?? "").toLowerCase();
  const title = String(args.title ?? "Finding");
  const status = toolStatus(event);
  const filed = status === "completed";
  return (
    <div className={cn("my-1 rounded-lg border", filed ? "border-[#2a2a2a] bg-[#0b0b0b]" : "border-dashed border-[#2a2a2a]")}>
      <div className="flex items-center gap-2.5 px-3 py-2">
        {status === "running" ? (
          <Loader2 className="h-3.5 w-3.5 flex-shrink-0 animate-spin text-blue-400" />
        ) : (
          <ShieldAlert className={cn("h-3.5 w-3.5 flex-shrink-0", filed ? "text-orange-400" : "text-[#666]")} />
        )}
        <span className="flex-shrink-0 text-xs text-[#888]">{filed ? "Reported" : status === "running" ? "Reporting" : "Report rejected"}</span>
        {filed && severity && (
          <span className="flex flex-shrink-0 items-center gap-1.5 text-xs capitalize text-[#ccc]">
            <span className={cn("h-2 w-2 rounded-full", getSeverityDot(severity))} />
            {severity}
            {typeof result.cvss_score === "number" && <span className="text-[#666]">{result.cvss_score.toFixed(1)}</span>}
          </span>
        )}
        <button
          onClick={() => (filed && onOpenFinding ? onOpenFinding(title) : onToggle())}
          className="min-w-0 flex-1 truncate text-left text-[13px] font-medium text-white hover:underline"
          title={filed && onOpenFinding ? "Open this finding" : undefined}
        >
          {title}
        </button>
        <button
          onClick={onToggle}
          aria-expanded={open}
          aria-label="Show the report call"
          className="rounded p-0.5 text-[#555] hover:bg-white/[0.06] hover:text-white"
        >
          <ChevronRight className={cn("h-3.5 w-3.5 transition-transform", open && "rotate-90")} />
        </button>
      </div>
      {open && (
        <div className="animate-expand-in overflow-x-auto border-t border-[#1f1f1f] px-3 pb-3 pt-2">
          <ToolDetail event={event} />
        </div>
      )}
    </div>
  );
}

/** finish_scan / agent_finish: the agent's own summary of what it did. */
function Result({ event, open, onToggle }: { event: TranscriptEvent; open: boolean; onToggle: () => void }) {
  const tool = String(event.data?.tool_name ?? "");
  const args = asRecord(coerce(event.data?.args));
  const status = toolStatus(event);
  const text =
    tool === "finish_scan"
      ? ["executive_summary", "recommendations"]
          .map((k) => (typeof args[k] === "string" && args[k] ? `**${k === "executive_summary" ? "Summary" : "Recommendations"}**\n\n${args[k]}` : ""))
          .filter(Boolean)
          .join("\n\n")
      : String(args.result_summary ?? "");
  const box = useRef<HTMLDivElement>(null);
  const [overflows, setOverflows] = useState(false);
  useLayoutEffect(() => {
    const el = box.current;
    if (el) setOverflows(el.scrollHeight > el.clientHeight + 4);
  }, [text, open]);
  return (
    <div
      className={cn(
        "my-2 rounded-xl border px-4 py-3",
        status === "completed" ? "border-emerald-500/25 bg-emerald-500/[0.04]" : "border-red-500/25 bg-red-500/[0.04]"
      )}
    >
      <p className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-emerald-300/90">
        <Flag className="h-3.5 w-3.5" />
        {tool === "finish_scan" ? "Scan finished" : "Agent finished"}
        {args.success === false && <span className="text-yellow-400">· partial</span>}
        {status !== "completed" && <span className="text-red-400">· the call {status === "running" ? "is running" : "failed"}</span>}
        <span className="font-normal text-[#666]">{clock(event.timestamp)}</span>
      </p>
      <div ref={box} className={cn("relative text-[13.5px] text-[#ddd]", !open && "max-h-64 overflow-hidden")}>
        <Markdown text={text || "_No summary given._"} />
      </div>
      {(overflows || open) && (
        <button onClick={onToggle} className="mt-1 text-xs text-[#888] hover:text-white">
          {open ? "Show less" : "Show the whole summary"}
        </button>
      )}
    </div>
  );
}
