import { useRef, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Copy,
  Maximize2,
  Minimize2,
  MoreHorizontal,
  Search,
  Square,
  X,
} from "lucide-react";
import { stopAgent, type TranscriptEvent } from "@/data/serverSource";
import Markdown from "@/components/live/tool-renderers/Markdown";
import { STATUS_STYLE } from "@/components/live/AgentTranscript";
import { MenuDivider, MenuItem, Popover } from "@/components/web/Menu";
import { cn } from "@/lib/utils";
import { AgentFeed, type DetailLevel } from "./AgentFeed";
import { STATUS_LABEL, StatusIcon } from "./AgentCard";
import { isLive, type AgentIndex, type AgentInfo } from "./model";

/** Sub-agents opened from the feed or the graph, one tab each. */
export function AgentPanel({
  tabs,
  active,
  index,
  events,
  level,
  run,
  canStop,
  fullscreen,
  onSelect,
  onClose,
  onCloseAll,
  onCloseOthers,
  onOpenAgent,
  onOpenFinding,
  onToggleFullscreen,
}: {
  tabs: string[];
  active: string;
  index: AgentIndex;
  events: TranscriptEvent[];
  level: DetailLevel;
  run: string | null;
  /** The scan is running and answers its control channel. */
  canStop: boolean;
  fullscreen: boolean;
  onSelect: (id: string) => void;
  onClose: (id: string) => void;
  onCloseAll: () => void;
  onCloseOthers: (id: string) => void;
  onOpenAgent: (id: string) => void;
  onOpenFinding?: (title: string) => void;
  onToggleFullscreen: () => void;
}) {
  const agent = index.byId.get(active);
  const [menu, setMenu] = useState(false);
  const menuAnchor = useRef<HTMLButtonElement>(null);
  const [searches, setSearches] = useState<Record<string, string>>({});
  const search = searches[active] ?? "";

  // Previous / next agent in tree order (the root has its own feed).
  const order = index.order.filter((id) => id !== index.root?.id);
  const at = order.indexOf(active);
  const step = (delta: number) => {
    const next = order[at + delta];
    if (next) onOpenAgent(next);
  };

  return (
    <div className="flex h-full min-w-0 flex-col bg-[#050505]">
      {/* Tabs */}
      <div className="flex items-center border-b border-[#1f1f1f]">
        <div role="tablist" className="flex min-w-0 flex-1 overflow-x-auto [scrollbar-width:none]">
          {tabs.map((id) => {
            const info = index.byId.get(id);
            const selected = id === active;
            return (
              <div
                key={id}
                role="tab"
                aria-selected={selected}
                className={cn(
                  "group flex max-w-[13rem] flex-shrink-0 items-center gap-1.5 border-r border-[#1a1a1a] py-2 pl-3 pr-1.5 text-xs",
                  selected ? "bg-black text-white shadow-[inset_0_-2px_0_white]" : "text-[#888] hover:bg-white/[0.03] hover:text-[#ddd]"
                )}
              >
                <button onClick={() => onSelect(id)} className="flex min-w-0 items-center gap-1.5" title={info?.name}>
                  <StatusIcon status={info?.status ?? "stopped"} className="h-3 w-3 flex-shrink-0" />
                  <span className="truncate">{info?.name ?? id}</span>
                </button>
                <button
                  onClick={() => onClose(id)}
                  aria-label={`Close ${info?.name ?? id}`}
                  className={cn(
                    "rounded p-0.5 text-[#666] hover:bg-white/[0.08] hover:text-white",
                    !selected && "opacity-0 group-hover:opacity-100 [@media(hover:none)]:opacity-100"
                  )}
                >
                  <X className="h-3 w-3" />
                </button>
              </div>
            );
          })}
        </div>
        <div className="flex flex-shrink-0 items-center gap-0.5 px-1.5">
          <IconButton label="Previous agent" disabled={at <= 0} onClick={() => step(-1)} icon={ChevronUp} />
          <IconButton label="Next agent" disabled={at < 0 || at >= order.length - 1} onClick={() => step(1)} icon={ChevronDown} />
          <IconButton
            label={fullscreen ? "Exit full width" : "Full width"}
            onClick={onToggleFullscreen}
            icon={fullscreen ? Minimize2 : Maximize2}
            className="max-lg:hidden"
          />
          <div className="relative">
            <IconButton label="More" onClick={() => setMenu(!menu)} icon={MoreHorizontal} buttonRef={menuAnchor} />
            {menu && (
              <Popover anchor={menuAnchor} onClose={() => setMenu(false)} width={200}>
                <MenuItem
                  icon={Copy}
                  label="Copy agent id"
                  onClick={() => {
                    setMenu(false);
                    void navigator.clipboard?.writeText(active);
                  }}
                />
                <MenuDivider />
                <MenuItem
                  label="Close other tabs"
                  disabled={tabs.length < 2}
                  onClick={() => {
                    setMenu(false);
                    onCloseOthers(active);
                  }}
                />
                <MenuItem
                  label="Close all tabs"
                  onClick={() => {
                    setMenu(false);
                    onCloseAll();
                  }}
                />
              </Popover>
            )}
          </div>
          <IconButton label="Close panel" onClick={onCloseAll} icon={X} />
        </div>
      </div>

      {agent ? (
        <>
          <AgentHeader
            key={`header-${agent.id}`}
            agent={agent}
            index={index}
            run={run}
            canStop={canStop}
            search={search}
            onSearch={(value) => setSearches((s) => ({ ...s, [active]: value }))}
            onOpenAgent={onOpenAgent}
          />
          <AgentFeed
            key={`feed-${agent.id}`}
            agentId={agent.id}
            events={events}
            index={index}
            level={level}
            openAgents={new Set(tabs)}
            onOpenAgent={onOpenAgent}
            onOpenFinding={onOpenFinding}
            search={search}
            live={isLive(agent.status)}
            run={run}
            before={<Instructions agent={agent} />}
          />
        </>
      ) : (
        <p className="p-6 text-sm text-[#666]">This agent is no longer in the scan's record.</p>
      )}
    </div>
  );
}

function AgentHeader({
  agent,
  index,
  run,
  canStop,
  search,
  onSearch,
  onOpenAgent,
}: {
  agent: AgentInfo;
  index: AgentIndex;
  run: string | null;
  canStop: boolean;
  search: string;
  onSearch: (value: string) => void;
  onOpenAgent: (id: string) => void;
}) {
  const [stopping, setStopping] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  const trail: AgentInfo[] = [];
  for (let p = agent.parentId; p; p = index.byId.get(p)?.parentId ?? null) {
    const info = index.byId.get(p);
    if (!info) break;
    trail.unshift(info);
  }

  const stop = async () => {
    if (!window.confirm(`Stop ${agent.name}? Its parent is told it was stopped.`)) return;
    setStopping(true);
    const result = await stopAgent(run, agent.id);
    setStopping(false);
    setNote(result.ok ? "Stop requested." : `Could not stop it (${result.error.replace(/_/g, " ")}).`);
  };

  return (
    <div className="space-y-2 border-b border-[#1a1a1a] px-4 py-3">
      <nav aria-label="Agent path" className="flex min-w-0 flex-wrap items-center gap-1 text-[11px] text-[#666]">
        {trail.map((info) => (
          <span key={info.id} className="flex items-center gap-1">
            {info.id === index.root?.id ? (
              <span>{info.name}</span>
            ) : (
              <button onClick={() => onOpenAgent(info.id)} className="max-w-[10rem] truncate hover:text-white">
                {info.name}
              </button>
            )}
            <ChevronRight className="h-3 w-3" />
          </span>
        ))}
        <span className="text-[#aaa]">{agent.name}</span>
      </nav>
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="min-w-0 truncate text-base font-semibold text-white">{agent.name}</h2>
        <span
          className={cn(
            "rounded-full border px-2 py-0.5 text-[11px] font-medium",
            STATUS_STYLE[agent.status] ?? "border-[#333] bg-[#1a1a1a] text-[#aaa]"
          )}
        >
          {STATUS_LABEL[agent.status] ?? agent.status}
        </span>
        <span className="text-xs text-[#666]">
          {agent.toolCalls} tool calls
          {agent.descendants > 0 && ` · ${agent.descendants} sub-agent${agent.descendants === 1 ? "" : "s"}`}
        </span>
        <span className="flex-1" />
        {canStop && isLive(agent.status) && (
          <button
            onClick={() => void stop()}
            disabled={stopping}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#333] px-2 py-1 text-xs text-[#ccc] hover:border-red-500/50 hover:text-red-300 disabled:opacity-50"
          >
            <Square className="h-3 w-3" /> Stop agent
          </button>
        )}
      </div>
      {note && <p className="text-xs text-[#888]">{note}</p>}
      <label className="flex items-center gap-2 rounded-md border border-[#222] bg-black px-2 py-1 focus-within:border-[#444]">
        <Search className="h-3.5 w-3.5 text-[#555]" aria-hidden="true" />
        <input
          value={search}
          onChange={(e) => onSearch(e.target.value)}
          placeholder="Search this agent's activity"
          className="min-w-0 flex-1 bg-transparent text-xs text-white outline-none placeholder:text-[#555]"
        />
        {search && (
          <button onClick={() => onSearch("")} aria-label="Clear search" className="text-[#666] hover:text-white">
            <X className="h-3 w-3" />
          </button>
        )}
      </label>
    </div>
  );
}

/** The brief the parent gave this agent. */
function Instructions({ agent }: { agent: AgentInfo }) {
  const [open, setOpen] = useState(false);
  if (!agent.task) return null;
  return (
    <div className="mb-3 rounded-lg border border-[#222] bg-[#0a0a0a]">
      <button
        onClick={() => setOpen(!open)}
        aria-expanded={open}
        className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-[#aaa] hover:text-white"
      >
        <ChevronRight className={cn("h-3.5 w-3.5 transition-transform", open && "rotate-90")} />
        Instructions
        {agent.skills.length > 0 && (
          <span className="min-w-0 truncate font-normal text-[#666]">· skills: {agent.skills.join(", ")}</span>
        )}
      </button>
      <div className="px-3 pb-2.5 text-[13px]">
        {open ? (
          <div className="animate-expand-in text-[#ccc]">
            <Markdown text={agent.task} />
          </div>
        ) : (
          <p className="line-clamp-2 text-[#888]">{agent.task}</p>
        )}
      </div>
    </div>
  );
}

function IconButton({
  label,
  onClick,
  icon: Icon,
  disabled,
  className,
  buttonRef,
}: {
  label: string;
  onClick: () => void;
  icon: typeof X;
  disabled?: boolean;
  className?: string;
  buttonRef?: React.Ref<HTMLButtonElement>;
}) {
  return (
    <button
      ref={buttonRef}
      onClick={onClick}
      disabled={disabled}
      aria-label={label}
      title={label}
      className={cn(
        "rounded-md p-1.5 text-[#888] hover:bg-white/[0.08] hover:text-white disabled:pointer-events-none disabled:opacity-30",
        className
      )}
    >
      <Icon className="h-3.5 w-3.5" />
    </button>
  );
}
