import { memo } from "react";
import { ChevronRight, Loader2 } from "lucide-react";
import type { TranscriptEvent } from "@/data/serverSource";
import type { ToolRendererProps } from "@/types/events";
import { asOptionalString, asRecord, coerce, SafeToolRenderer } from "@/components/live/AgentTranscript";
import { getToolIcon } from "@/components/live/tool-renderers";
import { cn } from "@/lib/utils";
import { useFullResult } from "@/lib/useFullResult";
import { summarizeTool } from "./toolSummary";

export function toolStatus(event: TranscriptEvent): "running" | "failed" | "error" | "completed" {
  const status = String(event.data?.status ?? "completed");
  if (status === "running") return "running";
  if (status === "failed" || status === "error") return "failed";
  const result = coerce(event.data?.result);
  if (asRecord(result).success === false) return "error";
  if (typeof result === "string" && /^Tool '.+' not found/.test(result)) return "error";
  return "completed";
}

export function clock(ts: string | undefined): string {
  if (!ts) return "";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/**
 * The full renderer of a tool call, as the agent transcript shows it. A big
 * result came with the transcript as a preview; the whole one is fetched now,
 * when somebody actually opened the row.
 */
export function ToolDetail({ event }: { event: TranscriptEvent }) {
  const status = String(event.data?.status ?? "completed");
  const { result, loading, error } = useFullResult(event);
  return (
    <>
      <SafeToolRenderer
        toolName={String(event.data?.tool_name ?? "tool")}
        mcpConnection={asOptionalString(event.data?.mcp_connection)}
        mcpTool={asOptionalString(event.data?.mcp_tool)}
        args={asRecord(event.data?.args)}
        result={coerce(result) ?? null}
        status={status as ToolRendererProps["status"]}
      />
      {loading && (
        <p className="mt-1 flex items-center gap-1.5 text-[11px] text-[#666]">
          <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" /> Loading the full output…
        </p>
      )}
      {error && <p className="mt-1 text-[11px] text-rose-300/80">Showing a preview: {error}</p>}
    </>
  );
}

/** One line per tool call; a click unfolds the full renderer below it. */
/**
 * One tool call. Re-renders only when its event or open state changes: callers
 * pass an ``onToggle`` that depends on nothing but the event's id.
 */
export const ToolRow = memo(ToolRowView, (a, b) => a.event === b.event && a.open === b.open);

function ToolRowView({
  event,
  open,
  onToggle,
}: {
  event: TranscriptEvent;
  open: boolean;
  onToggle: () => void;
}) {
  const tool = String(event.data?.tool_name ?? "tool");
  const meta = getToolIcon(tool, asOptionalString(event.data?.mcp_connection));
  const Icon = meta.icon;
  const summary = summarizeTool(tool, event.data?.args, event.data?.result);
  const status = toolStatus(event);

  return (
    <div className={cn("rounded-md", open && "bg-white/[0.025] ring-1 ring-white/[0.06]")}>
      <button
        onClick={onToggle}
        aria-expanded={open}
        title={`${tool} · ${clock(event.timestamp)}`}
        className="group flex w-full items-center gap-2 rounded-md px-2 py-[5px] text-left text-[13px] hover:bg-white/[0.04]"
      >
        <Icon className={cn("h-3.5 w-3.5 flex-shrink-0", meta.color)} aria-hidden="true" />
        <span className={cn("flex-shrink-0", summary.verb === "$" ? "font-mono text-[#666]" : "text-[#999]")}>
          {summary.verb}
        </span>
        <span className={cn("min-w-0 flex-1 truncate text-[#ccc]", summary.mono && "font-mono text-[12px]")}>
          {summary.target}
        </span>
        {summary.outcome && <span className="flex-shrink-0 text-[11px] text-[#666]">{summary.outcome}</span>}
        {status === "running" && <Loader2 className="h-3.5 w-3.5 flex-shrink-0 animate-spin text-blue-400" />}
        {(status === "failed" || status === "error") && (
          <span className="flex-shrink-0 rounded bg-red-500/10 px-1.5 text-[10px] font-medium uppercase tracking-wide text-red-400">
            {status === "failed" ? "failed" : "error"}
          </span>
        )}
        <ChevronRight
          className={cn(
            "h-3.5 w-3.5 flex-shrink-0 text-[#444] transition-transform group-hover:text-[#888]",
            open && "rotate-90"
          )}
          aria-hidden="true"
        />
      </button>
      {open && (
        <div className="animate-expand-in min-w-0 overflow-x-auto px-3 pb-3 pt-1">
          <ToolDetail event={event} />
        </div>
      )}
    </div>
  );
}
