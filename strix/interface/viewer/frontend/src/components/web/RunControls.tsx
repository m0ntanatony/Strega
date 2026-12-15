import { useEffect, useRef, useState } from "react";
import { Copy, Download, FileText, Loader2, MoreHorizontal, Play, RotateCcw, ScrollText, Square, Trash2 } from "lucide-react";
import {
  deleteScan,
  downloadUrl,
  fetchScanLog,
  resumeScan,
  retryScan,
  stopScan,
  type ActionResult,
  type DownloadFormat,
  type JobStatus,
  type RunWebInfo,
} from "@/data/serverSource";
import { cn } from "@/lib/utils";
import { MenuDivider, MenuItem, Popover } from "@/components/web/Menu";

const iconButton =
  "press inline-flex h-7 w-7 items-center justify-center rounded-md border border-[#2a2a2a] text-[#aaa] hover:border-[#444] hover:bg-white/[0.05] hover:text-white disabled:opacity-40";

const DOWNLOADS: { format: DownloadFormat; label: string }[] = [
  { format: "pdf", label: "PDF report" },
  { format: "md", label: "Markdown report" },
  { format: "json", label: "Findings (JSON)" },
  { format: "sarif", label: "Findings (SARIF)" },
];

/**
 * A scan's actions as a small toolbar: stop or resume (the one labelled
 * button), run again, downloads, and the rest under a menu.
 */
export function RunActions({
  run,
  info,
  finished,
  onChanged,
  onDeleted,
  onOpenRun,
}: {
  run: string;
  info: RunWebInfo | null;
  finished: boolean;
  onChanged: () => void;
  onDeleted: () => void;
  /** Open a run this one spawned (a retry). */
  onOpenRun?: (name: string) => void;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [menu, setMenu] = useState<"download" | "more" | null>(null);
  const downloadRef = useRef<HTMLButtonElement>(null);
  const moreRef = useRef<HTMLButtonElement>(null);
  const active = info?.active ?? false;

  const act = async (name: string, fn: () => Promise<ActionResult>) => {
    setBusy(name);
    setError(null);
    const result = await fn();
    setBusy(null);
    if (!result.ok) setError(result.error ?? "Action failed.");
    else onChanged();
    return result;
  };
  const spin = <Loader2 className="h-3.5 w-3.5 animate-spin" />;

  return (
    <div className="flex flex-shrink-0 items-center gap-1.5">
      {error && <span className="mr-1 max-w-[14rem] truncate text-xs text-red-400" title={error}>{error}</span>}
      {active ? (
        <button
          className="press inline-flex h-7 items-center gap-1.5 rounded-md border border-red-500/35 px-2.5 text-xs font-medium text-red-300 hover:border-red-500/70 hover:bg-red-500/[0.06] disabled:opacity-40"
          disabled={busy !== null}
          onClick={() => {
            if (window.confirm("Stop this scan? Findings so far are kept and it can be resumed.")) {
              void act("stop", () => stopScan(run));
            }
          }}
        >
          {busy === "stop" ? spin : <Square className="h-3 w-3" />} Stop
        </button>
      ) : info?.resumable ? (
        <button
          className="press inline-flex h-7 items-center gap-1.5 rounded-md border border-emerald-500/35 px-2.5 text-xs font-medium text-emerald-300 hover:border-emerald-500/70 hover:bg-emerald-500/[0.06] disabled:opacity-40"
          disabled={busy !== null}
          onClick={() => void act("resume", () => resumeScan(run))}
        >
          {busy === "resume" ? spin : <Play className="h-3 w-3" />} Resume
        </button>
      ) : null}
      {!active && info?.job?.request != null && (
        <button
          className={iconButton}
          disabled={busy !== null}
          title="Run again (the same scan as a new run)"
          aria-label="Run again"
          onClick={async () => {
            const result = await act("retry", () => retryScan(run));
            const next = result.ok && typeof result.data.run === "string" ? result.data.run : null;
            if (next && onOpenRun) onOpenRun(next);
          }}
        >
          {busy === "retry" ? spin : <RotateCcw className="h-3.5 w-3.5" />}
        </button>
      )}
      <div className="relative">
        <button
          ref={downloadRef}
          className={iconButton}
          title="Download"
          aria-label="Download"
          aria-expanded={menu === "download"}
          onClick={() => setMenu((m) => (m === "download" ? null : "download"))}
        >
          <Download className="h-3.5 w-3.5" />
        </button>
        {menu === "download" && (
          <Popover anchor={downloadRef} onClose={() => setMenu(null)} width={220}>
            {!finished && (
              <p className="px-3 py-1.5 text-[11px] text-[#777]">Still running: reports are partial.</p>
            )}
            {DOWNLOADS.map((d) => (
              <a
                key={d.format}
                href={downloadUrl(run, d.format)}
                onClick={() => setMenu(null)}
                className="flex items-center gap-2 px-3 py-1.5 text-[13px] text-[#ccc] hover:bg-white/[0.06] hover:text-white"
              >
                <FileText className="h-3.5 w-3.5 text-[#777]" />
                {d.label}
              </a>
            ))}
          </Popover>
        )}
      </div>
      <div className="relative">
        <button
          ref={moreRef}
          className={iconButton}
          title="More"
          aria-label="More actions"
          aria-expanded={menu === "more"}
          onClick={() => setMenu((m) => (m === "more" ? null : "more"))}
        >
          {busy === "delete" ? spin : <MoreHorizontal className="h-3.5 w-3.5" />}
        </button>
        {menu === "more" && (
          <Popover anchor={moreRef} onClose={() => setMenu(null)} width={200}>
            <MenuItem
              icon={Copy}
              label="Copy run name"
              onClick={() => {
                void navigator.clipboard?.writeText(run);
                setMenu(null);
              }}
            />
            <MenuDivider />
            <MenuItem
              icon={Trash2}
              label="Delete"
              danger
              disabled={active || busy !== null}
              hint={active ? "stop it first" : undefined}
              onClick={async () => {
                setMenu(null);
                if (window.confirm(`Delete run "${run}" and all of its files? This cannot be undone.`)) {
                  if ((await act("delete", () => deleteScan(run))).ok) onDeleted();
                }
              }}
            />
          </Popover>
        )}
      </div>
    </div>
  );
}

/** The log view keeps about the last MB; older text is in the file. */
const LOG_KEEP_CHARS = 1_000_000;

function keepTail(text: string): string {
  if (text.length <= LOG_KEEP_CHARS) return text;
  const cut = text.indexOf("\n", text.length - LOG_KEEP_CHARS);
  return text.slice(cut >= 0 ? cut + 1 : text.length - LOG_KEEP_CHARS);
}

/** Tails a web-launched scan's stdout/stderr, polling while it is active. */
export function ScanLogView({ run, embedded = false }: { run: string; embedded?: boolean }) {
  // A run restarted from scratch replaces the attempt that failed, and that
  // attempt leaves the scan list. Its log is usually the only answer to "why
  // did it fail", so this is the way back to it.
  const [showing, setShowing] = useState(run);
  const [log, setLog] = useState("");
  const [job, setJob] = useState<JobStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [follow, setFollow] = useState(true);
  const preRef = useRef<HTMLPreElement>(null);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // Where the text held so far ends in the file: each poll fetches only what follows.
    let offset: number | null = null;
    setLog("");
    const tick = async () => {
      if (document.hidden) {
        timer = setTimeout(tick, 2000);
        return;
      }
      try {
        const data = await fetchScanLog(showing, offset);
        if (cancelled) return;
        offset = data.offset;
        if (data.reset) setLog(data.log);
        else if (data.log) setLog((prev) => keepTail(prev + data.log));
        setJob(data.job);
        setError(null);
        if (data.job?.active) timer = setTimeout(tick, 2000);
      } catch {
        if (!cancelled) {
          setError("Could not load the log.");
          timer = setTimeout(tick, 4000);
        }
      }
    };
    void tick();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [showing]);

  useEffect(() => {
    setShowing(run);
  }, [run]);

  useEffect(() => {
    if (follow && preRef.current) preRef.current.scrollTop = preRef.current.scrollHeight;
  }, [log, follow]);

  const state = job?.active ? "running" : (job?.state ?? "unknown");
  const earlier = showing === run ? job?.retry_of : null;
  return (
    <div className="space-y-3">
      {(earlier || showing !== run) && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-white/[0.08] bg-white/[0.02] px-3 py-2 text-[12px] text-[#aaa]">
          {showing === run ? (
            <>
              <span>
                Restarted from scratch after{" "}
                <span className="font-mono text-[#ededed]">{earlier}</span> failed.
              </span>
              <button
                type="button"
                className="text-[#ededed] underline underline-offset-2 hover:text-white"
                onClick={() => setShowing(earlier as string)}
              >
                Show what that attempt said
              </button>
            </>
          ) : (
            <>
              <span>
                The earlier attempt, <span className="font-mono text-[#ededed]">{showing}</span>.
              </span>
              <button
                type="button"
                className="text-[#ededed] underline underline-offset-2 hover:text-white"
                onClick={() => setShowing(run)}
              >
                Back to this run
              </button>
            </>
          )}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-3">
        {!embedded && (
          <>
            <ScrollText className="w-5 h-5 text-[#888]" aria-hidden="true" />
            <h1 className="text-2xl font-semibold text-white">Process log</h1>
            <span className="font-mono text-sm text-[#888]">{run}</span>
          </>
        )}
        <span
          className={cn(
            "rounded-full px-2 py-0.5 text-[11px] font-semibold capitalize",
            job?.active ? "bg-emerald-500/10 text-emerald-300" : "bg-white/[0.06] text-[#aaa]"
          )}
        >
          {state}
          {!job?.active && job?.exit_code != null ? ` (exit ${job.exit_code})` : ""}
        </span>
        <label className="ml-auto inline-flex items-center gap-1.5 text-xs text-[#888]">
          <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} />
          Follow
        </label>
      </div>
      {error && <p className="text-sm text-red-400">{error}</p>}
      <pre
        ref={preRef}
        className="h-[65vh] overflow-auto rounded-xl border border-[#222] bg-[#050505] p-4 font-mono text-xs leading-relaxed text-[#bbb] whitespace-pre-wrap break-words"
      >
        {log || (job?.active ? "Waiting for output…" : "No output.")}
      </pre>
    </div>
  );
}
