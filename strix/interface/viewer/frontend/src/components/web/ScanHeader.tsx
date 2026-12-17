import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { CircleAlert, FlaskConical, Pencil } from "lucide-react";
import { renameScan, type RunWebInfo } from "@/data/serverSource";
import { cn } from "@/lib/utils";
import { RunActions } from "@/components/web/RunControls";
import { InlineText } from "@/components/ui/InlineText";
import { ScanStatusIcon, scanState, type ScanState } from "@/components/web/ScanStatusIcon";

const LAB_KIND: Record<string, string> = {
  one_day: "1-day hunt",
  zero_day: "0-day hunt",
  watch_diff: "commit review",
  silent_fix: "silent-fix hunt",
};

/** Dot colour for the scan's state, the first thing the eye lands on. */
function stateOf(info: RunWebInfo | null, finished: boolean, status: string | null): ScanState {
  return scanState({ active: info?.active, finished, status: info?.status ?? status, stale: info?.stale });
}

/**
 * The top of a scan's workspace, kept to a few lines so the workspace below
 * gets the screen: title (click to rename) and facts, the actions as a small
 * toolbar, why it stopped as one line, then the tabs.
 */
export function ScanHeader({
  run,
  title,
  targets,
  facts,
  info,
  finished,
  status,
  tabs,
  onChanged,
  onDeleted,
  onOpenRun,
}: {
  run: string;
  title: string;
  targets: string[];
  /** Short facts after the targets: mode, duration, status. */
  facts: string[];
  info: RunWebInfo | null;
  finished: boolean;
  status: string | null;
  tabs: ReactNode;
  onChanged: () => void;
  onDeleted: () => void;
  onOpenRun?: (name: string) => void;
}) {
  const lab = info?.job?.lab;
  // A scan with no title of its own is named after its target: don't repeat it.
  const shownTargets = targets[0] === title ? targets.slice(1) : targets;
  const notice =
    info?.stop_reason ??
    (info?.stale
      ? {
          title: "The scan process is gone",
          detail: "The server or container may have restarted. Resume it to continue where it stopped.",
        }
      : null);
  return (
    <header className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-[#1f1f1f] pb-3">
      <div className="min-w-0 flex-1 basis-[18rem]">
        <div className="flex min-w-0 items-center gap-2">
          <StateMark info={info} finished={finished} status={status} notice={notice} />
          <EditableTitle run={run} title={title} onChanged={onChanged} />
        </div>
        <p className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 pl-6 text-xs text-[#777]">
          {shownTargets.length > 0 && (
            <span className="max-w-[28rem] truncate font-mono text-[#999]" title={shownTargets.join("\n")}>
              {shownTargets.slice(0, 2).join(", ")}
              {shownTargets.length > 2 ? ` +${shownTargets.length - 2}` : ""}
            </span>
          )}
          {facts.map((f, i) => (
            <span key={f} className="flex items-center gap-2 capitalize">
              {(i > 0 || shownTargets.length > 0) && <span className="text-[#3a3a3a]">·</span>}
              {f}
            </span>
          ))}
          {lab && <LabChip lab={lab} preparing={info?.job?.state === "preparing"} />}
        </p>
      </div>
      {/* On a narrow screen the tab strip scrolls inside the header rather
          than making the whole page scroll sideways. */}
      <div className="ml-auto flex min-w-0 max-w-full items-center gap-3">
        <div className="min-w-0 max-w-full overflow-x-auto">{tabs}</div>
        <RunActions run={run} info={info} finished={finished} onChanged={onChanged} onDeleted={onDeleted} onOpenRun={onOpenRun} />
      </div>
    </header>
  );
}

/**
 * The scan's state before its name: a dot, or a warning icon when it stopped
 * for a reason; hovering (or clicking) the icon shows why.
 */
function StateMark({
  info,
  finished,
  status,
  notice,
}: {
  info: RunWebInfo | null;
  finished: boolean;
  status: string | null;
  notice: { title: string; detail: string } | null;
}) {
  const [open, setOpen] = useState(false);
  const [pinned, setPinned] = useState(false);
  if (!notice) {
    return (
      <span className="flex h-4 w-4 flex-shrink-0 items-center justify-center">
        <ScanStatusIcon state={stateOf(info, finished, status)} className="h-4 w-4" />
      </span>
    );
  }
  const failed = /^(failed|error)$/i.test(info?.status ?? status ?? "");
  const recurring = /turn limit|Spending limit|stalled/.test(notice.title);
  const shown = open || pinned;
  return (
    <span className="relative flex-shrink-0" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button
        onClick={() => setPinned((p) => !p)}
        onBlur={() => setPinned(false)}
        aria-label={notice.title}
        aria-expanded={shown}
        className={cn(
          "flex h-4 w-4 items-center justify-center rounded-full",
          failed ? "text-red-400" : "text-amber-400"
        )}
      >
        <CircleAlert className="h-4 w-4" />
      </button>
      {shown && (
        <span
          role="tooltip"
          className="animate-pop-in absolute left-0 top-6 z-50 block w-[26rem] max-w-[80vw] rounded-lg border border-[#2a2a2a] bg-[#0a0a0a] p-3 text-xs leading-relaxed shadow-2xl"
        >
          <span className={cn("block font-medium", failed ? "text-red-300" : "text-amber-200")}>{notice.title}</span>
          {notice.detail && <span className="mt-1 block text-[#aaa]">{notice.detail}</span>}
          {recurring && (
            <span className="mt-2 block text-[#777]">
              Turn and spending allowances cover one run of the process, so resuming gives the scan a full
              allowance again and it stops on reaching that one too. Raise the limit to get past it, rather than
              resuming repeatedly.
            </span>
          )}
        </span>
      )}
    </span>
  );
}

function EditableTitle({ run, title, onChanged }: { run: string; title: string; onChanged: () => void }) {
  return (
    <span className="group flex min-w-0 items-center gap-1">
      <span className="min-w-0 flex-1">
        <InlineText
          as="h1"
          value={title}
          ariaLabel="Scan title"
          truncate
          title="Rename"
          className="text-lg font-semibold leading-7 text-white"
          onSave={async (next) => {
            const result = await renameScan(run, next);
            if (!result.ok) return result.error ?? "Not renamed.";
            onChanged();
            return true;
          }}
        />
      </span>
      <Pencil
        className="h-3.5 w-3.5 flex-shrink-0 text-[#555] opacity-0 transition-opacity group-hover:opacity-100"
        aria-hidden="true"
      />
    </span>
  );
}

function LabChip({
  lab,
  preparing,
}: {
  lab: NonNullable<NonNullable<RunWebInfo["job"]>["lab"]>;
  preparing: boolean;
}) {
  const [open, setOpen] = useState(false);
  const slots = Object.entries(lab.slots);
  return (
    <span className="relative flex items-center gap-2">
      <span className="text-[#3a3a3a]">·</span>
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="inline-flex items-center gap-1 rounded-full border border-emerald-500/25 bg-emerald-500/[0.06] px-2 py-px text-[11px] text-emerald-300 hover:border-emerald-500/50"
      >
        <FlaskConical className="h-3 w-3" aria-hidden="true" />
        {LAB_KIND[lab.kind] ?? lab.kind} · {lab.project_name}
        {preparing && <span className="text-amber-300"> · starting</span>}
      </button>
      {open && (
        <span className="animate-pop-in absolute left-3 top-6 z-40 w-max max-w-[32rem] rounded-lg border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 font-mono text-[11px] leading-5 text-[#999] shadow-2xl">
          {slots.map(([slot, sha]) => (
            <span key={slot} className="block">
              {slot} {sha.slice(0, 10)}
              {lab.urls[slot] ? <span className="text-sky-300"> {lab.urls[slot]}</span> : " (source)"}
            </span>
          ))}
        </span>
      )}
    </span>
  );
}

/**
 * Compact segmented tabs, sized to sit beside the scan's actions. The active
 * highlight slides between tabs rather than jumping.
 */
export function ScanTabs<T extends string>({
  tabs,
  active,
  onSelect,
}: {
  tabs: { id: T; label: string; count?: number; live?: boolean }[];
  active: T;
  onSelect: (id: T) => void;
}) {
  const nav = useRef<HTMLElement>(null);
  const [pill, setPill] = useState<{ left: number; width: number } | null>(null);
  const shape = tabs.map((t) => `${t.id}:${t.count ?? ""}:${t.live ? 1 : 0}`).join("|");
  useLayoutEffect(() => {
    const el = nav.current?.querySelector<HTMLElement>('[aria-selected="true"]');
    setPill(el ? { left: el.offsetLeft, width: el.offsetWidth } : null);
  }, [active, shape]);
  // The first placement appears in place; later moves slide.
  const placed = useRef(false);
  const animate = placed.current;
  if (pill) placed.current = true;

  return (
    <nav
      ref={nav}
      role="tablist"
      className="relative flex h-7 items-center gap-0.5 rounded-lg border border-[#262626] bg-[#0a0a0a] p-0.5"
    >
      {pill && (
        <span
          aria-hidden="true"
          className={cn(
            "absolute inset-y-0.5 rounded-md bg-white/[0.1]",
            animate && "transition-[left,width] duration-200 ease-[cubic-bezier(0.16,1,0.3,1)]"
          )}
          style={{ left: pill.left, width: pill.width }}
        />
      )}
      {tabs.map((t) => {
        const on = t.id === active;
        return (
          <button
            key={t.id}
            role="tab"
            aria-selected={on}
            onClick={() => onSelect(t.id)}
            className={cn(
              "press relative flex h-full items-center gap-1.5 rounded-md px-2.5 text-xs font-medium",
              on ? "text-white" : "text-[#888] hover:bg-white/[0.04] hover:text-[#ddd]"
            )}
          >
            {t.live && <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" aria-label="live" />}
            {t.label}
            {t.count != null && t.count > 0 && (
              <span className={cn("text-[10.5px] tabular-nums", on ? "text-[#bbb]" : "text-[#666]")}>{t.count}</span>
            )}
          </button>
        );
      })}
    </nav>
  );
}
