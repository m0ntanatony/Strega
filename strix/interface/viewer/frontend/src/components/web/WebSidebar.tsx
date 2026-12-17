import { useEffect, useMemo, useRef, useState } from "react";
import {
  Copy,
  Download,
  FlaskConical,
  LogOut,
  MoreHorizontal,
  Pencil,
  Play,
  Plus,
  RotateCw,
  ScrollText,
  Search,
  LayoutDashboard,
  Settings,
  ShieldAlert,
  Square,
  Trash2,
} from "lucide-react";
import {
  deleteScan,
  downloadUrl,
  renameScan,
  resumeScan,
  retryScan,
  stopScan,
  type ActionResult,
  type LabRunMeta,
  type PendingJob,
  type RunListEntry,
  type RunsPayload,
} from "@/data/serverSource";
import { runTitle } from "@/lib/target-utils";
import { cn } from "@/lib/utils";
import { MenuDivider, MenuItem, Popover } from "@/components/web/Menu";
import { InlineText } from "@/components/ui/InlineText";
import { ScanStatusIcon } from "@/components/web/ScanStatusIcon";

/**
 * Web UI left rail, laid out like a chat app: "New scan" on top, every scan as
 * a conversation (newest first, running ones pinned), settings and the signed-in
 * user at the bottom. Selecting a scan opens it in the main pane.
 */

interface Item {
  name: string;
  title: string;
  subtitle: string;
  when: string | null;
  state: "running" | "starting" | "failed" | "done" | "stopped";
  counts: { critical: number; high: number; medium: number; low: number } | null;
  lab: string | null;
  /** Has run data (run.json); a job that never started has only a log. */
  hasData: boolean;
  /** A process for it is alive (running, starting, or bringing a lab app up). */
  live: boolean;
  resumable: boolean;
}

const LAB_KIND: Record<string, string> = {
  one_day: "1-day",
  zero_day: "0-day",
  watch_diff: "commit review",
  silent_fix: "silent fix",
};

function labLabel(lab: LabRunMeta | null | undefined): string | null {
  return lab ? `lab ${LAB_KIND[lab.kind] ?? lab.kind}` : null;
}

function timeAgo(iso: string | null): string | null {
  if (!iso) return null;
  const d = new Date(iso.trim().replace(" UTC", "Z").replace(" ", "T"));
  if (Number.isNaN(d.getTime())) return null;
  const mins = Math.floor((Date.now() - d.getTime()) / 60000);
  if (mins < 1) return "now";
  if (mins < 60) return `${mins}m`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d`;
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

/** What the goals loop says, when it says something the status does not. */
function goalNote(run: RunListEntry): string | null {
  const goals = run.goals;
  if (!goals || goals.total === 0) return null;
  const open = goals.total - goals.met;
  if (goals.state === "stopped" && open > 0) return `gave up · ${open} goal${open === 1 ? "" : "s"} open`;
  if (goals.state === "paused") return `goals paused · ${goals.met}/${goals.total}`;
  if (goals.state === "reached") return `goals met · ${goals.met}/${goals.total}`;
  if (goals.state === "pursuing" || goals.state === "judging") return `goals ${goals.met}/${goals.total}`;
  return null;
}

function fromRun(run: RunListEntry): Item {
  const state: Item["state"] = run.active
    ? "running"
    : run.status === "completed"
      ? "done"
      : run.status === "failed"
        ? "failed"
        : run.finished
          ? "stopped"
          : "running";
  return {
    name: run.name,
    title: run.title || runTitle(run.target, run.name),
    // A scan that "completed" with goals still open looks done and is not:
    // that is the line the operator most needs and least sees.
    subtitle:
      goalNote(run) ??
      [run.scan_mode, run.active ? "running" : run.status].filter(Boolean).join(" · "),
    when: run.start_time,
    state: run.goals?.state === "stopped" && run.goals.total > run.goals.met ? "stopped" : state,
    counts: run.severity_counts,
    lab: labLabel(run.lab),
    hasData: true,
    live: !!run.active,
    resumable: !!run.resumable,
  };
}

function fromPending(job: PendingJob): Item {
  return {
    name: job.name,
    title: job.title || runTitle(job.target, job.name),
    subtitle:
      job.state === "preparing"
        ? "bringing the lab app up…"
        : job.active
          ? "starting…"
          : job.state === "stopped"
            ? "cancelled"
            : job.error
              ? `failed: ${job.error}`
              : `failed to start${job.exit_code != null ? ` (exit ${job.exit_code})` : ""}`,
    when: job.started_at,
    state: job.active ? "starting" : job.state === "stopped" ? "stopped" : "failed",
    counts: null,
    lab: labLabel(job.lab),
    hasData: false,
    live: job.active,
    resumable: false,
  };
}

export default function WebSidebar({
  runs,
  activeRun,
  newScanActive,
  settingsActive,
  labActive,
  username,
  onSelectRun,
  onNewScan,
  onSettings,
  onLab,
  onDashboard,
  dashboardActive,
  onCves,
  cvesActive,
  onLogout,
  onChanged,
  onOpenLog,
  onDeleted,
}: {
  runs: RunsPayload | null;
  activeRun: string | null;
  newScanActive: boolean;
  settingsActive: boolean;
  labActive: boolean;
  username: string | null;
  onSelectRun: (name: string) => void;
  onNewScan: () => void;
  onSettings: () => void;
  onLab: () => void;
  onDashboard: () => void;
  dashboardActive: boolean;
  onCves: () => void;
  cvesActive: boolean;
  onLogout: () => void;
  /** A row action changed a scan: refresh the list (and the open scan). */
  onChanged: () => void;
  onOpenLog: (name: string) => void;
  onDeleted: (name: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  useEffect(() => {
    if (!notice) return;
    const id = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(id);
  }, [notice]);

  const actions: RowActions = {
    open: onSelectRun,
    openLog: onOpenLog,
    run: async (fn, after) => {
      const result = await fn();
      if (!result.ok) {
        setNotice(readable(result.error));
        return;
      }
      after?.(result);
      onChanged();
    },
    deleted: onDeleted,
  };

  const items = useMemo(() => {
    const all = [...(runs?.pending ?? []).map(fromPending), ...(runs?.runs ?? []).map(fromRun)];
    const q = query.trim().toLowerCase();
    const filtered = q
      ? all.filter((i) => i.title.toLowerCase().includes(q) || i.name.toLowerCase().includes(q))
      : all;
    const live = filtered.filter((i) => i.state === "running" || i.state === "starting");
    const rest = filtered.filter((i) => !(i.state === "running" || i.state === "starting"));
    return { live, rest };
  }, [runs, query]);

  return (
    <aside className="sticky top-0 hidden h-screen w-[280px] flex-shrink-0 flex-col border-r border-white/[0.08] bg-[#050505] lg:flex">
      <div className="flex items-center gap-2 px-4 pt-4 pb-3">
        <img src="./logo.png" alt="" className="h-7 w-9 object-cover" />
        <span className="text-[15px] font-semibold text-white">Strega</span>
        <span className="rounded bg-white/[0.08] px-1.5 py-0.5 text-[10px] font-medium text-[#888]" title="A home-lab fork of Strix">Strix</span>
      </div>

      <div className="px-3">
        <button
          onClick={onNewScan}
          className={cn(
            "press flex w-full items-center gap-2 rounded-lg border px-3 py-2 text-sm font-medium",
            newScanActive
              ? "border-white/30 bg-white/[0.1] text-white"
              : "border-white/[0.12] text-[#ddd] hover:bg-white/[0.06]"
          )}
        >
          <Plus className="h-4 w-4" /> New scan
        </button>
        <button
          onClick={onDashboard}
          className={cn(
            "mt-2 flex w-full items-center gap-2 rounded-md px-3 py-2 text-[13px] transition-colors",
            dashboardActive
              ? "bg-white/[0.1] text-white"
              : "text-[#999] hover:bg-white/[0.06] hover:text-white"
          )}
        >
          <LayoutDashboard className="h-4 w-4" /> Overview
        </button>
        <div className="px-3 pb-1 pt-3 text-[11px] font-medium uppercase tracking-wide text-[#555]">
          Library
        </div>
        <button
          onClick={onCves}
          className={cn(
            "flex w-full items-center gap-2 rounded-md px-3 py-2 text-[13px] transition-colors",
            cvesActive
              ? "bg-white/[0.1] text-white"
              : "text-[#999] hover:bg-white/[0.06] hover:text-white"
          )}
        >
          <ShieldAlert className="h-4 w-4" /> CVE tracker
        </button>
        <button
          onClick={onLab}
          className={cn(
            "flex w-full items-center gap-2 rounded-md px-3 py-2 text-[13px] transition-colors",
            labActive ? "bg-white/[0.1] text-white" : "text-[#999] hover:bg-white/[0.06] hover:text-white"
          )}
        >
          <FlaskConical className="h-4 w-4" /> Research lab
        </button>
        <div className="relative mt-3">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#555]" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search scans"
            className="w-full rounded-lg border border-white/[0.08] bg-transparent py-1.5 pl-8 pr-2 text-[13px] text-white outline-none placeholder:text-[#555] focus:border-white/20"
          />
        </div>
      </div>

      <nav className="mt-3 flex-1 overflow-y-auto px-2 pb-4 scrollbar-thin">
        {items.live.length > 0 && <Section label="Running now" />}
        {items.live.map((item) => (
          <Row key={item.name} item={item} active={item.name === activeRun} actions={actions} />
        ))}
        {items.rest.length > 0 && <Section label="Scans" />}
        {items.rest.map((item) => (
          <Row key={item.name} item={item} active={item.name === activeRun} actions={actions} />
        ))}
        {runs && items.live.length + items.rest.length === 0 && (
          <p className="px-3 py-6 text-center text-xs text-[#555]">
            {query ? "No matching scans." : "No scans yet."}
          </p>
        )}
      </nav>

      {notice && (
        <p role="alert" className="mx-3 mb-2 rounded-md border border-red-500/30 bg-red-500/10 px-2.5 py-1.5 text-[12px] text-red-300">
          {notice}
        </p>
      )}

      <div className="border-t border-white/[0.08] p-2">
        <button
          onClick={onSettings}
          className={cn(
            "flex w-full items-center gap-2 rounded-md px-3 py-2 text-[13px] transition-colors",
            settingsActive ? "bg-white/[0.1] text-white" : "text-[#999] hover:bg-white/[0.06] hover:text-white"
          )}
        >
          <Settings className="h-4 w-4" /> Settings
          {runs?.update_available && (
            <span className="ml-auto flex items-center gap-1.5 text-[11px] text-sky-300" title="A newer Strega version is available (Settings → Version)">
              <span className="h-1.5 w-1.5 rounded-full bg-sky-400" aria-hidden="true" />
              Update
            </span>
          )}
        </button>
        <div className="flex items-center gap-2 px-3 py-2">
          <span className="flex h-5 w-5 items-center justify-center rounded-full bg-gradient-to-br from-emerald-400 to-cyan-500 text-[9px] font-semibold text-white">
            {(username ?? "A")[0]?.toUpperCase()}
          </span>
          <span className="flex-1 truncate text-[13px] text-[#ccc]">{username ?? "admin"}</span>
          <button
            onClick={onLogout}
            title="Sign out"
            aria-label="Sign out"
            className="-mr-1 rounded-md p-1.5 text-[#666] transition-colors hover:bg-white/[0.06] hover:text-red-400"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </aside>
  );
}

function Section({ label }: { label: string }) {
  return <div className="px-3 pb-1 pt-3 text-[11px] font-medium uppercase tracking-wide text-[#555]">{label}</div>;
}

interface RowActions {
  open: (name: string) => void;
  openLog: (name: string) => void;
  run: (fn: () => Promise<ActionResult>, after?: (result: ActionResult) => void) => Promise<void>;
  deleted: (name: string) => void;
}

function readable(error: string | undefined): string {
  if (!error) return "That did not work.";
  return error.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
}

function Row({ item, active, actions }: { item: Item; active: boolean; actions: RowActions }) {
  const ago = timeAgo(item.when);
  const sev = item.counts;
  const [menu, setMenu] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const anchor = useRef<HTMLButtonElement>(null);

  const rename = async (title: string) => {
    const result = await renameScan(item.name, title);
    if (!result.ok) return readable(result.error);
    void actions.run(async () => result);
    return true;
  };

  const choose = (fn: () => void) => () => {
    setMenu(false);
    fn();
  };

  return (
    <div
      className={cn(
        "animate-entry-in group relative flex w-full items-start gap-2.5 rounded-lg px-3 py-2 transition-colors",
        active ? "bg-white/[0.1]" : "hover:bg-white/[0.05]"
      )}
    >
      <ScanStatusIcon state={item.state} className="mt-[3px]" />
      <div
        role="button"
        tabIndex={renaming ? -1 : 0}
        onClick={() => !renaming && actions.open(item.name)}
        onKeyDown={(e) => {
          if (!renaming && (e.key === "Enter" || e.key === " ")) {
            e.preventDefault();
            actions.open(item.name);
          }
        }}
        className="min-w-0 flex-1 cursor-pointer text-left outline-none"
      >
        <span className="flex items-baseline gap-2">
          <span className="min-w-0 flex-1">
            <InlineText
              value={item.title}
              onSave={rename}
              ariaLabel="Scan title"
              editing={renaming}
              onEditingChange={setRenaming}
              activateOnClick={false}
              truncate
              title={item.title}
              className={cn("text-[13px] font-medium leading-5", active ? "text-white" : "text-[#ddd]")}
            />
          </span>
          {ago && (
            <span
              className={cn(
                "flex-shrink-0 text-[11px] text-[#555] group-hover:invisible",
                (menu || active || renaming) && "invisible",
                "[@media(hover:none)]:invisible"
              )}
            >
              {ago}
            </span>
          )}
        </span>
        <span className="mt-0.5 flex items-center gap-2">
          {item.lab && (
            <span className="flex-shrink-0 rounded bg-emerald-500/10 px-1 text-[10px] text-emerald-300">{item.lab}</span>
          )}
          <span className="flex-1 truncate text-[11px] capitalize text-[#666]">{item.subtitle}</span>
          {sev && (
            <span className="flex flex-shrink-0 items-center gap-1.5 text-[10px] tabular-nums">
              {sev.critical > 0 && <span className="text-red-500">{sev.critical}C</span>}
              {sev.high > 0 && <span className="text-orange-500">{sev.high}H</span>}
              {sev.medium > 0 && <span className="text-yellow-500">{sev.medium}M</span>}
              {sev.low > 0 && <span className="text-blue-400">{sev.low}L</span>}
            </span>
          )}
        </span>
      </div>
      {!renaming && (
        <button
          ref={anchor}
          onClick={() => setMenu(!menu)}
          aria-label={`Actions for ${item.title}`}
          aria-haspopup="menu"
          aria-expanded={menu}
          className={cn(
            "absolute right-2 top-1.5 rounded-md p-1 text-[#888] transition-opacity hover:bg-white/[0.1] hover:text-white",
            menu || active ? "opacity-100" : "opacity-0 focus:opacity-100 group-hover:opacity-100",
            "[@media(hover:none)]:opacity-100"
          )}
        >
          <MoreHorizontal className="h-4 w-4" />
        </button>
      )}
      {menu && (
        <Popover anchor={anchor} onClose={() => setMenu(false)} width={210}>
          <MenuItem icon={ScrollText} label="Process log" onClick={choose(() => actions.openLog(item.name))} />
          <MenuItem icon={Pencil} label="Rename" onClick={choose(() => setRenaming(true))} />
          <MenuItem
            icon={Copy}
            label="Copy run name"
            onClick={choose(() => void navigator.clipboard?.writeText(item.name))}
          />
          {item.hasData && (
            <MenuItem
              icon={Download}
              label="Download report"
              onClick={choose(() => window.open(downloadUrl(item.name, "md"), "_blank", "noopener"))}
            />
          )}
          <MenuDivider />
          {item.live ? (
            <MenuItem
              icon={Square}
              label={item.state === "starting" ? "Cancel" : "Stop"}
              onClick={choose(() => void actions.run(() => stopScan(item.name)))}
            />
          ) : (
            <>
              {item.resumable && (
                <MenuItem
                  icon={Play}
                  label="Resume"
                  onClick={choose(() => void actions.run(() => resumeScan(item.name)))}
                />
              )}
              {(item.state === "failed" || item.state === "stopped") && (
                <MenuItem
                  icon={RotateCw}
                  label="Retry from scratch"
                  onClick={choose(
                    () =>
                      void actions.run(
                        () => retryScan(item.name),
                        (result) => {
                          const next = result.ok ? result.data.run : null;
                          if (typeof next === "string") actions.open(next);
                        }
                      )
                  )}
                />
              )}
            </>
          )}
          <MenuDivider />
          <MenuItem
            icon={Trash2}
            label="Delete"
            danger
            disabled={item.live}
            hint={item.live ? "stop it first" : undefined}
            onClick={choose(() => {
              if (!window.confirm(`Delete "${item.title}" with its results and log? This cannot be undone.`)) return;
              void actions.run(() => deleteScan(item.name), () => actions.deleted(item.name));
            })}
          />
        </Popover>
      )}
    </div>
  );
}
