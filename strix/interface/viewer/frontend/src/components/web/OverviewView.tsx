/**
 * The Overview: what happened while nobody was watching.
 *
 * The dashboard this replaces answered questions that suit a scanner somebody
 * sits in front of — a security score, a fix rate, a count of scans. An
 * instance that works on its own and is looked at once a day or once a week
 * needs four answers instead: what needs me, what did the three modes do, what
 * did it cost, and what is coming.
 *
 * Nothing here decides anything: every number comes from the server's single
 * /api/overview call, which reads the records the rest of the server already
 * keeps.
 */
import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckSquare,
  Clock,
  FlaskConical,
  RotateCcw,
  Target,
  XCircle,
} from "lucide-react";

import {
  dismissNeedsYou,
  fetchOverview,
  resumeScan,
  saveOverviewPrefs,
  type ComingUp,
  type NeedsYou,
  type OverviewFinding,
  type OverviewMode,
  type OverviewPayload,
} from "@/data/serverSource";

/**
 * The window the whole page answers for.
 *
 * Deliberately not "since your last visit": more than one person reads an
 * instance, and a mark that moves when anybody opens the page hides from the
 * second reader exactly what the first came to see. These are rolling, so
 * they mean the same thing in any timezone and however often they are read.
 */
const PERIODS: { key: string; label: string; said: string }[] = [
  { key: "1d", label: "24 hours", said: "the last 24 hours" },
  { key: "7d", label: "7 days", said: "the last 7 days" },
  { key: "30d", label: "30 days", said: "the last 30 days" },
];

const MODES: { key: string; label: string; what: string; icon: typeof Target }[] = [
  {
    key: "active",
    label: "Active scans",
    what: "Pentest and bug bounty · started by you",
    icon: Target,
  },
  {
    key: "zero_day",
    label: "0-lab",
    what: "New high and critical bugs · you approve targets",
    icon: FlaskConical,
  },
  {
    key: "one_day",
    label: "1-lab",
    what: "Reproduce CVEs and break their fixes · you approve",
    icon: RotateCcw,
  },
];

const TONE_ICON: Record<string, typeof AlertTriangle> = {
  info: CheckSquare,
  warn: AlertTriangle,
  bad: XCircle,
};

const TONE_CLASS: Record<string, string> = {
  info: "bg-[rgba(147,197,253,0.08)] text-[#93c5fd]",
  warn: "bg-[rgba(251,191,36,0.08)] text-[#fbbf24]",
  bad: "bg-[rgba(248,113,113,0.08)] text-[#f87171]",
};

/** Money in dollars, usage in tokens — never the two mixed. */
function amount(value: number, unit: string): string {
  if (unit === "tokens") {
    if (value >= 1_000_000) return (value / 1_000_000).toFixed(1) + "M";
    if (value >= 1_000) return Math.round(value / 1_000) + "k";
    return String(Math.round(value));
  }
  return "$" + value.toFixed(2);
}

function ago(iso: string): string {
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "";
  const mins = Math.max(0, Math.round((Date.now() - then) / 60000));
  if (mins < 60) return mins + "m";
  const hours = Math.round(mins / 60);
  if (hours < 48) return hours + "h";
  return Math.round(hours / 24) + "d";
}

function when(iso: string): string {
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return "";
  const soon = at.getTime() - Date.now() < 24 * 3600 * 1000;
  return soon
    ? at.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : at.toLocaleDateString([], { weekday: "short" });
}

const SEVERITY_CLASS: Record<string, string> = {
  critical: "bg-[rgba(248,113,113,0.1)] text-[#f87171]",
  high: "bg-[rgba(251,191,36,0.1)] text-[#fbbf24]",
  medium: "bg-[rgba(234,179,8,0.1)] text-[#eab308]",
  low: "bg-white/[0.06] text-[#aaa]",
};

function Card({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section
      className={
        "rounded-xl border border-white/[0.08] bg-[#0a0a0a] " + className
      }
    >
      {children}
    </section>
  );
}

function CardHead({
  title,
  right,
}: {
  title: React.ReactNode;
  right?: React.ReactNode;
}) {
  return (
    <header className="flex items-center justify-between border-b border-white/[0.05] px-4 py-3.5">
      <div className="flex items-center gap-2 text-[13px] font-medium text-[#ededed]">{title}</div>
      {right}
    </header>
  );
}

function Segmented({
  options,
  value,
  onChange,
  small = false,
}: {
  options: { key: string; label: string }[];
  value: string;
  onChange: (key: string) => void;
  small?: boolean;
}) {
  return (
    <div className="flex gap-0.5 rounded-lg border border-white/[0.08] p-0.5">
      {options.map((option) => (
        <button
          key={option.key}
          type="button"
          onClick={() => onChange(option.key)}
          className={
            (small ? "px-2.5 py-1 text-[11.5px] " : "px-3 py-1.5 text-[12px] ") +
            "rounded-md transition-colors " +
            (option.key === value
              ? "bg-white/[0.08] text-[#ededed]"
              : "text-[#777] hover:text-[#aaa]")
          }
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

/** The one thing to read first: what cannot go further without you. */
function NeedsYouCard({
  items,
  onAct,
  onResume,
  onDismiss,
}: {
  items: NeedsYou[];
  onAct: (item: NeedsYou) => void;
  onResume: (item: NeedsYou) => Promise<void>;
  onDismiss: (item: NeedsYou) => Promise<void>;
}) {
  const [busy, setBusy] = useState("");
  const run = async (key: string, work: () => Promise<void>) => {
    setBusy(key);
    try {
      await work();
    } finally {
      setBusy("");
    }
  };
  if (!items.length) return null;
  return (
    <Card>
      <CardHead
        title={
          <>
            Needs you
            <span className="rounded-full bg-[rgba(251,191,36,0.12)] px-1.5 text-[11px] text-[#fbbf24]">
              {items.length}
            </span>
          </>
        }
      />
      <div className="max-h-[32vh] overflow-y-auto">
        {items.map((item, index) => {
          const Icon = TONE_ICON[item.tone] ?? AlertTriangle;
          return (
            <div
              key={item.kind + index}
              className="flex items-center gap-3.5 border-t border-white/[0.05] px-4 py-3 first:border-t-0"
            >
              <span
                className={
                  "grid h-[30px] w-[30px] shrink-0 place-items-center rounded-lg " +
                  (TONE_CLASS[item.tone] ?? TONE_CLASS.warn)
                }
              >
                <Icon className="h-4 w-4" />
              </span>
              <div className="min-w-0 flex-1">
                <p className="truncate text-[13px] text-[#ededed]">{item.title}</p>
                <p className="truncate text-[12px] text-[#777]">{item.detail}</p>
              </div>
              {item.resumable && item.run && (
                <button
                  type="button"
                  disabled={busy !== ""}
                  onClick={() => void run("resume" + item.key, () => onResume(item))}
                  className="shrink-0 rounded-lg border border-white/[0.08] bg-white/[0.03] px-2.5 py-1.5 text-[12px] text-[#ededed] hover:bg-white/[0.06] disabled:opacity-40"
                >
                  {busy === "resume" + item.key ? "Resuming…" : "Resume"}
                </button>
              )}
              {item.action && (
                <button
                  type="button"
                  onClick={() => onAct(item)}
                  className="shrink-0 rounded-lg border border-white/[0.08] bg-white/[0.03] px-2.5 py-1.5 text-[12px] text-[#ededed] hover:bg-white/[0.06]"
                >
                  {item.kind === "suggestions" ? "Review" : "Open"}
                </button>
              )}
              {item.key && (
                <button
                  type="button"
                  title="Put it away until it happens again"
                  disabled={busy !== ""}
                  onClick={() => void run("dismiss" + item.key, () => onDismiss(item))}
                  className="shrink-0 rounded-lg px-2 py-1.5 text-[12px] text-[#777] hover:text-[#ededed] disabled:opacity-40"
                >
                  Dismiss
                </button>
              )}
            </div>
          );
        })}
      </div>
    </Card>
  );
}

/** Spend for the chosen period, and the month against its limit. */
type PrefChanges = {
  unit?: string;
  period?: string;
  limit?: number | null;
  limit_unit?: string;
};

function CostCard({
  payload,
  onPrefs,
}: {
  payload: OverviewPayload;
  onPrefs: (changes: PrefChanges) => void;
}) {
  const spend = payload.spend;
  const unit = spend.unit;
  const limit = spend.limit;
  const used = limit ? Math.min(100, (spend.month_total / limit.amount) * 100) : 0;
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  return (
    <Card className="h-full px-4 py-4">
      <div className="mb-3.5 flex items-center justify-between">
        <span className="text-[13px] font-medium text-[#ededed]">Cost</span>
        <Segmented
          small
          options={[
            { key: "usd", label: "USD" },
            { key: "tokens", label: "Tokens" },
          ]}
          value={unit}
          onChange={(key) => onPrefs({ unit: key })}
        />
      </div>
      <p className="text-[30px] font-[550] tracking-[-0.02em] text-[#ededed] tabular-nums">
        {amount(spend.period_total, unit)}{" "}
        <span className="text-[14px] font-normal tracking-normal text-[#777]">
          {PERIODS.find((p) => p.key === spend.period)?.label}
        </span>
      </p>
      <div className="mt-3">
        {MODES.map((mode) => (
          <div
            key={mode.key}
            className="flex items-center gap-2 border-t border-white/[0.05] py-1.5 text-[12.5px] text-[#aaa] first:border-t-0"
          >
            {mode.label}
            <span className="ml-auto tabular-nums text-[#ededed]">
              {amount(spend.period_by_mode[mode.key] ?? 0, unit)}
            </span>
          </div>
        ))}
      </div>
      <div className="mt-3 border-t border-white/[0.08] pt-3">
        <div className="flex justify-between text-[12.5px] text-[#aaa]">
          <span>{new Date(payload.now).toLocaleDateString([], { month: "long" })}</span>
          <span className="tabular-nums">
            <b className="font-medium text-[#ededed]">{amount(spend.month_total, unit)}</b>
            {limit ? " of " + amount(limit.amount, limit.unit) : ""}
          </span>
        </div>
        <div className="my-2 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
          <span
            className={
              "block h-full " + (spend.reached ? "bg-[#f87171]" : "bg-[#ededed]")
            }
            style={{ width: used + "%" }}
          />
        </div>
        {editing ? (
          <form
            className="flex items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              const value = Number(draft.replace(/[\s,$]/g, ""));
              onPrefs({ limit: value > 0 ? value : null, limit_unit: unit });
              setEditing(false);
            }}
          >
            <input
              autoFocus
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              inputMode="decimal"
              placeholder={unit === "usd" ? "Monthly limit in USD" : "Monthly limit in tokens"}
              className="min-w-0 flex-1 rounded-md border border-white/[0.1] bg-black px-2 py-1 text-[12px] text-[#ededed] tabular-nums outline-none focus:border-white/30"
            />
            <button type="submit" className="text-[12px] text-[#ededed] hover:text-white">
              Save
            </button>
            <button
              type="button"
              onClick={() => setEditing(false)}
              className="text-[12px] text-[#777] hover:text-[#aaa]"
            >
              Cancel
            </button>
          </form>
        ) : (
          <p className="flex flex-wrap items-baseline gap-x-2 text-[12px] text-[#777]">
            <span>
              {limit
                ? "On pace for " +
                  amount(spend.projection, unit) +
                  " · nothing new starts past " +
                  amount(limit.amount, limit.unit)
                : "No limit — the lab runs as much as it needs."}
            </span>
            <button
              type="button"
              onClick={() => {
                setDraft(limit && limit.unit === unit ? String(limit.amount) : "");
                setEditing(true);
              }}
              className="text-[#aaa] underline-offset-2 hover:text-[#ededed] hover:underline"
            >
              {limit ? "Change" : "Set a limit"}
            </button>
            {limit && (
              <button
                type="button"
                onClick={() => onPrefs({ limit: null })}
                className="text-[#aaa] underline-offset-2 hover:text-[#ededed] hover:underline"
              >
                Remove
              </button>
            )}
          </p>
        )}
      </div>
    </Card>
  );
}

function ModeCard({
  mode,
  data,
}: {
  mode: (typeof MODES)[number];
  data: OverviewMode | undefined;
}) {
  const Icon = mode.icon;
  const counts =
    mode.key === "one_day"
      ? [
          { v: data?.reproduced ?? 0, k: "Reproduced" },
          { v: data?.reopened ?? 0, k: "Reopened", tone: "text-[#c4b5fd]" },
        ]
      : [
          { v: data?.findings ?? 0, k: mode.key === "active" ? "Findings" : "New bugs" },
          { v: data?.runs ?? 0, k: mode.key === "active" ? "Scans" : "Runs" },
        ];
  return (
    <Card className="h-full">
      <header className="flex items-center justify-between px-4 pb-1.5 pt-3.5">
        <div className="flex items-center gap-2 text-[13px] font-medium text-[#ededed]">
          <Icon className="h-4 w-4" />
          {mode.label}
        </div>
        {data?.running ? (
          <span className="flex items-center gap-1.5 rounded-full bg-[rgba(147,197,253,0.08)] px-2 py-0.5 text-[11px] text-[#93c5fd]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#93c5fd]" />
            {data.running} running
          </span>
        ) : (
          <span className="rounded-full bg-white/[0.04] px-2 py-0.5 text-[11px] text-[#777]">
            idle
          </span>
        )}
      </header>
      <p className="px-4 text-[12px] text-[#777]">{mode.what}</p>
      <div className="flex px-4 pb-3 pt-3.5">
        {counts.map((count) => (
          <div key={count.k} className="flex-1">
            <p
              className={
                "text-[22px] font-[550] tracking-[-0.02em] tabular-nums " +
                (count.tone ?? "text-[#ededed]")
              }
            >
              {count.v}
            </p>
            <p className="mt-0.5 text-[11px] text-[#777]">{count.k}</p>
          </div>
        ))}
      </div>
    </Card>
  );
}

function FindingsCard({
  findings,
  onOpen,
  onOpenFinding,
  onOpenRun,
}: {
  findings: OverviewFinding[];
  onOpen: () => void;
  /** Open one finding's folder: the exploit, its evidence, the check. */
  onOpenFinding?: (path: string) => void;
  /** Open an active scan at its Issues tab. */
  onOpenRun?: (run: string, finding: string) => void;
}) {
  const openable = (f: OverviewFinding) => Boolean(f.path || f.run);
  const open = (f: OverviewFinding) => {
    if (f.path) onOpenFinding?.(f.path);
    else if (f.run) onOpenRun?.(f.run, f.id);
  };
  return (
    <Card className="flex flex-col xl:h-full xl:min-h-0">
      <CardHead
        title="New findings"
        right={
          <button
            type="button"
            onClick={onOpen}
            className="text-[12px] text-[#777] hover:text-[#aaa]"
          >
            All exploits ›
          </button>
        }
      />
      {findings.length === 0 ? (
        <p className="px-4 py-6 text-center text-[13px] text-[#777]">
          Nothing found in this window.
        </p>
      ) : (
        <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden">
        <table className="w-full table-fixed border-collapse">
          <thead className="sticky top-0 z-10 bg-[#0a0a0a]">
            <tr className="text-left text-[11px] font-medium text-[#525252]">
              <th className="w-[84px] border-b border-white/[0.05] px-4 py-2.5">Severity</th>
              <th className="border-b border-white/[0.05] px-4 py-2.5">Finding</th>
              <th className="w-[132px] border-b border-white/[0.05] px-4 py-2.5">Status</th>
              <th className="w-[68px] border-b border-white/[0.05] px-4 py-2.5">When</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((finding) => (
              <tr
                key={(finding.run ?? "") + finding.id}
                tabIndex={openable(finding) ? 0 : undefined}
                role={openable(finding) ? "button" : undefined}
                title={
                  finding.path
                    ? "Open the exploit and its evidence"
                    : finding.run
                      ? "Open the scan's issue"
                      : undefined
                }
                onClick={() => openable(finding) && open(finding)}
                onKeyDown={(event) => {
                  if (openable(finding) && (event.key === "Enter" || event.key === " ")) {
                    event.preventDefault();
                    open(finding);
                  }
                }}
                className={
                  openable(finding)
                    ? "cursor-pointer outline-none transition-colors hover:bg-white/[0.03] focus-visible:bg-white/[0.05]"
                    : ""
                }
              >
                <td className="border-b border-white/[0.05] px-4 py-3 align-top">
                  <span
                    className={
                      "inline-block rounded px-1.5 py-0.5 text-[11px] font-medium capitalize " +
                      (SEVERITY_CLASS[finding.severity] ?? SEVERITY_CLASS.low)
                    }
                  >
                    {finding.severity || "unrated"}
                  </span>
                </td>
                <td className="border-b border-white/[0.05] px-4 py-3">
                  <p className="truncate text-[13px] text-[#ededed]">{finding.title}</p>
                  <p className="truncate text-[12px] text-[#777]">
                    <span className="font-mono text-[12px] text-[#aaa]">{finding.id}</span>
                    {finding.target ? " · " + finding.target : ""}
                    {finding.bypass_of ? " · bypass of " + finding.bypass_of : ""}
                    {finding.classes.length ? " · " + finding.classes.join(", ") : ""}
                    <span className="ml-1.5 rounded border border-white/[0.08] px-1 py-px text-[10.5px] text-[#aaa]">
                      {finding.mode === "active"
                        ? "active"
                        : finding.mode === "one_day" || finding.bypass_of
                          ? "1-lab"
                          : "0-lab"}
                    </span>
                    {finding.reported && (
                      <span className="ml-1.5 rounded border border-[#34d399]/30 px-1 py-px text-[10.5px] text-[#34d399]">
                        reported
                      </span>
                    )}
                    {(finding.possible_duplicate_of ?? []).length > 0 && (
                      <span
                        className="ml-1.5 rounded border border-[#fbbf24]/30 px-1 py-px text-[10.5px] text-[#fbbf24]"
                        title={"Its report names " + (finding.possible_duplicate_of ?? []).join(", ")}
                      >
                        may be {(finding.possible_duplicate_of ?? [])[0]}
                      </span>
                    )}
                  </p>
                </td>
                <td className="border-b border-white/[0.05] px-4 py-3 align-top">
                  {finding.bypass_of ? (
                    <span className="flex items-center gap-1.5 whitespace-nowrap text-[12px] text-[#c4b5fd]">
                      <span className="h-1.5 w-1.5 rounded-full bg-[#c4b5fd]" />
                      Reopened
                    </span>
                  ) : finding.status === "reproduced" ? (
                    <span className="flex items-center gap-1.5 whitespace-nowrap text-[12px] text-[#34d399]">
                      <span className="h-1.5 w-1.5 rounded-full bg-[#34d399]" />
                      Reproduced
                    </span>
                  ) : finding.status === "failed" ? (
                    // A check that killed a claim is work done, not work missing.
                    <span className="flex items-center gap-1.5 whitespace-nowrap text-[12px] text-[#f87171]">
                      <span className="h-1.5 w-1.5 rounded-full bg-[#f87171]" />
                      Did not reproduce
                    </span>
                  ) : finding.mode === "active" ? (
                    <span className="flex items-center gap-1.5 whitespace-nowrap text-[12px] capitalize text-[#aaa]">
                      <span className="h-1.5 w-1.5 rounded-full bg-[#93c5fd]" />
                      {finding.status || "Open"}
                    </span>
                  ) : (
                    <span className="flex items-center gap-1.5 whitespace-nowrap text-[12px] text-[#777]">
                      <span className="h-1.5 w-1.5 rounded-full bg-[#525252]" />
                      Not yet checked
                    </span>
                  )}
                </td>
                <td className="border-b border-white/[0.05] px-4 py-3 align-top text-[12px] tabular-nums text-[#777]">
                  {ago(finding.at)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
    </Card>
  );
}

function ComingUpCard({
  rows,
  onOpenProject,
}: {
  rows: ComingUp[];
  onOpenProject?: (id: string) => void;
}) {
  return (
    <Card className="h-full">
      <CardHead
        title={
          <>
            <Clock className="h-4 w-4" />
            Coming up
          </>
        }
      />
      {rows.length === 0 ? (
        <p className="px-4 py-5 text-center text-[12.5px] text-[#777]">
          Nothing scheduled. Approve a suggestion to put something here.
        </p>
      ) : (
        rows.slice(0, 6).map((row, index) => (
          <button
            type="button"
            key={row.what + index}
            disabled={!row.project}
            onClick={() => row.project && onOpenProject?.(row.project)}
            className="flex w-full items-center gap-3 border-t border-white/[0.05] px-4 py-2.5 text-left text-[12.5px] first:border-t-0 enabled:hover:bg-white/[0.03]"
          >
            <span className="w-[56px] shrink-0 tabular-nums text-[#777]">{when(row.at)}</span>
            <span className="min-w-0 flex-1 truncate text-[#ededed]">{row.what}</span>
            <span className="shrink-0 text-[12px] text-[#777]">{row.every}</span>
          </button>
        ))
      )}
    </Card>
  );
}

export function OverviewView({
  onOpenResearch,
  onOpenFinding,
  onOpenCves,
  onOpenSettings,
  onOpenProject,
  onOpenRun,
}: {
  onOpenResearch: () => void;
  /** Open one finding's own folder in the research repository. */
  onOpenFinding?: (path: string) => void;
  onOpenCves: (id?: string) => void;
  onOpenSettings: () => void;
  onOpenProject?: (id: string) => void;
  /** Open a scan, optionally at one of its issues. */
  onOpenRun?: (run: string, finding?: string) => void;
}) {
  const [data, setData] = useState<OverviewPayload | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const payload = await fetchOverview();
      setData(payload);
      setError(null);
      return payload;
    } catch {
      setError("Could not load the overview.");
      return null;
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 10000);
    return () => window.clearInterval(timer);
  }, [load]);

  const onPrefs = useCallback(
    async (changes: PrefChanges) => {
      try {
        await saveOverviewPrefs(changes);
        await load();
      } catch {
        setError("Could not save that.");
      }
    },
    [load]
  );

  const onAct = useCallback(
    (item: NeedsYou) => {
      if (item.action === "research") onOpenResearch();
      else if (item.action === "cves") onOpenCves();
      else if (item.action === "settings") onOpenSettings();
      else if (item.action === "project" && item.project) onOpenProject?.(item.project);
      else if (item.action === "run" && item.run) onOpenRun?.(item.run);
      else if (item.action === "cve" && item.cve) onOpenCves(item.cve);
    },
    [onOpenCves, onOpenProject, onOpenResearch, onOpenSettings, onOpenRun]
  );
  const onResume = useCallback(
    async (item: NeedsYou) => {
      if (!item.run) return;
      const res = await resumeScan(item.run);
      if (!res.ok) setError(res.error);
      await load();
    },
    [load]
  );
  const onDismiss = useCallback(
    async (item: NeedsYou) => {
      if (!item.key) return;
      const res = await dismissNeedsYou(item.key);
      if (!res.ok) setError(res.error);
      await load();
    },
    [load]
  );

  if (!data) {
    return (
      <div className="px-10 py-8 text-[13px] text-[#777]">
        {error ?? "Loading the overview…"}
      </div>
    );
  }

  const said =
    PERIODS.find((p) => p.key === data.prefs.period)?.said ?? "the last 7 days";
  return (
    // On a wide screen the page is exactly one viewport tall: the top rows
    // keep their size and the findings take what is left, scrolling inside
    // their own card. Narrower screens read it top to bottom as before.
    <div className="mx-auto flex max-w-[2200px] flex-col px-6 py-6 xl:h-screen xl:overflow-y-auto xl:px-8 xl:py-5">
      <header className="mb-4 flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[22px] font-semibold tracking-[-0.01em] text-[#ededed]">Overview</h1>
          <p className="mt-1 text-[13px] text-[#777]">
            Everything that happened in {said}, whoever was here for it.
          </p>
        </div>
        <Segmented
          options={PERIODS}
          value={data.prefs.period}
          onChange={(key) => void onPrefs({ period: key })}
        />
      </header>

      {/* What needs answering, first and across the width. */}
      <div className="mb-4 shrink-0">
        {data.needs_you.length ? (
          <NeedsYouCard
            items={data.needs_you}
            onAct={onAct}
            onResume={onResume}
            onDismiss={onDismiss}
          />
        ) : (
          <Card className="flex items-center gap-2.5 px-4 py-3 text-[13px] text-[#aaa]">
            <CheckSquare className="h-4 w-4 text-[#34d399]" />
            Nothing needs you.
            <span className="text-[#777]">Everything that was asked for has been done.</span>
          </Card>
        )}
      </div>

      {/* The three modes, and what is scheduled next. */}
      <div className="mb-4 grid shrink-0 grid-cols-1 items-stretch gap-4 md:grid-cols-2 xl:grid-cols-4">
        {MODES.map((mode) => (
          <ModeCard key={mode.key} mode={mode} data={data.modes[mode.key]} />
        ))}
        <ComingUpCard rows={data.coming_up} onOpenProject={onOpenProject} />
      </div>

      {/* What was found, and what it cost. */}
      <div className="grid grid-cols-1 items-start gap-4 xl:min-h-[300px] xl:flex-1 xl:grid-cols-12 xl:items-stretch">
        <div className="xl:col-span-8 xl:min-h-0">
          <FindingsCard
            findings={data.findings}
            onOpen={onOpenResearch}
            onOpenFinding={onOpenFinding}
            onOpenRun={onOpenRun}
          />
        </div>
        <div className="space-y-4 xl:col-span-4 xl:min-h-0 xl:overflow-y-auto">
          <CostCard payload={data} onPrefs={(changes) => void onPrefs(changes)} />
          {(data.taken_down ?? []).length > 0 && (
            <Card>
              <CardHead title="Taken down by the lab" />
              {(data.taken_down ?? []).slice(0, 6).map((item, index) => (
                <button
                  type="button"
                  key={item.project + item.slot + index}
                  onClick={() => onOpenProject?.(item.project)}
                  className="flex w-full items-start gap-3 border-t border-white/[0.05] px-4 py-2.5 text-left text-[12.5px] first:border-t-0 hover:bg-white/[0.03]"
                >
                  <span className="w-[56px] shrink-0 tabular-nums text-[#777]">{ago(item.at)}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[#ededed]">
                      {item.name} <span className="text-[#777]">· {item.slot}</span>
                    </span>
                    <span className="block truncate text-[12px] text-[#777]">{item.reason}</span>
                  </span>
                </button>
              ))}
            </Card>
          )}
        </div>
      </div>

      {error && <p className="mt-3 text-[12px] text-[#f87171]">{error}</p>}
    </div>
  );
}

export default OverviewView;
