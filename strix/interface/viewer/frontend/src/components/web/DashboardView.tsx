import { useEffect, useMemo, useState } from "react";
import { LayoutDashboard, TrendingUp } from "lucide-react";
import {
  fetchDashboard,
  type DashboardPayload,
  type RunListEntry,
  type SeverityKey,
} from "@/data/serverSource";
import { cn } from "@/lib/utils";
import { ScanStatusIcon, scanState } from "@/components/web/ScanStatusIcon";
import { ExploitFeed } from "@/components/web/ExploitFeed";

/**
 * Everything this instance has found, in one screen.
 *
 * All of it is derived from runs already on disk — there is no separate
 * analytics store — so the numbers always agree with the Issues tab, triage
 * included: a finding marked fixed or dismissed stops counting against you.
 */

const RANGES: { key: string; label: string }[] = [
  { key: "7d", label: "7 days" },
  { key: "30d", label: "30 days" },
  { key: "90d", label: "90 days" },
  { key: "all", label: "All time" },
];

const SEVERITY_ORDER: SeverityKey[] = ["critical", "high", "medium", "low"];

const SEVERITY_COLOR: Record<SeverityKey, string> = {
  critical: "#f43f5e",
  high: "#fb923c",
  medium: "#eab308",
  low: "#38bdf8",
};

/** The score's colour band — green only once nothing serious is standing. */
function scoreTone(score: number): string {
  if (score >= 90) return "text-[#4ade80]";
  if (score >= 70) return "text-[#eab308]";
  return "text-[#f87171]";
}

export function DashboardView({
  onOpenRun,
  onNewScan,
  onOpenCve,
}: {
  onOpenRun: (name: string) => void;
  onNewScan: () => void;
  onOpenCve?: (cve: string) => void;
}) {
  const [range, setRange] = useState("30d");
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    const load = async () => {
      try {
        const payload = await fetchDashboard(range);
        if (live) {
          setData(payload);
          setError(null);
        }
      } catch {
        if (live) setError("Could not load the dashboard.");
      }
    };
    void load();
    // Cheap on the server (every run's contribution is cached on its mtime),
    // so it can follow a running scan without a manual refresh.
    const timer = window.setInterval(() => void load(), 5000);
    return () => {
      live = false;
      window.clearInterval(timer);
    };
  }, [range]);

  if (error && !data) {
    return <p className="py-16 text-center text-sm text-[#f87171]">{error}</p>;
  }
  if (!data) {
    return <p className="py-16 text-center text-sm text-[#888]">Loading…</p>;
  }

  const noRuns = data.scans_total === 0;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-center gap-3">
        <LayoutDashboard className="h-5 w-5 text-[#888]" aria-hidden="true" />
        <h1 className="text-2xl font-semibold text-white">Dashboard</h1>
        <div className="ml-auto flex items-center gap-1 rounded-lg border border-white/[0.08] p-0.5">
          {RANGES.map((option) => (
            <button
              key={option.key}
              type="button"
              onClick={() => setRange(option.key)}
              className={cn(
                "rounded-md px-2.5 py-1 text-xs transition-colors",
                range === option.key ? "bg-white/[0.1] text-white" : "text-[#888] hover:text-white"
              )}
            >
              {option.label}
            </button>
          ))}
        </div>
      </header>

      {noRuns ? (
        <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-12 text-center">
          <p className="text-sm text-[#aaa]">Nothing to show yet.</p>
          <p className="mt-1 text-xs text-[#777]">
            Numbers here are built from your scans — run one and this fills in.
          </p>
          <button
            type="button"
            onClick={onNewScan}
            className="press mt-4 rounded-lg border border-white/[0.14] px-3 py-1.5 text-sm text-[#ddd] hover:bg-white/[0.06]"
          >
            New scan
          </button>
        </div>
      ) : null}

      {noRuns ? <ExploitFeed onOpenCve={onOpenCve} /> : null}

      {noRuns ? null : (
        <>
          <Stats data={data} />
          <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
            <FoundOverTime series={data.series} />
            <OpenBySeverity counts={data.open_by_severity} total={data.open_issues} />
          </div>
          <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
            <Activity activity={data.activity} />
            <Recent runs={data.recent} onOpenRun={onOpenRun} />
          </div>
          <ExploitFeed onOpenCve={onOpenCve} />
        </>
      )}
    </div>
  );
}

function Stats({ data }: { data: DashboardPayload }) {
  return (
    <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-5">
      <Stat
        label="Security score"
        hint="100 less what is still open, weighted by severity. It compares your own runs; it is not a claim about the target."
        value={
          <span className={scoreTone(data.security_score)}>
            {data.security_score.toFixed(1)}
            <span className="ml-1 text-sm font-normal text-[#666]">/ 100</span>
          </span>
        }
      />
      <Stat
        label="Open issues"
        hint="Everything still standing, from every scan — not just this window."
        value={data.open_issues}
        sub={`${data.open_by_severity.critical} critical · ${data.open_by_severity.high} high`}
      />
      <Stat label="Issues found" value={data.issues_found} sub="in this window" />
      <Stat
        label="Fix rate"
        hint="Fixed as a share of fixed plus open. Dismissed findings count on neither side."
        value={data.fix_rate === null ? "—" : `${data.fix_rate}%`}
      />
      <Stat
        label="Scans"
        value={data.scans}
        sub={data.scans_total !== data.scans ? `${data.scans_total} in total` : "in this window"}
      />
    </div>
  );
}

function Stat({
  label,
  value,
  sub,
  hint,
}: {
  label: string;
  value: React.ReactNode;
  sub?: string;
  hint?: string;
}) {
  return (
    <div
      className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] px-4 py-3"
      title={hint}
    >
      <p className="text-xs text-[#888]">{label}</p>
      <p className="mt-1 text-2xl font-semibold text-white">{value}</p>
      {sub && <p className="mt-0.5 text-[11px] text-[#666]">{sub}</p>}
    </div>
  );
}

function Card({
  title,
  right,
  children,
}: {
  title: string;
  right?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-4">
      <div className="flex items-center gap-2">
        <h2 className="text-sm font-semibold text-white">{title}</h2>
        {right && <div className="ml-auto">{right}</div>}
      </div>
      <div className="mt-3">{children}</div>
    </section>
  );
}

/** Stacked bars, one column per day, tallest day setting the scale. */
function FoundOverTime({ series }: { series: DashboardPayload["series"] }) {
  const max = useMemo(
    () =>
      series.reduce(
        (top, row) => Math.max(top, SEVERITY_ORDER.reduce((sum, key) => sum + row[key], 0)),
        0
      ),
    [series]
  );
  return (
    <Card title="Issues found over time">
      {max === 0 ? (
        <Empty>Nothing found in this window.</Empty>
      ) : (
        <>
          <div className="flex h-44 items-end gap-px" role="img" aria-label="Issues found per day">
            {series.map((row) => {
              const total = SEVERITY_ORDER.reduce((sum, key) => sum + row[key], 0);
              const label = SEVERITY_ORDER.filter((key) => row[key])
                .map((key) => `${row[key]} ${key}`)
                .join(", ");
              return (
                <div
                  key={row.date}
                  className="group flex h-full flex-1 justify-center"
                  title={total ? `${row.date}: ${label}` : row.date}
                >
                  {/* The column keeps its slot so the x-axis stays honest, but
                      the bar itself is capped: a 7-day window would otherwise
                      draw slabs a hundred pixels wide. */}
                  <div className="flex w-full max-w-[34px] flex-col justify-end">
                    {SEVERITY_ORDER.map((key) =>
                      row[key] ? (
                        <div
                          key={key}
                          style={{
                            height: `${(row[key] / max) * 100}%`,
                            background: SEVERITY_COLOR[key],
                          }}
                          className="w-full first:rounded-t-sm"
                        />
                      ) : null
                    )}
                    {total === 0 && <div className="h-px w-full bg-white/[0.06]" />}
                  </div>
                </div>
              );
            })}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px] text-[#666]">
            <span>{series[0]?.date}</span>
            <Legend />
            <span>{series[series.length - 1]?.date}</span>
          </div>
        </>
      )}
    </Card>
  );
}

function Legend() {
  return (
    <div className="flex items-center gap-2.5">
      {SEVERITY_ORDER.map((key) => (
        <span key={key} className="flex items-center gap-1 capitalize">
          <span
            className="h-2 w-2 rounded-[2px]"
            style={{ background: SEVERITY_COLOR[key] }}
            aria-hidden="true"
          />
          {key}
        </span>
      ))}
    </div>
  );
}

function OpenBySeverity({
  counts,
  total,
}: {
  counts: Record<SeverityKey, number>;
  total: number;
}) {
  const max = Math.max(1, ...SEVERITY_ORDER.map((key) => counts[key]));
  return (
    <Card title="Open by severity">
      {total === 0 ? (
        <Empty>Nothing open. Fixed and dismissed findings are left out.</Empty>
      ) : (
        <ul className="space-y-2.5">
          {SEVERITY_ORDER.map((key) => (
            <li key={key} className="flex items-center gap-3 text-xs">
              <span className="w-16 capitalize text-[#aaa]">{key}</span>
              <span className="h-2 flex-1 overflow-hidden rounded-full bg-white/[0.05]">
                <span
                  className="block h-full rounded-full"
                  style={{
                    width: `${(counts[key] / max) * 100}%`,
                    background: SEVERITY_COLOR[key],
                  }}
                />
              </span>
              <span className="w-6 text-right tabular-nums text-white">{counts[key]}</span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** A year of scan activity, a column per week, in the GitHub arrangement. */
function Activity({ activity }: { activity: DashboardPayload["activity"] }) {
  const weeks = useMemo(() => {
    const counts = new Map(activity.days.map((day) => [day.date, day.count]));
    const start = new Date(`${activity.from}T00:00:00Z`);
    const end = new Date(`${activity.to}T00:00:00Z`);
    // Back up to the Monday on or before the first day, so rows are weekdays.
    const cursor = new Date(start);
    const weekday = (cursor.getUTCDay() + 6) % 7;
    cursor.setUTCDate(cursor.getUTCDate() - weekday);
    const out: { date: string; count: number; inRange: boolean }[][] = [];
    while (cursor <= end) {
      const week: { date: string; count: number; inRange: boolean }[] = [];
      for (let i = 0; i < 7; i += 1) {
        const key = cursor.toISOString().slice(0, 10);
        week.push({
          date: key,
          count: counts.get(key) ?? 0,
          inRange: cursor >= start && cursor <= end,
        });
        cursor.setUTCDate(cursor.getUTCDate() + 1);
      }
      out.push(week);
    }
    return out;
  }, [activity]);

  const total = useMemo(
    () => activity.days.reduce((sum, day) => sum + day.count, 0),
    [activity.days]
  );

  const shade = (count: number) => {
    if (!count) return "bg-white/[0.04]";
    const step = activity.max <= 1 ? 3 : Math.ceil((count / activity.max) * 4);
    return ["bg-sky-500/25", "bg-sky-500/45", "bg-sky-500/70", "bg-sky-400"][
      Math.min(3, Math.max(0, step - 1))
    ];
  };

  return (
    <Card
      title="Testing activity"
      right={<span className="text-[11px] text-[#666]">scans per day, past year</span>}
    >
      <div className="overflow-x-auto scrollbar-thin">
        <div className="flex gap-[3px]">
          {weeks.map((week) => (
            <div key={week[0].date} className="flex flex-col gap-[3px]">
              {week.map((day) => (
                <span
                  key={day.date}
                  title={day.inRange ? `${day.date}: ${day.count} scan(s)` : undefined}
                  className={cn(
                    "h-[10px] w-[10px] rounded-[2px]",
                    day.inRange ? shade(day.count) : "bg-transparent"
                  )}
                />
              ))}
            </div>
          ))}
        </div>
      </div>
      <div className="mt-3 flex items-center gap-1.5 text-[11px] text-[#666]">
        <span>Less</span>
        {[0, 1, 2, 3, 4].map((step) => (
          <span
            key={step}
            className={cn(
              "h-[10px] w-[10px] rounded-[2px]",
              step === 0 ? "bg-white/[0.04]" : shade(Math.ceil((step / 4) * activity.max) || step)
            )}
          />
        ))}
        <span>More</span>
        <span className="ml-auto">
          {total} scan{total === 1 ? "" : "s"} in the past year
        </span>
      </div>
    </Card>
  );
}

function Recent({
  runs,
  onOpenRun,
}: {
  runs: RunListEntry[];
  onOpenRun: (name: string) => void;
}) {
  return (
    <Card title="Recent scans">
      {runs.length === 0 ? (
        <Empty>No scans yet.</Empty>
      ) : (
        <ul className="space-y-1">
          {runs.map((run) => {
            const counts = run.severity_counts;
            const worst = SEVERITY_ORDER.find((key) => counts[key] > 0);
            return (
              <li key={run.name}>
                <button
                  type="button"
                  onClick={() => onOpenRun(run.name)}
                  className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-white/[0.05]"
                >
                  <ScanStatusIcon
                    state={scanState({
                      active: run.active,
                      finished: run.finished,
                      status: run.status,
                    })}
                    className="h-3.5 w-3.5 shrink-0"
                  />
                  <span className="min-w-0 flex-1 truncate text-xs text-[#ddd]">
                    {run.title || run.target || run.name}
                  </span>
                  {worst ? (
                    <span
                      className="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium"
                      style={{
                        color: SEVERITY_COLOR[worst],
                        background: `${SEVERITY_COLOR[worst]}1f`,
                      }}
                    >
                      {counts[worst]} {worst}
                    </span>
                  ) : (
                    <span className="shrink-0 text-[10px] text-[#555]">none</span>
                  )}
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

function Empty({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex h-32 flex-col items-center justify-center gap-1 text-center">
      <TrendingUp className="h-4 w-4 text-[#444]" aria-hidden="true" />
      <p className="text-xs text-[#777]">{children}</p>
    </div>
  );
}

export default DashboardView;
