import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  ExternalLink,
  Flame,
  FlaskConical,
  Loader2,
  Search,
  SlidersHorizontal,
  ShieldAlert,
  Zap,
} from "lucide-react";
import {
  fetchCve,
  fetchFeed,
  launchCveLab,
  planCveLab,
  searchCves,
  type CveDetail,
  type CveFilters,
  type CveLabPlan,
  type CveRow,
  type FeedPayload,
} from "@/data/serverSource";
import { Globe, type GlobeMarker } from "@/components/web/Globe";
import { cn } from "@/lib/utils";

/**
 * The CVE tracker: search the world's vulnerabilities, read one in full, and
 * turn it into a 1-day hunt in the research lab when there is a fix to diff.
 *
 * Search goes straight to NVD; KEV status, nuclei coverage and EPSS come from
 * what the exploit feed already caches, so the list is enriched without a
 * second round of fetching.
 */

const SEVERITIES = ["critical", "high", "medium", "low"];
const NUMBER = new Intl.NumberFormat("en-US");

const SEVERITY_TEXT: Record<string, string> = {
  critical: "text-rose-400",
  high: "text-orange-400",
  medium: "text-yellow-400",
  low: "text-sky-400",
};

export function CveView({
  cve,
  onOpenCve,
  onOpenRun,
}: {
  cve: string | null;
  onOpenCve: (cve: string | null) => void;
  onOpenRun: (run: string) => void;
}) {
  if (cve) return <Detail cve={cve} onBack={() => onOpenCve(null)} onOpenRun={onOpenRun} />;
  return <Browse onOpenCve={onOpenCve} />;
}

// -- the list ------------------------------------------------------------------------

function Browse({ onOpenCve }: { onOpenCve: (cve: string) => void }) {
  // Opens on the known-exploited catalogue: it is the set that matters most,
  // and it is the one the local database holds completely, so the page is
  // populated immediately instead of waiting on a rate-limited NVD round trip.
  // Turning the toggle off searches all of NVD, live.
  const [filters, setFilters] = useState<CveFilters>({ kev: true });
  const [more, setMore] = useState(false);
  const [rows, setRows] = useState<CveRow[]>([]);
  const [total, setTotal] = useState(0);
  const [source, setSource] = useState("");
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [feed, setFeed] = useState<FeedPayload | null>(null);

  const set = useCallback((patch: CveFilters) => {
    setFilters((current) => ({ ...current, ...patch }));
  }, []);

  useEffect(() => {
    void fetchFeed()
      .then(setFeed)
      .catch(() => undefined);
  }, []);

  // A live NVD search is rate-limited and can take ten seconds or more, so an
  // earlier request can still be in flight when a newer one is sent. Without
  // this guard its late answer would overwrite the newer results, and what you
  // see would not be what you typed.
  const latest = useRef(0);

  const load = useCallback(async () => {
    const ticket = ++latest.current;
    setBusy(true);
    setError(null);
    try {
      const found = await searchCves(filters);
      if (ticket !== latest.current) return;
      setRows(found.rows);
      setTotal(found.total);
      setSource(found.source);
    } catch (e) {
      if (ticket !== latest.current) return;
      setError(e instanceof Error ? e.message : "Could not reach the vulnerability databases.");
      setRows([]);
    } finally {
      if (ticket === latest.current) setBusy(false);
    }
  }, [filters]);

  // Debounced: a live search costs NVD requests, so do not fire per keystroke.
  useEffect(() => {
    const typing = Boolean(filters.q || filters.product || filters.vendor);
    const timer = window.setTimeout(() => void load(), typing ? 600 : 0);
    return () => window.clearTimeout(timer);
  }, [load, filters.q, filters.product, filters.vendor]);

  const active = useMemo(
    () => Object.entries(filters).filter(([k, v]) => k !== "start" && v !== "" && v).length,
    [filters]
  );

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">CVE tracker</h1>
          <p className="mt-1 text-xs text-[#888]">
            Search the National Vulnerability Database, with CISA KEV status, nuclei coverage and
            EPSS exploit prediction alongside.
          </p>
        </div>
        {source && (
          <span
            className="mt-1 shrink-0 rounded bg-white/[0.06] px-2 py-1 text-[10px] text-[#888]"
            title={
              source === "local"
                ? "Answered from this instance's local copy of the known-exploited catalogue — no network, no rate limit."
                : "Answered live by the National Vulnerability Database."
            }
          >
            {source === "local" ? "local database" : "live from NVD"}
          </span>
        )}
      </header>

      <Watchtower feed={feed} onOpenCve={onOpenCve} />

      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#555]"
              aria-hidden="true"
            />
            <input
              value={filters.q ?? ""}
              onChange={(e) => set({ q: e.target.value })}
              placeholder="Search by CVE ID or keyword…"
              className="w-full rounded-lg border border-[#2a2a2a] bg-transparent py-2 pl-8 pr-3 text-sm text-white outline-none placeholder:text-[#555] focus:border-[#444]"
            />
          </div>
          <Select
            value={filters.severity ?? ""}
            onChange={(v) => set({ severity: v })}
            empty="All severities"
            options={SEVERITIES}
          />
          <Toggle on={Boolean(filters.kev)} onClick={() => set({ kev: !filters.kev })}>
            <ShieldAlert className="h-3 w-3" aria-hidden="true" />
            Known exploited
          </Toggle>
          <Toggle on={Boolean(filters.nuclei)} onClick={() => set({ nuclei: !filters.nuclei })}>
            <Zap className="h-3 w-3" aria-hidden="true" />
            Has nuclei template
          </Toggle>
          <button
            type="button"
            onClick={() => setMore((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#2a2a2a] px-3 py-2 text-xs text-[#999] transition-colors hover:text-white"
          >
            <SlidersHorizontal className="h-3 w-3" aria-hidden="true" />
            Filters
            {active > 0 && (
              <span className="rounded bg-white/[0.12] px-1 text-[10px] text-white">{active}</span>
            )}
          </button>
        </div>

        {more && (
          <div className="grid gap-2 rounded-lg border border-[#222] px-3 py-3 sm:grid-cols-2 lg:grid-cols-4">
            <Field
              label="Product"
              hint="Matches NVD's CPE catalogue, not the text — finds bugs in it, not mentions of it."
            >
              <input
                value={filters.product ?? ""}
                onChange={(e) => set({ product: e.target.value })}
                placeholder="struts, fortios, log4j…"
                className={FIELD}
              />
            </Field>
            <Field label="Vendor">
              <input
                value={filters.vendor ?? ""}
                onChange={(e) => set({ vendor: e.target.value })}
                placeholder="apache, fortinet…"
                className={FIELD}
              />
            </Field>
            <Field label="Version" hint="Only CVEs whose affected range covers it.">
              <input
                value={filters.version ?? ""}
                onChange={(e) => set({ version: e.target.value })}
                placeholder="2.5.30"
                className={FIELD}
              />
            </Field>
            <Field label="Weakness">
              <input
                value={filters.cwe ?? ""}
                onChange={(e) => set({ cwe: e.target.value.toUpperCase() })}
                placeholder="CWE-89"
                className={FIELD}
              />
            </Field>
            <Field label="Published">
              <select
                value={String(filters.days ?? 0)}
                onChange={(e) => set({ days: Number(e.target.value) })}
                className={FIELD}
              >
                <option value="0" className="bg-[#111]">Any time</option>
                <option value="7" className="bg-[#111]">Last 7 days</option>
                <option value="30" className="bg-[#111]">Last 30 days</option>
                <option value="90" className="bg-[#111]">Last 90 days</option>
              </select>
            </Field>
            <Field label="Minimum CVSS">
              <input
                type="number"
                min={0}
                max={10}
                step={0.1}
                value={filters.minScore || ""}
                onChange={(e) => set({ minScore: Number(e.target.value) })}
                placeholder="0"
                className={FIELD}
              />
            </Field>
            <Field label="Minimum EPSS" hint="0-1. The chance of exploitation in 30 days.">
              <input
                type="number"
                min={0}
                max={1}
                step={0.05}
                value={filters.minEpss || ""}
                onChange={(e) => set({ minEpss: Number(e.target.value) })}
                placeholder="0"
                className={FIELD}
              />
            </Field>
            <Field label="Used in ransomware">
              <Toggle
                on={Boolean(filters.ransomware)}
                onClick={() => set({ ransomware: !filters.ransomware })}
              >
                <Flame className="h-3 w-3" aria-hidden="true" />
                {filters.ransomware ? "Only these" : "Any"}
              </Toggle>
            </Field>
            <p className="text-[10px] leading-relaxed text-[#666] sm:col-span-2 lg:col-span-4">
              CVSS, EPSS and ransomware filters need the local database, which holds the whole
              known-exploited catalogue — turn on <span className="text-[#999]">Known exploited</span>{" "}
              to use them. Everything else is answered live by NVD.
              {active > 0 && (
                <button
                  type="button"
                  onClick={() => setFilters({})}
                  className="ml-2 text-[#999] underline hover:text-white"
                >
                  Clear all
                </button>
              )}
            </p>
          </div>
        )}
      </div>

      {error ? (
        <p className="rounded-lg border border-[#222] px-4 py-10 text-center text-xs text-[#888]">
          {error}
        </p>
      ) : (
        <div className="rounded-lg border border-[#222]">
          <div className="flex items-center gap-2 border-b border-[#1d1d1d] px-4 py-2 text-[11px] text-[#666]">
            <span className="w-[120px] shrink-0">CVE ID</span>
            <span className="w-[72px] shrink-0">Severity</span>
            <span className="w-[44px] shrink-0 text-right">CVSS</span>
            <span className="w-[56px] shrink-0 text-right">EPSS</span>
            <span className="w-[86px] shrink-0 pl-3">Published</span>
            <span className="min-w-0 flex-1 pl-2">Description</span>
            {busy ? (
              <Loader2 className="h-3 w-3 shrink-0 animate-spin" aria-hidden="true" />
            ) : (
              <span className="shrink-0 tabular-nums">{NUMBER.format(total)}</span>
            )}
          </div>
          {rows.length === 0 && !busy ? (
            <p className="px-4 py-12 text-center text-xs leading-relaxed text-[#777]">
              Nothing matched.
              {filters.kev ? (
                <>
                  {" "}
                  This is only the known-exploited catalogue — turn{" "}
                  <span className="text-[#aaa]">Known exploited</span> off to search all of NVD.
                </>
              ) : (
                " Try a product name, a vendor, or a CVE id."
              )}
            </p>
          ) : (
            <ul className="divide-y divide-[#161616]">
              {rows.map((row) => (
                <li key={row.cve}>
                  <button
                    type="button"
                    onClick={() => onOpenCve(row.cve)}
                    className="flex w-full items-center gap-2 px-4 py-2.5 text-left transition-colors hover:bg-white/[0.03]"
                  >
                    <span className="w-[120px] shrink-0 font-mono text-[11px] text-[#ccc]">
                      {row.cve}
                    </span>
                    <span
                      className={cn(
                        "w-[72px] shrink-0 text-[10px] font-medium uppercase",
                        SEVERITY_TEXT[row.severity] ?? "text-[#777]"
                      )}
                    >
                      {row.severity === "unknown" ? "—" : row.severity}
                    </span>
                    <span className="w-[44px] shrink-0 text-right text-xs tabular-nums text-[#ddd]">
                      {row.score ?? "—"}
                    </span>
                    <span className="w-[56px] shrink-0 text-right text-[11px] tabular-nums text-[#999]">
                      {row.epss ? `${(row.epss.score * 100).toFixed(1)}%` : "—"}
                    </span>
                    <span className="w-[86px] shrink-0 pl-3 text-[11px] tabular-nums text-[#777]">
                      {row.published}
                    </span>
                    <span className="min-w-0 flex-1 truncate pl-2 text-xs text-[#aaa]">
                      {row.description}
                    </span>
                    <span className="flex shrink-0 gap-1">
                      {row.kev && <Tag tone="orange" icon={ShieldAlert}>KEV</Tag>}
                      {row.nuclei && <Tag tone="sky" icon={Zap}>nuclei</Tag>}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

const FIELD =
  "w-full rounded border border-[#2a2a2a] bg-transparent px-2 py-1.5 text-xs text-white outline-none placeholder:text-[#555] focus:border-[#444]";

function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <label className="block" title={hint}>
      <span className="mb-1 block text-[10px] uppercase tracking-wide text-[#666]">{label}</span>
      {children}
    </label>
  );
}

function Toggle({
  on,
  onClick,
  children,
}: {
  on: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs transition-colors",
        on
          ? "border-orange-500/40 bg-orange-500/10 text-orange-300"
          : "border-[#2a2a2a] text-[#999] hover:text-white"
      )}
    >
      {children}
    </button>
  );
}

/** The globe, with the feed's vulnerabilities placed at their vendors' HQs. */
function Watchtower({
  feed,
  onOpenCve,
}: {
  feed: FeedPayload | null;
  onOpenCve: (cve: string) => void;
}) {
  const markers: GlobeMarker[] = useMemo(() => {
    if (!feed) return [];
    return feed.items
      .filter((item) => item.where)
      .slice(0, 48)
      .map((item, i) => ({
        id: item.cve,
        lat: item.where!.lat,
        lon: item.where!.lon,
        label: item.cve,
        sub: `${item.vendor || "unknown vendor"} · ${item.where!.place}`,
        severity: item.severity,
        hot: i < 6,
      }));
  }, [feed]);

  if (!feed || feed.enabled === false) return null;
  const unplaced = feed.items.length - markers.length;

  return (
    <section className="relative overflow-hidden rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)]">
      <div className="grid lg:grid-cols-[1fr_minmax(0,380px)]">
        <div className="px-5 py-5">
          <p className="text-xs text-[#888]">Newest vulnerability detections</p>
          <div className="mt-3 flex gap-7">
            <div>
              <p className="text-3xl font-semibold tabular-nums text-white">
                {feed.counts.last_7_days === undefined
                  ? "—"
                  : NUMBER.format(feed.counts.last_7_days)}
              </p>
              <p className="text-[11px] text-[#666]">in last 7 days</p>
            </div>
            <div>
              <p className="text-3xl font-semibold tabular-nums text-white">
                {feed.counts.kev_total === undefined ? "—" : NUMBER.format(feed.counts.kev_total)}
              </p>
              <p className="text-[11px] text-[#666]">known exploited</p>
            </div>
          </div>
          <p className="mt-5 max-w-sm text-[11px] leading-relaxed text-[#777]">
            Each dot is a vulnerability in the feed, placed at its{" "}
            <span className="text-[#aaa]">vendor&rsquo;s headquarters</span> — the only location
            these sources actually publish. It is not where anything is being exploited. Hover to
            hold the globe still, click to open the CVE.
            {unplaced > 0 && (
              <>
                {" "}
                <span className="text-[#666]">
                  {unplaced} of {feed.items.length} have no known vendor HQ and are not plotted.
                </span>
              </>
            )}
          </p>
        </div>
        <div className="relative min-h-[260px]">
          <Globe
            className="absolute inset-x-0 bottom-0 h-[300px]"
            markers={markers}
            onSelect={(m) => onOpenCve(m.id)}
          />
        </div>
      </div>
    </section>
  );
}

// -- one CVE -------------------------------------------------------------------------

function Detail({
  cve,
  onBack,
  onOpenRun,
}: {
  cve: string;
  onBack: () => void;
  onOpenRun: (run: string) => void;
}) {
  const [data, setData] = useState<CveDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setData(null);
    setError(null);
    void fetchCve(cve)
      .then((d) => live && setData(d))
      .catch((e) => live && setError(e instanceof Error ? e.message : "Could not load that CVE."));
    return () => {
      live = false;
    };
  }, [cve]);

  return (
    <div className="space-y-5">
      <button
        type="button"
        onClick={onBack}
        className="inline-flex items-center gap-1.5 text-xs text-[#888] transition-colors hover:text-white"
      >
        <ArrowLeft className="h-3 w-3" aria-hidden="true" />
        CVE tracker
      </button>

      {error ? (
        <p className="rounded-lg border border-[#222] px-4 py-12 text-center text-xs text-[#888]">
          {error}
        </p>
      ) : !data ? (
        <p className="py-12 text-center text-xs text-[#777]">Loading {cve}…</p>
      ) : (
        <>
          <header>
            <h1 className="font-mono text-2xl font-semibold text-white">{data.cve}</h1>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <span
                className={cn(
                  "rounded px-2 py-0.5 text-[10px] font-semibold uppercase",
                  data.severity === "critical"
                    ? "bg-rose-500/15 text-rose-300"
                    : data.severity === "high"
                      ? "bg-orange-500/15 text-orange-300"
                      : data.severity === "medium"
                        ? "bg-yellow-500/15 text-yellow-300"
                        : "bg-sky-500/15 text-sky-300"
                )}
              >
                {data.severity}
              </span>
              {data.score !== null && (
                <span className="rounded bg-white/[0.07] px-2 py-0.5 text-[11px] text-[#ddd]">
                  {data.score} CVSS
                </span>
              )}
              {data.epss && (
                <span
                  className="rounded bg-white/[0.07] px-2 py-0.5 text-[11px] text-[#ddd]"
                  title="EPSS: probability of exploitation in the next 30 days"
                >
                  {(data.epss.score * 100).toFixed(1)}% EPSS
                </span>
              )}
              {data.kev && <Tag tone="orange" icon={ShieldAlert}>known exploited</Tag>}
              {data.kev?.ransomware && <Tag tone="rose" icon={Flame}>ransomware</Tag>}
              {data.nuclei && <Tag tone="sky" icon={Zap}>nuclei template</Tag>}
              <span className="ml-auto text-[11px] text-[#666]">
                published {data.published}
                {data.modified && data.modified !== data.published && ` · updated ${data.modified}`}
              </span>
            </div>
          </header>

          <OneDay cve={data} onOpenRun={onOpenRun} />

          <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
            <Card title="Description">
              <p className="text-xs leading-relaxed text-[#bbb]">{data.description}</p>
              {data.weaknesses.length > 0 && (
                <p className="mt-3 flex flex-wrap gap-1.5">
                  {data.weaknesses.map((cwe) => (
                    <span
                      key={cwe}
                      className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[10px] text-[#aaa]"
                    >
                      {cwe}
                    </span>
                  ))}
                </p>
              )}
            </Card>
            <Card title="Metrics">
              {data.vector ? (
                <>
                  <div className="flex items-baseline justify-between">
                    <span className="text-xs text-[#888]">
                      {data.vector.startsWith("CVSS:4") ? "CVSS 4.0" : "CVSS 3.x"}
                    </span>
                    <span className="text-sm text-white">
                      {data.score} <span className="text-[#666]">/ 10</span>
                    </span>
                  </div>
                  <div className="mt-2 h-1 rounded-full bg-white/[0.07]">
                    <div
                      className="h-1 rounded-full bg-rose-500"
                      style={{ width: `${Math.min(100, ((data.score ?? 0) / 10) * 100)}%` }}
                    />
                  </div>
                  <p className="mt-3 break-all font-mono text-[10px] leading-relaxed text-[#777]">
                    {data.vector}
                  </p>
                </>
              ) : (
                <p className="text-xs text-[#777]">No CVSS score has been assigned yet.</p>
              )}
              {data.kev && (
                <p className="mt-4 border-t border-[#1d1d1d] pt-3 text-[11px] leading-relaxed text-[#999]">
                  Added to CISA&rsquo;s catalogue on{" "}
                  <span className="text-[#ddd]">{data.kev.added}</span>; US federal remediation due{" "}
                  <span className="text-[#ddd]">{data.kev.due}</span>.
                </p>
              )}
            </Card>
          </div>

          {data.affected.length > 0 && (
            <Card title="Affected software">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-[11px] text-[#666]">
                    <tr>
                      <th className="pb-2 pr-4 font-normal">Vendor</th>
                      <th className="pb-2 pr-4 font-normal">Product</th>
                      <th className="pb-2 font-normal">Versions</th>
                    </tr>
                  </thead>
                  <tbody className="text-[#bbb]">
                    {data.affected.slice(0, 20).map((row, i) => (
                      <tr key={i} className="border-t border-[#161616]">
                        <td className="py-1.5 pr-4">{row.vendor}</td>
                        <td className="py-1.5 pr-4">{row.product}</td>
                        <td className="py-1.5 font-mono text-[11px] text-[#999]">{row.versions}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}

          {data.references.length > 0 && (
            <Card title="References">
              <ul className="space-y-1">
                {data.references.slice(0, 15).map((ref) => (
                  <li key={ref.url}>
                    <a
                      href={ref.url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="inline-flex items-center gap-1.5 text-[11px] text-sky-300 hover:underline"
                    >
                      <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                      <span className="truncate">{ref.url}</span>
                    </a>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </>
      )}
    </div>
  );
}

/** Build a 1-day in the research lab, when there is a fixing commit to diff. */
function OneDay({ cve, onOpenRun }: { cve: CveDetail; onOpenRun: (run: string) => void }) {
  const [plan, setPlan] = useState<CveLabPlan | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  if (!cve.one_day) {
    return (
      <section className="rounded-xl border border-[#222] px-4 py-3">
        <p className="text-xs text-[#888]">
          No public fixing commit is known for this CVE, so there is no diff to hunt. That is
          usual for closed-source products.
        </p>
      </section>
    );
  }

  const start = async () => {
    setBusy(true);
    setNote(null);
    try {
      const prepared = await planCveLab(cve.cve);
      setPlan(prepared);
      if (!prepared.ready) {
        setNote(
          prepared.created
            ? `Cloning ${prepared.repo} into the lab. Start the hunt once it is ready.`
            : `The lab is still preparing ${prepared.project_name}.`
        );
        return;
      }
      const { run } = await launchCveLab(cve.cve);
      onOpenRun(run);
    } catch (e) {
      setNote(e instanceof Error ? e.message : "Could not set that up in the lab.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="rounded-xl border border-[#262626] bg-[rgba(255,255,255,0.02)] px-4 py-3.5">
      <div className="flex flex-wrap items-center gap-3">
        <FlaskConical className="h-4 w-4 shrink-0 text-[#888]" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <p className="text-xs font-medium text-white">Build a 1-day in the research lab</p>
          <p className="mt-0.5 truncate font-mono text-[11px] text-[#777]">
            {cve.one_day.repo} @ {cve.one_day.fix.slice(0, 12)}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void start()}
          disabled={busy}
          className="inline-flex shrink-0 items-center gap-1.5 rounded bg-white px-3 py-1.5 text-xs font-medium text-black transition-opacity hover:opacity-90 disabled:opacity-40"
        >
          {busy && <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />}
          {plan && !plan.ready ? "Check again" : "Set up the hunt"}
        </button>
      </div>
      <p className="mt-2.5 text-[11px] leading-relaxed text-[#777]">
        The lab clones the repository, checks out this commit and its parent, and sets an agent on
        the diff — reproduce the bug, test the fix, then hunt bypasses and variants.
      </p>
      {note && <p className="mt-2 text-[11px] text-amber-400">{note}</p>}
    </section>
  );
}

// -- bits --------------------------------------------------------------------------

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-xl border border-[#222] px-4 py-3.5">
      <h2 className="mb-2.5 text-[11px] font-medium uppercase tracking-wide text-[#666]">
        {title}
      </h2>
      {children}
    </section>
  );
}

function Select({
  value,
  onChange,
  empty,
  options,
}: {
  value: string;
  onChange: (v: string) => void;
  empty: string;
  options: string[];
}) {
  return (
    <select
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className="rounded-lg border border-[#2a2a2a] bg-transparent px-3 py-2 text-xs text-[#ddd] outline-none focus:border-[#444]"
    >
      <option value="" className="bg-[#111]">
        {empty}
      </option>
      {options.map((option) => (
        <option key={option} value={option} className="bg-[#111]">
          {option}
        </option>
      ))}
    </select>
  );
}

const TAG_TONE: Record<string, string> = {
  rose: "bg-rose-500/15 text-rose-300",
  orange: "bg-orange-500/15 text-orange-300",
  sky: "bg-sky-500/15 text-sky-300",
};

function Tag({
  children,
  tone,
  icon: Icon,
}: {
  children: React.ReactNode;
  tone: string;
  icon?: typeof Flame;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium",
        TAG_TONE[tone] ?? TAG_TONE.sky
      )}
    >
      {Icon && <Icon className="h-2.5 w-2.5" aria-hidden="true" />}
      {children}
    </span>
  );
}

export default CveView;
