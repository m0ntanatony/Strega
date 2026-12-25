import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  Check,
  ChevronLeft,
  ChevronRight,
  Database,
  ExternalLink,
  Flame,
  FlaskConical,
  Loader2,
  Package,
  Search,
  SlidersHorizontal,
  Swords,
  ShieldAlert,
  X,
  Zap,
} from "lucide-react";
import {
  CVE_PAGE,
  fetchCve,
  fetchCveExploits,
  fetchCveHunt,
  fetchCveHunts,
  fetchCveOneDay,
  fetchCveStatus,
  fetchCveVendor,
  createCveVendorProject,
  fetchFeed,
  searchCves,
  skipCveHuntDeploy,
  startCveHunt,
  stopCveHunt,
  type CveDetail,
  type CveFilters,
  type CveExploits,
  type CveHunt,
  type CveOneDay,
  type CveRow,
  type CveSyncStatus,
  type CuratedExploit,
  type CveVendor,
  type FeedPayload,
} from "@/data/serverSource";
import { Globe } from "@/components/web/Globe";
import { feedMarkers } from "@/components/web/ExploitFeed";
import { cn } from "@/lib/utils";
import { navigateTo } from "@/lib/urlState";

/**
 * The CVE tracker: every published CVE, searched and filtered from this
 * instance's own copy of NVD, and turned into a 1-day hunt with one click
 * when there is a fixing commit to diff.
 *
 * Nothing on this page waits on NVD. The server keeps the copy current in the
 * background; the page only says how complete it is.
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
  // Held here rather than in the list, so going into a CVE and back lands on
  // the same page of the same search, and the detail page can open a filtered
  // list (click a CWE to see every CVE with that weakness).
  const [filters, setFilters] = useState<CveFilters>({});
  const filterBy = useCallback(
    (patch: CveFilters) => {
      setFilters({ ...patch });
      onOpenCve(null);
    },
    [onOpenCve]
  );

  if (cve) {
    return (
      <Detail
        cve={cve}
        onBack={() => onOpenCve(null)}
        onOpenRun={onOpenRun}
        onFilter={filterBy}
      />
    );
  }
  return <Browse filters={filters} setFilters={setFilters} onOpenCve={onOpenCve} />;
}

// -- the list ------------------------------------------------------------------------

function Browse({
  filters,
  setFilters,
  onOpenCve,
}: {
  filters: CveFilters;
  setFilters: React.Dispatch<React.SetStateAction<CveFilters>>;
  onOpenCve: (cve: string) => void;
}) {
  const [more, setMore] = useState(false);
  const [rows, setRows] = useState<CveRow[]>([]);
  const [total, setTotal] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(true);
  const [slow, setSlow] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [feed, setFeed] = useState<FeedPayload | null>(null);
  // Hunts live behind a tab: there can be any number of them, and a page
  // that lists them all above the search box stops being a search page.
  const [tab, setTab] = useState<"search" | "hunts">("search");
  const [huntCount, setHuntCount] = useState(0);
  const status = useSyncStatus();

  // Any change but paging goes back to the first page.
  const set = useCallback(
    (patch: CveFilters) => {
      setFilters((current) => ({ ...current, start: 0, ...patch }));
    },
    [setFilters]
  );

  useEffect(() => {
    void fetchFeed()
      .then(setFeed)
      .catch(() => undefined);
  }, []);

  // Typing fires a request per pause; this keeps a slow answer to an older
  // query from overwriting the newer one's.
  const latest = useRef(0);

  const load = useCallback(async () => {
    const ticket = ++latest.current;
    setBusy(true);
    setError(null);
    // Skeletons only if the answer is not back almost at once: a flash of
    // grey bars on every keystroke reads as flicker, not as loading.
    const timer = window.setTimeout(() => ticket === latest.current && setSlow(true), 120);
    try {
      const found = await searchCves(filters);
      if (ticket !== latest.current) return;
      setRows(found.rows);
      setTotal(found.total);
      setLoaded(true);
    } catch (e) {
      if (ticket !== latest.current) return;
      setError(e instanceof Error ? e.message : "The search failed.");
      setRows([]);
    } finally {
      window.clearTimeout(timer);
      if (ticket === latest.current) {
        setBusy(false);
        setSlow(false);
      }
    }
  }, [filters]);

  useEffect(() => {
    const typing = Boolean(filters.q || filters.product || filters.vendor || filters.version);
    const timer = window.setTimeout(() => void load(), typing ? 200 : 0);
    return () => window.clearTimeout(timer);
  }, [load, filters.q, filters.product, filters.vendor, filters.version]);

  // While the database is being built, the totals grow; refresh the first
  // page as it does so the list is not stuck on whatever it held at load.
  const written = status?.written ?? 0;
  const building = status?.state === "building";
  const refreshed = useRef(0);
  useEffect(() => {
    if (!building || written - refreshed.current < 20_000 || (filters.start ?? 0) > 0) return;
    refreshed.current = written;
    void load();
  }, [building, written, load, filters.start]);

  const chips = activeChips(filters);
  const start = filters.start ?? 0;
  const showSkeleton = (busy && !loaded) || slow;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">CVE tracker</h1>
          <p className="mt-1 text-xs text-[#888]">
            Every published CVE, with CISA KEV status, nuclei coverage and EPSS exploit
            prediction alongside — searched on this server, not on NVD.
          </p>
        </div>
        <SyncBadge status={status} />
      </header>

      <SyncBanner status={status} />

      <div className="flex gap-0.5 rounded-lg border border-white/[0.08] p-0.5 self-start w-fit">
        {([
          { key: "search" as const, label: "Search" },
          { key: "hunts" as const, label: "Hunts" },
        ]).map((item) => (
          <button
            key={item.key}
            type="button"
            onClick={() => setTab(item.key)}
            className={
              "flex items-center gap-1.5 rounded-md px-3 py-1.5 text-[12.5px] transition-colors " +
              (item.key === tab
                ? "bg-white/[0.08] text-[#ededed]"
                : "text-[#777] hover:text-[#aaa]")
            }
          >
            {item.label}
            {item.key === "hunts" && huntCount > 0 && (
              <span className="tabular-nums text-[11px] text-[#666]">{huntCount}</span>
            )}
          </button>
        ))}
      </div>

      {/* Mounted either way, so the tab can carry a count before it is opened. */}
      <div className={tab === "hunts" ? "" : "hidden"}>
        <RunningHunts onOpenCve={onOpenCve} always onCount={setHuntCount} />
      </div>

      {tab === "search" && <Watchtower feed={feed} onOpenCve={onOpenCve} />}

      <div className={tab === "search" ? "space-y-2" : "hidden"}>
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
              aria-label="Search CVEs"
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
          <Toggle on={Boolean(filters.exploit)} onClick={() => set({ exploit: !filters.exploit })}>
            <Swords className="h-3 w-3" aria-hidden="true" />
            Has public exploit
          </Toggle>
          <button
            type="button"
            onClick={() => setMore((v) => !v)}
            aria-expanded={more}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#2a2a2a] px-3 py-2 text-xs text-[#999] transition-colors hover:text-white"
          >
            <SlidersHorizontal className="h-3 w-3" aria-hidden="true" />
            Filters
            {chips.length > 0 && (
              <span className="rounded bg-white/[0.12] px-1 text-[10px] text-white">
                {chips.length}
              </span>
            )}
          </button>
        </div>

        {more && (
          <div className="grid gap-2 rounded-lg border border-[#222] px-3 py-3 sm:grid-cols-2 lg:grid-cols-4">
            <Field
              label="Product"
              hint="Matches the software NVD lists as affected, not the text — finds bugs in it, not mentions of it."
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
            <Field
              label="Version"
              hint="With a product or vendor: only CVEs whose affected range covers this version."
            >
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
                <option value="365" className="bg-[#111]">Last year</option>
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
              Every filter works on the whole database and they all combine. Click a{" "}
              <span className="text-[#999]">KEV</span>, <span className="text-[#999]">nuclei</span>{" "}
              or severity tag in the list to filter by it.
            </p>
          </div>
        )}

        {chips.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            {chips.map((chip) => (
              <button
                key={chip.key}
                type="button"
                onClick={() => set(chip.clear)}
                className="inline-flex items-center gap-1 rounded-full border border-[#2a2a2a] bg-white/[0.04] py-0.5 pl-2.5 pr-1.5 text-[11px] text-[#ccc] transition-colors hover:border-[#444] hover:text-white"
                title="Remove this filter"
              >
                {chip.label}
                <X className="h-3 w-3 text-[#777]" aria-hidden="true" />
              </button>
            ))}
            <button
              type="button"
              onClick={() => setFilters({})}
              className="px-1.5 text-[11px] text-[#777] underline-offset-2 hover:text-white hover:underline"
            >
              Clear all
            </button>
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
            <span className="w-[128px] shrink-0">CVE ID</span>
            <span className="w-[72px] shrink-0">Severity</span>
            <span className="w-[44px] shrink-0 text-right">CVSS</span>
            <span className="w-[56px] shrink-0 text-right">EPSS</span>
            <span className="w-[86px] shrink-0 pl-3">Published</span>
            <span className="min-w-0 flex-1 pl-2">Description</span>
            {busy && loaded ? (
              <Loader2 className="h-3 w-3 shrink-0 animate-spin" aria-hidden="true" />
            ) : null}
          </div>
          {showSkeleton ? (
            <SkeletonRows />
          ) : rows.length === 0 ? (
            <p className="px-4 py-12 text-center text-xs leading-relaxed text-[#777]">
              Nothing matched.
              {chips.length > 0 ? " Remove a filter above to widen the search." : ""}
              {status && !status.built
                ? " The database is still being built, so older CVEs may not be in it yet."
                : ""}
            </p>
          ) : (
            <ul className="divide-y divide-[#161616]" aria-busy={busy}>
              {rows.map((row) => (
                <Row key={row.cve} row={row} onOpen={onOpenCve} onFilter={set} />
              ))}
            </ul>
          )}
          {loaded && total > 0 && (
            <Pager
              start={start}
              shown={rows.length}
              total={total}
              busy={busy}
              onPage={(next) => set({ start: next })}
            />
          )}
        </div>
      )}
    </div>
  );
}

function Row({
  row,
  onOpen,
  onFilter,
}: {
  row: CveRow;
  onOpen: (cve: string) => void;
  onFilter: (patch: CveFilters) => void;
}) {
  // A div rather than a button: the tags inside are buttons of their own, and
  // a button may not contain another.
  const filter = (patch: CveFilters) => (e: React.MouseEvent) => {
    e.stopPropagation();
    onFilter(patch);
  };
  return (
    <li>
      <div
        role="button"
        tabIndex={0}
        onClick={() => onOpen(row.cve)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onOpen(row.cve);
          }
        }}
        className="flex w-full cursor-pointer items-center gap-2 px-4 py-2.5 text-left outline-none transition-colors hover:bg-white/[0.03] focus-visible:bg-white/[0.05]"
      >
        <span className="w-[128px] shrink-0 font-mono text-[11px] text-[#ccc]">{row.cve}</span>
        <span className="w-[72px] shrink-0">
          {row.severity === "unknown" ? (
            <span className="text-[10px] text-[#555]">—</span>
          ) : (
            <button
              type="button"
              onClick={filter({ severity: row.severity })}
              title={`Only ${row.severity}`}
              className={cn(
                "rounded text-[10px] font-medium uppercase underline-offset-2 hover:underline",
                SEVERITY_TEXT[row.severity] ?? "text-[#777]"
              )}
            >
              {row.severity}
            </button>
          )}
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
        <span className="min-w-0 flex-1 truncate pl-2 text-xs text-[#aaa]">{row.description}</span>
        <span className="flex shrink-0 gap-1">
          {row.kev && (
            <Tag tone="orange" icon={ShieldAlert} onClick={filter({ kev: true })} title="Only known exploited">
              KEV
            </Tag>
          )}
          {row.nuclei && (
            <Tag tone="sky" icon={Zap} onClick={filter({ nuclei: true })} title="Only with a nuclei template">
              nuclei
            </Tag>
          )}
          {(row.exploit || row.poc) && (
            <Tag
              tone="rose"
              icon={Swords}
              onClick={filter({ exploit: true })}
              title={
                row.exploit
                  ? "In Exploit-DB, Metasploit or Vulhub. Only CVEs with a public exploit"
                  : "A proof-of-concept repository on GitHub. Only CVEs with a public exploit"
              }
            >
              {row.exploit ? "exploit" : "PoC"}
            </Tag>
          )}
        </span>
      </div>
    </li>
  );
}

function SkeletonRows({ count = 12 }: { count?: number }) {
  return (
    <ul className="divide-y divide-[#161616]" aria-label="Loading">
      {Array.from({ length: count }, (_, i) => (
        <li key={i} className="flex items-center gap-2 px-4 py-[13px]">
          <Bone className="h-3 w-[112px]" />
          <Bone className="ml-4 h-2.5 w-[48px]" />
          <Bone className="ml-6 h-3 w-[28px]" />
          <Bone className="ml-6 h-3 w-[36px]" />
          <Bone className="ml-5 h-3 w-[70px]" />
          <Bone className="ml-3 h-3 flex-1" style={{ maxWidth: `${55 + ((i * 37) % 40)}%` }} />
        </li>
      ))}
    </ul>
  );
}

function Bone({ className, style }: { className?: string; style?: React.CSSProperties }) {
  return <span className={cn("block animate-pulse rounded bg-white/[0.07]", className)} style={style} />;
}

function Pager({
  start,
  shown,
  total,
  busy,
  onPage,
}: {
  start: number;
  shown: number;
  total: number;
  busy: boolean;
  onPage: (start: number) => void;
}) {
  const first = shown ? start + 1 : 0;
  const last = start + shown;
  const page = Math.floor(start / CVE_PAGE) + 1;
  const pages = Math.max(1, Math.ceil(total / CVE_PAGE));
  return (
    <div className="flex items-center justify-between gap-3 border-t border-[#1d1d1d] px-4 py-2 text-[11px] text-[#777]">
      <span className="tabular-nums">
        {NUMBER.format(first)}–{NUMBER.format(last)} of{" "}
        <span className="text-[#bbb]">{NUMBER.format(total)}</span>
      </span>
      <span className="flex items-center gap-1">
        <span className="mr-2 tabular-nums">
          page {NUMBER.format(page)} of {NUMBER.format(pages)}
        </span>
        <PageButton disabled={busy || start === 0} onClick={() => onPage(0)} label="First page">
          <ChevronLeft className="h-3 w-3" aria-hidden="true" />
          <ChevronLeft className="-ml-2 h-3 w-3" aria-hidden="true" />
        </PageButton>
        <PageButton
          disabled={busy || start === 0}
          onClick={() => onPage(Math.max(0, start - CVE_PAGE))}
          label="Previous page"
        >
          <ChevronLeft className="h-3 w-3" aria-hidden="true" />
        </PageButton>
        <PageButton
          disabled={busy || last >= total}
          onClick={() => onPage(start + CVE_PAGE)}
          label="Next page"
        >
          <ChevronRight className="h-3 w-3" aria-hidden="true" />
        </PageButton>
      </span>
    </div>
  );
}

function PageButton({
  disabled,
  onClick,
  label,
  children,
}: {
  disabled: boolean;
  onClick: () => void;
  label: string;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      aria-label={label}
      title={label}
      className="inline-flex h-6 min-w-6 items-center justify-center rounded border border-[#2a2a2a] px-1.5 text-[#bbb] transition-colors hover:text-white disabled:opacity-30"
    >
      {children}
    </button>
  );
}

/** The active filters as removable chips, so it is plain what is applied. */
function activeChips(f: CveFilters): { key: string; label: string; clear: CveFilters }[] {
  const chips: { key: string; label: string; clear: CveFilters }[] = [];
  if (f.q) chips.push({ key: "q", label: `“${f.q}”`, clear: { q: "" } });
  if (f.severity) chips.push({ key: "severity", label: f.severity, clear: { severity: "" } });
  if (f.kev) chips.push({ key: "kev", label: "known exploited", clear: { kev: false } });
  if (f.ransomware) chips.push({ key: "ransomware", label: "ransomware", clear: { ransomware: false } });
  if (f.nuclei) chips.push({ key: "nuclei", label: "nuclei template", clear: { nuclei: false } });
  if (f.exploit) chips.push({ key: "exploit", label: "public exploit", clear: { exploit: false } });
  if (f.product) chips.push({ key: "product", label: `product: ${f.product}`, clear: { product: "" } });
  if (f.vendor) chips.push({ key: "vendor", label: `vendor: ${f.vendor}`, clear: { vendor: "" } });
  if (f.version) chips.push({ key: "version", label: `version ${f.version}`, clear: { version: "" } });
  if (f.cwe) chips.push({ key: "cwe", label: f.cwe, clear: { cwe: "" } });
  if (f.days) chips.push({ key: "days", label: `last ${f.days} days`, clear: { days: 0 } });
  if (f.minScore) chips.push({ key: "minScore", label: `CVSS ≥ ${f.minScore}`, clear: { minScore: 0 } });
  if (f.minEpss) chips.push({ key: "minEpss", label: `EPSS ≥ ${f.minEpss}`, clear: { minEpss: 0 } });
  return chips;
}

// -- how complete the local copy is ------------------------------------------------

function useSyncStatus(): CveSyncStatus | null {
  const [status, setStatus] = useState<CveSyncStatus | null>(null);
  useEffect(() => {
    let live = true;
    let timer = 0;
    const tick = async () => {
      try {
        const next = await fetchCveStatus();
        if (!live) return;
        setStatus(next);
        const working = next.state === "building" || next.state === "updating";
        timer = window.setTimeout(() => void tick(), working ? 4000 : 60_000);
      } catch {
        if (live) timer = window.setTimeout(() => void tick(), 15_000);
      }
    };
    void tick();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, []);
  return status;
}

function SyncBadge({ status }: { status: CveSyncStatus | null }) {
  if (!status) return <Bone className="mt-1 h-5 w-40" />;
  const updating = status.state === "updating";
  return (
    <span
      className="mt-1 inline-flex shrink-0 items-center gap-1.5 rounded bg-white/[0.06] px-2 py-1 text-[10px] text-[#888]"
      title={
        status.synced_at
          ? `Last brought up to date from NVD's feeds at ${status.synced_at}.`
          : "Not synced from NVD yet."
      }
    >
      {updating ? (
        <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
      ) : (
        <Database className="h-3 w-3" aria-hidden="true" />
      )}
      {NUMBER.format(status.counts.cves)} CVEs
      {status.synced_at && !updating ? ` · synced ${ago(status.synced_at)}` : ""}
      {updating ? " · updating" : ""}
    </span>
  );
}

function SyncBanner({ status }: { status: CveSyncStatus | null }) {
  if (!status) return null;
  if (status.state === "off" && !status.built) {
    return (
      <p className="rounded-lg border border-[#2a2a2a] px-4 py-3 text-[11px] leading-relaxed text-[#999]">
        Outbound feeds are off on this server (<code>STRIX_WEB_FEEDS=0</code>), so the CVE
        database only holds what has been looked up by hand.
      </p>
    );
  }
  if (status.state === "failed" && !status.built) {
    return (
      <p className="rounded-lg border border-amber-500/30 bg-amber-500/[0.05] px-4 py-3 text-[11px] leading-relaxed text-amber-300">
        Building the CVE database stopped: {status.error ?? "unknown error"}. It retries on its own
        within two hours; what has been loaded so far is searchable.
      </p>
    );
  }
  if (status.state !== "building") return null;
  const done = status.feeds_done ?? 0;
  const all = status.feeds_total ?? 1;
  const pct = Math.round((done / all) * 100);
  return (
    <div className="rounded-lg border border-sky-500/25 bg-sky-500/[0.04] px-4 py-3">
      <p className="flex items-center gap-2 text-[11px] text-sky-200">
        <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
        Building the local CVE database from NVD&rsquo;s yearly feeds, newest first
        {status.current && /^\d{4}$/.test(status.current) ? ` — now ${status.current}` : ""}.{" "}
        {NUMBER.format(status.counts.cves)} CVEs searchable so far.
      </p>
      <div className="mt-2 h-1 rounded-full bg-white/[0.06]">
        <div
          className="h-1 rounded-full bg-sky-400/70 transition-[width] duration-700"
          style={{ width: `${Math.max(3, pct)}%` }}
        />
      </div>
      <p className="mt-1.5 text-[10px] text-[#777]">
        One-time download of about 245 MB; afterwards only the day&rsquo;s changes are fetched.
      </p>
    </div>
  );
}

function ago(iso: string): string {
  const seconds = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (!Number.isFinite(seconds)) return "";
  if (seconds < 90) return "just now";
  if (seconds < 3600 * 1.5) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400 * 1.5) return `${Math.round(seconds / 3600)} h ago`;
  return `${Math.round(seconds / 86400)} days ago`;
}

// -- small parts ---------------------------------------------------------------------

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
      aria-pressed={on}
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
  const markers = useMemo(() => feedMarkers(feed), [feed]);

  if (feed && feed.enabled === false) return null;
  const unplaced = feed ? feed.items.length - markers.length : 0;

  return (
    <section className="relative overflow-hidden rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)]">
      <div className="grid lg:grid-cols-[1fr_minmax(0,420px)]">
        <div className="px-5 py-5">
          <p className="text-xs text-[#888]">Newest vulnerability detections</p>
          <div className="mt-3 flex gap-7">
            <div>
              {feed ? (
                <p className="text-3xl font-semibold tabular-nums text-white">
                  {feed.counts.last_7_days === undefined
                    ? "—"
                    : NUMBER.format(feed.counts.last_7_days)}
                </p>
              ) : (
                <Bone className="h-9 w-16" />
              )}
              <p className="mt-0.5 text-[11px] text-[#666]">in last 7 days</p>
            </div>
            <div>
              {feed ? (
                <p className="text-3xl font-semibold tabular-nums text-white">
                  {feed.counts.kev_total === undefined ? "—" : NUMBER.format(feed.counts.kev_total)}
                </p>
              ) : (
                <Bone className="h-9 w-20" />
              )}
              <p className="mt-0.5 text-[11px] text-[#666]">known exploited</p>
            </div>
          </div>
          <p className="mt-5 max-w-sm text-[11px] leading-relaxed text-[#777]">
            Each dot is a vulnerability in the feed, placed at its{" "}
            <span className="text-[#aaa]">vendor&rsquo;s headquarters</span> — the only location
            these sources actually publish. It is not where anything is being exploited. Drag to
            spin the globe, click a dot to open the CVE.
            {unplaced > 0 && feed && (
              <>
                {" "}
                <span className="text-[#666]">
                  {unplaced} of {feed.items.length} have no known vendor HQ and are not plotted.
                </span>
              </>
            )}
          </p>
        </div>
        <div className="relative min-h-[300px]">
          <Globe
            className="absolute inset-0 h-full w-full"
            framing="full"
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
  onFilter,
}: {
  cve: string;
  onBack: () => void;
  onOpenRun: (run: string) => void;
  onFilter: (patch: CveFilters) => void;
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
        <DetailSkeleton cve={cve} />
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
              {data.kev && (
                <Tag tone="orange" icon={ShieldAlert} onClick={() => onFilter({ kev: true })} title="Every known-exploited CVE">
                  known exploited
                </Tag>
              )}
              {data.kev?.ransomware && (
                <Tag tone="rose" icon={Flame} onClick={() => onFilter({ ransomware: true })} title="Every CVE used in ransomware">
                  ransomware
                </Tag>
              )}
              {data.nuclei && (
                <Tag tone="sky" icon={Zap} onClick={() => onFilter({ nuclei: true })} title="Every CVE with a nuclei template">
                  nuclei template
                </Tag>
              )}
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
                    <button
                      key={cwe}
                      type="button"
                      onClick={() => onFilter({ cwe })}
                      title={`Every CVE with ${cwe}`}
                      className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[10px] text-[#aaa] transition-colors hover:bg-white/[0.12] hover:text-white"
                    >
                      {cwe}
                    </button>
                  ))}
                </p>
              )}
            </Card>
            <Card title="Metrics">
              {data.vector ? (
                <>
                  <div className="flex items-baseline justify-between">
                    <span className="text-xs text-[#888]">
                      {data.vector.startsWith("CVSS:4")
                        ? "CVSS 4.0"
                        : data.vector.startsWith("CVSS:3")
                          ? "CVSS 3.x"
                          : "CVSS 2.0"}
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

          <ExploitsCard cve={data.cve} />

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
                        <td className="py-1.5 pr-4">
                          <button
                            type="button"
                            onClick={() => onFilter({ vendor: row.vendor })}
                            className="hover:text-white hover:underline"
                            title={`Every CVE from ${row.vendor}`}
                          >
                            {row.vendor}
                          </button>
                        </td>
                        <td className="py-1.5 pr-4">
                          <button
                            type="button"
                            onClick={() => onFilter({ product: row.product, vendor: row.vendor })}
                            className="hover:text-white hover:underline"
                            title={`Every CVE in ${row.product}`}
                          >
                            {row.product}
                          </button>
                        </td>
                        <td className="py-1.5 font-mono text-[11px] text-[#999]">{row.versions}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {data.affected.length > 20 && (
                  <p className="mt-2 text-[10px] text-[#666]">
                    and {data.affected.length - 20} more entries.
                  </p>
                )}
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

function DetailSkeleton({ cve }: { cve: string }) {
  return (
    <div className="space-y-5" aria-label={`Loading ${cve}`}>
      <div>
        <h1 className="font-mono text-2xl font-semibold text-white/60">{cve}</h1>
        <div className="mt-3 flex gap-2">
          <Bone className="h-5 w-16" />
          <Bone className="h-5 w-20" />
          <Bone className="h-5 w-24" />
        </div>
      </div>
      <Bone className="h-[74px] w-full rounded-xl" />
      <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
        <div className="space-y-2 rounded-xl border border-[#222] px-4 py-4">
          <Bone className="h-2.5 w-24" />
          <Bone className="mt-3 h-3 w-full" />
          <Bone className="h-3 w-[92%]" />
          <Bone className="h-3 w-[78%]" />
        </div>
        <div className="space-y-2 rounded-xl border border-[#222] px-4 py-4">
          <Bone className="h-2.5 w-16" />
          <Bone className="mt-3 h-1 w-full" />
          <Bone className="h-3 w-[85%]" />
        </div>
      </div>
      <div className="space-y-2 rounded-xl border border-[#222] px-4 py-4">
        <Bone className="h-2.5 w-32" />
        {[0, 1, 2, 3].map((i) => (
          <Bone key={i} className="mt-2 h-3 w-full" />
        ))}
      </div>
    </div>
  );
}

// -- the one-click 1-day ---------------------------------------------------------------

const STAGES: { key: CveHunt["stage"]; label: string }[] = [
  { key: "cloning", label: "Clone" },
  { key: "deploying", label: "Deploy vulnerable build" },
  { key: "launching", label: "Start agents" },
  { key: "running", label: "Agents building the PoC" },
];

/** A vendor build: no clone and no setup agent, the image is pulled by the run. */
const VENDOR_STAGES: { key: CveHunt["stage"]; label: string }[] = [
  { key: "deploying", label: "Lab project" },
  { key: "launching", label: "Start agents" },
  { key: "running", label: "Both versions up, agents building the PoC" },
];

/** A vendor build from the vendor's own archives: fetched, then installed by the setup agent. */
const DOWNLOAD_STAGES: { key: CveHunt["stage"]; label: string }[] = [
  { key: "downloading", label: "Download both versions" },
  { key: "deploying", label: "Setup agent installs it" },
  { key: "launching", label: "Start agents" },
  { key: "running", label: "Agents building the PoC" },
];

function megabytes(bytes: number): string {
  return bytes ? ` · ${Math.max(1, Math.round(bytes / 1024 ** 2)).toLocaleString()} MB` : "";
}

/** Following one CVE's hunt: start it, poll it while it works, stop or skip. */
interface FollowedHunt {
  hunt: CveHunt | null;
  busy: boolean;
  acting: boolean;
  error: string | null;
  start: () => Promise<void>;
  act: (call: (cve: string) => Promise<CveHunt>) => Promise<void>;
}

function useHunt(cve: string, onOpenRun: (run: string) => void): FollowedHunt {
  const [hunt, setHunt] = useState<CveHunt | null>(null);
  const [busy, setBusy] = useState(false);
  const [acting, setActing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Only a hunt started from this page jumps to its run; opening a CVE whose
  // hunt is already running should not whisk you away.
  const clicked = useRef(false);

  // Pick up a hunt already under way, then follow it until the agents start.
  useEffect(() => {
    let live = true;
    let timer = 0;
    const poll = async () => {
      try {
        const next = await fetchCveHunt(cve);
        if (!live) return;
        setHunt(next);
        if (next?.state === "working") timer = window.setTimeout(() => void poll(), 2000);
      } catch {
        if (live) timer = window.setTimeout(() => void poll(), 5000);
      }
    };
    void poll();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [cve, busy]);

  useEffect(() => {
    if (clicked.current && hunt?.state === "running" && hunt.run) {
      clicked.current = false;
      onOpenRun(hunt.run);
    }
  }, [hunt, onOpenRun]);

  const start = useCallback(async () => {
    setBusy(true);
    setError(null);
    clicked.current = true;
    try {
      setHunt(await startCveHunt(cve));
    } catch (e) {
      clicked.current = false;
      setError(e instanceof Error ? e.message : "Could not start the hunt.");
    } finally {
      setBusy(false);
    }
  }, [cve]);

  const act = useCallback(
    async (call: (cve: string) => Promise<CveHunt>) => {
      setActing(true);
      setError(null);
      try {
        setHunt(await call(cve));
      } catch (e) {
        setError(e instanceof Error ? e.message : "That did not work.");
      } finally {
        setActing(false);
      }
    },
    [cve]
  );

  return { hunt, busy, acting, error, start, act };
}

function HuntButton({
  followed,
  onOpenRun,
  disabled = false,
}: {
  followed: FollowedHunt;
  onOpenRun: (run: string) => void;
  disabled?: boolean;
}) {
  const { hunt, busy, start } = followed;
  const working = hunt?.state === "working";
  if (hunt?.state === "running" && hunt.run) {
    return (
      <button
        type="button"
        onClick={() => onOpenRun(hunt.run!)}
        className="inline-flex shrink-0 items-center gap-1.5 rounded bg-white px-3 py-1.5 text-xs font-medium text-black transition-opacity hover:opacity-90"
      >
        Open the run
      </button>
    );
  }
  return (
    <button
      type="button"
      onClick={() => void start()}
      disabled={disabled || busy || working}
      className="inline-flex shrink-0 items-center gap-1.5 rounded bg-white px-3 py-1.5 text-xs font-medium text-black transition-opacity hover:opacity-90 disabled:opacity-40"
    >
      {(busy || working) && <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />}
      {working
        ? "Working…"
        : hunt?.state === "failed" || hunt?.state === "stopped"
          ? "Try again"
          : "Build the PoC"}
    </button>
  );
}

function HuntProgress({
  followed,
  stages,
}: {
  followed: FollowedHunt;
  stages: { key: CveHunt["stage"]; label: string }[];
}) {
  const { hunt, acting, act } = followed;
  if (!hunt) return null;
  const vendor = hunt.kind === "vendor";
  const working = hunt.state === "working";
  const reached = stages.findIndex((s) => s.key === hunt.stage);
  const lastNote = hunt.notes?.[hunt.notes.length - 1]?.text;
  return (
      <>
        <ol className={cn("mt-3 grid gap-1.5", stages.length === 3 ? "sm:grid-cols-3" : "sm:grid-cols-4")}>
          {stages.map((stage, i) => {
            const done = hunt.state === "running" ? true : i < reached;
            const now = working && i === reached;
            const failed = hunt.state === "failed" && i === Math.max(reached, 0);
            return (
              <li
                key={stage.key}
                className={cn(
                  "flex items-center gap-1.5 rounded-md border px-2 py-1.5 text-[11px]",
                  failed
                    ? "border-rose-500/30 text-rose-300"
                    : done
                      ? "border-emerald-500/25 text-emerald-300"
                      : now
                        ? "border-sky-500/30 text-sky-200"
                        : "border-[#222] text-[#666]"
                )}
              >
                {failed ? (
                  <X className="h-3 w-3 shrink-0" aria-hidden="true" />
                ) : done ? (
                  <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
                ) : now ? (
                  <Loader2 className="h-3 w-3 shrink-0 animate-spin" aria-hidden="true" />
                ) : (
                  <span className="h-3 w-3 shrink-0 rounded-full border border-current opacity-50" />
                )}
                <span className="truncate">{stage.label}</span>
              </li>
            );
          })}
        </ol>
        {hunt.state === "failed" ? (
          <p className="mt-2 text-[11px] text-rose-300">{hunt.error}</p>
        ) : lastNote ? (
          <p className="mt-2 text-[11px] text-[#888]">{lastNote}</p>
        ) : null}
        {!vendor && hunt.deployed === false && hunt.state !== "failed" && (
          <p className="mt-1 text-[11px] text-amber-400/90">
            The app could not be deployed, so the agents work from the source: a harness that
            triggers the bug at the vulnerable commit and not at the fix.
          </p>
        )}
        {hunt.setup?.log ? <SetupLog setup={hunt.setup} /> : null}
        {working && (
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1.5">
            <span className="text-[10px] text-[#666]">
              This runs on the server: you can close the tab, it carries on.
              {stageFor(hunt) ? ` ${stageFor(hunt)} for ${since(hunt.stage_at)}.` : ""}
            </span>
            <span className="flex-1" />
            {!vendor && hunt.stage === "deploying" && (
              <button
                type="button"
                onClick={() => void act(skipCveHuntDeploy)}
                disabled={acting}
                className="rounded border border-[#2a2a2a] px-2 py-1 text-[11px] text-[#aaa] hover:border-[#3a3a3a] hover:text-white disabled:opacity-40"
              >
                Carry on without deploying
              </button>
            )}
            <button
              type="button"
              onClick={() => void act(stopCveHunt)}
              disabled={acting}
              className="rounded border border-[#2a2a2a] px-2 py-1 text-[11px] text-[#aaa] hover:border-rose-500/40 hover:text-rose-300 disabled:opacity-40"
            >
              Stop
            </button>
          </div>
        )}
        {hunt.state === "stopped" && (
          <p className="mt-2 text-[11px] text-[#888]">
            Stopped. What it had already built is kept: starting again picks up from there.
          </p>
        )}
      </>
  );
}

/**
 * One button: the server clones the repository, has the setup agent deploy
 * the vulnerable commit, and starts agents writing the proof-of-concept.
 * This panel only follows along, and opens the run when the agents start.
 */
function OneDay({ cve, onOpenRun }: { cve: CveDetail; onOpenRun: (run: string) => void }) {
  const [plan, setPlan] = useState<CveOneDay | null>(cve.one_day);
  const [checked, setChecked] = useState(cve.osv_checked);
  const followed = useHunt(cve.cve, onOpenRun);
  const { hunt, error } = followed;

  // OSV is asked the first time anyone opens the CVE, after the page shows.
  useEffect(() => {
    setPlan(cve.one_day);
    setChecked(cve.osv_checked);
    if (cve.osv_checked) return;
    let live = true;
    void fetchCveOneDay(cve.cve)
      .then((r) => {
        if (!live) return;
        setPlan(r.one_day);
        setChecked(true);
      })
      .catch(() => live && setChecked(true));
    return () => {
      live = false;
    };
  }, [cve]);

  if (!checked) {
    return (
      <section className="flex items-center gap-3 rounded-xl border border-[#222] px-4 py-3.5" aria-label="Looking for a fixing commit">
        <FlaskConical className="h-4 w-4 shrink-0 text-[#555]" aria-hidden="true" />
        <div className="flex-1 space-y-1.5">
          <Bone className="h-3 w-52" />
          <Bone className="h-2.5 w-80 max-w-full" />
        </div>
        <Bone className="h-7 w-28" />
      </section>
    );
  }

  if (!plan) return <VendorPanel cve={cve.cve} followed={followed} onOpenRun={onOpenRun} />;

  return (
    <section className="rounded-xl border border-[#262626] bg-[rgba(255,255,255,0.02)] px-4 py-3.5">
      <div className="flex flex-wrap items-center gap-3">
        <FlaskConical className="h-4 w-4 shrink-0 text-[#888]" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <p className="text-xs font-medium text-white">Build a 1-day proof-of-concept</p>
          <p className="mt-0.5 truncate font-mono text-[11px] text-[#777]">
            {plan.repo} @ {plan.fix.slice(0, 12)}
          </p>
        </div>
        <HuntButton followed={followed} onOpenRun={onOpenRun} />
      </div>

      {hunt ? (
        <HuntProgress followed={followed} stages={STAGES} />
      ) : (
        <p className="mt-2.5 text-[11px] leading-relaxed text-[#777]">
          One click, no further questions: the lab clones the repository, an agent works out how to
          deploy the vulnerable commit, then agents reproduce the bug, write a runnable exploit and
          check it against the fix.
        </p>
      )}
      {error && <p className="mt-2 text-[11px] text-rose-300">{error}</p>}
    </section>
  );
}

/**
 * What somebody has already written for this CVE.
 *
 * Three different things, and a 1-day run wants all three: a nuclei template
 * is a reviewed check that usually only proves the version is affected; a PoC
 * repository is somebody's working exploit, of any quality; and a reference
 * NVD itself tagged "Exploit" is the advisory's own pointer. Asked when the
 * CVE is opened rather than on every search, and remembered for a week.
 */
function ExploitsCard({ cve }: { cve: string }) {
  const [found, setFound] = useState<CveExploits | null>(null);
  const [failed, setFailed] = useState(false);
  const [allRepos, setAllRepos] = useState(false);

  useEffect(() => {
    let live = true;
    setFound(null);
    setFailed(false);
    setAllRepos(false);
    void fetchCveExploits(cve)
      .then((data) => live && setFound(data))
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, [cve]);

  if (failed) return null;
  const curated = found?.curated ?? [];
  const repos = found?.pocs.repos ?? [];
  const files = found?.pocs.files ?? [];
  const notes = found?.pocs.notes ?? [];
  const shownRepos = allRepos ? repos : repos.slice(0, 10);
  const nothing =
    found !== null &&
    !found.nuclei &&
    !curated.length &&
    !repos.length &&
    !files.length &&
    !found.references.length;
  const count = curated.length + repos.length + files.length + (found?.nuclei ? 1 : 0);

  return (
    <Card title={found && count ? `Exploits and templates · ${count}` : "Exploits and templates"}>
      {found === null && <p className="text-xs text-[#777]">Looking in Exploit-DB, Metasploit, Vulhub and GitHub…</p>}

      {(found?.nuclei || curated.length > 0) && (
        <div className="space-y-1.5">
          {found?.nuclei && (
            <ExploitRow
              href={found.nuclei.url}
              icon={<Zap className="h-3.5 w-3.5 flex-shrink-0 text-sky-300" aria-hidden="true" />}
              source="nuclei"
              title={found.nuclei.path || "nuclei-templates"}
              note="a check that already runs"
            />
          )}
          {curated.map((entry) => (
            <ExploitRow
              key={`${entry.source}:${entry.ref}`}
              href={entry.url}
              icon={<Swords className="h-3.5 w-3.5 flex-shrink-0 text-rose-300" aria-hidden="true" />}
              source={CURATED_SOURCE[entry.source]}
              title={entry.title}
              note={curatedNote(entry)}
              strong={
                (entry.source === "metasploit" && entry.rank >= 500) ||
                entry.source === "vulhub" ||
                entry.rank_label === "verified"
              }
            />
          ))}
        </div>
      )}

      {repos.length > 0 && (
        <div className="mt-3 space-y-0.5">
          <p className="mb-1 text-[11px] text-[#666]">
            {repos.length}
            {repos.length >= 100 ? "+" : ""} proof-of-concept repositor{repos.length === 1 ? "y" : "ies"} on
            GitHub, the ones written for this CVE first, then by stars. Somebody else&rsquo;s code:
            read it before running it.
          </p>
          {shownRepos.map((repo) => (
            <a
              key={repo.url}
              href={repo.url}
              target="_blank"
              rel="noreferrer noopener"
              title={repo.summary || repo.name}
              className="flex items-baseline gap-2 rounded px-1.5 py-1 text-xs text-[#bbb] transition-colors hover:bg-white/[0.04] hover:text-white"
            >
              <span className="shrink-0 font-mono text-[11px]">{repo.name}</span>
              {repo.stars > 0 && (
                <span className="shrink-0 tabular-nums text-[10px] text-[#777]">★ {repo.stars}</span>
              )}
              <span className="min-w-0 flex-1 truncate text-[10px] text-[#666]">{repo.summary}</span>
              <span className="shrink-0 text-[10px] tabular-nums text-[#555]">
                {repo.pushed || repo.created}
              </span>
            </a>
          ))}
          {repos.length > 10 && (
            <button
              type="button"
              onClick={() => setAllRepos((v) => !v)}
              className="px-1.5 pt-1 text-[11px] text-[#888] transition-colors hover:text-white"
            >
              {allRepos ? "Show fewer" : `Show all ${repos.length}`}
            </button>
          )}
        </div>
      )}

      {files.length > 0 && (
        <div className="mt-3 space-y-0.5">
          <p className="mb-1 text-[11px] text-[#666]">
            Exploit files inside other repositories, found by GitHub code search.
          </p>
          {files.map((file) => (
            <a
              key={file.url}
              href={file.url}
              target="_blank"
              rel="noreferrer noopener"
              className="flex items-baseline gap-2 rounded px-1.5 py-1 text-[11px] text-[#bbb] transition-colors hover:bg-white/[0.04] hover:text-white"
            >
              <span className="shrink-0 font-mono text-[#999]">{file.repo}</span>
              <span className="min-w-0 truncate font-mono">{file.path}</span>
            </a>
          ))}
        </div>
      )}

      {(found?.references.length ?? 0) > 0 && (
        <div className="mt-3 space-y-1">
          <p className="text-[11px] text-[#666]">Tagged as an exploit by the advisory itself.</p>
          {found?.references.slice(0, 6).map((reference) => (
            <a
              key={reference.url}
              href={reference.url}
              target="_blank"
              rel="noreferrer noopener"
              className="block truncate px-1.5 text-[11px] text-sky-300/80 hover:text-sky-200"
            >
              {reference.url}
            </a>
          ))}
        </div>
      )}

      {nothing && (
        <p className="text-xs text-[#777]">
          {found?.pocs.asked
            ? "No template, no exploit in Exploit-DB, Metasploit or Vulhub, no proof of concept on GitHub, and no exploit link in the advisory. A reproduction here starts from the patch."
            : "Nothing stored, and the lookup could not run — outbound feeds are off, or GitHub was unreachable."}
        </p>
      )}
      {notes.length > 0 && (
        <p className="mt-3 text-[10px] text-[#666]">Not asked this time: {notes.join("; ")}.</p>
      )}
    </Card>
  );
}

const CURATED_SOURCE: Record<CuratedExploit["source"], string> = {
  metasploit: "Metasploit",
  exploitdb: "Exploit-DB",
  vulhub: "Vulhub",
};

function curatedNote(entry: CuratedExploit): string {
  if (entry.source === "metasploit") {
    return [entry.rank_label && `${entry.rank_label} rank`, entry.kind].filter(Boolean).join(" · ");
  }
  if (entry.source === "vulhub") return "vulnerable version, ready to run";
  return [entry.rank_label, entry.kind, entry.published].filter(Boolean).join(" · ");
}

function ExploitRow({
  href,
  icon,
  source,
  title,
  note,
  strong = false,
}: {
  href: string;
  icon: React.ReactNode;
  source: string;
  title: string;
  note: string;
  strong?: boolean;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer noopener"
      title={title}
      className={cn(
        "flex items-center gap-2 rounded-lg border px-3 py-2 text-xs transition-colors hover:border-white/20 hover:text-white",
        strong ? "border-white/[0.12] text-[#ddd]" : "border-white/[0.06] text-[#aaa]"
      )}
    >
      {icon}
      <span className="w-[74px] shrink-0 text-[10px] uppercase tracking-wide text-[#777]">{source}</span>
      <span className="min-w-0 flex-1 truncate text-[11px]">{title}</span>
      <span className="shrink-0 text-[10px] text-[#666]">{note}</span>
    </a>
  );
}

/**
 * A closed-source product: no fixing commit, so no diff. What a 1-day needs
 * instead is the software in two versions; this says where to get it and
 * which two. When the vendor publishes an image with a vulnerable tag, the
 * same one-click hunt runs on it; otherwise it sets up a vendor-build lab
 * project for the operator to give versions to.
 */
function VendorPanel({
  cve,
  followed,
  onOpenRun,
}: {
  cve: string;
  followed: FollowedHunt;
  onOpenRun: (run: string) => void;
}) {
  const [info, setInfo] = useState<CveVendor | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    let timer = 0;
    setInfo(null);
    setFailed(false);
    const load = () => {
      void fetchCveVendor(cve)
        .then((data) => {
          if (!live) return;
          setInfo(data);
          // The model is asked in the background; look again until it answers.
          if (data.ai_state === "working") timer = window.setTimeout(load, 4000);
        })
        .catch(() => live && setFailed(true));
    };
    load();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [cve]);

  const create = async () => {
    setBusy(true);
    setError(null);
    try {
      const made = await createCveVendorProject(cve);
      navigateTo({ view: "lab", project: made.project, cve: null, run: null, issue: null });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not create the project.");
      setBusy(false);
    }
  };

  if (failed || (info && !info.product && !info.references.length && !info.vulhub)) {
    return (
      <section className="rounded-xl border border-[#222] px-4 py-3">
        <p className="text-xs text-[#888]">
          No public fixing commit is known for this CVE, and NVD names no product to look up.
        </p>
      </section>
    );
  }
  if (!info) {
    return (
      <section className="flex items-center gap-3 rounded-xl border border-[#222] px-4 py-3.5" aria-label="Looking up the product">
        <Package className="h-4 w-4 shrink-0 text-[#555]" aria-hidden="true" />
        <div className="flex-1 space-y-1.5">
          <Bone className="h-3 w-52" />
          <Bone className="h-2.5 w-80 max-w-full" />
        </div>
      </section>
    );
  }

  const ai = info.ai ?? null;
  const image = info.image ?? null;
  const runnable = Boolean(image || ai?.docker_image);
  const downloads = info.downloads ?? null;
  const fromDownloads = !(image && info.vulnerable) && Boolean(downloads?.vulnerable);
  // Something to pull (or download) in a version inside the affected range:
  // one click will do.
  const huntable = Boolean(image && info.vulnerable) || fromDownloads;
  const hunt = followed.hunt;
  const product = (info.product ?? "").replace(/_/g, " ");

  return (
    <section className="rounded-xl border border-[#262626] bg-[rgba(255,255,255,0.02)] px-4 py-3.5">
      <div className="flex flex-wrap items-start gap-3">
        <Package className="mt-0.5 h-4 w-4 shrink-0 text-[#888]" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <p className="text-xs font-medium text-white">
            Vendor product{product && <span className="font-normal text-[#999]"> · {info.vendor} {product}</span>}
          </p>
          <p className="mt-0.5 text-[11px] text-[#777]">
            No fixing commit to diff, so a 1-day here runs the vulnerable and the fixed version side by side.
          </p>
        </div>
        {info.product && (
          <button
            type="button"
            onClick={() => void create()}
            disabled={busy}
            title="A vendor-build project in the research lab, with these versions and links in its notes"
            className={cn(
              "inline-flex shrink-0 items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-opacity disabled:opacity-40",
              huntable || hunt
                ? "border border-[#2a2a2a] text-[#ccc] hover:border-[#3a3a3a] hover:text-white"
                : "bg-white text-black hover:opacity-90"
            )}
          >
            {busy && <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />}
            {huntable || hunt ? "Open in the lab" : "Create lab project"}
          </button>
        )}
        {(huntable || hunt) && <HuntButton followed={followed} onOpenRun={onOpenRun} disabled={!huntable} />}
      </div>

      <dl className="mt-3 grid gap-x-6 gap-y-1.5 text-[11px] sm:grid-cols-[120px_1fr]">
        {image ? (
          <>
            <dt className="text-[#666]">Docker image</dt>
            <dd className="text-[#ccc]">
              <a href={image.url} target="_blank" rel="noreferrer noopener" className="font-mono hover:underline">
                {image.name}
              </a>
              <span className="text-[#666]"> · {image.official ? "official" : "the vendor's own"}</span>
            </dd>
            <dt className="text-[#666]">Versions</dt>
            <dd className="text-[#ccc]">
              {info.vulnerable ? (
                <>
                  vulnerable <span className="font-mono text-rose-300">{info.vulnerable}</span>
                  {info.fixed ? (
                    <>
                      {" "}· fixed <span className="font-mono text-emerald-300">{info.fixed}</span>
                    </>
                  ) : (
                    <span className="text-[#777]"> · no fixed version on Docker Hub yet</span>
                  )}
                </>
              ) : (
                <span className="text-[#777]">
                  no tag on Docker Hub falls in the affected range ({(info.bounds ?? []).join("; ") || "unknown"})
                </span>
              )}
            </dd>
          </>
        ) : (
          info.product && (
            <>
              <dt className="text-[#666]">Docker image</dt>
              <dd className="text-[#777]">
                {ai?.docker_image ? (
                  <span className="font-mono text-[#ccc]">{ai.docker_image}</span>
                ) : (
                  "none from the vendor on Docker Hub"
                )}
              </dd>
            </>
          )
        )}
        {downloads && (
          <>
            <dt className="text-[#666]">Vendor download</dt>
            <dd className="min-w-0 space-y-0.5 text-[#ccc]">
              {downloads.vulnerable ? (
                (["vulnerable", "fixed"] as const).map((which) => {
                  const item = downloads[which];
                  if (!item) {
                    return (
                      <p key={which} className="text-[#777]">
                        no fixed version published yet
                      </p>
                    );
                  }
                  return (
                    <p key={which} className="flex min-w-0 items-baseline gap-2">
                      <span className="w-16 shrink-0 text-[10px] text-[#666]">{which}</span>
                      <span className={cn("font-mono", which === "vulnerable" ? "text-rose-300" : "text-emerald-300")}>
                        {item.version}
                      </span>
                      <a
                        href={item.url}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="truncate text-sky-300/80 hover:text-sky-200"
                        title={item.url}
                      >
                        {new URL(item.url).hostname}
                      </a>
                      <span className="shrink-0 text-[#666]">{megabytes(item.size).slice(3)}</span>
                    </p>
                  );
                })
              ) : (
                <span className="text-[#777]">
                  the vendor publishes it, but no version in the affected range was found (
                  {(info.bounds ?? []).join("; ") || "unknown"})
                </span>
              )}
              {downloads.page && (
                <a href={downloads.page} target="_blank" rel="noreferrer noopener" className="block text-[10px] text-[#666] hover:text-[#aaa]">
                  {downloads.listed ? `${downloads.listed} versions listed by the vendor` : "versions found from NVD's ranges"}
                  {downloads.source === "vendor-site" ? " · link pattern suggested by the model, file checked" : ""}
                </a>
              )}
            </dd>
          </>
        )}
        {info.vulhub && (
          <>
            <dt className="text-[#666]">Vulhub</dt>
            <dd>
              <a href={info.vulhub.url} target="_blank" rel="noreferrer noopener" className="text-sky-300 hover:underline">
                {info.vulhub.ref}
              </a>
              <span className="text-[#666]"> · the vulnerable version as docker-compose</span>
            </dd>
          </>
        )}
        {info.references.length > 0 && (
          <>
            <dt className="text-[#666]">From the vendor</dt>
            <dd className="min-w-0 space-y-0.5">
              {info.references.slice(0, 4).map((ref) => (
                <a
                  key={ref.url}
                  href={ref.url}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="flex min-w-0 items-baseline gap-2 text-sky-300/90 hover:text-sky-200"
                >
                  <span className="shrink-0 text-[10px] text-[#666]">{ref.tag}</span>
                  <span className="truncate">{ref.url}</span>
                </a>
              ))}
            </dd>
          </>
        )}
        {ai?.download_page && (
          <>
            <dt className="text-[#666]">Download</dt>
            <dd className="min-w-0 truncate">
              <a href={ai.download_page} target="_blank" rel="noreferrer noopener" className="text-sky-300 hover:underline">
                {ai.download_page}
              </a>
            </dd>
          </>
        )}
        {ai?.install && (
          <>
            <dt className="text-[#666]">Installing</dt>
            <dd className="text-[#aaa]">{ai.install}</dd>
          </>
        )}
        {ai?.licence && (
          <>
            <dt className="text-[#666]">Licence</dt>
            <dd className="text-[#aaa]">{ai.licence}</dd>
          </>
        )}
      </dl>

      {hunt ? (
        <HuntProgress
          followed={followed}
          stages={hunt.kind !== "vendor" ? STAGES : hunt.downloads ? DOWNLOAD_STAGES : VENDOR_STAGES}
        />
      ) : fromDownloads && downloads?.vulnerable ? (
        <p className="mt-3 text-[11px] leading-relaxed text-[#777]">
          One click: the lab downloads <span className="font-mono text-[#aaa]">{downloads.vulnerable.version}</span>
          {downloads.fixed ? (
            <>
              {" "}and <span className="font-mono text-[#aaa]">{downloads.fixed.version}</span>
            </>
          ) : null}{" "}
          from the vendor
          {downloads.vulnerable.size + (downloads.fixed?.size ?? 0) > 0
            ? ` (${Math.round((downloads.vulnerable.size + (downloads.fixed?.size ?? 0)) / 1024 ** 2).toLocaleString()} MB)`
            : ""}
          , checks the published checksum when there is one, and the setup agent works out how to run it. Then agents
          reproduce the bug black-box and write a runnable exploit
          {downloads.fixed ? " and check it against the fix." : ". With no fixed version, the fix is not tested."}
        </p>
      ) : (
        huntable && (
          <p className="mt-3 text-[11px] leading-relaxed text-[#777]">
            One click: the lab makes a vendor-build project, pulls{" "}
            <span className="font-mono text-[#aaa]">{info.vulnerable}</span>
            {info.fixed ? (
              <>
                {" "}and <span className="font-mono text-[#aaa]">{info.fixed}</span>, waits until both answer
              </>
            ) : (
              ", waits until it answers"
            )}
            , then agents reproduce the bug black-box and write a runnable exploit
            {info.fixed ? " and check it against the fix." : ". With no fixed image, the fix is not tested."}
          </p>
        )
      )}
      {followed.error && <p className="mt-2 text-[11px] text-rose-300">{followed.error}</p>}

      {info.ai_state === "working" && (
        <p className="mt-3 flex items-center gap-1.5 text-[11px] text-[#888]">
          <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
          Nothing on Docker Hub: asking the model where this product can be had…
        </p>
      )}
      {ai && (ai.install || ai.licence || ai.download_page) && (
        <p className="mt-2 text-[10px] text-[#666]">
          Download page, install and licence notes were suggested by the model. Its links were checked; the rest was not.
        </p>
      )}
      {info.ai_state?.startsWith("failed") && !runnable && (
        <p className="mt-3 text-[11px] text-[#777]">The model could not help ({info.ai_state.slice(8)}). Upload the installer in the lab project instead.</p>
      )}
      {!runnable && !fromDownloads && !info.vulhub && info.ai_state !== "working" && info.product && (
        <p className="mt-3 text-[11px] text-[#777]">
          No image to pull: create the project, then add its versions in the lab &mdash; the
          vendor&rsquo;s archive, its installer script with the key it needs, or a name and your
          instructions for it.
        </p>
      )}
      {error && <p className="mt-2 text-[11px] text-rose-300">{error}</p>}
    </section>
  );
}

/** Hunts still going, so they are findable from a page that never saw them start. */
function RunningHunts({
  onOpenCve,
  always = false,
  onCount,
}: {
  onOpenCve: (cve: string) => void;
  /** On its own tab it speaks for itself, empty or not. */
  always?: boolean;
  onCount?: (count: number) => void;
}) {
  const [hunts, setHunts] = useState<CveHunt[]>([]);

  useEffect(() => {
    let live = true;
    const tick = () => {
      void fetchCveHunts()
        .then((found) => {
          if (!live) return;
          setHunts(found);
          onCount?.(found.length);
        })
        .catch(() => undefined);
    };
    tick();
    const timer = window.setInterval(tick, 10_000);
    return () => {
      live = false;
      window.clearInterval(timer);
    };
  }, [onCount]);

  if (!hunts.length) {
    if (!always) return null;
    return (
      <section className="rounded-lg border border-[#222] bg-[#0d0d0d] px-4 py-6 text-center text-[13px] text-[#888]">
        No 1-day hunt is running. Start one from a CVE under Search, or approve a suggestion in the
        research lab.
      </section>
    );
  }
  return (
    <section className="rounded-lg border border-[#222] bg-[#0d0d0d] px-4 py-3">
      <h2 className="text-[11px] uppercase tracking-wider text-[#777]">
        1-day hunts under way ({hunts.length})
      </h2>
      <ul className="mt-2 grid gap-1.5 sm:grid-cols-2">
        {hunts.map((hunt) => {
          const stage = STAGES.find((s) => s.key === hunt.stage);
          return (
            <li key={hunt.cve}>
              <button
                onClick={() => onOpenCve(hunt.cve)}
                className="flex w-full items-center gap-2 rounded-md border border-[#222] px-2.5 py-1.5 text-left text-[11px] hover:border-[#333] hover:bg-white/[0.03]"
              >
                {hunt.state === "running" ? (
                  <Check className="h-3 w-3 shrink-0 text-emerald-400" aria-hidden="true" />
                ) : (
                  <Loader2
                    className="h-3 w-3 shrink-0 animate-spin text-sky-300"
                    aria-hidden="true"
                  />
                )}
                <span className="shrink-0 font-mono text-[#ccc]">{hunt.cve}</span>
                <span className="truncate text-[#777]">
                  {hunt.project_name ?? repoName(hunt.repo)} ·{" "}
                  {hunt.state === "running" ? "agents running" : (stage?.label ?? hunt.stage)}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function repoName(repo: string): string {
  return repo.replace(/\/+$/, "").split("/").slice(-1)[0] ?? repo;
}

const STAGE_WORD: Record<string, string> = {
  cloning: "Cloning",
  deploying: "Deploying",
  launching: "Launching",
};

function stageFor(hunt: CveHunt): string {
  return STAGE_WORD[hunt.stage] ?? "";
}

/** "4 min", "2 h 10 min" -- enough to tell waiting from stuck. */
function since(at?: string): string {
  if (!at) return "a while";
  const ms = Date.now() - new Date(at).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "a while";
  const mins = Math.floor(ms / 60_000);
  if (mins < 1) return "under a minute";
  if (mins < 60) return `${mins} min`;
  return `${Math.floor(mins / 60)} h ${mins % 60} min`;
}

function SetupLog({ setup }: { setup: NonNullable<CveHunt["setup"]> }) {
  const [open, setOpen] = useState(false);
  const lines = (setup.log ?? "").trimEnd().split("\n");
  const last = lines[lines.length - 1] ?? "";
  return (
    <div className="mt-2 rounded-md border border-[#222] bg-black/30">
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-1.5 px-2 py-1.5 text-left text-[11px] text-[#888] hover:text-white"
      >
        <ChevronRight
          className={cn("h-3 w-3 shrink-0 transition-transform", open && "rotate-90")}
          aria-hidden="true"
        />
        <span className="shrink-0">
          Setup agent{setup.attempts ? ` · try ${setup.attempts}` : ""}
        </span>
        {!open && <span className="truncate font-mono text-[10px] text-[#666]">{last}</span>}
      </button>
      {open && (
        <pre className="animate-expand-in max-h-56 overflow-auto border-t border-[#222] px-2 py-1.5 font-mono text-[10px] leading-relaxed text-[#999]">
          {lines.join("\n")}
        </pre>
      )}
    </div>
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
      aria-label={empty}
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
  onClick,
  title,
}: {
  children: React.ReactNode;
  tone: string;
  icon?: typeof Flame;
  onClick?: (e: React.MouseEvent) => void;
  title?: string;
}) {
  const style = cn(
    "inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium",
    TAG_TONE[tone] ?? TAG_TONE.sky
  );
  const body = (
    <>
      {Icon && <Icon className="h-2.5 w-2.5" aria-hidden="true" />}
      {children}
    </>
  );
  if (!onClick) return <span className={style}>{body}</span>;
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      className={cn(style, "transition-[filter] hover:brightness-150")}
    >
      {body}
    </button>
  );
}

export default CveView;
