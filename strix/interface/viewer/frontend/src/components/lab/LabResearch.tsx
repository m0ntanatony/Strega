import { useCallback, useEffect, useMemo, useState } from "react";
import {
  BookOpen,
  CheckCircle2,
  Clock,
  ChevronRight,
  FileText,
  FlaskConical,
  GitCommit,
  Loader2,
  ShieldCheck,
  RefreshCw,
  Target,
  Trash2,
  X,
} from "lucide-react";
import {
  dismissTarget,
  fetchPocs,
  markPocReported,
  fetchResearchFile,
  fetchResearchFiles,
  fetchResearchLog,
  fetchResearchTargets,
  huntTarget,
  refreshResearchTargets,
  scheduleTarget,
  type PocEntry,
  type PocRegister,
  type ResearchCommit,
  type ResearchFile,
  type ResearchTargets,
  type TargetCandidate,
} from "@/data/serverSource";
import { cn } from "@/lib/utils";
import { writeParams } from "@/lib/urlState";
import AutomationPanel from "@/components/lab/AutomationPanel";

/**
 * What the lab knows and what it suggests hunting next.
 *
 * The suggestions are worked out by the server on a timer, so this page is a
 * view of a decision already made rather than a form to fill in: each
 * candidate says why it is here, and the only choices are to hunt it or to
 * say no. Below that is the research repository itself -- findings as
 * folders, published analysis, and the commit log of how it got there.
 */
export default function LabResearchPanel({
  tab,
  counts,
  onOpenProject,
  focus,
  onFocusShown,
  onOpenFolder,
  onOpenRun,
}: {
  tab: ResearchTab;
  /** Reports the suggestion count up, so the strip can carry it. */
  counts?: (found: number) => void;
  onOpenProject?: (id: string) => void;
  /** A finding's folder to open at once, clicked from the Overview. */
  focus?: string | null;
  onFocusShown?: () => void;
  /** Show one finding's folder under Files. */
  onOpenFolder?: (path: string) => void;
  onOpenRun?: (run: string) => void;
}) {
  const [targets, setTargets] = useState<ResearchTargets | null>(null);
  const [busy, setBusy] = useState<string>("");
  const [notice, setNotice] = useState<{
    kind: "ok" | "bad";
    text: string;
    /** Where the thing just started can be watched. */
    open?: { label: string; go: () => void };
  } | null>(null);


  const load = useCallback(async () => {
    try {
      setTargets(await fetchResearchTargets());
    } catch {
      setNotice({ kind: "bad", text: "Could not load the suggestions." });
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(timer);
  }, [load]);

  const act = async (action: "refresh" | "hunt" | "dismiss" | "schedule", id = "") => {
    setBusy(action + id);
    setNotice(null);
    const res =
      action === "refresh"
        ? await refreshResearchTargets()
        : action === "hunt"
          ? await huntTarget(id)
          : action === "schedule"
            ? await scheduleTarget(id)
            : await dismissTarget(id);
    setBusy("");
    if (!res.ok) {
      setNotice({ kind: "bad", text: res.error });
      return;
    }
    if (action === "hunt") {
      // Name the thing and offer the way to it, rather than describing where
      // it might be found.
      const hunt = res.data.hunt as { cve?: string } | undefined;
      const campaign = res.data.campaign as { project?: string; project_name?: string } | undefined;
      if (hunt?.cve) {
        const cve = hunt.cve;
        setNotice({
          kind: "ok",
          text: `Started the ${cve} reproduction.`,
          open: {
            label: "Watch it",
            go: () => {
              writeParams({ view: "cves", cve }, true);
              window.dispatchEvent(new PopStateEvent("popstate"));
            },
          },
        });
      } else if (typeof res.data.run === "string" && typeof res.data.project === "string") {
        const project = res.data.project;
        setNotice({
          kind: "ok",
          text: `Started a 0-day hunt in ${String(res.data.project_name || "the project")}.`,
          open: { label: "Open the project", go: () => onOpenProject?.(project) },
        });
      } else if (campaign?.project) {
        const project = campaign.project;
        setNotice({
          kind: "ok",
          text: `Started the hunt in ${campaign.project_name || "the project"}.`,
          open: { label: "Open the project", go: () => onOpenProject?.(project) },
        });
      } else {
        setNotice({ kind: "ok", text: "Started." });
      }
    }
    if (action === "schedule") {
      const project = (res.data.project as { id?: string } | undefined)?.id;
      setNotice({
        kind: "ok",
        text: "Scheduled. The project's Watch tab shows it and can change it.",
        open: project ? { label: "Open the project", go: () => onOpenProject?.(project) } : undefined,
      });
    }
    await load();
  };

  const refreshed = targets?.refreshed_at ? new Date(targets.refreshed_at).toLocaleString() : "";
  const nothing = targets && !targets.one_day.length && !targets.zero_day.length;
  const { systems, loose } = useMemo(() => groupBySystem(targets), [targets]);

  // The strip lives on the page, not in here, so it needs the count.
  useEffect(() => {
    counts?.(systems.length + loose.length);
  }, [counts, systems.length, loose.length]);

  return (
    <div className="space-y-6">
      {tab === "suggestions" && (
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-lg font-semibold text-white">
              <Target className="h-5 w-5 text-emerald-400" /> What to hunt next
            </h2>
            <p className="mt-1 max-w-2xl text-[13px] text-[#888]">
              Worked out by the lab from its CVE mirror and from projects with a recent history of bugs. Rebuilt every
              few hours; nothing here is hunted until you say so.
              {refreshed && <span className="text-[#666]"> Last rebuilt {refreshed}.</span>}
            </p>
          </div>
          <button
            type="button"
            onClick={() => void act("refresh")}
            disabled={!!busy}
            className="inline-flex items-center gap-2 rounded-lg border border-white/[0.08] bg-white/[0.04] px-3 py-1.5 text-[13px] text-white transition-colors hover:bg-white/[0.08] disabled:opacity-40"
          >
            {busy === "refresh" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            Rebuild now
          </button>
        </div>
      )}

      {tab === "suggestions" && <AutomationPanel />}

      {notice && (
        <div
          className={cn(
            "rounded-lg border px-3 py-2 text-[13px]",
            notice.kind === "ok"
              ? "border-emerald-500/30 bg-emerald-500/[0.06] text-emerald-200"
              : "border-red-500/30 bg-red-500/[0.06] text-red-300"
          )}
        >
          {notice.text}
          {notice.open && (
            <button
              type="button"
              onClick={notice.open.go}
              className="ml-2 font-medium underline underline-offset-2 hover:text-white"
            >
              {notice.open.label} ›
            </button>
          )}
        </div>
      )}

      {tab === "suggestions" && targets === null && (
        <div className="text-[13px] text-[#666]">Loading…</div>
      )}

      {tab === "suggestions" && nothing && (
        <div className="rounded-xl border border-white/[0.08] bg-white/[0.02] px-4 py-6 text-center text-[13px] text-[#888]">
          Nothing suggested yet. The first list is built a few minutes after the server starts, once the CVE mirror is
          in place — or press “Rebuild now”.
        </div>
      )}

      {tab === "suggestions" && !!systems.length && (
        <section className="space-y-2">
          <SectionTitle
            title="Worth looking at"
            hint="One card per system. A published CVE is reproduced and its fix attacked; the codebase itself is hunted for what nobody has found yet."
          />
          {systems.map((system) => (
            <SystemCard
              key={system.key}
              system={system}
              busy={busy}
              act={act}
              onOpenProject={onOpenProject}
            />
          ))}
        </section>
      )}

      {tab === "suggestions" && !!loose.length && (
        <section className="space-y-2">
          <SectionTitle
            title="Published, with nothing here to hunt"
            hint="No repository to clone, so these can be reproduced but not hunted for variants."
          />
          {loose.map((candidate) => (
            <CandidateCard
              key={candidate.id}
              candidate={candidate}
              busy={busy}
              onHunt={() => void act("hunt", candidate.id)}
              onSchedule={() => void act("schedule", candidate.id)}
              onDismiss={() => void act("dismiss", candidate.id)}
            />
          ))}
        </section>
      )}

      {tab === "exploits" && <PocRegisterPanel onOpenFolder={onOpenFolder} onOpenRun={onOpenRun} />}

      {tab === "files" && <Repository focus={focus} onFocusShown={onFocusShown} />}
    </div>
  );
}

/**
 * The four things the lab page holds, one at a time.
 *
 * Deploys first: it is the page's own subject, and the one that is opened to
 * do something rather than to read something.
 */
export type ResearchTab = "deploys" | "suggestions" | "exploits" | "files";

export function TabStrip({
  tab,
  setTab,
  counts,
}: {
  tab: ResearchTab;
  setTab: (tab: ResearchTab) => void;
  counts: Record<ResearchTab, number | null>;
}) {
  const tabs: { key: ResearchTab; label: string }[] = [
    { key: "deploys", label: "Deploys" },
    { key: "suggestions", label: "Worth hunting" },
    { key: "exploits", label: "Exploits" },
    { key: "files", label: "Files" },
  ];
  return (
    <div className="flex gap-0.5 rounded-lg border border-white/[0.08] p-0.5">
      {tabs.map((item) => (
        <button
          key={item.key}
          type="button"
          onClick={() => setTab(item.key)}
          className={cn(
            "flex items-center gap-1.5 rounded-md px-3 py-1.5 text-[12.5px] transition-colors",
            item.key === tab
              ? "bg-white/[0.08] text-[#ededed]"
              : "text-[#777] hover:text-[#aaa]"
          )}
        >
          {item.label}
          {counts[item.key] ? (
            <span className="tabular-nums text-[11px] text-[#666]">{counts[item.key]}</span>
          ) : null}
        </button>
      ))}
    </div>
  );
}

function SectionTitle({ title, hint }: { title: string; hint: string }) {
  return (
    <div className="pt-1">
      <div className="text-sm font-medium text-white">{title}</div>
      <div className="text-[12px] text-[#666]">{hint}</div>
    </div>
  );
}

/** One system, with everything the lab suggests doing to it. */
interface System {
  key: string;
  name: string;
  repo: string;
  zero: TargetCandidate | null;
  ones: TargetCandidate[];
  score: number;
}

/** The repository a candidate belongs to, as a key both kinds agree on. */
function systemKey(candidate: TargetCandidate): string {
  const repo = String(candidate.repo ?? "").trim().toLowerCase();
  if (!repo) return "";
  return repo
    .replace(/^https?:\/\/(www\.)?github\.com\//, "")
    .replace(/\.git$/, "")
    .replace(/\/+$/, "");
}

/**
 * Group both kinds of suggestion by the system they are about.
 *
 * The lists used to be split by hunt kind, which meant a project with three
 * recent CVEs appeared four times: once per CVE, and once as a codebase worth
 * hunting. They are one decision about one system — reproduce what is
 * published, and look for what is not — so they are shown together.
 */
function groupBySystem(targets: ResearchTargets | null): {
  systems: System[];
  loose: TargetCandidate[];
} {
  if (!targets) return { systems: [], loose: [] };
  const byKey = new Map<string, System>();
  const loose: TargetCandidate[] = [];

  const ensure = (candidate: TargetCandidate, key: string): System => {
    const held = byKey.get(key);
    if (held) return held;
    const made: System = {
      key,
      name: candidate.name ?? key.split("/").pop() ?? key,
      repo: candidate.repo ?? "",
      zero: null,
      ones: [],
      score: 0,
    };
    byKey.set(key, made);
    return made;
  };

  for (const candidate of targets.zero_day) {
    const key = systemKey(candidate);
    if (!key) continue;
    const system = ensure(candidate, key);
    system.zero = candidate;
    if (candidate.name) system.name = candidate.name;
    system.score = Math.max(system.score, candidate.score);
  }
  for (const candidate of targets.one_day) {
    const key = systemKey(candidate);
    if (!key) {
      loose.push(candidate);
      continue;
    }
    const system = ensure(candidate, key);
    system.ones.push(candidate);
    system.score = Math.max(system.score, candidate.score);
  }

  const systems = [...byKey.values()].sort((a, b) => b.score - a.score);
  for (const system of systems) system.ones.sort((a, b) => b.score - a.score);
  return { systems, loose };
}


/**
 * One system, and the two things that can be done to it.
 *
 * Reproducing a published CVE and hunting the codebase for an unpublished one
 * are different work, but they are the same decision about the same system, so
 * they are read in one place: what is already known about it, and what nobody
 * knows yet.
 */
function SystemCard({
  system,
  busy,
  act,
  onOpenProject,
}: {
  system: System;
  busy: string;
  act: (action: "hunt" | "dismiss" | "schedule", id: string) => Promise<void>;
  onOpenProject?: (id: string) => void;
}) {
  const zero = system.zero;
  const stars = zero?.stars ?? 0;
  return (
    <div className="rounded-xl border border-white/[0.08] bg-white/[0.02]">
      <div className="flex flex-wrap items-center gap-2 border-b border-white/[0.06] px-4 py-3">
        <span className="text-sm font-medium text-white">{system.name}</span>
        {zero?.in_lab && <Chip tone="emerald">in the lab</Chip>}
        {stars >= 3000 && <Chip>{Math.round(stars / 1000)}k stars</Chip>}
        {zero?.archived && <Chip tone="amber">archived</Chip>}
        {!!system.ones.length && (
          <Chip>
            {system.ones.length} published {system.ones.length === 1 ? "CVE" : "CVEs"}
          </Chip>
        )}
        {system.repo && (
          <a
            href={system.repo}
            target="_blank"
            rel="noreferrer"
            className="ml-auto truncate font-mono text-[12px] text-[#777] hover:text-[#aaa]"
          >
            {system.repo.replace("https://github.com/", "")}
          </a>
        )}
      </div>

      {zero && (
        <div className="border-b border-white/[0.06] px-4 py-3 last:border-b-0">
          <p className="mb-2 text-[11px] font-medium uppercase tracking-wide text-[#555]">
            0-day · hunt the code
          </p>
          <CandidateCard
            candidate={zero}
            busy={busy}
            bare
            onHunt={() => void act("hunt", zero.id)}
            onSchedule={() => void act("schedule", zero.id)}
            onDismiss={() => void act("dismiss", zero.id)}
            onOpenProject={onOpenProject}
          />
        </div>
      )}

      {!!system.ones.length && (
        <div className="px-4 py-3">
          <p className="mb-2 text-[11px] font-medium uppercase tracking-wide text-[#555]">
            1-day · reproduce, then break the fix
          </p>
          <div className="space-y-2">
            {system.ones.map((candidate) => (
              <CandidateCard
                key={candidate.id}
                candidate={candidate}
                busy={busy}
                bare
                onHunt={() => void act("hunt", candidate.id)}
                onSchedule={() => void act("schedule", candidate.id)}
                onDismiss={() => void act("dismiss", candidate.id)}
              />
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function CandidateCard({
  candidate,
  busy,
  onHunt,
  onSchedule,
  onDismiss,
  onOpenProject,
  bare = false,
}: {
  candidate: TargetCandidate;
  busy: string;
  onHunt: () => void;
  onDismiss: () => void;
  onSchedule: () => void;
  onOpenProject?: (id: string) => void;
  /** Inside a system card the frame is already drawn; don't draw it twice. */
  bare?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const oneDay = candidate.kind === "one_day";
  const heading = oneDay ? candidate.cve : candidate.name;
  const working = busy === `hunt${candidate.id}`;

  return (
    <div className={bare ? "" : "rounded-xl border border-white/[0.08] bg-white/[0.02] p-4"}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm text-white">{heading}</span>
            {candidate.kev && <Chip tone="red">exploited in the wild</Chip>}
            {candidate.severity && (
              <Chip tone="amber" caps>
                {candidate.severity}
              </Chip>
            )}
            {typeof candidate.cvss === "number" && candidate.cvss > 0 && <Chip>CVSS {candidate.cvss}</Chip>}
            {typeof candidate.epss === "number" && candidate.epss > 0 && (
              <Chip>EPSS {Math.round(candidate.epss * 100)}%</Chip>
            )}
            {(candidate.classes ?? []).map((name) => (
              <Chip key={name}>{name}</Chip>
            ))}
            {candidate.bounty && <Chip tone="emerald">pays a bounty</Chip>}
            {candidate.in_lab && <Chip tone="emerald">in the lab</Chip>}
            {typeof candidate.stars === "number" && candidate.stars >= 3000 && (
              <Chip>{candidate.stars >= 1000 ? `${Math.round(candidate.stars / 1000)}k` : candidate.stars} stars</Chip>
            )}
          </div>
          {candidate.testing && <Plan testing={candidate.testing} />}
          {oneDay && candidate.title && <p className="mt-1 text-[13px] leading-relaxed text-[#aaa]">{candidate.title}</p>}
          {candidate.repo && (
            <a
              href={candidate.vendor && !candidate.download ? `https://hub.docker.com/r/${candidate.repo}` : candidate.repo}
              target="_blank"
              rel="noreferrer"
              className="mt-1 inline-block truncate font-mono text-[12px] text-[#777] hover:text-[#aaa]"
            >
              {candidate.download ? new URL(candidate.repo).hostname : candidate.repo.replace("https://github.com/", "")}
              {candidate.vendor && (
                <span className="ml-1.5 font-sans text-[#555]">{candidate.download ? "· vendor download" : "· vendor image"}</span>
              )}
            </a>
          )}
        </div>
        <div className="flex flex-shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={onHunt}
            disabled={!!busy}
            className="inline-flex items-center gap-2 rounded-lg bg-white px-3 py-1.5 text-[13px] font-medium text-black transition-opacity hover:opacity-90 disabled:opacity-40"
          >
            {working ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FlaskConical className="h-3.5 w-3.5" />}
            {oneDay ? "Hunt this" : "Start a 0-day hunt"}
          </button>
          {candidate.project && candidate.testing && candidate.testing.mode !== "once" && (
            <button
              type="button"
              onClick={onSchedule}
              disabled={!!busy}
              title="Apply this cadence to the project"
              className="inline-flex items-center gap-2 rounded-lg border border-white/[0.08] bg-white/[0.04] px-3 py-1.5 text-[13px] text-white transition-colors hover:bg-white/[0.08] disabled:opacity-40"
            >
              {busy === `schedule${candidate.id}` ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Clock className="h-3.5 w-3.5" />}
              Use this schedule
            </button>
          )}
          <button
            type="button"
            onClick={onDismiss}
            disabled={!!busy}
            title="Not this one — never suggest it again"
            aria-label={`Dismiss ${heading ?? "candidate"}`}
            className="rounded-lg border border-white/[0.08] p-1.5 text-[#888] transition-colors hover:bg-white/[0.06] hover:text-white disabled:opacity-40"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="mt-2 inline-flex items-center gap-1 text-[12px] text-[#777] transition-colors hover:text-[#aaa]"
      >
        <ChevronRight className={cn("h-3.5 w-3.5 transition-transform", open && "rotate-90")} />
        Why this one
      </button>
      {open && (
        <ul className="animate-expand-in mt-2 space-y-1 border-l border-white/[0.08] pl-3 text-[12px] leading-relaxed text-[#999]">
          {candidate.reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
          {candidate.vendor ? (
            <li className="font-mono text-[#777]">
              vulnerable {candidate.vulnerable}
              {candidate.fix ? ` · fixed ${candidate.fix}` : " · no fixed version"}
            </li>
          ) : (
            candidate.fix && <li className="font-mono text-[#777]">fix commit {candidate.fix.slice(0, 12)}</li>
          )}
        </ul>
      )}
      {candidate.in_lab && onOpenProject && (
        <div className="mt-2 text-[12px] text-[#666]">Already set up — open it from the project list to see its runs.</div>
      )}
    </div>
  );
}

function Chip({
  children,
  tone = "grey",
  caps = false,
}: {
  children: React.ReactNode;
  tone?: "grey" | "red" | "amber" | "emerald";
  caps?: boolean;
}) {
  const tones = {
    grey: "border-white/[0.08] bg-white/[0.04] text-[#aaa]",
    red: "border-red-500/30 bg-red-500/[0.08] text-red-300",
    amber: "border-amber-500/30 bg-amber-500/[0.08] text-amber-200",
    emerald: "border-emerald-500/30 bg-emerald-500/[0.08] text-emerald-300",
  };
  // Only a one-word chip is capitalised: "Exploited In The Wild" reads badly.
  return <span className={cn("rounded-full border px-2 py-0.5 text-[11px]", caps && "capitalize", tones[tone])}>{children}</span>;
}

/** Every exploit the lab holds, under a name, tagged by what the bug is.
 *
 * The question this answers is "do we have a working exploit for this class
 * of bug" -- which no amount of reading finding folders answers quickly. The
 * status column is the one that matters: an exploit nobody but its author has
 * seen run is a claim, not a tool.
 */
function PocRegisterPanel({
  onOpenFolder,
  onOpenRun,
}: {
  onOpenFolder?: (path: string) => void;
  onOpenRun?: (run: string) => void;
}) {
  const [register, setRegister] = useState<PocRegister | null>(null);
  const [kind, setKind] = useState("");
  const [bugClass, setBugClass] = useState("");
  const [status, setStatus] = useState("");
  const [version, setVersion] = useState(0);

  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        const data = await fetchPocs({ kind, class: bugClass, status });
        if (live) setRegister(data);
      } catch {
        if (live) setRegister(null);
      }
    })();
    return () => {
      live = false;
    };
  }, [kind, bugClass, status, version]);

  const summary = register?.summary;
  const entries = register?.entries ?? [];

  return (
    <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="flex items-center gap-2 text-[15px] font-semibold text-white">
            <ShieldCheck className="h-4 w-4 text-emerald-400" /> Exploits this lab holds
          </h3>
          <p className="mt-1 max-w-2xl text-[13px] text-[#888]">
            Our own bugs get an <code className="text-[#aaa]">HHV-</code> identifier; reproductions keep their CVE.
            {summary ? (
              <span className="text-[#666]">
                {" "}
                {summary.total} in all — {summary.zero_day} ours, {summary.one_day} reproductions,{" "}
                {summary.reproduced} confirmed by a second run.
              </span>
            ) : null}
          </p>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        {[
          { value: kind, set: setKind, blank: "Any kind", options: [["zero_day", "Ours (0-day)"], ["one_day", "Reproductions (1-day)"]] },
          { value: status, set: setStatus, blank: "Any status", options: [["reproduced", "Reproduced"], ["unverified", "Not checked"], ["failed", "Did not reproduce"]] },
          { value: bugClass, set: setBugClass, blank: "Any class", options: (register?.classes ?? []).map((c) => [c, c] as [string, string]) },
        ].map((filter, index) => (
          <select
            key={index}
            value={filter.value}
            onChange={(event) => filter.set(event.target.value)}
            className="rounded-lg border border-white/[0.08] bg-[#0f0f0f] px-2.5 py-1.5 text-[12px] text-white outline-none focus:border-white/20"
          >
            <option value="">{filter.blank}</option>
            {filter.options.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        ))}
      </div>

      {entries.length === 0 ? (
        <p className="mt-4 text-[13px] text-[#666]">
          {register ? "Nothing matches. Exploits land here as findings are filed." : "Loading…"}
        </p>
      ) : (
        <div className="mt-4 space-y-2">
          {entries.map((entry) => (
            <PocRow
              key={entry.id}
              entry={entry}
              onOpenFolder={onOpenFolder}
              onOpenRun={onOpenRun}
              onChanged={() => setVersion((v) => v + 1)}
            />
          ))}
        </div>
      )}
    </div>
  );
}

function PocRow({
  entry,
  onOpenFolder,
  onOpenRun,
  onChanged,
}: {
  entry: PocEntry;
  onOpenFolder?: (path: string) => void;
  onOpenRun?: (run: string) => void;
  onChanged: () => void;
}) {
  const [reporting, setReporting] = useState(false);
  const [ref, setRef] = useState("");
  const [error, setError] = useState<string | null>(null);
  const save = async (reported: boolean) => {
    setError(null);
    const res = await markPocReported(entry.id, reported, ref.trim());
    if (!res.ok) setError(res.error);
    else {
      setReporting(false);
      setRef("");
      onChanged();
    }
  };
  const checked =
    entry.status === "reproduced"
      ? { label: "reproduced", tone: "emerald" as const }
      : entry.status === "failed"
        ? { label: "did not reproduce", tone: "red" as const }
        : { label: "not checked", tone: "grey" as const };
  return (
    <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
      <div className="flex flex-wrap items-center gap-2">
        <code className="rounded bg-white/[0.06] px-1.5 py-0.5 text-[12px] text-emerald-300">{entry.id}</code>
        <span className="text-[13px] text-white">{entry.title || "untitled"}</span>
        <Chip tone={checked.tone}>{checked.label}</Chip>
        {entry.classes.map((name) => (
          <Chip key={name} tone="grey">
            {name}
          </Chip>
        ))}
        {entry.severity ? <Chip tone={entry.severity === "critical" ? "red" : "amber"} caps>{entry.severity}</Chip> : null}
        {entry.reported_at ? <Chip tone="emerald">reported</Chip> : null}
        {(entry.possible_duplicate_of ?? []).length > 0 ? (
          <Chip tone="amber">may be {(entry.possible_duplicate_of ?? []).join(", ")}</Chip>
        ) : null}
      </div>
      <p className="mt-1.5 text-[12px] text-[#777]">
        {entry.target ? <span>{entry.target} · </span> : null}
        <span className="text-[#555]">{entry.path}</span>
        {entry.report_ref ? <span className="text-[#777]"> · reported as {entry.report_ref}</span> : null}
      </p>
      {entry.status_detail ? <p className="mt-1 text-[12px] text-[#888]">{entry.status_detail}</p> : null}
      <div className="mt-2 flex flex-wrap items-center gap-3 text-[12px]">
        {entry.path && (
          <button type="button" onClick={() => onOpenFolder?.(entry.path)} className="text-[#ededed] hover:text-white">
            Open the exploit ›
          </button>
        )}
        {entry.run && (
          <button type="button" onClick={() => onOpenRun?.(entry.run)} className="text-[#aaa] hover:text-[#ededed]">
            The run that found it ›
          </button>
        )}
        {entry.reported_at ? (
          <button type="button" onClick={() => void save(false)} className="text-[#777] hover:text-[#aaa]">
            Not reported after all
          </button>
        ) : reporting ? (
          <form
            className="flex items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void save(true);
            }}
          >
            <input
              autoFocus
              value={ref}
              onChange={(e) => setRef(e.target.value)}
              placeholder="Ticket, advisory or URL (optional)"
              className="w-64 rounded-md border border-white/[0.1] bg-black px-2 py-1 text-[12px] text-[#ededed] outline-none focus:border-white/30"
            />
            <button type="submit" className="text-[#ededed] hover:text-white">
              Save
            </button>
            <button type="button" onClick={() => setReporting(false)} className="text-[#777] hover:text-[#aaa]">
              Cancel
            </button>
          </form>
        ) : (
          <button type="button" onClick={() => setReporting(true)} className="text-[#aaa] hover:text-[#ededed]">
            Mark reported
          </button>
        )}
        {error && <span className="text-[#f87171]">{error}</span>}
      </div>
    </div>
  );
}

/** What the lab suggests doing with this one, and how often.
 *
 * The suggestion is the useful half. "GeoServer is worth hunting" is an
 * opinion; "watch its commits every six hours, because a silent fix there is
 * a 1-day nobody has published yet" is a thing to act on.
 */
function Plan({ testing }: { testing: NonNullable<TargetCandidate["testing"]> }) {
  const label =
    testing.mode === "watch"
      ? testing.every_hours && testing.every_hours > 6
        ? `Watch its commits, every ${testing.every_hours}h`
        : "Watch every commit"
      : testing.mode === "timer"
        ? `Re-run every ${Math.round((testing.every_hours ?? 24) / 24)} days`
        : "One pass";
  const urgent = testing.priority === "now";
  return (
    <div className="mt-2 flex flex-wrap items-baseline gap-x-2 text-[12px]">
      <span className={cn("rounded px-1.5 py-0.5 font-medium", urgent ? "bg-red-500/[0.12] text-red-300" : "bg-white/[0.06] text-[#ccc]")}>
        {label}
        {testing.priority ? ` — ${testing.priority}` : ""}
      </span>
      <span className="text-[#777]">{testing.why}</span>
    </div>
  );
}

/** The repository itself: what the lab has written down, and when. */
function Repository({
  focus,
  onFocusShown,
}: {
  /** A folder to open at once: the finding somebody clicked elsewhere. */
  focus?: string | null;
  onFocusShown?: () => void;
}) {
  const [files, setFiles] = useState<ResearchFile[] | null>(null);
  const [commits, setCommits] = useState<ResearchCommit[]>([]);
  const [open, setOpen] = useState<string>("");
  const [text, setText] = useState<string>("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    void (async () => {
      try {
        const [tree, log] = await Promise.all([fetchResearchFiles(), fetchResearchLog()]);
        setFiles(tree.files);
        setCommits(log.commits);
      } catch {
        setFiles([]);
      }
    })();
  }, []);

  const show = async (path: string) => {
    if (open === path) {
      setOpen("");
      return;
    }
    setOpen(path);
    setLoading(true);
    try {
      setText((await fetchResearchFile(path)).text);
    } catch {
      setText("Could not read that file.");
    }
    setLoading(false);
  };

  // Clicked from the Overview: show that finding's folder on its own, with
  // its write-up already open, rather than making them hunt down the list.
  const wanted = focus ? focus.replace(/\/+$/, "") : "";
  useEffect(() => {
    if (!wanted || files === null) return;
    const inside = files.filter((f) => f.path === wanted || f.path.startsWith(wanted + "/"));
    const first =
      inside.find((f) => f.path.toLowerCase().endsWith(".md")) ?? inside[0];
    if (first) void show(first.path);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wanted, files]);

  // Folders first, so a finding reads as the unit it is.
  const grouped = useMemo(() => {
    const byFolder = new Map<string, ResearchFile[]>();
    const shown = wanted
      ? (files ?? []).filter((f) => f.path === wanted || f.path.startsWith(wanted + "/"))
      : files ?? [];
    for (const file of shown) {
      const folder = file.path.includes("/") ? file.path.slice(0, file.path.lastIndexOf("/")) : ".";
      const list = byFolder.get(folder) ?? [];
      list.push(file);
      byFolder.set(folder, list);
    }
    return [...byFolder.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [files, wanted]);

  if (files !== null && !files.length) {
    return (
      <div className="rounded-xl border border-white/[0.08] bg-white/[0.02] px-4 py-6 text-center text-[13px] text-[#888]">
        Nothing written down yet. A folder appears here the first time a run reports a finding.
      </div>
    );
  }

  return (
    <section className="space-y-3 pt-2">
      {wanted && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-white/[0.08] bg-white/[0.02] px-3 py-2 text-[12px] text-[#aaa]">
          <span>
            One finding: <span className="font-mono text-[#ededed]">{wanted}</span>
          </span>
          <button
            type="button"
            onClick={() => onFocusShown?.()}
            className="text-[#ededed] underline underline-offset-2 hover:text-white"
          >
            Show everything
          </button>
        </div>
      )}
      <SectionTitle
        title="Everything the lab has written down"
        hint="A git repository on this server, under <data>/research. Each finding is a folder holding a runnable exploit, the evidence for it, and what an independent check made of it — so it still works somewhere else, months later."
      />
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="space-y-2 rounded-xl border border-white/[0.08] bg-white/[0.02] p-3">
          {grouped.map(([folder, entries]) => (
            <div key={folder}>
              <div className="flex items-center gap-1.5 px-1 py-1 text-[12px] font-medium text-[#999]">
                <BookOpen className="h-3.5 w-3.5 text-[#666]" />
                {folder === "." ? "/" : folder}
              </div>
              {entries.map((file) => (
                <div key={file.path}>
                  <button
                    type="button"
                    onClick={() => void show(file.path)}
                    className={cn(
                      "flex w-full items-center gap-1.5 rounded px-2 py-1 text-left text-[12px] transition-colors hover:bg-white/[0.05]",
                      open === file.path ? "text-white" : "text-[#888]"
                    )}
                  >
                    <FileText className="h-3.5 w-3.5 flex-shrink-0 text-[#666]" />
                    <span className="truncate font-mono">{file.path.split("/").pop()}</span>
                    <span className="ml-auto flex-shrink-0 text-[11px] text-[#555]">{file.size} B</span>
                  </button>
                  {open === file.path && (
                    <pre className="mt-1 max-h-[420px] overflow-auto whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-black/40 p-3 font-mono text-[11.5px] leading-relaxed text-[#bbb]">
                      {loading ? "Loading…" : text}
                    </pre>
                  )}
                </div>
              ))}
            </div>
          ))}
        </div>
        <div className="space-y-1 rounded-xl border border-white/[0.08] bg-white/[0.02] p-3">
          <div className="px-1 pb-1 text-[12px] font-medium text-[#999]">Recent commits</div>
          {commits.map((commit) => (
            <div key={commit.sha} className="flex items-start gap-2 px-1 py-1 text-[12px]">
              <GitCommit className="mt-0.5 h-3.5 w-3.5 flex-shrink-0 text-[#666]" />
              <div className="min-w-0">
                <div className="truncate text-[#aaa]">{commit.subject}</div>
                <div className="text-[11px] text-[#555]">{new Date(commit.at).toLocaleString()}</div>
              </div>
            </div>
          ))}
          {!commits.length && (
            <div className="flex items-center gap-1.5 px-1 py-2 text-[12px] text-[#666]">
              <CheckCircle2 className="h-3.5 w-3.5" /> Nothing written down yet.
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
