import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import ReactMarkdown from "react-markdown";
import IssueEvidence from "@/components/web/IssueEvidence";
import remarkGfm from "remark-gfm";
import {
  ArrowLeft,
  AtSign,
  Ban,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronsDownUp,
  ChevronsUpDown,
  CircleDot,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Flame,
  Loader2,
  MessageSquare,
  MoreHorizontal,
  PenLine,
  Plus,
  RotateCw,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
  Undo2,
  Wand2,
  X,
  type LucideIcon,
} from "lucide-react";
import {
  commentOnIssue,
  deleteIssueComment,
  followUpIssue,
  hideIssue,
  ISSUE_CONFIDENCES,
  ISSUE_PRIORITIES,
  ISSUE_STATUSES,
  ISSUE_STATUS_LABELS,
  updateIssue,
  type IssueChanges,
  type IssueStatus,
} from "@/data/serverSource";
import type { Vulnerability } from "@/types/issues";
import { cn, formatTimeAgo } from "@/lib/utils";
import { formatStrixId } from "@/lib/display-number";
import { parseTarget } from "@/lib/target-utils";
import { rehypeCodeMeta, mdComponents } from "@/components/vulnerability/MdCodeBlock";
import { CodeDiffBlock } from "@/components/vulnerability/CodeDiffBlock";
import { PocBlock } from "@/components/vulnerability/PocBlock";
import { RiskAssessment } from "@/components/vulnerability/IssueSidebar";
import { MenuDivider, MenuItem, Popover } from "@/components/web/Menu";
import { InlineText } from "@/components/ui/InlineText";

type Activity = NonNullable<Vulnerability["web"]>["activity"][number];
type TextField = "description" | "impact" | "technical_analysis" | "remediation_steps";
type Saved = { ok: boolean; error?: string; data?: Record<string, unknown> };

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

const SEVERITY_DOT: Record<string, string> = {
  critical: "bg-red-500",
  high: "bg-orange-500",
  medium: "bg-yellow-500",
  low: "bg-blue-500",
  info: "bg-[#777]",
};

const STATUS_ICON: Record<IssueStatus, { icon: LucideIcon; color: string }> = {
  open: { icon: CircleDot, color: "text-[#bbb]" },
  confirmed: { icon: ShieldCheck, color: "text-red-400" },
  in_progress: { icon: Clock, color: "text-blue-400" },
  retesting: { icon: RotateCw, color: "text-sky-400" },
  fixed: { icon: CheckCircle2, color: "text-emerald-400" },
  duplicate: { icon: Copy, color: "text-[#888]" },
  false_positive: { icon: Ban, color: "text-[#888]" },
  accepted: { icon: Check, color: "text-amber-300" },
};

const FIELD_LABEL: Record<string, string> = {
  title: "title",
  severity: "severity",
  status: "status",
  priority: "priority",
  confidence: "confidence",
  tags: "tags",
  description: "description",
  impact: "impact",
  technical_analysis: "technical details",
  remediation_steps: "remediation",
};

const TEXT_FIELDS = new Set<string>(["description", "impact", "technical_analysis", "remediation_steps"]);

const md = (text: string) => (
  <div className="prose-markdown">
    <ReactMarkdown remarkPlugins={[remarkGfm]} rehypePlugins={[rehypeCodeMeta]} components={mdComponents}>
      {text}
    </ReactMarkdown>
  </div>
);

const capital = (s: string) => s.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());

/**
 * One finding, laid out for triage: the report in the middle with every
 * section editable in place, its properties on the right (they save as soon as
 * they change), and the full history with a comment box underneath.
 *
 * The scan's own ``vulnerabilities.json`` is never touched: edits are kept
 * beside the run and merged in, so what the agents reported stays recoverable
 * ("revert" on any section restores it).
 */
export default function IssuePage({
  issue,
  run,
  onChanged,
  onBack,
}: {
  issue: Vulnerability;
  run: string | null;
  onChanged: () => void;
  onBack?: () => void;
}) {
  const overlay = issue.web ?? null;
  const original = overlay?.original ?? {};
  const [error, setError] = useState<string | null>(null);
  // Values just saved, shown until the reloaded finding carries them.
  const [pending, setPending] = useState<IssueChanges>({});
  useEffect(() => setPending({}), [issue]);

  const value = <K extends keyof IssueChanges>(key: K, fallback: IssueChanges[K]) =>
    (pending[key] ?? fallback) as NonNullable<IssueChanges[K]>;

  const save = async (changes: IssueChanges): Promise<boolean> => {
    setError(null);
    setPending((p) => ({ ...p, ...changes }));
    const result = await updateIssue(run, issue.id, changes);
    if (!result.ok) {
      setPending({});
      setError(result.error ?? "That did not save.");
      return false;
    }
    onChanged();
    return true;
  };

  const act = async (fn: () => Promise<Saved>): Promise<Saved> => {
    setError(null);
    const result = await fn();
    if (!result.ok) setError(result.error ?? "That did not work.");
    else onChanged();
    return result;
  };

  const status = value("status", deriveStatus(issue));
  const severity = value("severity", (issue.raw_severity && (SEVERITIES as readonly string[]).includes(issue.raw_severity) ? issue.raw_severity : issue.severity));
  const title = value("title", issue.title);
  const hidden = !!overlay?.hidden;

  // The title moves into the header once it scrolls out of view.
  const titleRef = useRef<HTMLDivElement>(null);
  const [titleHidden, setTitleHidden] = useState(false);
  useEffect(() => {
    const el = titleRef.current;
    if (!el) return;
    const observer = new IntersectionObserver(([entry]) => setTitleHidden(!entry.isIntersecting), {
      rootMargin: "-56px 0px 0px 0px",
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const activity = overlay?.activity ?? [];
  const updatedAt = activity.length ? activity[activity.length - 1].at : overlay?.edited_at ?? null;

  return (
    <div className="space-y-6">
      <Header
        issue={issue}
        title={title}
        showTitle={titleHidden}
        hidden={hidden}
        run={run}
        onBack={onBack}
        act={act}
        onMarkFalsePositive={() => void save({ status: "false_positive" })}
      />

      {error && (
        <p role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </p>
      )}

      {hidden && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-white/10 px-4 py-3">
          <p className="flex items-center gap-2 text-sm text-[#bbb]">
            <EyeOff className="h-4 w-4 text-[#777]" aria-hidden="true" />
            Dismissed: this finding is hidden from the findings list and the counts.
          </p>
          <button
            onClick={() => void act(() => hideIssue(run, issue.id, false))}
            className="whitespace-nowrap rounded-lg border border-white/20 px-3 py-1.5 text-xs text-white hover:bg-white/[0.06]"
          >
            Restore
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_268px]">
        <div className="animate-rise-children min-w-0 space-y-9">
          <div ref={titleRef}>
            <InlineTitle value={title} original={original.title as string | undefined} onSave={(t) => save({ title: t })} />
          </div>

          <EditableSection
            label="Description"
            field="description"
            value={value("description", issue.description)}
            original={original.description}
            required
            onSave={save}
          />
          <EditableSection
            label="Impact"
            field="impact"
            value={value("impact", issue.impact ?? "")}
            original={original.impact}
            placeholder="What an attacker gets out of this. Click to add."
            onSave={save}
          />
          {(issue.technical_analysis || original.technical_analysis != null) && (
            <EditableSection
              label="Technical details"
              field="technical_analysis"
              value={value("technical_analysis", issue.technical_analysis ?? "")}
              original={original.technical_analysis}
              onSave={save}
            />
          )}

          <Reproduction issue={issue} />

          {run && <IssueEvidence issue={issue} run={run} onChanged={onChanged} />}

          <div className="space-y-5">
            <EditableSection
              label="Remediation"
              field="remediation_steps"
              value={value("remediation_steps", issue.remediation_steps ?? "")}
              original={original.remediation_steps}
              placeholder="How to fix it. Click to add."
              onSave={save}
            />
            {(issue.code_locations ?? [])
              .filter((loc) => loc.fix_before && loc.fix_after)
              .map((loc, i) => (
                <CodeDiffBlock
                  key={`fix-${i}`}
                  file={loc.file}
                  startLine={loc.start_line}
                  endLine={loc.end_line}
                  before={loc.fix_before!}
                  after={loc.fix_after!}
                />
              ))}
          </div>

          <ActivitySection issue={issue} run={run} activity={activity} act={act} />
        </div>

        <PropertyPanel
          issue={issue}
          status={status}
          severity={severity}
          priority={value("priority", issue.priority ?? "none")}
          confidence={value("confidence", issue.confidence ?? "")}
          tags={value("tags", issue.tags ?? [])}
          updatedAt={updatedAt}
          save={save}
        />
      </div>
    </div>
  );
}

/* ─── Header ─────────────────────────────────────────────────────────────── */

function Header({
  issue,
  title,
  showTitle,
  hidden,
  run,
  onBack,
  act,
  onMarkFalsePositive,
}: {
  issue: Vulnerability;
  title: string;
  showTitle: boolean;
  hidden: boolean;
  run: string | null;
  onBack?: () => void;
  act: (fn: () => Promise<Saved>) => Promise<Saved>;
  onMarkFalsePositive: () => void;
}) {
  const [task, setTask] = useState<"retest" | "escalate" | null>(null);
  const [menu, setMenu] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  const markdown = () => issueMarkdown(issue);
  const flash = (text: string) => {
    setNote(text);
    window.setTimeout(() => setNote(null), 2500);
  };

  return (
    <div className="sticky top-0 z-20 -mx-1 flex items-center gap-3 border-b border-[#1c1c1c] bg-black/90 px-1 py-2.5 backdrop-blur">
      {onBack && (
        <button
          onClick={onBack}
          className="inline-flex flex-shrink-0 items-center gap-1.5 whitespace-nowrap text-sm text-[#888] transition-colors hover:text-white"
        >
          <ArrowLeft className="h-4 w-4" /> Findings
        </button>
      )}
      <p
        className={cn(
          "min-w-0 flex-1 truncate text-sm font-medium text-white transition-opacity",
          showTitle ? "opacity-100" : "opacity-0"
        )}
        aria-hidden={!showTitle}
      >
        {title}
      </p>
      {note && <span className="flex-shrink-0 text-xs text-emerald-400">{note}</span>}
      <div className="relative flex flex-shrink-0 items-center gap-2">
        <HeaderButton icon={RotateCw} label="Retest" onClick={() => setTask(task === "retest" ? null : "retest")} active={task === "retest"} />
        <HeaderButton icon={Flame} label="Escalate" onClick={() => setTask(task === "escalate" ? null : "escalate")} active={task === "escalate"} />
        <div className="relative">
          <button
            onClick={() => setMenu(!menu)}
            aria-label="More actions"
            aria-expanded={menu}
            className="rounded-lg border border-[#333] p-1.5 text-[#aaa] transition-colors hover:border-[#555] hover:text-white"
          >
            <MoreHorizontal className="h-4 w-4" />
          </button>
          {menu && (
            <Popover onClose={() => setMenu(false)} className="w-56">
              <MenuItem
                icon={Copy}
                label="Copy as Markdown"
                onClick={() => {
                  void navigator.clipboard.writeText(markdown()).then(() => flash("Copied."));
                  setMenu(false);
                }}
              />
              <MenuItem
                icon={Download}
                label="Download as Markdown"
                onClick={() => {
                  download(`${slug(issue.title) || issue.id}.md`, markdown());
                  setMenu(false);
                }}
              />
              <MenuItem
                icon={Ban}
                label="Mark as false positive"
                onClick={() => {
                  onMarkFalsePositive();
                  setMenu(false);
                }}
              />
              <MenuDivider />
              {hidden ? (
                <MenuItem
                  icon={Eye}
                  label="Restore to findings"
                  onClick={() => {
                    void act(() => hideIssue(run, issue.id, false));
                    setMenu(false);
                  }}
                />
              ) : (
                <MenuItem
                  icon={EyeOff}
                  label="Dismiss finding"
                  danger
                  onClick={() => {
                    setMenu(false);
                    if (window.confirm("Dismiss this finding? It is hidden from the list and the counts; you can restore it.")) {
                      void act(() => hideIssue(run, issue.id, true));
                    }
                  }}
                />
              )}
            </Popover>
          )}
        </div>
        {task && (
          <TaskPopover
            kind={task}
            onClose={() => setTask(null)}
            onSend={async (extra) => {
              const result = await act(() => followUpIssue(run, issue.id, task, extra || undefined));
              if (result.ok) {
                setTask(null);
                flash(result.data?.delivery === "resumed" ? "Scan resumed with the task." : "Sent to the scan.");
              }
              return result.ok;
            }}
          />
        )}
      </div>
    </div>
  );
}

function HeaderButton({
  icon: Icon,
  label,
  onClick,
  active,
}: {
  icon: LucideIcon;
  label: string;
  onClick: () => void;
  active?: boolean;
}) {
  return (
    <button
      onClick={onClick}
      className={cn(
        "press inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border px-3 py-1.5 text-xs font-medium",
        active ? "border-white/40 bg-white/[0.08] text-white" : "border-[#333] text-[#ddd] hover:border-[#555] hover:text-white"
      )}
    >
      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
      {label}
    </button>
  );
}

const TASK_BLURB = {
  retest: "The scan reproduces this again and reports whether it still holds.",
  escalate: "The scan pushes this as far as it really goes, inside the same scope, and updates the finding.",
};

function TaskPopover({
  kind,
  onClose,
  onSend,
}: {
  kind: "retest" | "escalate";
  onClose: () => void;
  onSend: (extra: string) => Promise<boolean>;
}) {
  const [extra, setExtra] = useState("");
  const [busy, setBusy] = useState(false);
  const send = async () => {
    setBusy(true);
    const ok = await onSend(extra.trim());
    setBusy(false);
    if (ok) setExtra("");
  };
  return (
    <Popover onClose={onClose} className="w-80 p-3">
      <p className="text-sm font-medium text-white">{kind === "retest" ? "Retest" : "Escalate"} this finding</p>
      <p className="mt-1 text-xs text-[#888]">{TASK_BLURB[kind]} A finished scan is picked back up to do it.</p>
      <textarea
        autoFocus
        value={extra}
        onChange={(e) => setExtra(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) void send();
        }}
        rows={3}
        placeholder="Optional: anything for the agents (a test account, an angle to try first)."
        className="mt-2 w-full resize-y rounded-lg border border-[#333] bg-black px-2.5 py-2 text-xs text-white outline-none focus:border-[#666]"
      />
      <div className="mt-2 flex justify-end gap-2">
        <button onClick={onClose} className="rounded-lg px-3 py-1.5 text-xs text-[#999] hover:text-white">
          Cancel
        </button>
        <button
          onClick={() => void send()}
          disabled={busy}
          className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-white px-3 py-1.5 text-xs font-semibold text-black hover:opacity-90 disabled:opacity-50"
        >
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
          Send to scan
        </button>
      </div>
    </Popover>
  );
}

/* ─── Title and sections, editable in place ─────────────────────────────── */

function InlineTitle({
  value,
  original,
  onSave,
}: {
  value: string;
  original?: string;
  onSave: (title: string) => Promise<boolean>;
}) {
  return (
    <div className="space-y-1.5">
      <InlineText
        as="h1"
        multiline
        value={value}
        onSave={onSave}
        ariaLabel="Issue title"
        render={(v) => <Linkified text={v} />}
        className="py-1 text-2xl font-semibold leading-snug text-white"
      />
      {original != null && original !== value && (
        <p className="text-xs text-[#666]">
          Renamed. The scan called it &ldquo;{original}&rdquo;.{" "}
          <button onClick={() => void onSave(original)} className="text-[#999] underline-offset-2 hover:text-white hover:underline">
            Revert
          </button>
        </p>
      )}
    </div>
  );
}

/** Text with bare URLs turned into links (titles are plain text, not markdown). */
function Linkified({ text }: { text: string }) {
  const parts = text.split(/(https?:\/\/[^\s<>"')]+)/g);
  return (
    <>
      {parts.map((part, i) =>
        /^https?:\/\//.test(part) ? (
          <a
            key={i}
            href={part}
            target="_blank"
            rel="noopener noreferrer"
            onClick={(e) => e.stopPropagation()}
            className="underline decoration-white/25 decoration-1 underline-offset-[6px] hover:decoration-white/70"
          >
            {part}
          </a>
        ) : (
          <span key={i}>{part}</span>
        )
      )}
    </>
  );
}

function SectionHeading({ label, right }: { label: string; right?: ReactNode }) {
  return (
    <div className="mb-3 flex items-center gap-3 border-b border-[#1f1f1f] pb-2">
      <h2 className="text-base font-semibold text-white">{label}</h2>
      <div className="ml-auto flex items-center gap-3">{right}</div>
    </div>
  );
}

function EditableSection({
  label,
  field,
  value,
  original,
  placeholder,
  required,
  onSave,
}: {
  label: string;
  field: TextField;
  value: string;
  original: unknown;
  placeholder?: string;
  required?: boolean;
  onSave: (changes: IssueChanges) => Promise<boolean>;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const [preview, setPreview] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The editor opens as tall as the text it replaces, so the page doesn't jump.
  const shownRef = useRef<HTMLDivElement>(null);
  const [startHeight, setStartHeight] = useState<number | null>(null);
  const editor = useRef<HTMLTextAreaElement>(null);
  // Grows with the text, never below the text it replaced.
  useLayoutEffect(() => {
    const el = editor.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.max(el.scrollHeight + 2, (startHeight ?? 104) + 18)}px`;
  }, [draft, preview, startHeight]);
  const edited = original !== undefined && (original ?? "") !== value;
  const startEditing = (text: string) => {
    setStartHeight(shownRef.current?.offsetHeight ?? null);
    setPreview(false);
    setError(null);
    setDraft(text);
  };

  const commit = async () => {
    if (draft == null) return;
    const next = draft.trim();
    if (required && !next) return;
    if (next === value.trim()) {
      setDraft(null);
      return;
    }
    setBusy(true);
    const ok = await onSave({ [field]: next });
    setBusy(false);
    if (ok) setDraft(null);
    else setError("Not saved. Your text is still here.");
  };

  const smallButton = "text-xs text-[#777] transition-colors hover:text-white";

  return (
    <section className="group">
      <SectionHeading
        label={label}
        right={
          draft != null ? (
            <span className="flex items-center gap-3 text-xs">
              {(["Write", "Preview"] as const).map((tab) => (
                <button
                  key={tab}
                  onClick={() => setPreview(tab === "Preview")}
                  className={cn(
                    "transition-colors",
                    (tab === "Preview") === preview ? "text-white" : "text-[#666] hover:text-white"
                  )}
                >
                  {tab}
                </button>
              ))}
            </span>
          ) : (
            <>
              {edited && (
                <span className="text-[11px] text-[#666]">
                  Edited ·{" "}
                  <button
                    className={smallButton}
                    onClick={() => {
                      if (window.confirm(`Restore the scan's own ${FIELD_LABEL[field]}?`)) {
                        void onSave({ [field]: typeof original === "string" ? original : "" });
                      }
                    }}
                  >
                    <Undo2 className="mr-0.5 inline h-3 w-3" aria-hidden="true" />
                    revert
                  </button>
                </span>
              )}
              <button
                onClick={() => startEditing(value)}
                className={cn(smallButton, "inline-flex items-center gap-1 opacity-0 focus:opacity-100 group-hover:opacity-100 [@media(hover:none)]:opacity-100")}
              >
                <PenLine className="h-3 w-3" aria-hidden="true" /> Edit
              </button>
            </>
          )
        }
      />
      {draft != null ? (
        <div className="space-y-2">
          {preview ? (
            <div style={{ minHeight: startHeight ?? undefined }}>{md(draft || "_Nothing yet._")}</div>
          ) : (
            <textarea
              ref={editor}
              autoFocus
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) void commit();
                if (e.key === "Escape") setDraft(null);
              }}
              className="-mx-3 -mt-2 block w-[calc(100%+1.5rem)] resize-none overflow-hidden rounded-lg border border-white/20 bg-black/40 px-3 py-2 font-mono text-[13px] leading-[1.7] text-[#ddd] outline-none transition-colors focus:border-white/35"
            />
          )}
          <div className="flex items-center gap-2 pt-1">
            <button
              onClick={() => void commit()}
              disabled={busy || (required && !draft.trim())}
              className="inline-flex items-center gap-1.5 rounded-lg bg-white px-3 py-1.5 text-xs font-semibold text-black hover:opacity-90 disabled:opacity-40"
            >
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              Save
            </button>
            <button onClick={() => setDraft(null)} className="rounded-lg px-3 py-1.5 text-xs text-[#999] hover:text-white">
              Cancel
            </button>
            {error ? (
              <span className="text-xs text-red-400">{error}</span>
            ) : (
              <span className="ml-auto text-[11px] text-[#555]">Markdown · Ctrl+Enter saves · Esc cancels</span>
            )}
          </div>
        </div>
      ) : value.trim() ? (
        <div ref={shownRef} onDoubleClick={() => startEditing(value)}>
          {md(value)}
        </div>
      ) : (
        <button onClick={() => startEditing("")} className="text-sm text-[#555] transition-colors hover:text-[#aaa]">
          {placeholder ?? "Nothing here. Click to add."}
        </button>
      )}
    </section>
  );
}

/* ─── Reproduction ───────────────────────────────────────────────────────── */

function Reproduction({ issue }: { issue: Vulnerability }) {
  const items = useMemo(() => {
    const out: { key: string; label: string; badge: string; body: ReactNode }[] = [];
    if (issue.assumptions) out.push({ key: "assumptions", label: "Assumptions", badge: "Context", body: md(issue.assumptions) });
    if (issue.evidence) out.push({ key: "evidence", label: "Evidence", badge: badgeFor(issue.evidence), body: md(issue.evidence) });
    if (issue.poc_description || issue.poc_script_code) {
      out.push({
        key: "poc",
        label: "Proof of concept",
        badge: issue.poc_script_code ? "Script" : "Steps",
        body: <PocBlock description={issue.poc_description} scriptCode={issue.poc_script_code} />,
      });
    }
    return out;
  }, [issue.assumptions, issue.evidence, issue.poc_description, issue.poc_script_code]);
  const [open, setOpen] = useState<Set<string>>(() => new Set(["poc"]));
  if (items.length === 0) return null;
  const allOpen = items.every((i) => open.has(i.key));

  return (
    <section>
      <SectionHeading
        label="Reproduction"
        right={
          <button
            onClick={() => setOpen(allOpen ? new Set() : new Set(items.map((i) => i.key)))}
            title={allOpen ? "Collapse all" : "Expand all"}
            className="text-[#777] transition-colors hover:text-white"
          >
            {allOpen ? <ChevronsDownUp className="h-4 w-4" /> : <ChevronsUpDown className="h-4 w-4" />}
          </button>
        }
      />
      <div className="divide-y divide-[#1c1c1c] rounded-lg border border-[#1f1f1f]">
        {items.map((item) => {
          const isOpen = open.has(item.key);
          return (
            <div key={item.key}>
              <button
                onClick={() => {
                  const next = new Set(open);
                  if (isOpen) next.delete(item.key);
                  else next.add(item.key);
                  setOpen(next);
                }}
                aria-expanded={isOpen}
                className="flex w-full items-center gap-2 px-3 py-2.5 text-left hover:bg-white/[0.02]"
              >
                <ChevronDown className={cn("h-3.5 w-3.5 text-[#666] transition-transform", isOpen ? "" : "-rotate-90")} />
                <span className="text-sm font-medium text-white">{item.label}</span>
                <span className="ml-auto rounded border border-[#2a2a2a] px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider text-[#888]">
                  {item.badge}
                </span>
              </button>
              {isOpen && <div className="animate-expand-in px-4 pb-4 pt-1 [&>section>h2]:hidden">{item.body}</div>}
            </div>
          );
        })}
      </div>
    </section>
  );
}

function badgeFor(evidence: string): string {
  if (/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \S+ HTTP\/|HTTP\/[12](\.\d)? \d{3}/m.test(evidence)) return "HTTP exchange";
  if (/```|^\$ /m.test(evidence)) return "Command output";
  return "Notes";
}

/* ─── Activity ───────────────────────────────────────────────────────────── */

function ActivitySection({
  issue,
  run,
  activity,
  act,
}: {
  issue: Vulnerability;
  run: string | null;
  activity: Activity[];
  act: (fn: () => Promise<Saved>) => Promise<Saved>;
}) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const mentions = /(^|[^\w@])@strix\b/i.test(text);

  const submit = async () => {
    if (!text.trim() || busy) return;
    setBusy(true);
    setNotice(null);
    const result = await act(() => commentOnIssue(run, issue.id, text));
    setBusy(false);
    if (!result.ok) return;
    setText("");
    if (result.data?.task_error) {
      setNotice({ ok: false, text: `Comment saved, but the task was not sent: ${String(result.data.task_error)}` });
    } else if (result.data?.task) {
      setNotice({
        ok: true,
        text: result.data.task === "resumed" ? "The scan was picked back up with your task." : "Sent to the running scan.",
      });
    }
  };

  const entries = [...activity].reverse();

  return (
    <section>
      <SectionHeading label="Activity" />
      <div className="rounded-xl border border-[#2a2a2a] bg-[#0a0a0a] focus-within:border-[#444]">
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) void submit();
          }}
          rows={3}
          placeholder="Leave a comment, or mention @strix to give the scan a task…"
          className="w-full resize-y rounded-t-xl bg-transparent px-3 py-2.5 text-sm text-white outline-none placeholder:text-[#555]"
        />
        <div className="flex items-center gap-2 px-3 pb-2.5">
          <button
            onClick={() => setText((t) => (mentions ? t : `@strix ${t}`))}
            title="Give the scan a task"
            className={cn("rounded-md p-1 transition-colors", mentions ? "text-sky-400" : "text-[#666] hover:text-white")}
          >
            <AtSign className="h-4 w-4" />
          </button>
          <p className="min-w-0 flex-1 truncate text-[11px] text-[#666]">
            {mentions
              ? "Submitting hands this to the scan's agents: a live scan is steered, a finished one resumed."
              : "Ctrl+Enter to send."}
          </p>
          <button
            onClick={() => void submit()}
            disabled={!text.trim() || busy}
            aria-label="Send"
            className="flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-full bg-white text-black transition-opacity hover:opacity-90 disabled:opacity-30"
          >
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>
      {notice && <p className={cn("mt-2 text-xs", notice.ok ? "text-emerald-400" : "text-amber-300")}>{notice.text}</p>}

      <ol className="animate-entries relative mt-6 space-y-5 before:absolute before:bottom-2 before:left-[13px] before:top-2 before:w-px before:bg-[#222]">
        {entries.map((entry) => (
          <TimelineEntry
            key={entry.id}
            entry={entry}
            onDelete={
              entry.kind === "comment"
                ? () => {
                    if (window.confirm("Delete this comment?")) void act(() => deleteIssueComment(run, issue.id, entry.id));
                  }
                : undefined
            }
          />
        ))}
        <li className="relative flex gap-3">
          <Avatar icon={Sparkles} tone="text-violet-300" />
          <p className="pt-1 text-sm text-[#999]">
            <span className="font-medium text-[#ddd]">Strix</span> reported this finding
            <span className="text-[#555]"> · {formatTimeAgo(issue.created_at)}</span>
          </p>
        </li>
      </ol>
    </section>
  );
}

function Avatar({ icon: Icon, tone }: { icon: LucideIcon; tone?: string }) {
  return (
    <span className="relative z-10 flex h-7 w-7 flex-shrink-0 items-center justify-center rounded-full border border-[#2a2a2a] bg-[#111]">
      <Icon className={cn("h-3.5 w-3.5", tone ?? "text-[#888]")} aria-hidden="true" />
    </span>
  );
}

function TimelineEntry({ entry, onDelete }: { entry: Activity; onDelete?: () => void }) {
  const when = <span className="text-[#555]"> · {formatTimeAgo(entry.at)}</span>;
  const you = <span className="font-medium text-[#ddd]">You</span>;

  if (entry.kind === "comment") {
    return (
      <li className="group relative flex gap-3">
        <Avatar icon={MessageSquare} />
        <div className="min-w-0 flex-1">
          <p className="pt-1 text-sm text-[#999]">
            {you} commented{when}
            {onDelete && (
              <button
                onClick={onDelete}
                title="Delete comment"
                className="ml-2 align-middle text-[#555] opacity-0 transition-opacity hover:text-red-400 group-hover:opacity-100 [@media(hover:none)]:opacity-100"
              >
                <Trash2 className="inline h-3.5 w-3.5" />
              </button>
            )}
          </p>
          <Clamped>
            <div className="mt-1.5 rounded-lg border border-[#1f1f1f] bg-[#0a0a0a] px-3 py-2 text-sm">{md(entry.text ?? "")}</div>
          </Clamped>
        </div>
      </li>
    );
  }

  if (entry.kind === "task") {
    const what = entry.task === "escalate" ? "to escalate" : entry.task === "ask" ? "for the task above" : "to retest";
    const how = entry.delivery === "resumed" ? "picked the finished scan back up" : "sent to the running scan";
    return (
      <li className="relative flex gap-3">
        <Avatar icon={Wand2} tone="text-sky-400" />
        <p className="pt-1 text-sm text-[#999]">
          {you} asked the scan {what} — {how}
          {when}
        </p>
      </li>
    );
  }

  if (entry.kind === "dismissed" || entry.kind === "restored") {
    return (
      <li className="relative flex gap-3">
        <Avatar icon={entry.kind === "dismissed" ? EyeOff : Eye} />
        <p className="pt-1 text-sm text-[#999]">
          {you} {entry.kind === "dismissed" ? "dismissed the finding" : "restored the finding"}
          {when}
        </p>
      </li>
    );
  }

  const changes = Object.entries(entry.changes ?? {});
  return (
    <>
      {changes.map(([field, [from, to]]) => (
        <li key={field} className="relative flex gap-3">
          <Avatar icon={PenLine} />
          <div className="min-w-0 flex-1 pt-1 text-sm text-[#999]">
            {TEXT_FIELDS.has(field) ? (
              <TextChange field={field} from={String(from ?? "")} to={String(to ?? "")} who={you} when={when} />
            ) : (
              <p>
                {you} {describeChange(field, from, to)}
                {when}
              </p>
            )}
          </div>
        </li>
      ))}
    </>
  );
}

function describeChange(field: string, from: unknown, to: unknown): ReactNode {
  if (field === "http_evidence") {
    return to ? (
      <>
        linked <Chip>{String(to)}</Chip> as evidence
      </>
    ) : (
      <>
        unlinked <Chip struck>{String(from)}</Chip>
      </>
    );
  }
  if (field === "screenshots") return to ? "added a screenshot" : "removed a screenshot";
  const label = FIELD_LABEL[field] ?? field;
  const show = (v: unknown) => {
    if (Array.isArray(v)) return v.length ? v.join(", ") : "none";
    if (v == null || v === "") return "none";
    if (field === "status" && typeof v === "string") return ISSUE_STATUS_LABELS[v as IssueStatus] ?? capital(v);
    return field === "title" ? `“${String(v)}”` : capital(String(v));
  };
  if (field === "tags") {
    const before = new Set(Array.isArray(from) ? (from as string[]) : []);
    const after = new Set(Array.isArray(to) ? (to as string[]) : []);
    const added = [...after].filter((t) => !before.has(t));
    const removed = [...before].filter((t) => !after.has(t));
    return (
      <>
        {added.length > 0 && <>added {added.map((t) => <Chip key={t}>{t}</Chip>)}</>}
        {added.length > 0 && removed.length > 0 && " and "}
        {removed.length > 0 && <>removed {removed.map((t) => <Chip key={t} struck>{t}</Chip>)}</>}
        {added.length + removed.length === 0 && "updated the tags"}
      </>
    );
  }
  if (from == null || from === "") {
    return (
      <>
        set the {label} to <span className="text-[#ddd]">{show(to)}</span>
      </>
    );
  }
  return (
    <>
      changed the {label} from <span className="text-[#ddd]">{show(from)}</span> to{" "}
      <span className="text-[#ddd]">{show(to)}</span>
    </>
  );
}

function Chip({ children, struck }: { children: ReactNode; struck?: boolean }) {
  return (
    <span className={cn("mx-0.5 rounded border border-[#333] px-1.5 py-px text-[11px] text-[#ccc]", struck && "line-through opacity-70")}>
      {children}
    </span>
  );
}

function TextChange({
  field,
  from,
  to,
  who,
  when,
}: {
  field: string;
  from: string;
  to: string;
  who: ReactNode;
  when: ReactNode;
}) {
  const [diff, setDiff] = useState(false);
  return (
    <div>
      <p className="flex items-baseline gap-2">
        <span className="min-w-0 flex-1">
          {who} {from ? "updated" : "added"} the {FIELD_LABEL[field] ?? field}
          {when}
        </span>
        <button onClick={() => setDiff(!diff)} className="flex-shrink-0 text-xs text-[#888] hover:text-white">
          {diff ? "Hide diff" : "Show diff"}
        </button>
      </p>
      {diff ? (
        <DiffView before={from} after={to} />
      ) : (
        <Clamped lines={3}>
          <p className="mt-1.5 whitespace-pre-wrap text-[13px] text-[#777]">{to || "(cleared)"}</p>
        </Clamped>
      )}
    </div>
  );
}

/** A long block cut to a few lines, with a fade; click to see it all. */
function Clamped({ children, lines = 6 }: { children: ReactNode; lines?: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [overflows, setOverflows] = useState(false);
  const max = lines * 22 + 24;
  useEffect(() => {
    if (ref.current) setOverflows(ref.current.scrollHeight > max + 8);
  }, [children, max]);
  return (
    <div className="relative">
      <div ref={ref} style={!open && overflows ? { maxHeight: max, overflow: "hidden" } : undefined}>
        {children}
      </div>
      {overflows && !open && (
        <button
          onClick={() => setOpen(true)}
          className="absolute inset-x-0 bottom-0 flex h-12 items-end justify-center bg-gradient-to-t from-black to-transparent pb-1 text-xs text-[#999] hover:text-white"
        >
          Click to expand
        </button>
      )}
    </div>
  );
}

/** Line diff (longest common subsequence); large texts fall back to before/after. */
function DiffView({ before, after }: { before: string; after: string }) {
  const rows = useMemo(() => lineDiff(before, after), [before, after]);
  return (
    <div className="mt-2 max-h-[420px] overflow-auto rounded-lg border border-[#1f1f1f] bg-[#070707] py-1 font-mono text-[12px] leading-5">
      {rows.map((row, i) => (
        <div
          key={i}
          className={cn(
            "whitespace-pre-wrap break-words px-3",
            row.op === "+" && "bg-emerald-500/10 text-emerald-300",
            row.op === "-" && "bg-red-500/10 text-red-300",
            row.op === " " && "text-[#777]"
          )}
        >
          <span className="mr-2 select-none opacity-60">{row.op}</span>
          {row.line || " "}
        </div>
      ))}
    </div>
  );
}

function lineDiff(before: string, after: string): { op: "+" | "-" | " "; line: string }[] {
  const a = before ? before.split("\n") : [];
  const b = after ? after.split("\n") : [];
  if (a.length * b.length > 250_000) {
    return [...a.map((line) => ({ op: "-" as const, line })), ...b.map((line) => ({ op: "+" as const, line }))];
  }
  const lcs: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }
  const out: { op: "+" | "-" | " "; line: string }[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      out.push({ op: " ", line: a[i] });
      i++;
      j++;
    } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
      out.push({ op: "-", line: a[i++] });
    } else {
      out.push({ op: "+", line: b[j++] });
    }
  }
  while (i < a.length) out.push({ op: "-", line: a[i++] });
  while (j < b.length) out.push({ op: "+", line: b[j++] });
  return out;
}

/* ─── Property panel ─────────────────────────────────────────────────────── */

function PropertyPanel({
  issue,
  status,
  severity,
  priority,
  confidence,
  tags,
  updatedAt,
  save,
}: {
  issue: Vulnerability;
  status: IssueStatus;
  severity: string;
  priority: string;
  confidence: string;
  tags: string[];
  updatedAt: string | null;
  save: (changes: IssueChanges) => Promise<boolean>;
}) {
  const parsed = issue.target ? parseTarget(issue.target) : null;
  const originalSeverity = issue.web?.original?.severity;
  const StatusIcon = STATUS_ICON[status]?.icon ?? CircleDot;

  return (
    <aside
      className="animate-rise-in space-y-6 lg:self-start lg:border-l lg:border-[#1c1c1c] lg:pl-6"
      style={{ animationDelay: "120ms" }}
    >
      <PanelGroup label="Details">
        <Row label="Issue ID">
          <span className="font-mono text-xs text-[#ccc]">
            {issue.display_number ? formatStrixId(issue.display_number) : issue.id}
          </span>
        </Row>
        <Row label="Status">
          <Select
            value={status}
            options={ISSUE_STATUSES.map((s) => ({
              value: s,
              label: ISSUE_STATUS_LABELS[s],
              icon: STATUS_ICON[s].icon,
              iconClass: STATUS_ICON[s].color,
            }))}
            onChange={(v) => void save({ status: v as IssueStatus })}
            display={
              <>
                <StatusIcon className={cn("h-3.5 w-3.5", STATUS_ICON[status]?.color)} aria-hidden="true" />
                {ISSUE_STATUS_LABELS[status]}
              </>
            }
          />
        </Row>
        <Row label="Severity">
          <Select
            value={severity}
            options={SEVERITIES.map((s) => ({ value: s, label: capital(s), dot: SEVERITY_DOT[s] }))}
            onChange={(v) => void save({ severity: v })}
            display={
              <>
                <span className={cn("h-2 w-2 rounded-full", SEVERITY_DOT[severity] ?? "bg-[#777]")} aria-hidden="true" />
                {capital(severity)}
              </>
            }
          />
        </Row>
        {typeof originalSeverity === "string" && originalSeverity !== severity && (
          <p className="-mt-1 text-right text-[11px] text-amber-300/80">Scan said {originalSeverity}</p>
        )}
        <Row label="Priority">
          <Select
            value={priority}
            options={ISSUE_PRIORITIES.map((p) => ({ value: p, label: capital(p) }))}
            onChange={(v) => void save({ priority: v })}
            display={<span className={priority === "none" ? "text-[#777]" : ""}>{capital(priority)}</span>}
          />
        </Row>
        <Row label="Confidence">
          <Select
            value={confidence}
            options={ISSUE_CONFIDENCES.map((c) => ({ value: c, label: capital(c) }))}
            onChange={(v) => void save({ confidence: v })}
            display={confidence ? capital(confidence) : <span className="text-[#777]">Not set</span>}
          />
        </Row>
      </PanelGroup>

      <PanelGroup label="Asset">
        {issue.target && parsed && (
          <Row label="Target">
            {parsed.href ? (
              <a href={parsed.href} target="_blank" rel="noopener noreferrer" title={issue.target} className="block truncate text-xs text-white hover:underline">
                {parsed.display}
              </a>
            ) : (
              <span title={issue.target} className="block truncate text-xs text-white">
                {parsed.display}
              </span>
            )}
          </Row>
        )}
        {issue.endpoint && (
          <Row label="Endpoint">
            <span title={issue.endpoint} className="block truncate font-mono text-xs text-white">
              {issue.endpoint}
            </span>
          </Row>
        )}
        {issue.method && (
          <Row label="Method">
            <span className="font-mono text-xs text-white">{issue.method}</span>
          </Row>
        )}
        <Row label="CVSS score">
          <span className="text-xs tabular-nums text-white">{issue.cvss ?? "—"}</span>
        </Row>
        {issue.cve && (
          <Row label="CVE">
            <a
              href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(issue.cve)}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-mono text-xs text-white hover:underline"
            >
              {issue.cve} <ExternalLink className="h-3 w-3 text-[#666]" />
            </a>
          </Row>
        )}
        {issue.cwe && issue.cwe.length > 0 && (
          <Row label="CWE">
            <span className="flex flex-wrap justify-end gap-x-2 gap-y-0.5">
              {issue.cwe.map((c) => {
                const n = /(\d+)/.exec(c)?.[1];
                return n ? (
                  <a
                    key={c}
                    href={`https://cwe.mitre.org/data/definitions/${n}.html`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 font-mono text-xs text-white hover:underline"
                  >
                    {c.startsWith("CWE") ? c : `CWE-${n}`} <ExternalLink className="h-3 w-3 text-[#666]" />
                  </a>
                ) : (
                  <span key={c} className="font-mono text-xs text-white">
                    {c}
                  </span>
                );
              })}
            </span>
          </Row>
        )}
        {issue.fix_effort && (
          <Row label="Fix effort">
            <span className="text-xs text-white">{capital(issue.fix_effort)}</span>
          </Row>
        )}
        {(issue.code_locations ?? []).length > 0 && (
          <div className="space-y-0.5 pt-1">
            <span className="text-xs text-[#888]">Locations</span>
            {(issue.code_locations ?? []).map((loc, i) => (
              <span key={i} title={`${loc.file}:${loc.start_line}`} className="block truncate font-mono text-[11px] text-[#aaa]">
                {loc.file}:{loc.start_line}
              </span>
            ))}
          </div>
        )}
      </PanelGroup>

      <PanelGroup label="Tags">
        <TagEditor tags={tags} onChange={(next) => save({ tags: next })} />
      </PanelGroup>

      {issue.cvss_breakdown && Object.values(issue.cvss_breakdown).some((v) => v != null) && (
        <div className="border-b border-[#191919] pb-5 [&>div]:border-t-0 [&>div]:pt-0">
          <RiskAssessment breakdown={issue.cvss_breakdown} />
        </div>
      )}

      <PanelGroup label="Activity">
        <Row label="Reported">
          <DateText at={issue.created_at} />
        </Row>
        <Row label="Updated">
          <DateText at={updatedAt ?? issue.created_at} />
        </Row>
      </PanelGroup>
    </aside>
  );
}

function PanelGroup({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="space-y-2.5 border-b border-[#191919] pb-5 last:border-b-0">
      <p className="text-[11px] font-medium uppercase tracking-wider text-[#666]">{label}</p>
      {children}
    </div>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-h-[26px] items-center justify-between gap-3">
      <span className="flex-shrink-0 text-xs text-[#888]">{label}</span>
      <div className="min-w-0 text-right">{children}</div>
    </div>
  );
}

function DateText({ at }: { at: string }) {
  const date = new Date(at);
  if (Number.isNaN(date.getTime())) return <span className="text-xs text-[#777]">—</span>;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-white" title={date.toLocaleString()}>
      <Clock className="h-3 w-3 text-[#555]" aria-hidden="true" />
      {date.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" })}
    </span>
  );
}

function Select({
  value,
  options,
  onChange,
  display,
}: {
  value: string;
  options: { value: string; label: string; icon?: LucideIcon; iconClass?: string; dot?: string }[];
  onChange: (value: string) => void;
  display: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="relative inline-block">
      <button
        onClick={() => setOpen(!open)}
        aria-haspopup="listbox"
        aria-expanded={open}
        className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs text-white transition-colors hover:bg-white/[0.06]"
      >
        {display}
        <ChevronDown className="h-3 w-3 text-[#666]" aria-hidden="true" />
      </button>
      {open && (
        <Popover onClose={() => setOpen(false)} className="w-48">
          {options.map((o) => (
            <MenuItem
              key={o.value}
              icon={o.icon}
              iconClass={o.iconClass}
              checked={o.value === value}
              label={
                <span className="inline-flex items-center gap-2">
                  {o.dot && <span className={cn("h-2 w-2 rounded-full", o.dot)} aria-hidden="true" />}
                  {o.label}
                </span>
              }
              onClick={() => {
                setOpen(false);
                if (o.value !== value) onChange(o.value);
              }}
            />
          ))}
        </Popover>
      )}
    </div>
  );
}

function TagEditor({ tags, onChange }: { tags: string[]; onChange: (tags: string[]) => Promise<boolean> }) {
  const [draft, setDraft] = useState<string | null>(null);
  const add = async () => {
    const extra = (draft ?? "")
      .split(/[,\s]+/)
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean);
    if (extra.length === 0) {
      setDraft(null);
      return;
    }
    const next = [...tags, ...extra.filter((t) => !tags.includes(t))];
    if (await onChange(next)) setDraft(null);
  };
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {tags.map((tag) => (
        <span key={tag} className="group inline-flex items-center gap-1 rounded-md border border-[#2f2f2f] bg-white/[0.03] py-0.5 pl-2 pr-1 text-[11px] text-[#ddd]">
          {tag}
          <button
            onClick={() => void onChange(tags.filter((t) => t !== tag))}
            aria-label={`Remove ${tag}`}
            className="rounded text-[#666] hover:text-white"
          >
            <X className="h-3 w-3" />
          </button>
        </span>
      ))}
      {draft == null ? (
        <button
          onClick={() => setDraft("")}
          className="inline-flex w-28 items-center gap-1 rounded-md border border-transparent px-1.5 py-0.5 text-[11px] leading-4 text-[#777] transition-colors hover:bg-white/[0.05] hover:text-white"
        >
          <Plus className="h-3 w-3" /> Add tag
        </button>
      ) : (
        <input
          autoFocus
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={() => void add()}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              void add();
            }
            if (e.key === "Escape") setDraft(null);
          }}
          placeholder="ssrf, verified…"
          className="w-28 rounded-md border border-white/25 bg-black/40 px-1.5 py-0.5 text-[11px] leading-4 text-white outline-none"
        />
      )}
    </div>
  );
}

/* ─── Helpers ────────────────────────────────────────────────────────────── */

function deriveStatus(issue: Vulnerability): IssueStatus {
  const current = issue.triage_status ?? "";
  return (ISSUE_STATUSES as readonly string[]).includes(current) ? (current as IssueStatus) : "open";
}

function slug(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60);
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/markdown;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** The finding as one Markdown document, as currently edited. */
export function issueMarkdown(issue: Vulnerability): string {
  const severity = issue.raw_severity ?? issue.severity;
  const meta = [
    ["ID", issue.display_number ? formatStrixId(issue.display_number) : issue.id],
    ["Severity", capital(severity) + (issue.cvss != null ? ` (CVSS ${issue.cvss})` : "")],
    ["Status", ISSUE_STATUS_LABELS[deriveStatus(issue)]],
    ["Priority", issue.priority && issue.priority !== "none" ? capital(issue.priority) : null],
    ["Confidence", issue.confidence ? capital(issue.confidence) : null],
    ["Target", issue.target],
    ["Endpoint", issue.endpoint ? `${issue.method ? `${issue.method} ` : ""}${issue.endpoint}` : null],
    ["CVE", issue.cve],
    ["CWE", issue.cwe?.length ? issue.cwe.join(", ") : null],
    ["Tags", issue.tags?.length ? issue.tags.join(", ") : null],
  ].filter(([, v]) => v);
  const parts = [`# ${issue.title}`, meta.map(([k, v]) => `- **${k}:** ${v}`).join("\n")];
  const section = (title: string, body: string | null | undefined) => {
    if (body && body.trim()) parts.push(`## ${title}\n\n${body.trim()}`);
  };
  section("Description", issue.description);
  section("Impact", issue.impact);
  section("Technical details", issue.technical_analysis);
  section("Assumptions", issue.assumptions);
  section("Evidence", issue.evidence);
  section("Proof of concept", issue.poc_description);
  if (issue.poc_script_code?.trim()) {
    const code = issue.poc_script_code.trim();
    parts.push(code.startsWith("```") ? code : `\`\`\`\n${code}\n\`\`\``);
  }
  section("Remediation", issue.remediation_steps);
  return `${parts.join("\n\n")}\n`;
}
