import { useEffect, useState } from "react";
import { ArrowRight, Check, ChevronRight, CircleDashed, Flag, Loader2, Pause, Play, Slash, X } from "lucide-react";
import {
  continueGoals,
  pauseGoals,
  setGoals,
  unwaiveGoal,
  waiveGoal,
  type Goal,
  type GoalLead,
  type GoalStatus,
} from "@/data/serverSource";
import { cn } from "@/lib/utils";

/**
 * What a scan must reach before it may stop.
 *
 * The server judges what the scan filed against these goals each time its
 * process ends and picks the run back up while any goal stands open, so this
 * panel is a view of that loop: where it is, what is still missing, and the
 * two decisions only the operator can make — waive a goal that cannot be met,
 * or keep going after it gave up.
 */

const STATE_LABEL: Record<string, string> = {
  pursuing: "Working on the goals",
  judging: "Checking what the scan filed",
  reached: "Every goal met",
  paused: "On hold",
  stopped: "Gave up with goals open",
};

export function GoalsPanel({
  run,
  goals,
  onChanged,
}: {
  run: string;
  goals: GoalStatus;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  // Folded by default: the goals and leads otherwise push the activity feed
  // (and the chat with the agents) off the screen. The header still says
  // where it stands.
  const [expanded, setExpanded] = useState(false);

  const act = async (fn: () => Promise<{ ok: boolean; error?: string }>) => {
    setBusy(true);
    setError(null);
    const result = await fn();
    setBusy(false);
    if (result.ok) {
      setEditing(false);
      onChanged();
    } else setError(result.error ?? "That did not work.");
  };

  const live = goals.state === "pursuing" || goals.state === "judging";
  const open = goals.goals.filter((g) => !g.met && !g.waived);

  return (
    <section className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
          className="flex items-center gap-2 text-left"
          title={expanded ? "Fold the goals" : "Show the goals and leads"}
        >
          <ChevronRight
            className={cn("h-4 w-4 text-[#888] transition-transform", expanded && "rotate-90")}
            aria-hidden="true"
          />
          <Flag className="h-4 w-4 text-[#888]" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-white">Goals</h2>
        </button>
        <span className="text-xs text-[#888]">
          {goals.met} of {goals.total} met
          {goals.written === "auto" ? " · written for you" : ""}
          {goals.leads_open > 0 ? ` · ${goals.leads_open} lead${goals.leads_open === 1 ? "" : "s"} open` : ""}
          {live ? ` · round ${goals.round}${goals.max_rounds ? ` of ${goals.max_rounds}` : ""}` : ""}
        </span>
        <span
          className={cn(
            "inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px]",
            goals.state === "reached" && "bg-[#14301f] text-[#4ade80]",
            live && "bg-[#1b2742] text-[#93c5fd]",
            (goals.state === "paused" || goals.state === "stopped") && "bg-[#2a2415] text-[#eab308]"
          )}
        >
          {goals.state === "judging" && <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />}
          {STATE_LABEL[goals.state] ?? goals.state}
        </span>
        <div className="ml-auto flex items-center gap-2">
          {live ? (
            <SmallButton onClick={() => void act(() => pauseGoals(run))} disabled={busy}>
              <Pause className="h-3 w-3" aria-hidden="true" /> Stop pursuing
            </SmallButton>
          ) : goals.state !== "reached" ? (
            <SmallButton onClick={() => void act(() => continueGoals(run))} disabled={busy}>
              <Play className="h-3 w-3" aria-hidden="true" /> Continue
            </SmallButton>
          ) : null}
          <SmallButton
            onClick={() => {
              setDraft(goals.goals.map((g) => g.text).join("\n"));
              setEditing((v) => !v);
              setExpanded(true);
            }}
            disabled={busy}
          >
            Edit
          </SmallButton>
        </div>
      </div>

      {/* What needs attention shows even folded; the lists do not. */}
      {goals.error && <p className="mt-2 text-xs text-[#eab308]">{goals.error}</p>}
      {error && <p className="mt-2 text-xs text-[#f87171]">{error}</p>}

      {expanded && (
      // Open, the goals and leads still leave the feed and the chat on screen:
      // past half the height they scroll inside the panel.
      <div className="animate-expand-in -mr-2 max-h-[48vh] overflow-y-auto pr-2">
      {goals.progress && <p className="mt-2 text-xs text-[#999]">{goals.progress}</p>}

      {editing ? (
        <GoalEditor
          draft={draft}
          onDraft={setDraft}
          busy={busy}
          onCancel={() => setEditing(false)}
          onSave={() =>
            void act(() => setGoals(run, draft.split("\n").map((g) => g.trim()).filter(Boolean)))
          }
        />
      ) : (
        <ul className="mt-3 space-y-2">
          {goals.goals.map((goal) => (
            <GoalRow
              key={goal.id}
              goal={goal}
              busy={busy}
              onWaive={() => void act(() => waiveGoal(run, goal.id))}
              onRestore={() => void act(() => unwaiveGoal(run, goal.id))}
            />
          ))}
        </ul>
      )}

      {!editing && goals.leads.length > 0 && <Leads leads={goals.leads} />}

      {!editing && goals.state === "stopped" && open.length > 0 && (
        <p className="mt-3 text-xs text-[#777]">
          Continue gives it another stretch of rounds on the same run. Waive a goal instead when the
          access it needs does not exist.
        </p>
      )}
      </div>
      )}
    </section>
  );
}

function GoalRow({
  goal,
  busy,
  onWaive,
  onRestore,
}: {
  goal: Goal;
  busy: boolean;
  onWaive: () => void;
  onRestore: () => void;
}) {
  return (
    <li className="rounded-lg border border-[#1d1d1d] bg-[rgba(255,255,255,0.015)] px-3 py-2">
      <div className="flex items-start gap-2">
        {goal.met ? (
          <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#4ade80]" aria-hidden="true" />
        ) : goal.waived ? (
          <X className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#777]" aria-hidden="true" />
        ) : (
          <CircleDashed className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#888]" aria-hidden="true" />
        )}
        <div className="min-w-0 flex-1">
          <p className={cn("text-sm", goal.waived ? "text-[#777] line-through" : "text-[#ddd]")}>
            {goal.text}
          </p>
          {goal.met && goal.evidence.length > 0 && (
            <p className="mt-1 text-[11px] text-[#4ade80]">Proved by {goal.evidence.join(", ")}</p>
          )}
          {!goal.met && !goal.waived && goal.missing && (
            <p className="mt-1 text-xs text-[#999]">
              <span className="text-[#777]">Still missing: </span>
              {goal.missing}
            </p>
          )}
        </div>
        {!goal.met && !goal.waived && (
          <button
            type="button"
            onClick={onWaive}
            disabled={busy}
            className="shrink-0 text-[11px] text-[#777] transition-colors hover:text-white disabled:opacity-50"
            title="Settle this goal so it stops holding the scan open"
          >
            Waive
          </button>
        )}
        {goal.waived && (
          <button
            type="button"
            onClick={onRestore}
            disabled={busy}
            className="shrink-0 text-[11px] text-[#777] transition-colors hover:text-white disabled:opacity-50"
            title="Take the waive back: the goal and its leads are open again"
          >
            Restore
          </button>
        )}
      </div>
    </li>
  );
}

/** One goal per line; shared with AddGoalsBar, which uses it to add the first goals. */
export function GoalEditor({
  draft,
  onDraft,
  busy,
  onSave,
  onCancel,
  placeholder = "One goal per line. Empty clears them.",
  note = "A goal already met keeps its verdict while its wording is unchanged.",
}: {
  draft: string;
  onDraft: (value: string) => void;
  busy: boolean;
  onSave: () => void;
  onCancel: () => void;
  placeholder?: string;
  note?: string;
}) {
  const [ref, setRef] = useState<HTMLTextAreaElement | null>(null);
  useEffect(() => ref?.focus(), [ref]);
  return (
    <div className="mt-3">
      <textarea
        ref={setRef}
        value={draft}
        onChange={(e) => onDraft(e.target.value)}
        rows={Math.max(3, draft.split("\n").length + 1)}
        placeholder={placeholder}
        aria-label="Goals, one per line"
        className="w-full resize-y rounded-lg border border-[#2a2a2a] bg-[#0d0d0d] px-3 py-2 text-sm text-white outline-none focus:border-[#444]"
      />
      <div className="mt-2 flex items-center gap-2">
        <SmallButton onClick={onSave} disabled={busy}>
          Save
        </SmallButton>
        <SmallButton onClick={onCancel} disabled={busy}>
          Cancel
        </SmallButton>
        {note && <span className="text-[11px] text-[#777]">{note}</span>}
      </div>
    </div>
  );
}

export function SmallButton({
  children,
  onClick,
  disabled,
}: {
  children: React.ReactNode;
  onClick: () => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className="inline-flex items-center gap-1.5 rounded-md border border-[#2a2a2a] px-2 py-1 text-[11px] text-[#aaa] transition-colors hover:border-[#444] hover:text-white focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[#93c5fd] disabled:opacity-50"
    >
      {children}
    </button>
  );
}

const LEAD_MARK: Record<string, { icon: typeof Check; className: string; label: string }> = {
  confirmed: { icon: Check, className: "text-[#4ade80]", label: "held up" },
  refuted: { icon: X, className: "text-[#777]", label: "did not hold" },
  blocked: { icon: Slash, className: "text-[#eab308]", label: "blocked" },
};

/**
 * Follow-up work the review derived from what the scan filed: a leaked token
 * becomes "find out what it reaches". Open ones are what the agents are
 * holding; answered ones are kept so the same ground is not covered twice.
 */
function Leads({ leads }: { leads: GoalLead[] }) {
  const [showAnswered, setShowAnswered] = useState(false);
  const open = leads.filter((lead) => lead.status === "open");
  const answered = leads.filter((lead) => lead.status !== "open");
  const shown = showAnswered ? [...open, ...answered] : open;
  if (leads.length === 0) return null;
  return (
    <div className="mt-4 border-t border-[#1d1d1d] pt-3">
      <div className="flex items-center gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-[#777]">
          Leads from what it found
        </h3>
        {answered.length > 0 && (
          <button
            type="button"
            onClick={() => setShowAnswered((v) => !v)}
            className="text-[11px] text-[#777] transition-colors hover:text-white"
          >
            {showAnswered ? "hide" : "show"} {answered.length} answered
          </button>
        )}
      </div>
      {open.length === 0 && !showAnswered && (
        <p className="mt-2 text-xs text-[#777]">Nothing open — every lead so far is answered.</p>
      )}
      <ul className="mt-2 space-y-1.5">
        {shown.map((lead) => {
          const mark = LEAD_MARK[lead.status];
          const Icon = mark?.icon ?? ArrowRight;
          return (
            <li key={lead.id} className="flex items-start gap-2 text-xs">
              <Icon
                className={cn("mt-0.5 h-3 w-3 shrink-0", mark?.className ?? "text-[#60a5fa]")}
                aria-hidden="true"
              />
              <div className="min-w-0 flex-1">
                <p className={cn(mark ? "text-[#888]" : "text-[#ccc]")}>
                  <span className="text-[#666]">[{lead.id}] </span>
                  {lead.test}
                </p>
                {lead.lead && <p className="mt-0.5 text-[#777]">Because: {lead.lead}</p>}
                {mark && (
                  <p className="mt-0.5 text-[#666]">
                    {mark.label}
                    {lead.note ? ` — ${lead.note}` : ""}
                    {lead.evidence.length > 0 ? ` (${lead.evidence.join(", ")})` : ""}
                  </p>
                )}
                {!mark && !lead.sent && (
                  <p className="mt-0.5 text-[#666]">queued for the agents</p>
                )}
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
