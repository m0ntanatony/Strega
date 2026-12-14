import { useEffect, useState } from "react";
import { Check, CircleDashed, Flag, Loader2, Pause, Play, X } from "lucide-react";
import {
  continueGoals,
  pauseGoals,
  setGoals,
  waiveGoal,
  type Goal,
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
        <Flag className="h-4 w-4 text-[#888]" aria-hidden="true" />
        <h2 className="text-sm font-semibold text-white">Goals</h2>
        <span className="text-xs text-[#888]">
          {goals.met} of {goals.total} met
          {live && goals.max_rounds ? ` · round ${goals.round} of ${goals.max_rounds}` : ""}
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
            }}
            disabled={busy}
          >
            Edit
          </SmallButton>
        </div>
      </div>

      {goals.progress && <p className="mt-2 text-xs text-[#999]">{goals.progress}</p>}
      {goals.error && <p className="mt-2 text-xs text-[#eab308]">{goals.error}</p>}
      {error && <p className="mt-2 text-xs text-[#f87171]">{error}</p>}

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
            />
          ))}
        </ul>
      )}

      {!editing && goals.state === "stopped" && open.length > 0 && (
        <p className="mt-3 text-xs text-[#777]">
          Continue gives it another stretch of rounds on the same run. Waive a goal instead when the
          access it needs does not exist.
        </p>
      )}
    </section>
  );
}

function GoalRow({ goal, busy, onWaive }: { goal: Goal; busy: boolean; onWaive: () => void }) {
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
          {!goal.met && !goal.waived && goal.next_steps && (
            <p className="mt-1 text-xs text-[#999]">
              <span className="text-[#777]">Doing next: </span>
              {goal.next_steps}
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
      </div>
    </li>
  );
}

function GoalEditor({
  draft,
  onDraft,
  busy,
  onSave,
  onCancel,
}: {
  draft: string;
  onDraft: (value: string) => void;
  busy: boolean;
  onSave: () => void;
  onCancel: () => void;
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
        placeholder="One goal per line. Empty clears them."
        className="w-full resize-y rounded-lg border border-[#2a2a2a] bg-[#0d0d0d] px-3 py-2 text-sm text-white outline-none focus:border-[#444]"
      />
      <div className="mt-2 flex items-center gap-2">
        <SmallButton onClick={onSave} disabled={busy}>
          Save
        </SmallButton>
        <SmallButton onClick={onCancel} disabled={busy}>
          Cancel
        </SmallButton>
        <span className="text-[11px] text-[#777]">
          A goal already met keeps its verdict while its wording is unchanged.
        </span>
      </div>
    </div>
  );
}

function SmallButton({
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
      className="inline-flex items-center gap-1.5 rounded-md border border-[#2a2a2a] px-2 py-1 text-[11px] text-[#aaa] transition-colors hover:border-[#444] hover:text-white disabled:opacity-50"
    >
      {children}
    </button>
  );
}
