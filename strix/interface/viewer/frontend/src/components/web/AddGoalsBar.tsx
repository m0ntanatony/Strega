import { useState } from "react";
import { Flag, Loader2, Plus, Sparkles } from "lucide-react";
import { setGoals, writeGoals } from "@/data/serverSource";
import { GoalEditor, SmallButton } from "@/components/web/GoalsPanel";

/**
 * A run with no goals (older, from the CLI, or launched with the box
 * unticked): the same frame as the folded Goals bar, with the two ways to give
 * it some. Once goals exist the run list carries them and the Goals bar takes
 * this one's place.
 */
export function AddGoalsBar({
  run,
  onChanged,
  writing = false,
}: {
  run: string;
  onChanged: () => void;
  /** The server is already writing goals for this run (launched with auto goals). */
  writing?: boolean;
}) {
  // writing: the server is writing goals; they arrive with a later runs refresh,
  // which swaps this bar for the Goals bar. saving: typed goals are on their way.
  const [phase, setPhase] = useState<"idle" | "writing" | "saving">("idle");
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState<string | null>(null);
  const shownPhase = writing && phase === "idle" ? "writing" : phase;
  const busy = shownPhase !== "idle";

  const write = async () => {
    setPhase("writing");
    setError(null);
    setEditing(false);
    const result = await writeGoals(run);
    if (result.ok) onChanged();
    else {
      setPhase("idle");
      setError(`Could not write goals: ${plain(result.error)}`);
    }
  };

  const save = async () => {
    const list = draft.split("\n").map((g) => g.trim()).filter(Boolean);
    if (list.length === 0) {
      setError("Type at least one goal, one per line.");
      return;
    }
    setPhase("saving");
    setError(null);
    const result = await setGoals(run, list);
    if (result.ok) onChanged();
    else {
      setPhase("idle");
      setError(`Could not save the goals: ${plain(result.error)}`);
    }
  };

  return (
    <section
      className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-4"
      aria-label="Goals"
      aria-busy={busy}
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <div className="flex items-center gap-2">
          <Flag className="h-4 w-4 text-[#888]" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-white">No goals</h2>
        </div>
        <span className="text-xs text-[#888]" aria-live="polite">
          {shownPhase === "writing"
            ? "Writing them from the targets and instructions…"
            : "The scan stops when its agent does."}
        </span>
        <div className="ml-auto flex items-center gap-2">
          <SmallButton onClick={() => void write()} disabled={busy}>
            {shownPhase === "writing" ? (
              <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
            ) : (
              <Sparkles className="h-3 w-3" aria-hidden="true" />
            )}
            Write them for me
          </SmallButton>
          <SmallButton
            onClick={() => {
              setEditing((v) => !v);
              setError(null);
            }}
            disabled={busy}
          >
            <Plus className="h-3 w-3" aria-hidden="true" /> Add goals
          </SmallButton>
        </div>
      </div>

      {error && (
        <p className="mt-2 text-xs text-[#f87171]" role="alert">
          {error}
        </p>
      )}

      {editing && (
        <div className="animate-expand-in">
          <GoalEditor
            draft={draft}
            onDraft={setDraft}
            busy={busy}
            onCancel={() => {
              setEditing(false);
              setError(null);
            }}
            onSave={() => void save()}
            placeholder={"One goal per line, e.g.\nEvery API endpoint is tested as the given user and unauthenticated"}
            note="The scan is checked against these each time its agent stops, and picked up again until they are met."
          />
        </div>
      )}
    </section>
  );
}

/** The client's fallback codes ("write_failed") are not words; the server's own messages are. */
function plain(error: string): string {
  return /^[a-z]+_failed$/.test(error) ? "the server did not say why." : error;
}
