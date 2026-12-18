import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Loader2, X } from "lucide-react";
import type { TranscriptEvent } from "@/data/serverSource";
import { useFullResult } from "@/lib/useFullResult";
import { cn } from "@/lib/utils";
import { thoughtText, type Thought } from "./model";

/**
 * How thoughts show at a detail level: a one-line preview over the step
 * (detailed), a mark in the margin beside it (compact), or not at all.
 */
export type ThoughtMode = "preview" | "mark" | "off";

/** Three rising dots, the trail of a thought bubble. */
export function ThoughtGlyph({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 12 12" aria-hidden="true" className={cn("h-3 w-3 flex-shrink-0", className)}>
      <circle cx="2.4" cy="9.6" r="1.25" fill="currentColor" opacity="0.55" />
      <circle cx="5.4" cy="6.4" r="1.6" fill="currentColor" opacity="0.8" />
      <circle cx="9.1" cy="2.9" r="2.1" fill="currentColor" />
    </svg>
  );
}

function words(text: string): number {
  return text.split(/\s+/).filter(Boolean).length;
}

/** The text a preview line shows: the start of the thought, on one line. */
function opening(text: string): string {
  return text.replace(/\s+/g, " ").trim().slice(0, 220);
}

/**
 * A step with the thought that led to it. The thought takes no room until it
 * is opened: a mark in the margin, or at most one faint line. Opened, it
 * unfurls above the step in a capped fold that scrolls on its own.
 */
export function WithThought({
  thought,
  mode,
  open,
  onToggle,
  children,
}: {
  thought: Thought | undefined;
  mode: ThoughtMode;
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
}) {
  if (!thought || mode === "off") return <>{children}</>;
  const text = thoughtText(thought);
  return (
    <div className="relative">
      {mode === "preview" && !open && (
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={false}
          className="group/thought flex w-full min-w-0 items-center gap-1.5 rounded-md px-2 pt-1 text-left text-[#7d7596] hover:text-[#b9afd9] focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[#a99bd1]"
          title="Show what it thought before this step"
        >
          <ThoughtGlyph className="text-[#a99bd1]/60 group-hover/thought:text-[#a99bd1]" />
          <span className="thought-voice min-w-0 flex-1 truncate text-[12.5px]">{opening(text)}</span>
        </button>
      )}
      {mode === "mark" && (
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={open}
          aria-label={open ? "Hide the thought before this step" : "Show the thought before this step"}
          title={open ? "Hide the thought" : `Thought before this step, ${words(text)} words`}
          className={cn(
            "absolute -left-[17px] top-[5px] z-[1] flex h-4 w-4 items-center justify-center rounded-full bg-black transition-colors focus-visible:outline-2 focus-visible:outline-[#a99bd1]",
            open ? "text-[#c9bff0]" : "text-[#a99bd1]/45 hover:text-[#c9bff0]"
          )}
        >
          <ThoughtGlyph className="h-[11px] w-[11px]" />
        </button>
      )}
      {open && <ThoughtFold thought={thought} onClose={onToggle} />}
      {children}
    </div>
  );
}

/** The opened thought. Cut parts are fetched whole as soon as it opens. */
function ThoughtFold({ thought, onClose }: { thought: Thought; onClose?: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [edges, setEdges] = useState<{ top: boolean; bottom: boolean }>({ top: false, bottom: false });
  const measure = () => {
    const el = box.current;
    if (!el) return;
    const top = el.scrollTop > 2;
    const bottom = el.scrollHeight - el.scrollTop - el.clientHeight > 2;
    // Runs after every render: a new object each time would never settle.
    setEdges((prev) => (prev.top === top && prev.bottom === bottom ? prev : { top, bottom }));
  };
  const [count, setCount] = useState(0);
  // The parts fill in on their own (a cut one fetches the rest), so watch
  // the text rather than this component's renders.
  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const update = () => {
      measure();
      setCount(words(el.innerText));
    };
    update();
    const observer = new MutationObserver(update);
    observer.observe(el, { childList: true, subtree: true, characterData: true });
    return () => observer.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div className="animate-thought-unfurl mb-1 ml-2 mt-0.5 border-l-2 border-[#a99bd1]/30 bg-gradient-to-r from-[#a99bd1]/[0.06] to-transparent py-1.5 pl-3 pr-2">
      <p className="mb-1 flex items-center gap-1.5 text-[11px] text-[#8e86a6]">
        <ThoughtGlyph className="text-[#a99bd1]" />
        <span>Thought{count > 0 ? `, ${count.toLocaleString()} words` : ""}</span>
        {onClose && (
          <button
            type="button"
            onClick={onClose}
            aria-label="Hide the thought"
            className="ml-auto rounded p-0.5 text-[#6f6888] hover:bg-white/[0.06] hover:text-white focus-visible:outline-2 focus-visible:outline-[#a99bd1]"
          >
            <X className="h-3 w-3" />
          </button>
        )}
      </p>
      <div
        ref={box}
        onScroll={measure}
        tabIndex={0}
        aria-label="Thought"
        className={cn(
          "thought-voice max-h-44 space-y-2 overflow-y-auto overscroll-contain pr-1 text-[13.5px] leading-[1.65] text-[#bdb3dc] focus-visible:outline-none",
          edges.top && edges.bottom
            ? "thought-fade-both"
            : edges.bottom
              ? "thought-fade-bottom"
              : edges.top && "thought-fade-top"
        )}
      >
        {thought.events.map((e) => (
          <ThoughtPart key={e.id} event={e} />
        ))}
      </div>
    </div>
  );
}

function ThoughtPart({ event }: { event: TranscriptEvent }) {
  const cut = typeof event.data?.cut === "number";
  const { result, loading, error } = useFullResult(event, cut);
  const whole = typeof result === "string" && result ? result : String(event.data?.content ?? "");
  return (
    <div>
      <p className="whitespace-pre-wrap break-words">{whole.trim()}</p>
      {cut && loading && (
        <p className="mt-1 flex items-center gap-1.5 font-sans text-[11px] not-italic text-[#777]">
          <Loader2 className="h-3 w-3 animate-spin" /> Loading the rest of it…
        </p>
      )}
      {cut && error && <p className="mt-1 font-sans text-[11px] not-italic text-red-300/80">{error}</p>}
    </div>
  );
}

/**
 * A thought nothing has followed yet: the agent is on it now, or stopped
 * there. Its own row, one line, showing where the thinking has got to.
 */
export function LoneThought({ thought, open, onToggle }: { thought: Thought; open: boolean; onToggle: () => void }) {
  const text = thoughtText(thought).replace(/\s+/g, " ").trim();
  const tail = text.length > 180 ? `…${text.slice(-180)}` : text;
  return (
    <div className="py-0.5">
      {open ? (
        <ThoughtFold thought={thought} onClose={onToggle} />
      ) : (
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={false}
          className="group/thought flex w-full min-w-0 items-center gap-1.5 rounded-md px-2 py-1 text-left text-[#8d84a8] hover:bg-[#a99bd1]/[0.05] hover:text-[#c9bff0] focus-visible:outline-2 focus-visible:outline-[#a99bd1]"
          title="Show the whole thought"
        >
          <ThoughtGlyph className="text-[#a99bd1]" />
          <span className="thought-voice min-w-0 flex-1 truncate text-[12.5px]">{tail}</span>
        </button>
      )}
    </div>
  );
}
