import { useCallback, useEffect, useRef, useState } from "react";
import { ArrowUp, Check, Loader2, Plus, Radio } from "lucide-react";
import {
  chatAction,
  chatSend,
  fetchChatThread,
  fetchChatThreads,
  newChatThread,
  type ChatCard,
  type ChatMessage,
  type ChatThread,
  type ChatThreadSummary,
} from "@/data/serverSource";
import { cn } from "@/lib/utils";

/**
 * Home as a conversation: say what you want tested instead of filling a form.
 *
 * The planner proposes; you approve. Nothing is launched by typing — a scan
 * reaches a real host and costs real money, so a proposal arrives as a card
 * with a button on it and sits there until you press it.
 *
 * Once a thread has launched a scan, the thread *is* that scan: what you type
 * goes to its root agent instead of back to the planner.
 */

export function ChatView({
  onOpenRun,
  threadId,
  onThread,
}: {
  onOpenRun: (name: string) => void;
  threadId: string | null;
  onThread: (id: string | null) => void;
}) {
  const [thread, setThread] = useState<ChatThread | null>(null);
  const [threads, setThreads] = useState<ChatThreadSummary[]>([]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const bottom = useRef<HTMLDivElement | null>(null);

  const refreshList = useCallback(async () => {
    try {
      setThreads(await fetchChatThreads());
    } catch {
      /* The list is a convenience; the open thread still works without it. */
    }
  }, []);

  // Open the thread in the URL, the newest one, or a fresh one.
  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        if (threadId) {
          const open = await fetchChatThread(threadId);
          if (live) setThread(open);
          return;
        }
        const list = await fetchChatThreads();
        if (!live) return;
        const open = list[0] ? await fetchChatThread(list[0].id) : await newChatThread();
        if (!live) return;
        setThread(open);
        onThread(open.id);
      } catch (e) {
        if (live) setError(e instanceof Error ? e.message : "Could not open the conversation.");
      }
    })();
    return () => {
      live = false;
    };
  }, [threadId, onThread]);

  useEffect(() => {
    void refreshList();
  }, [refreshList, thread?.messages.length]);

  useEffect(() => {
    bottom.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [thread?.messages.length, busy]);

  const send = async () => {
    const text = draft.trim();
    if (!text || !thread || busy) return;
    setBusy(true);
    setError(null);
    // Show what was said straight away; the server is the source of truth and
    // replaces this the moment it answers.
    setDraft("");
    setThread({
      ...thread,
      messages: [...thread.messages, { id: "pending", role: "user", text, at: "" }],
    });
    try {
      setThread(await chatSend(thread.id, text));
    } catch (e) {
      setError(e instanceof Error ? e.message : "That didn't go through.");
      setThread(await fetchChatThread(thread.id).catch(() => thread));
      setDraft(text);
    } finally {
      setBusy(false);
    }
  };

  const act = async (card: ChatCard, action: string) => {
    if (!thread || busy) return;
    setBusy(true);
    setError(null);
    try {
      setThread(await chatAction(thread.id, card.id, action));
    } catch (e) {
      setError(e instanceof Error ? e.message : "That didn't go through.");
    } finally {
      setBusy(false);
    }
  };

  const start = async () => {
    setBusy(true);
    try {
      const fresh = await newChatThread();
      setThread(fresh);
      onThread(fresh.id);
      await refreshList();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start a conversation.");
    } finally {
      setBusy(false);
    }
  };

  return (
    // A fixed viewport-relative height, so the composer sits at the bottom of
    // the screen rather than wherever the conversation happens to end.
    <div className="flex h-[calc(100vh-8rem)] min-h-[480px] min-w-0">
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex items-center gap-2 border-b border-[#1d1d1d] px-5 py-3">
          <h1 className="truncate text-sm font-semibold text-white">
            {thread?.title ?? "Home"}
          </h1>
          {thread?.run && (
            <button
              type="button"
              onClick={() => onOpenRun(thread.run as string)}
              className="inline-flex items-center gap-1.5 rounded border border-[#2a2a2a] px-2 py-0.5 text-[11px] text-[#aaa] transition-colors hover:border-[#444] hover:text-white"
            >
              <Radio className="h-3 w-3 text-emerald-400" aria-hidden="true" />
              {thread.run}
            </button>
          )}
          <button
            type="button"
            onClick={() => void start()}
            className="ml-auto inline-flex items-center gap-1.5 rounded border border-[#2a2a2a] px-2.5 py-1 text-[11px] text-[#bbb] transition-colors hover:border-[#444] hover:text-white"
          >
            <Plus className="h-3 w-3" aria-hidden="true" />
            New
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin px-5 py-6">
          <div className="mx-auto w-full max-w-3xl space-y-5">
            {thread && thread.messages.length === 0 && <Opening />}
            {thread?.messages.map((message) => (
              <Turn key={message.id} message={message} onAct={act} busy={busy} />
            ))}
            {busy && (
              <p className="flex items-center gap-2 text-xs text-[#777]">
                <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                Working it out…
              </p>
            )}
            {error && <p className="text-xs text-rose-400">{error}</p>}
            <div ref={bottom} />
          </div>
        </div>

        <div className="border-t border-[#1d1d1d] px-5 py-4">
          <div className="mx-auto w-full max-w-3xl">
            <div className="flex items-end gap-2 rounded-xl border border-[#2a2a2a] bg-[rgba(255,255,255,0.02)] px-3 py-2.5 focus-within:border-[#444]">
              <textarea
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void send();
                  }
                }}
                rows={1}
                placeholder={
                  thread?.run ? "Message the running scan…" : "What would you like tested?"
                }
                className="max-h-40 min-h-[24px] flex-1 resize-none bg-transparent text-sm text-white outline-none placeholder:text-[#666]"
              />
              <button
                type="button"
                onClick={() => void send()}
                disabled={!draft.trim() || busy}
                aria-label="Send"
                className="rounded-full bg-white/10 p-1.5 text-white transition-colors hover:bg-white/20 disabled:opacity-30"
              >
                <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
            <p className="mt-2 text-[11px] text-[#666]">
              {thread?.run
                ? "This conversation is driving a live scan."
                : "Nothing starts until you approve it."}
            </p>
          </div>
        </div>
      </div>

      <aside className="hidden w-60 shrink-0 border-l border-[#1d1d1d] xl:block">
        <p className="px-4 py-3 text-[11px] font-medium uppercase tracking-wide text-[#666]">
          Conversations
        </p>
        <ul className="space-y-0.5 px-2">
          {threads.map((t) => (
            <li key={t.id}>
              <button
                type="button"
                onClick={() => onThread(t.id)}
                className={cn(
                  "w-full truncate rounded px-2 py-1.5 text-left text-xs transition-colors",
                  t.id === thread?.id
                    ? "bg-white/[0.06] text-white"
                    : "text-[#999] hover:bg-white/[0.03] hover:text-white"
                )}
              >
                {t.title || "New conversation"}
                {t.run && <span className="ml-1.5 text-[10px] text-emerald-400">●</span>}
              </button>
            </li>
          ))}
        </ul>
      </aside>
    </div>
  );
}

function Opening() {
  return (
    <div className="pt-10 text-center">
      <h2 className="text-lg font-semibold text-white">What would you like tested?</h2>
      <p className="mx-auto mt-2 max-w-md text-xs leading-relaxed text-[#888]">
        Describe the job in your own words — the product, the host, what you&rsquo;re worried
        about. I&rsquo;ll work out the brief and show it to you before anything runs.
      </p>
    </div>
  );
}

function Turn({
  message,
  onAct,
  busy,
}: {
  message: ChatMessage;
  onAct: (card: ChatCard, action: string) => void;
  busy: boolean;
}) {
  if (message.role === "user") {
    return (
      <div className="flex justify-end">
        <p className="max-w-[80%] whitespace-pre-wrap rounded-2xl bg-white/[0.07] px-3.5 py-2 text-sm text-white">
          {message.text}
        </p>
      </div>
    );
  }
  return (
    <div className="space-y-3">
      {message.text && (
        <p
          className={cn(
            "whitespace-pre-wrap text-sm leading-relaxed",
            message.error ? "text-rose-400" : "text-[#ddd]"
          )}
        >
          {message.text}
        </p>
      )}
      {message.steered && (
        <p className="flex items-center gap-1.5 text-[11px] text-emerald-400">
          <Check className="h-3 w-3" aria-hidden="true" />
          Delivered to {message.steered}
        </p>
      )}
      {message.cards?.map((card) => (
        <LaunchCard key={card.id} card={card} onAct={onAct} busy={busy} />
      ))}
    </div>
  );
}

function LaunchCard({
  card,
  onAct,
  busy,
}: {
  card: ChatCard;
  onAct: (card: ChatCard, action: string) => void;
  busy: boolean;
}) {
  const settled = card.status !== "pending";
  return (
    <section className="rounded-xl border border-[#262626] bg-[rgba(255,255,255,0.02)]">
      <header className="flex items-center gap-2 border-b border-[#1d1d1d] px-4 py-2.5">
        <h3 className="truncate text-xs font-semibold text-white">{card.title}</h3>
        <span
          className={cn(
            "ml-auto inline-flex items-center gap-1.5 text-[11px]",
            card.status === "done"
              ? "text-emerald-400"
              : card.status === "skipped"
                ? "text-[#777]"
                : "text-amber-400"
          )}
        >
          <span className="h-1.5 w-1.5 rounded-full bg-current" />
          {card.status === "done" ? "Started" : card.status === "skipped" ? "Skipped" : "Pending"}
        </span>
      </header>
      <dl className="space-y-2.5 px-4 py-3">
        {card.fields.map((field) => (
          <div key={field.label} className={cn(!field.long && "flex items-baseline gap-3")}>
            <dt className="shrink-0 text-[11px] text-[#777]">{field.label}</dt>
            <dd
              className={cn(
                "text-xs text-[#ddd]",
                field.long ? "mt-1 whitespace-pre-wrap leading-relaxed" : "truncate font-mono"
              )}
            >
              {field.value}
            </dd>
          </div>
        ))}
      </dl>
      {!settled && (
        <footer className="flex items-center gap-2 border-t border-[#1d1d1d] px-4 py-2.5">
          {card.actions.map((action) => (
            <button
              key={action.id}
              type="button"
              disabled={busy}
              onClick={() => onAct(card, action.id)}
              className={cn(
                "rounded px-3 py-1.5 text-xs font-medium transition-colors disabled:opacity-40",
                action.primary
                  ? "bg-white text-black hover:bg-white/90"
                  : "text-[#aaa] hover:text-white"
              )}
            >
              {action.label}
            </button>
          ))}
        </footer>
      )}
    </section>
  );
}

export default ChatView;
