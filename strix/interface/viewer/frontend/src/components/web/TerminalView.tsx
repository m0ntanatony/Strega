import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Plus, SquareTerminal, X } from "lucide-react";
import {
  closeShell,
  fetchShells,
  openShell,
  readShell,
  writeShell,
  type ShellInfo,
} from "@/data/serverSource";
import { parseAnsi } from "@/lib/ansi";
import { cn } from "@/lib/utils";

/**
 * A shell inside the scan's own sandbox — the same container the agents work
 * in, scoped to the run you are looking at and gone when it is.
 *
 * The browser cannot hold a socket open to this server, so the transport is
 * polling: the server keeps each shell's output with a byte offset and we ask
 * for whatever arrived after the offset we last saw. That is fast enough to
 * type into, but it is not a real terminal emulator — a full-screen program
 * like `vim` or `top` will not render properly. Ordinary commands will.
 */

const POLL_MS = 400;

export function TerminalView({ run }: { run: string }) {
  const [shells, setShells] = useState<ShellInfo[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const offset = useRef(0);
  const scroller = useRef<HTMLDivElement | null>(null);
  const input = useRef<HTMLInputElement | null>(null);

  // Open the run's existing shells, or start one.
  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        const found = await fetchShells(run);
        if (!live) return;
        if (found.length > 0) {
          setShells(found);
          setActive(found[0].id);
          return;
        }
        const started = await openShell(run);
        if (!live) return;
        setShells([{ id: started.id, alive: true }]);
        setActive(started.id);
      } catch (e) {
        if (live) setError(e instanceof Error ? e.message : "No sandbox to open a shell in.");
      }
    })();
    return () => {
      live = false;
    };
  }, [run]);

  // Poll the active shell.
  useEffect(() => {
    if (!active) return;
    let live = true;
    offset.current = 0;
    setText("");
    const tick = async () => {
      if (!live) return;
      try {
        const chunk = await readShell(run, active, offset.current);
        if (!live) return;
        offset.current = chunk.offset;
        if (chunk.data) setText((prev) => prev + chunk.data);
        if (!chunk.alive) {
          setShells((prev) => prev.map((s) => (s.id === active ? { ...s, alive: false } : s)));
          return;
        }
      } catch {
        return; // the shell or its container has gone; stop asking
      }
      if (live) window.setTimeout(() => void tick(), POLL_MS);
    };
    void tick();
    return () => {
      live = false;
    };
  }, [run, active]);

  useEffect(() => {
    const el = scroller.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [text]);

  const send = useCallback(
    async (data: string) => {
      if (!active) return;
      try {
        await writeShell(run, active, data);
      } catch (e) {
        setError(e instanceof Error ? e.message : "That shell is gone.");
      }
    },
    [run, active]
  );

  const add = async () => {
    try {
      const started = await openShell(run);
      setShells((prev) => [...prev, { id: started.id, alive: true }]);
      setActive(started.id);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not open another shell.");
    }
  };

  const drop = async (id: string) => {
    await closeShell(run, id).catch(() => undefined);
    const left = shells.filter((s) => s.id !== id);
    setShells(left);
    setActive(left[0]?.id ?? null);
  };

  const lines = useMemo(() => parseAnsi(text), [text]);
  const current = shells.find((s) => s.id === active);

  if (error && shells.length === 0) {
    return (
      <div className="rounded-lg border border-[#222] px-4 py-16 text-center">
        <SquareTerminal className="mx-auto h-5 w-5 text-[#555]" aria-hidden="true" />
        <p className="mt-3 text-sm text-white">No shell to open</p>
        <p className="mx-auto mt-1.5 max-w-sm text-xs leading-relaxed text-[#888]">{error}</p>
      </div>
    );
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-1">
        {shells.map((shell, i) => (
          <span
            key={shell.id}
            className={cn(
              "group flex items-center gap-1.5 rounded px-2.5 py-1 text-[11px] transition-colors",
              shell.id === active ? "bg-white/[0.08] text-white" : "text-[#888] hover:text-white"
            )}
          >
            <button type="button" onClick={() => setActive(shell.id)}>
              Shell {i + 1}
              {!shell.alive && <span className="ml-1 text-[#666]">(exited)</span>}
            </button>
            <button
              type="button"
              onClick={() => void drop(shell.id)}
              aria-label={`Close shell ${i + 1}`}
              className="opacity-0 transition-opacity group-hover:opacity-100"
            >
              <X className="h-2.5 w-2.5" aria-hidden="true" />
            </button>
          </span>
        ))}
        <button
          type="button"
          onClick={() => void add()}
          aria-label="New shell"
          className="rounded p-1 text-[#888] transition-colors hover:bg-white/[0.06] hover:text-white"
        >
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>

      <button
        type="button"
        onClick={() => input.current?.focus()}
        className="block w-full cursor-text text-left"
      >
        <div
          ref={scroller}
          className="h-[60vh] overflow-auto scrollbar-thin rounded-lg border border-[#222] bg-black/40 px-3 py-2.5 font-mono text-[12px] leading-[1.45]"
        >
          {lines.map((line, i) => (
            <div key={i} className="whitespace-pre-wrap break-all">
              {line.length === 0 ? (
                " "
              ) : (
                line.map((span, j) => (
                  <span
                    key={j}
                    style={{ color: span.color }}
                    className={cn(
                      !span.color && "text-[#ccc]",
                      span.bold && "font-semibold",
                      span.dim && "opacity-60",
                      span.underline && "underline"
                    )}
                  >
                    {span.text}
                  </span>
                ))
              )}
            </div>
          ))}
        </div>
      </button>

      <input
        ref={input}
        type="text"
        autoComplete="off"
        spellCheck={false}
        disabled={!current?.alive}
        placeholder={current?.alive ? "Type a command and press Enter…" : "This shell has exited."}
        onKeyDown={(e) => {
          const el = e.currentTarget;
          if (e.key === "Enter") {
            e.preventDefault();
            void send(el.value + "\n");
            el.value = "";
          } else if (e.key === "c" && e.ctrlKey) {
            e.preventDefault();
            void send("\u0003");
            el.value = "";
          } else if (e.key === "d" && e.ctrlKey) {
            e.preventDefault();
            void send("\u0004");
          } else if (e.key === "Tab") {
            // Tab completion needs the shell to see the partial line, so send
            // what has been typed and let the echo come back.
            e.preventDefault();
            void send(el.value + "\t");
            el.value = "";
          }
        }}
        className="w-full rounded-lg border border-[#2a2a2a] bg-[rgba(255,255,255,0.02)] px-3 py-2 font-mono text-[12px] text-white outline-none placeholder:text-[#555] focus:border-[#444] disabled:opacity-50"
      />
      <p className="text-[11px] text-[#666]">
        Runs inside this scan&rsquo;s sandbox. Ctrl-C and Ctrl-D work; full-screen programs such
        as <span className="font-mono">vim</span> will not render.
      </p>
      {error && <p className="text-[11px] text-rose-400">{error}</p>}
    </div>
  );
}

export default TerminalView;
