import { useCallback, useEffect, useRef, useState } from "react";
import { Plus, SquareTerminal, X } from "lucide-react";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import {
  closeShell,
  fetchShells,
  openShell,
  readShell,
  resizeShell,
  writeShell,
  type ShellInfo,
} from "@/data/serverSource";
import { cn } from "@/lib/utils";

/**
 * A shell inside the scan's own sandbox — the same container the agents work
 * in, scoped to the run you are looking at and gone when it is.
 *
 * This is a terminal, not a box that posts commands: every keystroke goes
 * straight to the pty, and what comes back is drawn by a real emulator. So
 * `top`, `vim`, `less`, Ctrl-C, Ctrl-R, the arrow keys and tab completion all
 * behave as they do in a terminal, because as far as the shell can tell, they
 * are in one.
 *
 * The browser cannot hold a socket open to this server, so the transport is
 * still polling: the server keeps each shell's raw output with a byte offset
 * and we ask for whatever arrived after the offset we last saw. That decides
 * when bytes arrive, not what they are.
 */

/** Idle. Typing drops it to {@link BUSY_MS} until the output stops. */
const POLL_MS = 400;
const BUSY_MS = 50;
/** How long after the last byte to keep asking quickly. */
const BUSY_FOR_MS = 1500;

const THEME = {
  background: "#000000",
  foreground: "#d4d4d4",
  cursor: "#d4d4d4",
  selectionBackground: "rgba(255,255,255,0.18)",
  black: "#1a1a1a",
  red: "#f87171",
  green: "#34d399",
  yellow: "#fbbf24",
  blue: "#93c5fd",
  magenta: "#c4b5fd",
  cyan: "#67e8f9",
  white: "#d4d4d4",
  brightBlack: "#6b6b6b",
  brightRed: "#fca5a5",
  brightGreen: "#6ee7b7",
  brightYellow: "#fcd34d",
  brightBlue: "#bfdbfe",
  brightMagenta: "#ddd6fe",
  brightCyan: "#a5f3fc",
  brightWhite: "#ffffff",
};

export function TerminalView({ run }: { run: string }) {
  const [shells, setShells] = useState<ShellInfo[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const host = useRef<HTMLDivElement | null>(null);
  const term = useRef<Terminal | null>(null);
  const fit = useRef<FitAddon | null>(null);
  const offset = useRef(0);
  const busyUntil = useRef(0);
  // The shell the keyboard writes to, read inside the terminal's own
  // handlers: they are bound once, and would otherwise hold the first shell.
  const target = useRef<{ run: string; shell: string | null }>({ run, shell: null });

  useEffect(() => {
    target.current = { run, shell: active };
  }, [run, active]);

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

  // One emulator for the panel; switching shells clears and refills it.
  useEffect(() => {
    const el = host.current;
    if (!el || term.current) return;
    const emulator = new Terminal({
      theme: THEME,
      fontFamily:
        'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace',
      fontSize: 12.5,
      lineHeight: 1.25,
      cursorBlink: true,
      scrollback: 5000,
      allowProposedApi: true,
    });
    const fitter = new FitAddon();
    emulator.loadAddon(fitter);
    emulator.open(el);
    fitter.fit();
    emulator.onData((data) => {
      const { run: r, shell } = target.current;
      if (!shell) return;
      void writeShell(r, shell, data).catch((e: unknown) =>
        setError(e instanceof Error ? e.message : "That shell is gone.")
      );
      // Typing means output is imminent: poll quickly until it settles.
      busyUntil.current = Date.now() + BUSY_FOR_MS;
    });
    emulator.onResize(({ rows, cols }) => {
      const { run: r, shell } = target.current;
      if (shell) void resizeShell(r, shell, rows, cols).catch(() => undefined);
    });
    term.current = emulator;
    fit.current = fitter;
    return () => {
      emulator.dispose();
      term.current = null;
      fit.current = null;
    };
  }, []);

  // Follow the panel's size: a terminal that does not know its own width
  // wraps every line in the wrong place.
  useEffect(() => {
    const el = host.current;
    if (!el) return;
    const observer = new ResizeObserver(() => {
      try {
        fit.current?.fit();
      } catch {
        // mid-layout, nothing to do but wait for the next one
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Poll the active shell and feed the bytes straight to the emulator.
  useEffect(() => {
    if (!active) return;
    const emulator = term.current;
    if (!emulator) return;
    let live = true;
    let timer = 0;
    offset.current = 0;
    emulator.reset();
    // A new shell has never been told the window size.
    void resizeShell(run, active, emulator.rows, emulator.cols).catch(() => undefined);
    const tick = async () => {
      if (!live) return;
      try {
        const chunk = await readShell(run, active, offset.current);
        if (!live) return;
        offset.current = chunk.offset;
        if (chunk.data) {
          emulator.write(chunk.data);
          busyUntil.current = Date.now() + BUSY_FOR_MS;
        }
        if (!chunk.alive) {
          setShells((prev) => prev.map((s) => (s.id === active ? { ...s, alive: false } : s)));
          emulator.write("\r\n\x1b[2m[this shell has exited]\x1b[0m\r\n");
          return;
        }
      } catch {
        return; // the shell or its container has gone; stop asking
      }
      const soon = Date.now() < busyUntil.current ? BUSY_MS : POLL_MS;
      timer = window.setTimeout(() => void tick(), soon);
    };
    void tick();
    emulator.focus();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [run, active]);

  const add = useCallback(async () => {
    try {
      const started = await openShell(run);
      setShells((prev) => [...prev, { id: started.id, alive: true }]);
      setActive(started.id);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not open another shell.");
    }
  }, [run]);

  const drop = useCallback(
    async (id: string) => {
      await closeShell(run, id).catch(() => undefined);
      setShells((prev) => {
        const left = prev.filter((s) => s.id !== id);
        setActive((current) => (current === id ? (left[0]?.id ?? null) : current));
        return left;
      });
    },
    [run]
  );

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

      <div
        ref={host}
        className="h-[62vh] overflow-hidden rounded-lg border border-[#222] bg-black px-2 py-1.5"
      />

      <p className="text-[11px] text-[#666]">
        Runs inside this scan&rsquo;s sandbox, as the agents do. A real terminal:{" "}
        <span className="font-mono">top</span>, <span className="font-mono">vim</span> and
        Ctrl-anything work.
      </p>
      {error && <p className="text-[11px] text-rose-400">{error}</p>}
    </div>
  );
}

export default TerminalView;
