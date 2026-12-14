/**
 * Just enough ANSI to render a shell session as HTML.
 *
 * A real terminal emulator this is not: there is no cursor addressing, so a
 * full-screen program like `top` or `vim` will look wrong. What it does handle
 * is what a shell session is actually made of — SGR colour, carriage returns
 * that rewrite a line (progress bars), backspace, and the escape sequences
 * that must be swallowed rather than printed.
 */

export interface AnsiSpan {
  text: string;
  /** Tailwind-ish inline colour, or undefined for the default foreground. */
  color?: string;
  bold?: boolean;
  dim?: boolean;
  underline?: boolean;
}

const BASE = [
  "#3f3f3f", // black — lifted off pure black so it stays visible
  "#f87171",
  "#4ade80",
  "#facc15",
  "#60a5fa",
  "#c084fc",
  "#22d3ee",
  "#d4d4d4",
];

const BRIGHT = [
  "#6b7280",
  "#fca5a5",
  "#86efac",
  "#fde047",
  "#93c5fd",
  "#d8b4fe",
  "#67e8f9",
  "#ffffff",
];

/** xterm's 256-colour cube, close enough for a log. */
function xterm256(n: number): string {
  if (n < 8) return BASE[n];
  if (n < 16) return BRIGHT[n - 8];
  if (n < 232) {
    const i = n - 16;
    const steps = [0, 95, 135, 175, 215, 255];
    const r = steps[Math.floor(i / 36) % 6];
    const g = steps[Math.floor(i / 6) % 6];
    const b = steps[i % 6];
    return `rgb(${r},${g},${b})`;
  }
  const v = 8 + (n - 232) * 10;
  return `rgb(${v},${v},${v})`;
}

interface Style {
  color?: string;
  bold?: boolean;
  dim?: boolean;
  underline?: boolean;
}

function applySgr(style: Style, params: number[]): Style {
  const next: Style = { ...style };
  for (let i = 0; i < params.length; i += 1) {
    const p = params[i];
    if (p === 0) {
      next.color = undefined;
      next.bold = false;
      next.dim = false;
      next.underline = false;
    } else if (p === 1) next.bold = true;
    else if (p === 2) next.dim = true;
    else if (p === 4) next.underline = true;
    else if (p === 22) {
      next.bold = false;
      next.dim = false;
    } else if (p === 24) next.underline = false;
    else if (p === 39) next.color = undefined;
    else if (p >= 30 && p <= 37) next.color = BASE[p - 30];
    else if (p >= 90 && p <= 97) next.color = BRIGHT[p - 90];
    else if (p === 38 && params[i + 1] === 5) {
      next.color = xterm256(params[i + 2] ?? 7);
      i += 2;
    } else if (p === 38 && params[i + 1] === 2) {
      next.color = `rgb(${params[i + 2] ?? 0},${params[i + 3] ?? 0},${params[i + 4] ?? 0})`;
      i += 4;
    }
    // Background colours are dropped on purpose: a shell that paints a
    // background looks wrong in a panel that is not a real terminal.
  }
  return next;
}

/**
 * Turn a terminal byte stream into lines of styled spans.
 *
 * `\r` moves back to the start of the line and later text overwrites what is
 * there, which is what makes progress bars and prompt redraws read correctly.
 */
export function parseAnsi(input: string): AnsiSpan[][] {
  const lines: AnsiSpan[][] = [[]];
  let style: Style = {};
  let column = 0;

  const put = (text: string) => {
    if (!text) return;
    const line = lines[lines.length - 1];
    const width = line.reduce((n, s) => n + s.text.length, 0);
    if (column < width) {
      // Overwrite from `column`: flatten, splice, and start a fresh span.
      const flat = line.map((s) => s.text).join("");
      const head = flat.slice(0, column);
      const tail = flat.slice(column + text.length);
      lines[lines.length - 1] = [
        ...(head ? [{ text: head }] : []),
        { text, ...style },
        ...(tail ? [{ text: tail }] : []),
      ];
    } else {
      line.push({ text, ...style });
    }
    column += text.length;
  };

  let i = 0;
  let plain = "";
  const flush = () => {
    put(plain);
    plain = "";
  };

  while (i < input.length) {
    const ch = input[i];
    if (ch === "\u001b") {
      flush();
      const rest = input.slice(i);
      const csi = /^\u001b\[([0-9;?]*)([A-Za-z])/.exec(rest);
      if (csi) {
        if (csi[2] === "m") {
          const params = csi[1]
            .split(";")
            .filter((p) => p !== "")
            .map((p) => Number(p) || 0);
          style = applySgr(style, params.length ? params : [0]);
        } else if (csi[2] === "K" && (csi[1] === "" || csi[1] === "0")) {
          // Erase to end of line: drop whatever sits right of the cursor.
          const line = lines[lines.length - 1];
          const flat = line.map((s) => s.text).join("").slice(0, column);
          lines[lines.length - 1] = flat ? [{ text: flat }] : [];
        }
        i += csi[0].length;
        continue;
      }
      // OSC (window title and friends) runs to BEL or ST.
      const osc = /^\u001b\][^\u0007\u001b]*(\u0007|\u001b\\)/.exec(rest);
      if (osc) {
        i += osc[0].length;
        continue;
      }
      const other = /^\u001b[()#][0-9A-Za-z]|^\u001b[A-Za-z=>]/.exec(rest);
      i += other ? other[0].length : 1;
      continue;
    }
    if (ch === "\n") {
      flush();
      lines.push([]);
      column = 0;
      i += 1;
      continue;
    }
    if (ch === "\r") {
      flush();
      column = 0;
      i += 1;
      continue;
    }
    if (ch === "\b") {
      flush();
      column = Math.max(0, column - 1);
      i += 1;
      continue;
    }
    if (ch === "\u0007" || ch === "\u0000") {
      i += 1;
      continue;
    }
    plain += ch;
    i += 1;
  }
  flush();
  return lines;
}

/** Strip every escape sequence, for places that only want the words. */
export function stripAnsi(input: string): string {
  return parseAnsi(input)
    .map((line) => line.map((s) => s.text).join(""))
    .join("\n");
}
