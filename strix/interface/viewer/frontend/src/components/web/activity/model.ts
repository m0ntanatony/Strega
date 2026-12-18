import type { TranscriptAgent, TranscriptEvent } from "@/data/serverSource";
import {
  asRecord,
  coerce,
  eventSeq,
  hiddenUserEventIds,
  isUserChat,
} from "@/components/live/AgentTranscript";

/** One agent with what the feed shows about it: tree position, brief, counts. */
export interface AgentInfo {
  id: string;
  name: string;
  status: string;
  parentId: string | null;
  depth: number;
  /** Children in spawn order. */
  children: string[];
  /** The brief its parent gave it (``create_agent``'s task), when known. */
  task: string | null;
  skills: string[];
  toolCalls: number;
  messages: number;
  /** Sub-agents below it at any depth, and their tool calls. */
  descendants: number;
  descendantTools: number;
  createdAt: string;
  updatedAt: string;
}

export interface AgentIndex {
  byId: Map<string, AgentInfo>;
  root: AgentInfo | null;
  /** Depth-first order, for previous/next navigation. */
  order: string[];
  /** ``create_agent`` event id → the child it started (absent when the call failed). */
  spawned: Map<string, string>;
  totalTools: number;
}

const LIVE = new Set(["running", "waiting", "budget_paused"]);

export function isLive(status: string | undefined): boolean {
  return LIVE.has(String(status ?? ""));
}

export function buildAgentIndex(agents: TranscriptAgent[], events: TranscriptEvent[]): AgentIndex {
  const byId = new Map<string, AgentInfo>();
  for (const a of agents) {
    byId.set(a.id, {
      id: a.id,
      name: a.name,
      status: String(a.status),
      parentId: a.parent_id,
      depth: 0,
      children: [],
      task: null,
      skills: [],
      toolCalls: 0,
      messages: 0,
      descendants: 0,
      descendantTools: 0,
      createdAt: a.created_at,
      updatedAt: a.updated_at,
    });
  }

  const spawned = new Map<string, string>();
  const firstInput = new Map<string, string>();
  let totalTools = 0;
  const ordered = [...events].sort((a, b) => eventSeq(a.id) - eventSeq(b.id));
  for (const e of ordered) {
    const info = byId.get(e.agent_id);
    if (e.type === "tool") {
      totalTools += 1;
      if (info) info.toolCalls += 1;
      if (e.data?.tool_name === "create_agent") {
        const result = asRecord(e.data.result);
        const args = asRecord(e.data.args);
        const childId = typeof result.agent_id === "string" ? result.agent_id : matchChild(byId, e, args);
        if (childId) {
          spawned.set(e.id, childId);
          const child = byId.get(childId);
          if (child) {
            child.task = typeof args.task === "string" ? args.task : child.task;
            child.skills = skillList(args.skills);
          }
        }
      }
    } else if (info && !isUserChat(e)) {
      info.messages += 1;
    } else if (info && !firstInput.has(e.agent_id)) {
      firstInput.set(e.agent_id, String(e.data?.content ?? ""));
    }
  }

  for (const info of byId.values()) {
    if (info.parentId && byId.has(info.parentId)) byId.get(info.parentId)!.children.push(info.id);
  }
  for (const info of byId.values()) {
    info.children.sort((a, b) => (byId.get(a)!.createdAt < byId.get(b)!.createdAt ? -1 : 1));
  }

  const root = [...byId.values()].find((a) => !a.parentId || !byId.has(a.parentId)) ?? null;
  // The root has no create_agent call: its brief is its first input.
  if (root && !root.task) root.task = firstInput.get(root.id)?.trim() || null;
  const order: string[] = [];
  const walk = (id: string, depth: number): [number, number] => {
    const info = byId.get(id)!;
    info.depth = depth;
    order.push(id);
    let count = 0;
    let tools = 0;
    for (const child of info.children) {
      const [c, t] = walk(child, depth + 1);
      count += 1 + c;
      tools += byId.get(child)!.toolCalls + t;
    }
    info.descendants = count;
    info.descendantTools = tools;
    return [count, tools];
  };
  for (const info of byId.values()) {
    if (!info.parentId || !byId.has(info.parentId)) walk(info.id, 0);
  }
  return { byId, root, order, spawned, totalTools };
}

/** A failed or result-less create_agent: match the child by name under this parent. */
function matchChild(byId: Map<string, AgentInfo>, e: TranscriptEvent, args: Record<string, unknown>): string | null {
  if (e.data?.status !== "completed") return null;
  const result = asRecord(e.data.result);
  if (result.success === false) return null;
  const name = typeof args.name === "string" ? args.name : "";
  for (const info of byId.values()) {
    if (info.parentId === e.agent_id && info.name === name) return info.id;
  }
  return null;
}

function skillList(raw: unknown): string[] {
  const value = coerce(raw);
  if (Array.isArray(value)) return value.filter((s): s is string => typeof s === "string");
  if (typeof value === "string") return value.split(",").map((s) => s.trim()).filter(Boolean);
  return [];
}

/* ─── Feed items ─────────────────────────────────────────────────────────── */

/**
 * What the model thought before one step, as one or more ``thinking`` events
 * in a row. It rides on the step it led to rather than taking a row of its
 * own: models think before nearly every step, and a row each would double
 * the feed.
 */
export interface Thought {
  id: string;
  events: TranscriptEvent[];
}

export type FeedItem = (
  /** Consecutive assistant messages (and ``think`` calls), merged. */
  | { kind: "narration"; id: string; texts: string[]; at: string }
  /** Consecutive ordinary tool calls; ``thoughts`` by the id of the call each led to. */
  | { kind: "tools"; id: string; events: TranscriptEvent[]; thoughts?: Record<string, Thought> }
  | { kind: "agent"; id: string; event: TranscriptEvent; childId: string | null }
  | { kind: "finding"; id: string; event: TranscriptEvent }
  /** A message from the operator (a hint), as delivered to this agent. */
  | { kind: "hint"; id: string; text: string; at: string }
  /** The agent's (or the scan's) closing summary. */
  | { kind: "result"; id: string; event: TranscriptEvent }
  /** A thought nothing has followed yet: the agent is still on it, or stopped. */
  | { kind: "thought"; id: string }
) & { thought?: Thought };

export function thoughtText(thought: Thought): string {
  return thought.events.map((e) => String(e.data?.content ?? "").trim()).filter(Boolean).join("\n\n");
}

/** The thoughts an item carries: its own, and in a run of tool calls each call's. */
export function itemThoughts(item: FeedItem): Thought[] {
  const own = item.thought ? [item.thought] : [];
  return item.kind === "tools" && item.thoughts ? [...own, ...Object.values(item.thoughts)] : own;
}

const RESULT_TOOLS = new Set(["finish_scan", "agent_finish"]);
const FINDING_TOOLS = new Set(["create_vulnerability_report"]);

/** The events of one agent, in order, without its initial brief and peer deliveries. */
export function agentEvents(events: TranscriptEvent[], agentId: string): TranscriptEvent[] {
  const ordered = events.filter((e) => e.agent_id === agentId).sort((a, b) => eventSeq(a.id) - eventSeq(b.id));
  const hidden = hiddenUserEventIds(ordered);
  return ordered.filter((e) => !hidden.has(e.id));
}

export function buildFeed(events: TranscriptEvent[], index: AgentIndex): FeedItem[] {
  const items: FeedItem[] = [];
  const last = () => items[items.length - 1];
  // The thought waiting for the step it leads to.
  let pending: Thought | null = null;
  const take = (): Thought | undefined => {
    const thought = pending ?? undefined;
    pending = null;
    return thought;
  };
  const push = (item: FeedItem) => {
    const thought = take();
    items.push(thought ? { ...item, thought } : item);
  };
  for (const e of events) {
    if (e.type === "thinking") {
      if (!String(e.data?.content ?? "").trim()) continue;
      if (pending) pending.events.push(e);
      else pending = { id: `thought:${e.id}`, events: [e] };
      continue;
    }
    if (e.type === "chat") {
      const text = String(e.data?.content ?? "").trim();
      if (!text) continue;
      if (isUserChat(e)) {
        items.push({ kind: "hint", id: e.id, text, at: e.timestamp });
        continue;
      }
      const prev = last();
      if (prev?.kind === "narration" && !pending) prev.texts.push(text);
      else push({ kind: "narration", id: e.id, texts: [text], at: e.timestamp });
      continue;
    }
    const tool = String(e.data?.tool_name ?? "");
    if (tool === "think") {
      const thought = String(asRecord(e.data?.args).thought ?? "").trim();
      if (thought) {
        const prev = last();
        if (prev?.kind === "narration" && !pending) prev.texts.push(thought);
        else push({ kind: "narration", id: e.id, texts: [thought], at: e.timestamp });
      }
      continue;
    }
    if (tool === "create_agent") {
      push({ kind: "agent", id: e.id, event: e, childId: index.spawned.get(e.id) ?? null });
    } else if (FINDING_TOOLS.has(tool)) {
      push({ kind: "finding", id: e.id, event: e });
    } else if (RESULT_TOOLS.has(tool)) {
      push({ kind: "result", id: e.id, event: e });
    } else {
      const prev = last();
      if (prev?.kind === "tools") {
        prev.events.push(e);
        const thought = take();
        if (thought) prev.thoughts = { ...prev.thoughts, [e.id]: thought };
      } else {
        // The first call's thought is the run's own; later ones are per call.
        push({ kind: "tools", id: e.id, events: [e] });
      }
    }
  }
  const rest = take();
  if (rest) items.push({ kind: "thought", id: rest.id, thought: rest });
  return items;
}

function sameList<T>(a: readonly T[], b: readonly T[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/**
 * ``next`` with every item that did not change replaced by the previous object,
 * so memoized rows re-render only for what a poll actually brought.
 * (Events that did not change keep their identity across polls: mergeTranscript.)
 */
function sameThoughts(a: FeedItem, b: FeedItem): boolean {
  const x = itemThoughts(a);
  const y = itemThoughts(b);
  return x.length === y.length && x.every((t, i) => t.id === y[i].id && sameList(t.events, y[i].events));
}

export function reuseFeed(prev: readonly FeedItem[], next: FeedItem[]): FeedItem[] {
  if (prev.length === 0) return next;
  const byId = new Map(prev.map((item) => [item.id, item]));
  return next.map((item) => {
    const old = byId.get(item.id);
    if (!old || old.kind !== item.kind || !sameThoughts(old, item)) return item;
    switch (item.kind) {
      case "narration":
        return old.kind === "narration" && old.at === item.at && sameList(old.texts, item.texts) ? old : item;
      case "hint":
        return old.kind === "hint" && old.text === item.text && old.at === item.at ? old : item;
      case "tools":
        return old.kind === "tools" && sameList(old.events, item.events) ? old : item;
      case "agent":
        return old.kind === "agent" && old.event === item.event && old.childId === item.childId ? old : item;
      case "thought":
        return old;
      default:
        return "event" in old && old.event === item.event ? old : item;
    }
  });
}

/** Text of an item, for the panel's search box. */
export function itemText(item: FeedItem): string {
  const thoughts = itemThoughts(item).map(thoughtText).join("\n");
  return thoughts ? `${ownText(item)}\n${thoughts}` : ownText(item);
}

function ownText(item: FeedItem): string {
  switch (item.kind) {
    case "thought":
      return "";
    case "narration":
      return item.texts.join("\n");
    case "hint":
      return item.text;
    case "tools":
      return item.events.map((e) => `${e.data?.tool_name} ${JSON.stringify(e.data?.args ?? "")}`).join("\n");
    default:
      return `${item.event.data?.tool_name} ${JSON.stringify(item.event.data?.args ?? "")}`;
  }
}
