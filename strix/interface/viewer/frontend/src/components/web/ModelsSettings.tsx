import { useEffect, useId, useState } from "react";
import { Check, Loader2, Plus, Trash2, Zap } from "lucide-react";
import {
  fetchModels,
  saveModels,
  testModel,
  type ModelCard,
  type ModelRole,
  type ModelsPage,
} from "@/data/serverSource";
import { Card, Field, inputClass } from "@/components/web/LaunchScanView";
import { cn } from "@/lib/utils";

/**
 * One colour per model, in list order: its dot, its ticked jobs and its place in
 * the summary share it, so where each job runs reads at a glance.
 */
const HUES = [
  { dot: "bg-sky-300", text: "text-sky-200", chip: "border-sky-300/50 bg-sky-300/[0.08]" },
  { dot: "bg-amber-300", text: "text-amber-200", chip: "border-amber-300/50 bg-amber-300/[0.08]" },
  { dot: "bg-violet-300", text: "text-violet-200", chip: "border-violet-300/50 bg-violet-300/[0.08]" },
  { dot: "bg-emerald-300", text: "text-emerald-200", chip: "border-emerald-300/50 bg-emerald-300/[0.08]" },
  { dot: "bg-rose-300", text: "text-rose-200", chip: "border-rose-300/50 bg-rose-300/[0.08]" },
  { dot: "bg-cyan-300", text: "text-cyan-200", chip: "border-cyan-300/50 bg-cyan-300/[0.08]" },
];
const hue = (index: number) => HUES[index % HUES.length];

const SIZE_ORDER = { small: 0, medium: 1, large: 2 } as const;
const API_LABELS: Record<ModelCard["api_type"], string> = {
  auto: "Auto",
  chat_completions: "Chat completions",
  responses: "Responses",
};

/** A card being edited; ``id`` keeps React's identity stable across renames. */
interface Draft extends ModelCard {
  id: string;
}

type Probe = { state: "testing" } | { state: "ok"; ms: number } | { state: "failed"; error: string };

let nextId = 0;
const withId = (card: ModelCard): Draft => ({ ...card, id: `m${++nextId}` });
const withoutId = ({ id: _id, ...card }: Draft): ModelCard => card;

/**
 * Settings -> Models: each model set up once, like an MCP server, and ticked
 * for the jobs it does. Saved to ~/.strix/models.json; every scan started
 * afterwards runs each job on its model.
 */
export default function ModelsSettings() {
  const [page, setPage] = useState<ModelsPage | null>(null);
  const [drafts, setDrafts] = useState<Draft[]>([]);
  const [fresh, setFresh] = useState<string | null>(null);
  const [probes, setProbes] = useState<Record<string, Probe>>({});
  const [moved, setMoved] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = async () => {
    try {
      const data = await fetchModels();
      setPage(data);
      setDrafts(data.models.map(withId));
      setLoadError(null);
    } catch {
      setLoadError("Could not load the models. Reload the page to try again.");
    }
  };
  useEffect(() => {
    void load();
  }, []);

  const roles = page?.roles ?? [];
  const keep = page?.keep_secret ?? "";

  const edit = (id: string, patch: Partial<ModelCard>) => {
    setSaved(false);
    setError(null);
    setDrafts((ds) => ds.map((d) => (d.id === id ? { ...d, ...patch } : d)));
    // A changed address or key makes the last test result stale.
    if ("model" in patch || "api_base" in patch || "api_key" in patch || "api_type" in patch) {
      setProbes(({ [id]: _stale, ...rest }) => rest);
    }
  };

  const toggle = (id: string, role: ModelRole) => {
    setSaved(false);
    setError(null);
    const card = drafts.find((d) => d.id === id);
    if (!card) return;
    if (card.uses.includes(role.id)) {
      setDrafts(drafts.map((d) => (d.id === id ? { ...d, uses: d.uses.filter((u) => u !== role.id) } : d)));
      setMoved(({ [id]: _note, ...rest }) => rest);
      return;
    }
    // A job runs on one model: ticking it here takes it off whichever had it.
    const from = role.single ? drafts.find((d) => d.id !== id && d.uses.includes(role.id)) : undefined;
    setDrafts(
      drafts.map((d) => {
        if (d.id === id) return { ...d, uses: [...d.uses, role.id] };
        if (from && d.id === from.id) return { ...d, uses: d.uses.filter((u) => u !== role.id) };
        return d;
      })
    );
    if (from) setMoved((m) => ({ ...m, [id]: `${role.label} moved here from ${from.name || "another model"}.` }));
  };

  const add = () => {
    const card = withId({
      name: "",
      model: "",
      api_base: "",
      api_key: "",
      api_type: "auto",
      size: "medium",
      thinking: "auto",
      uses: drafts.length === 0 ? ["hunting"] : [],
    });
    setDrafts((ds) => [...ds, card]);
    setFresh(card.id);
    setSaved(false);
  };

  const remove = (id: string) => {
    setDrafts((ds) => ds.filter((d) => d.id !== id));
    setSaved(false);
    setError(null);
  };

  const test = async (draft: Draft) => {
    setProbes((p) => ({ ...p, [draft.id]: { state: "testing" } }));
    const result = await testModel(withoutId(draft));
    setProbes((p) => ({
      ...p,
      [draft.id]: result.ok ? { state: "ok", ms: result.ms } : { state: "failed", error: result.error },
    }));
  };

  const save = async () => {
    setSaving(true);
    setSaved(false);
    setError(null);
    const result = await saveModels(drafts.map(withoutId));
    setSaving(false);
    if (!result.ok) {
      setError(result.error);
      return;
    }
    setSaved(true);
    setMoved({});
    await load();
  };

  if (loadError) return <p className="text-sm text-red-400">{loadError}</p>;
  if (!page) return <Loader2 className="h-5 w-5 animate-spin text-[#666]" aria-label="Loading models" />;

  return (
    <div className="max-w-3xl space-y-6">
      <p className="text-sm leading-relaxed text-[#888]">
        Set each model up once, then tick the jobs it does. A small model can read scopes and write goals while a large
        one hunts. Any job left unticked runs on the Hunting model.
      </p>

      {!page.saved && (
        <p className="rounded-lg border border-[#2a2a2a] bg-white/[0.02] px-4 py-3 text-sm text-[#aaa]">
          These cards show your General settings. Scans keep using those until you save here.
        </p>
      )}

      <WhoDoesWhat roles={roles} drafts={drafts} />

      {drafts.length === 0 && (
        <p className="rounded-xl border border-dashed border-[#333] p-6 text-center text-sm text-[#777]">
          No models yet. Add the one that should hunt first.
        </p>
      )}

      {drafts.map((d, index) => {
        const h = hue(index);
        const probe = probes[d.id];
        const label = d.name.trim() || `Model ${index + 1}`;
        return (
          <div key={d.id} className={cn(d.id === fresh && "animate-expand-in")}>
            <Card>
              <div className="flex flex-wrap items-center gap-3">
                <span className={cn("h-2.5 w-2.5 shrink-0 rounded-full", h.dot)} aria-hidden="true" />
                <input
                  value={d.name}
                  onChange={(e) => edit(d.id, { name: e.target.value })}
                  placeholder="Name, e.g. small-mac"
                  aria-label="Name"
                  className={cn(inputClass, "w-40 font-medium")}
                />
                <input
                  value={d.model}
                  onChange={(e) => edit(d.id, { model: e.target.value })}
                  placeholder="openai/qwen3-8b"
                  aria-label="Model id"
                  className={cn(inputClass, "min-w-0 flex-1 basis-48 font-mono")}
                />
                <div className="ml-auto flex items-center gap-2">
                  <ProbeText probe={probe} />
                  <button
                    type="button"
                    onClick={() => void test(d)}
                    disabled={!d.model.trim() || probe?.state === "testing"}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[#333] px-3 py-2 text-xs text-[#ddd] hover:border-[#555] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#93c5fd] disabled:opacity-40"
                  >
                    {probe?.state === "testing" ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                    ) : (
                      <Zap className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    Test
                  </button>
                  <button
                    type="button"
                    onClick={() => remove(d.id)}
                    aria-label={`Remove ${label}`}
                    className="rounded-md p-2 text-[#666] hover:bg-white/[0.05] hover:text-red-400 focus-visible:outline-2 focus-visible:outline-[#93c5fd]"
                  >
                    <Trash2 className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
              </div>
              {probe?.state === "failed" && (
                <p className="text-xs text-red-400" role="alert">
                  No answer: {probe.error}
                </p>
              )}

              <div className="space-y-2">
                <span className="block text-sm font-medium text-white">Used for</span>
                <div className="flex flex-wrap gap-2" role="group" aria-label={`Jobs for ${label}`}>
                  {roles.map((role) => {
                    const on = d.uses.includes(role.id);
                    return (
                      <button
                        key={role.id}
                        type="button"
                        aria-pressed={on}
                        title={role.hint}
                        onClick={() => toggle(d.id, role)}
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#93c5fd]",
                          on ? cn(h.chip, h.text) : "border-[#333] text-[#888] hover:border-[#555] hover:text-[#ccc]"
                        )}
                      >
                        {on && <Check className="h-3 w-3" aria-hidden="true" />}
                        {role.label}
                      </button>
                    );
                  })}
                </div>
                <p className={cn("text-xs text-[#888]", !moved[d.id] && "sr-only")} aria-live="polite">
                  {moved[d.id] ?? ""}
                </p>
              </div>
              <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
                <Field label="Server address" hint={index === 0 ? "Leave empty for the provider's own (OpenAI, Anthropic…)." : undefined}>
                  <input
                    value={d.api_base}
                    onChange={(e) => edit(d.id, { api_base: e.target.value })}
                    placeholder="http://192.168.1.20:11434/v1"
                    aria-label="Server address"
                    className={cn(inputClass, "font-mono")}
                  />
                </Field>
                <Field
                  label="Key"
                  hint={d.api_key === keep && keep ? "Saved. Type to replace it." : "Optional for local servers."}
                >
                  <div className="flex gap-2">
                    <input
                      type="password"
                      value={d.api_key === keep ? "" : d.api_key}
                      placeholder={d.api_key === keep && keep ? "••••••••" : "Not set"}
                      onChange={(e) => edit(d.id, { api_key: e.target.value })}
                      aria-label="Key"
                      autoComplete="off"
                      className={cn(inputClass, "font-mono")}
                    />
                    {d.api_key === keep && keep && (
                      <button
                        type="button"
                        onClick={() => edit(d.id, { api_key: "" })}
                        className="shrink-0 rounded-lg px-2 text-xs text-[#888] hover:text-white focus-visible:outline-2 focus-visible:outline-[#93c5fd]"
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </Field>
                <Field label="API" hint={index === 0 ? "Auto suits almost every server." : undefined}>
                  <select
                    value={d.api_type}
                    onChange={(e) => edit(d.id, { api_type: e.target.value as ModelCard["api_type"] })}
                    aria-label="API"
                    className={inputClass}
                  >
                    {Object.entries(API_LABELS).map(([value, text]) => (
                      <option key={value} value={value}>
                        {text}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Size" hint={index === 0 ? "Child agents are offered the models smallest first." : undefined}>
                  <select
                    value={d.size}
                    onChange={(e) => edit(d.id, { size: e.target.value as ModelCard["size"] })}
                    aria-label="Size"
                    className={inputClass}
                  >
                    <option value="small">Small</option>
                    <option value="medium">Medium</option>
                    <option value="large">Large</option>
                  </select>
                </Field>
                <div className="sm:col-span-2">
                  <ThinkingField
                    value={d.thinking ?? "auto"}
                    onChange={(thinking) => edit(d.id, { thinking })}
                    hint={
                      index === 0
                        ? "Auto leaves it to the model server. Any other level is sent with every request; Off also stops Qwen-style models thinking."
                        : undefined
                    }
                  />
                </div>
              </div>

            </Card>
          </div>
        );
      })}

      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={add}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#333] px-3 py-2 text-sm text-[#ddd] hover:border-[#555] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#93c5fd]"
        >
          <Plus className="h-4 w-4" aria-hidden="true" /> Add model
        </button>
        <button
          type="button"
          onClick={() => void save()}
          disabled={saving}
          className="ml-auto inline-flex items-center gap-2 rounded-lg bg-white px-5 py-2 text-sm font-semibold text-black hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#93c5fd] disabled:opacity-40"
        >
          {saving && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />} Save
        </button>
        {saved && (
          <span className="inline-flex items-center gap-1 text-sm text-emerald-400" role="status">
            <Check className="h-4 w-4" aria-hidden="true" /> Saved. New scans use these.
          </span>
        )}
      </div>
      {error && (
        <p className="text-sm text-red-400" role="alert">
          {error}
        </p>
      )}
      <p className="text-xs text-[#555]">
        Stored in <code className="font-mono">{page.path}</code>
      </p>
    </div>
  );
}

/** The summary: each job and the model it runs on, in that model's colour. */
function WhoDoesWhat({ roles, drafts }: { roles: ModelRole[]; drafts: Draft[] }) {
  const hunting = drafts.find((d) => d.uses.includes("hunting"));
  return (
    <section aria-label="Who does what" className="rounded-xl border border-[#222] px-4 py-3">
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2">
        {roles.map((role) => {
          const holders = drafts
            .map((d, index) => ({ d, index }))
            .filter(({ d }) => d.uses.includes(role.id))
            .sort((a, b) => SIZE_ORDER[a.d.size] - SIZE_ORDER[b.d.size]);
          return (
            <div key={role.id} className="flex min-w-0 items-baseline justify-between gap-3 text-sm">
              <dt className="shrink-0 text-[#999]">{role.label}</dt>
              <dd className="flex min-w-0 flex-wrap justify-end gap-x-3 gap-y-1">
                {holders.length > 0 ? (
                  holders.map(({ d, index }) => (
                    <span key={d.id} className={cn("inline-flex min-w-0 items-center gap-1.5", hue(index).text)}>
                      <span className={cn("h-2 w-2 shrink-0 rounded-full", hue(index).dot)} aria-hidden="true" />
                      <span className="truncate">{d.name.trim() || "unnamed"}</span>
                    </span>
                  ))
                ) : role.id === "hunting" ? (
                  <span className="text-[#666]">General settings</span>
                ) : role.id === "children" ? (
                  <span className="text-[#666]">Same as hunting</span>
                ) : (
                  <span className="text-[#666]">{hunting ? `Hunting model (${hunting.name.trim() || "unnamed"})` : "Hunting model"}</span>
                )}
              </dd>
            </div>
          );
        })}
      </dl>
    </section>
  );
}

function ProbeText({ probe }: { probe: Probe | undefined }) {
  return (
    <span className="text-xs" aria-live="polite">
      {probe?.state === "testing" && <span className="text-[#888]">Asking…</span>}
      {probe?.state === "ok" && (
        <span className="text-emerald-300">Answered in {probe.ms < 1000 ? `${probe.ms} ms` : `${(probe.ms / 1000).toFixed(1)} s`}</span>
      )}
    </span>
  );
}

const THINKING_LEVELS: { value: ModelCard["thinking"]; label: string; depth: number }[] = [
  { value: "auto", label: "Auto", depth: -1 },
  { value: "off", label: "Off", depth: 0 },
  { value: "low", label: "Low", depth: 1 },
  { value: "medium", label: "Medium", depth: 2 },
  { value: "high", label: "High", depth: 3 },
  { value: "xhigh", label: "X-High", depth: 4 },
  { value: "max", label: "Max", depth: 5 },
];

/**
 * How hard the model thinks before it answers. The levels are a scale, so the
 * control reads as one: the bars under each step fill up to the chosen depth.
 */
function ThinkingField({
  value,
  onChange,
  hint,
}: {
  value: ModelCard["thinking"];
  onChange: (value: ModelCard["thinking"]) => void;
  hint?: string;
}) {
  const labelId = useId();
  const move = (e: React.KeyboardEvent, at: number) => {
    const step = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const next = THINKING_LEVELS[(at + step + THINKING_LEVELS.length) % THINKING_LEVELS.length];
    onChange(next.value);
    const group = (e.currentTarget as HTMLElement).parentElement;
    (group?.querySelector(`[data-level="${next.value}"]`) as HTMLElement | null)?.focus();
  };
  return (
    <div className="space-y-1.5">
      <span id={labelId} className="block text-sm font-medium text-white">
        Thinking
      </span>
      <div role="radiogroup" aria-labelledby={labelId} className="flex flex-wrap gap-1.5">
        {THINKING_LEVELS.map((level, at) => {
          const chosen = level.value === value;
          return (
            <button
              key={level.value}
              type="button"
              role="radio"
              aria-checked={chosen}
              tabIndex={chosen ? 0 : -1}
              data-level={level.value}
              onClick={() => onChange(level.value)}
              onKeyDown={(e) => move(e, at)}
              className={cn(
                "flex min-w-[4.5rem] flex-col items-center gap-1 rounded-lg border px-3 pb-1.5 pt-2 text-xs transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#a99bd1]",
                chosen
                  ? "border-[#a99bd1]/50 bg-[#a99bd1]/[0.09] text-white"
                  : "border-[#2a2a2a] text-[#999] hover:border-[#444] hover:text-white"
              )}
            >
              {level.label}
              <span className="flex h-3 items-end gap-[3px]" aria-hidden="true">
                {level.depth < 0 ? (
                  <span className={cn("h-[3px] w-[35px] rounded-full", chosen ? "bg-[#a99bd1]/60" : "bg-[#333]")} />
                ) : (
                  [1, 2, 3, 4, 5].map((bar) => (
                    <span
                      key={bar}
                      style={{ height: `${2 + bar * 2}px` }}
                      className={cn(
                        "w-[5px] rounded-[1px] transition-colors",
                        bar > level.depth ? "bg-[#262626]" : chosen ? "bg-[#c9bff0]" : "bg-[#555]"
                      )}
                    />
                  ))
                )}
              </span>
            </button>
          );
        })}
      </div>
      {hint && <span className="block text-xs text-[#666]">{hint}</span>}
    </div>
  );
}
