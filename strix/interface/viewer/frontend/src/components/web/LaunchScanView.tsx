import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { AlertTriangle, ChevronDown, ClipboardList, Loader2, Rocket, Sparkles, Wand2, X } from "lucide-react";
import {
  fetchMcp,
  fetchSkills,
  launchScan,
  parseScope,
  scopeInstructions,
  type LaunchParams,
  type ParsedScope,
  type SkillGroup,
} from "@/data/serverSource";
import { cn } from "@/lib/utils";

const MODES: { value: LaunchParams["scan_mode"]; label: string; hint: string }[] = [
  { value: "quick", label: "Quick", hint: "Fast pass over the obvious attack surface." },
  { value: "standard", label: "Standard", hint: "Balanced depth for most targets." },
  { value: "deep", label: "Deep", hint: "Exhaustive testing; takes the longest." },
];

export const inputClass =
  "w-full rounded-lg border border-[#333] bg-black px-3 py-2 text-sm text-white outline-none placeholder:text-[#555] focus:border-[#666]";

const KIND_STYLE: Record<string, string> = {
  wildcard: "text-purple-300 bg-purple-500/10",
  domain: "text-sky-300 bg-sky-500/10",
  url: "text-sky-300 bg-sky-500/10",
  api: "text-emerald-300 bg-emerald-500/10",
  repository: "text-amber-300 bg-amber-500/10",
  ip: "text-cyan-300 bg-cyan-500/10",
  cidr: "text-cyan-300 bg-cyan-500/10",
  mobile: "text-[#999] bg-white/[0.06]",
  other: "text-[#999] bg-white/[0.06]",
};

type Source = "scope" | "manual";

/**
 * New-scan form for the web UI. Either paste a bug bounty program's scope and
 * let the model extract targets and rules, or enter targets by hand. The
 * server runs the scan as a background `strix -n` process.
 */
export default function LaunchScanView({ onLaunched }: { onLaunched: (run: string) => void }) {
  const [source, setSource] = useState<Source>("scope");
  // Program scope
  const [scopeText, setScopeText] = useState("");
  const [scope, setScope] = useState<ParsedScope | null>(null);
  const [parsing, setParsing] = useState(false);
  const [scopeEdited, setScopeEdited] = useState(false);
  // Manual
  const [targets, setTargets] = useState("");
  // Shared
  const [title, setTitle] = useState("");
  const [instruction, setInstruction] = useState("");
  const [goals, setGoals] = useState("");
  // Repeat scans start from what earlier scans of the same host found.
  const [useMemory, setUseMemory] = useState(true);
  const [goalRounds, setGoalRounds] = useState("");
  // An empty Goals box gets goals written from the targets and instruction
  // after launch, unless this is unticked.
  const [autoGoals, setAutoGoals] = useState(true);
  const [mode, setMode] = useState<LaunchParams["scan_mode"]>("standard");
  const [budget, setBudget] = useState("");
  const [skills, setSkills] = useState<string[]>([]);
  const [mcpServers, setMcpServers] = useState<string[]>([]);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [maxTurns, setMaxTurns] = useState("");
  const [scopeMode, setScopeMode] = useState<NonNullable<LaunchParams["scope_mode"]>>("auto");
  const [diffBase, setDiffBase] = useState("");
  const [runName, setRunName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const targetList = useMemo(() => {
    if (source === "manual") {
      return targets.split("\n").map((t) => t.trim()).filter(Boolean);
    }
    const out: string[] = [];
    for (const a of scope?.in_scope ?? []) {
      if (a.selected && a.scannable && !out.includes(a.target)) out.push(a.target);
    }
    return out;
  }, [source, targets, scope]);
  const goalList = useMemo(
    () => goals.split("\n").map((g) => g.trim()).filter(Boolean),
    [goals]
  );
  const canSubmit = !busy && targetList.length > 0;

  const analyze = async () => {
    if (!scopeText.trim() || parsing) return;
    setParsing(true);
    setError(null);
    const result = await parseScope(scopeText);
    setParsing(false);
    if (!result.ok) {
      setError(result.error);
      return;
    }
    setScope(result.scope);
    setScopeEdited(false);
    setInstruction(result.scope.instructions);
    if (result.scope.program_name && !title) setTitle(result.scope.program_name);
  };

  // Keep generated instructions in sync with scope edits until the operator
  // edits the instructions by hand.
  const updateScope = (next: ParsedScope) => {
    setScope(next);
    if (!scopeEdited) {
      void scopeInstructions(next).then((text) => {
        if (text != null) setInstruction(text);
      });
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    setBusy(true);
    setError(null);
    const result = await launchScan({
      targets: targetList,
      scan_mode: mode,
      instruction: instruction.trim() || undefined,
      max_budget_usd: budget.trim() ? Number(budget) : null,
      max_turns: maxTurns.trim() ? Number(maxTurns) : null,
      scope_mode: scopeMode,
      diff_base: diffBase.trim() || null,
      skills,
      goals: goalList,
      goal_rounds: goalList.length && goalRounds.trim() ? Number(goalRounds) : null,
      auto_goals: goalList.length === 0 && autoGoals,
      use_memory: useMemory,
      mcp_servers: mcpServers,
      run_name: runName.trim() || null,
      title: title.trim() || null,
    });
    setBusy(false);
    if (result.ok) onLaunched(String(result.data.run));
    else setError(result.error);
  };

  return (
    <form onSubmit={submit} className="space-y-6 max-w-4xl">
      <div>
        <div className="flex items-center gap-2">
          <Rocket className="w-5 h-5 text-[#888]" aria-hidden="true" />
          <h1 className="text-2xl font-semibold text-white">New scan</h1>
        </div>
        <p className="mt-1 text-sm text-[#888]">
          Runs a headless Strix scan on this server. Only scan targets you are authorized to test.
        </p>
      </div>

      <div className="inline-flex rounded-lg border border-[#333] p-0.5">
        {(
          [
            ["scope", "From program scope", ClipboardList],
            ["manual", "Manual targets", Rocket],
          ] as const
        ).map(([value, label, Icon]) => (
          <button
            type="button"
            key={value}
            onClick={() => setSource(value)}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm transition-colors",
              source === value ? "bg-white text-black font-medium" : "text-[#aaa] hover:text-white"
            )}
          >
            <Icon className="h-3.5 w-3.5" /> {label}
          </button>
        ))}
      </div>

      {source === "scope" ? (
        <Card>
          <Field
            label="Program scope"
            hint="Paste the program's scope page or policy: asset tables, in/out-of-scope lists, rules. Strix extracts targets, exclusions and rules."
          >
            <textarea
              value={scopeText}
              onChange={(e) => setScopeText(e.target.value)}
              rows={scope ? 4 : 10}
              placeholder={"In scope:\n*.example.com\nhttps://api.example.com\n\nOut of scope:\nblog.example.com\n\nRules: no DoS, add header X-Bug-Bounty: <handle>"}
              className={cn(inputClass, "font-mono text-xs resize-y")}
            />
          </Field>
          <button
            type="button"
            onClick={() => void analyze()}
            disabled={!scopeText.trim() || parsing}
            className="inline-flex items-center gap-2 rounded-lg border border-white/20 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-white/[0.06] disabled:opacity-40"
          >
            {parsing ? <Loader2 className="h-4 w-4 animate-spin" /> : <Wand2 className="h-4 w-4" />}
            {parsing ? "Reading the scope…" : scope ? "Analyze again" : "Analyze scope"}
          </button>
          {scope && <ScopeReview scope={scope} onChange={updateScope} />}
        </Card>
      ) : (
        <Card>
          <Field
            label="Targets"
            hint="One per line: a URL, domain, IP, Git repository URL, or a path on the server."
          >
            <textarea
              value={targets}
              onChange={(e) => setTargets(e.target.value)}
              rows={4}
              placeholder={"https://staging.example.com\nhttps://github.com/org/repo"}
              className={cn(inputClass, "font-mono resize-y")}
            />
          </Field>
        </Card>
      )}

      <Card>
        <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
          <Field label="Name" hint="Shown in the scan list. Optional.">
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Acme bug bounty"
              className={inputClass}
            />
          </Field>
          <Field label="Budget (USD)" hint="Optional cap on LLM spend for this scan.">
            <input
              value={budget}
              onChange={(e) => setBudget(e.target.value)}
              inputMode="decimal"
              placeholder="e.g. 10"
              className={inputClass}
            />
          </Field>
        </div>

        <Field label="Scan mode">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            {MODES.map((m) => (
              <button
                type="button"
                key={m.value}
                onClick={() => setMode(m.value)}
                className={cn(
                  "rounded-lg border px-3 py-2.5 text-left transition-colors",
                  mode === m.value ? "border-white/60 bg-white/[0.06]" : "border-[#333] hover:border-[#555]"
                )}
              >
                <span className="block text-sm font-medium text-white">{m.label}</span>
                <span className="block mt-0.5 text-xs text-[#777]">{m.hint}</span>
              </button>
            ))}
          </div>
        </Field>

        <Field
          label="Instructions"
          hint={
            source === "scope"
              ? "Generated from the scope and sent to the agents. Edit freely; once edited it is no longer regenerated."
              : "Optional. Scope rules, credentials for a test account, areas to focus on or avoid."
          }
        >
          <textarea
            value={instruction}
            onChange={(e) => {
              setInstruction(e.target.value);
              setScopeEdited(true);
            }}
            rows={source === "scope" && instruction ? 10 : 4}
            placeholder="Focus on the authenticated API. Test user: alice / ••••. Do not touch /admin/billing."
            className={cn(inputClass, "resize-y", source === "scope" && "font-mono text-xs")}
          />
        </Field>

        <Field
          label="Goals"
          hint="One per line. The scan is not over when its agent stops: what it filed is checked against these, each new fact becomes follow-up work, and it is picked up again until they are met."
        >
          <textarea
            value={goals}
            onChange={(e) => setGoals(e.target.value)}
            rows={3}
            placeholder={"Read every public repository for secrets\nProve what each leaked credential unlocks"}
            className={cn(inputClass, "resize-y")}
          />
          {goalList.length > 0 && (
            <div className="mt-2 flex items-center gap-2 text-xs text-[#888]">
              <span>Optional: give up after</span>
              <input
                value={goalRounds}
                onChange={(e) => setGoalRounds(e.target.value.replace(/[^0-9]/g, ""))}
                inputMode="numeric"
                placeholder="none"
                className={cn(inputClass, "w-16 py-1 text-xs")}
              />
              <span>rounds. Left empty it keeps going until the goals are met or it is stuck.</span>
            </div>
          )}
          {goalList.length === 0 && (
            <label className="mt-2 flex cursor-pointer items-center gap-2 text-xs text-[#888]">
              <input
                type="checkbox"
                className="accent-[#34d399]"
                checked={autoGoals}
                onChange={(e) => setAutoGoals(e.target.checked)}
              />
              <span>Write goals from the targets and instructions if this is empty</span>
            </label>
          )}
        </Field>

        <label className="flex cursor-pointer items-start gap-2.5 text-sm">
          <input
            type="checkbox"
            className="mt-1 accent-[#34d399]"
            checked={useMemory}
            onChange={(e) => setUseMemory(e.target.checked)}
          />
          <span>
            <span className="text-white">Start from what earlier scans of this target found</span>
            <span className="block text-xs text-[#666]">
              Their findings (as you triaged them), the surfaces they tested, and the leads they left open go into the
              task, so this scan builds on them instead of repeating them.
            </span>
          </span>
        </label>

        <Field label="Skills" hint="Knowledge packs preloaded into the lead agent. Agents can also load skills on their own.">
          <SkillsPicker value={skills} onChange={setSkills} />
        </Field>

        <McpPicker value={mcpServers} onChange={setMcpServers} />
      </Card>

      <div>
        <button
          type="button"
          onClick={() => setShowAdvanced((v) => !v)}
          className="inline-flex items-center gap-1.5 text-sm text-[#888] hover:text-white transition-colors"
        >
          <ChevronDown className={cn("h-4 w-4 transition-transform", showAdvanced && "rotate-180")} />
          Advanced options
        </button>
        {showAdvanced && (
          <Card className="animate-expand-in mt-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
              <Field label="Run name" hint="Optional directory name. Letters, digits, '.', '_' and '-'.">
                <input value={runName} onChange={(e) => setRunName(e.target.value)} className={inputClass} />
              </Field>
              <Field label="Max agent turns" hint="Optional. Defaults to the CLI's limit.">
                <input value={maxTurns} onChange={(e) => setMaxTurns(e.target.value)} inputMode="numeric" className={inputClass} />
              </Field>
              <Field label="Scope mode" hint="For repositories: 'diff' tests only changes vs. the base.">
                <select value={scopeMode} onChange={(e) => setScopeMode(e.target.value as typeof scopeMode)} className={inputClass}>
                  <option value="auto">auto</option>
                  <option value="diff">diff</option>
                  <option value="full">full</option>
                </select>
              </Field>
              <Field label="Diff base" hint="Optional git ref for diff scope, e.g. origin/main.">
                <input value={diffBase} onChange={(e) => setDiffBase(e.target.value)} className={inputClass} />
              </Field>
            </div>
          </Card>
        )}
      </div>

      {error && (
        <p className="rounded-lg border border-red-500/30 bg-red-500/5 px-4 py-3 text-sm text-red-300" role="alert">
          {error}
        </p>
      )}

      <div className="flex items-center gap-3">
        <button
          type="submit"
          disabled={!canSubmit}
          className="inline-flex items-center gap-2 rounded-lg bg-white px-5 py-2.5 text-sm font-semibold text-black transition-opacity hover:opacity-90 disabled:opacity-40"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Rocket className="h-4 w-4" />}
          Start scan
        </button>
        <span className="text-xs text-[#666]">
          {targetList.length === 0
            ? source === "scope"
              ? "Analyze a scope and select at least one target."
              : "Add at least one target."
            : `${targetList.length} target${targetList.length === 1 ? "" : "s"}`}
        </span>
      </div>
    </form>
  );
}

function ScopeReview({ scope, onChange }: { scope: ParsedScope; onChange: (s: ParsedScope) => void }) {
  const toggle = (index: number) =>
    onChange({
      ...scope,
      in_scope: scope.in_scope.map((a, i) => (i === index ? { ...a, selected: !a.selected } : a)),
    });
  const removeOut = (index: number) =>
    onChange({ ...scope, out_of_scope: scope.out_of_scope.filter((_, i) => i !== index) });
  const removeRule = (index: number) =>
    onChange({ ...scope, rules: scope.rules.filter((_, i) => i !== index) });
  const scannable = scope.in_scope.filter((a) => a.scannable);
  const allSelected = scannable.length > 0 && scannable.every((a) => a.selected);

  return (
    <div className="space-y-5 border-t border-[#222] pt-5">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span
          className={cn(
            "inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-medium",
            scope.method === "llm" ? "bg-emerald-500/10 text-emerald-300" : "bg-amber-500/10 text-amber-300"
          )}
        >
          {scope.method === "llm" ? <Sparkles className="h-3 w-3" /> : <AlertTriangle className="h-3 w-3" />}
          {scope.method === "llm" ? "Parsed by the model" : "Pattern matching"}
        </span>
        <span className="text-[#777]">
          {scope.in_scope.length} in scope · {scope.out_of_scope.length} out of scope · {scope.rules.length} rules
        </span>
      </div>
      {scope.warning && <p className="text-xs text-amber-300/90">{scope.warning}</p>}

      <div>
        <div className="mb-2 flex items-center gap-3">
          <h3 className="text-sm font-semibold text-white">In scope</h3>
          {scannable.length > 0 && (
            <button
              type="button"
              className="text-xs text-[#888] hover:text-white"
              onClick={() =>
                onChange({
                  ...scope,
                  in_scope: scope.in_scope.map((a) => (a.scannable ? { ...a, selected: !allSelected } : a)),
                })
              }
            >
              {allSelected ? "Deselect all" : "Select all"}
            </button>
          )}
          <span className="text-xs text-[#555]">Checked assets become scan targets; all stay in scope.</span>
        </div>
        <div className="max-h-80 overflow-y-auto rounded-lg border border-[#222] scrollbar-thin">
          {scope.in_scope.length === 0 && <p className="p-3 text-xs text-[#666]">No in-scope assets found.</p>}
          {scope.in_scope.map((a, i) => (
            <label
              key={a.asset}
              className={cn(
                "flex items-center gap-3 border-b border-[#1a1a1a] px-3 py-2 last:border-0",
                a.scannable ? "cursor-pointer hover:bg-white/[0.03]" : "opacity-60"
              )}
              title={a.scannable ? undefined : "Strix cannot start from this kind of asset; it stays in scope."}
            >
              <input type="checkbox" checked={a.selected && a.scannable} disabled={!a.scannable} onChange={() => toggle(i)} />
              <span className="min-w-0 flex-1">
                <span className="block truncate font-mono text-xs text-white">{a.asset}</span>
                {a.note && <span className="block truncate text-[11px] text-[#666]">{a.note}</span>}
              </span>
              {a.kind === "wildcard" && <span className="text-[10px] text-[#666]">→ {a.target}</span>}
              <span className={cn("rounded px-1.5 py-0.5 text-[10px] font-medium", KIND_STYLE[a.kind] ?? KIND_STYLE.other)}>
                {a.kind}
              </span>
            </label>
          ))}
        </div>
      </div>

      {scope.out_of_scope.length > 0 && (
        <div>
          <h3 className="mb-2 text-sm font-semibold text-white">Out of scope</h3>
          <div className="flex flex-wrap gap-1.5">
            {scope.out_of_scope.map((o, i) => (
              <span
                key={`${o.asset}-${i}`}
                title={o.note ?? undefined}
                className="inline-flex items-center gap-1 rounded-md bg-red-500/10 px-2 py-1 font-mono text-[11px] text-red-300"
              >
                {o.asset}
                <button type="button" onClick={() => removeOut(i)} className="text-red-300/60 hover:text-red-200">
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
          </div>
        </div>
      )}

      {scope.rules.length > 0 && (
        <div>
          <h3 className="mb-2 text-sm font-semibold text-white">Program rules</h3>
          <ul className="space-y-1">
            {scope.rules.map((r, i) => (
              <li key={`${r}-${i}`} className="group flex items-start gap-2 text-xs text-[#bbb]">
                <span className="mt-1.5 h-1 w-1 flex-shrink-0 rounded-full bg-[#555]" />
                <span className="flex-1">{r}</span>
                <button type="button" onClick={() => removeRule(i)} className="opacity-0 group-hover:opacity-100 text-[#666] hover:text-red-400">
                  <X className="h-3 w-3" />
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function SkillsPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const [groups, setGroups] = useState<SkillGroup[] | null>(null);
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  useEffect(() => {
    fetchSkills()
      .then((d) => setGroups(d.groups))
      .catch(() => setGroups([]));
  }, []);
  const q = query.trim().toLowerCase();
  const filtered = (groups ?? [])
    .map((g) => ({
      ...g,
      skills: g.skills.filter(
        (s) => !q || s.id.toLowerCase().includes(q) || s.description.toLowerCase().includes(q)
      ),
    }))
    .filter((g) => g.skills.length > 0);
  const toggle = (id: string) => onChange(value.includes(id) ? value.filter((v) => v !== id) : [...value, id]);

  return (
    <div className="space-y-2">
      {value.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {value.map((id) => (
            <span key={id} className="inline-flex items-center gap-1 rounded-md bg-white/[0.08] px-2 py-1 font-mono text-[11px] text-white">
              {id}
              <button type="button" onClick={() => toggle(id)} className="text-[#888] hover:text-white">
                <X className="h-3 w-3" />
              </button>
            </span>
          ))}
        </div>
      )}
      <input
        value={query}
        onChange={(e) => {
          setQuery(e.target.value);
          setOpen(true);
        }}
        onFocus={() => setOpen(true)}
        placeholder={groups ? `Search ${groups.reduce((n, g) => n + g.skills.length, 0)} skills…` : "Loading skills…"}
        className={inputClass}
      />
      {open && groups && (
        <div className="max-h-72 overflow-y-auto rounded-lg border border-[#2a2a2a] bg-[#070707] scrollbar-thin">
          <div className="flex justify-end border-b border-[#1a1a1a] px-3 py-1">
            <button type="button" onClick={() => setOpen(false)} className="text-[11px] text-[#777] hover:text-white">
              Close
            </button>
          </div>
          {filtered.length === 0 && <p className="p-3 text-xs text-[#666]">No skills match.</p>}
          {filtered.map((g) => (
            <div key={g.category}>
              <div className="sticky top-0 bg-[#070707] px-3 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wide text-[#555]">
                {g.category}
              </div>
              {g.skills.map((s) => (
                <button
                  type="button"
                  key={s.id}
                  onClick={() => toggle(s.id)}
                  className={cn(
                    "flex w-full items-start gap-2 px-3 py-1.5 text-left hover:bg-white/[0.05]",
                    value.includes(s.id) && "bg-white/[0.06]"
                  )}
                >
                  <input type="checkbox" readOnly checked={value.includes(s.id)} className="mt-0.5" />
                  <span className="min-w-0 flex-1">
                    <span className="font-mono text-xs text-white">{s.name}</span>
                    {s.custom && <span className="ml-1.5 rounded bg-emerald-500/10 px-1 text-[9px] text-emerald-300">custom</span>}
                    <span className="block truncate text-[11px] text-[#666]">{s.description}</span>
                  </span>
                </button>
              ))}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function McpPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const [names, setNames] = useState<string[] | null>(null);
  useEffect(() => {
    fetchMcp()
      .then((d) => setNames(d.servers.map((s) => s.name)))
      .catch(() => setNames([]));
  }, []);
  if (!names || names.length === 0) return null;
  const toggle = (n: string) => onChange(value.includes(n) ? value.filter((v) => v !== n) : [...value, n]);
  return (
    <Field
      label="MCP servers"
      hint={value.length === 0 ? "None selected: the scan connects to all configured servers." : "Only the selected servers are connected."}
    >
      <div className="flex flex-wrap gap-2">
        {names.map((n) => (
          <button
            type="button"
            key={n}
            onClick={() => toggle(n)}
            className={cn(
              "rounded-lg border px-3 py-1.5 font-mono text-xs transition-colors",
              value.includes(n) ? "border-white/60 bg-white/[0.08] text-white" : "border-[#333] text-[#aaa] hover:border-[#555]"
            )}
          >
            {n}
          </button>
        ))}
      </div>
    </Field>
  );
}

export function Card({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn("rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5 space-y-5", className)}>
      {children}
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  // A div rather than a <label>: some fields hold several buttons, and a label
  // would forward clicks on its text to the first of them.
  return (
    <div className="space-y-1.5">
      <span className="block text-sm font-medium text-white">{label}</span>
      {children}
      {hint && <span className="block text-xs text-[#666]">{hint}</span>}
    </div>
  );
}
