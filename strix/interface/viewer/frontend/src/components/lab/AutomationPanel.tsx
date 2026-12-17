import { useEffect, useState } from "react";
import { Bot, ChevronDown } from "lucide-react";
import {
  fetchAutomation,
  saveAutomation,
  type AutoRule,
  type AutomationSettings,
} from "@/data/serverSource";
import { cn, formatTimeAgo } from "@/lib/utils";

const KIND_LABEL = { one_day: "1-day reproductions", zero_day: "0-day hunts" } as const;

/**
 * What the lab may start by itself. Off by default: the operator approves
 * suggestions by hand unless they say otherwise here.
 */
export default function AutomationPanel() {
  const [settings, setSettings] = useState<AutomationSettings | null>(null);
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchAutomation()
      .then(setSettings)
      .catch(() => setSettings(null));
  }, []);

  if (!settings) return null;

  const save = async (changes: Parameters<typeof saveAutomation>[0]) => {
    setError(null);
    const res = await saveAutomation(changes);
    if (res.ok) setSettings(res.settings);
    else setError(res.error);
  };
  const rule = (kind: "one_day" | "zero_day", changes: Partial<AutoRule>) =>
    void save({ auto_approve: { [kind]: changes } });

  const on = (["one_day", "zero_day"] as const).filter((k) => settings.auto_approve[k].enabled);
  const summary = on.length
    ? `Approves ${on.map((k) => KIND_LABEL[k]).join(" and ")} by itself`
    : "You approve every suggestion";
  const cap = settings.max_auto_runs ? `at most ${settings.max_auto_runs} lab run(s) at once` : "no cap on runs at once";

  return (
    <div className="rounded-xl border border-white/[0.08] bg-[#0a0a0a]">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2.5 px-4 py-3 text-left"
      >
        <Bot className="h-4 w-4 text-[#777]" />
        <span className="text-[13px] text-[#ededed]">On its own</span>
        <span className="min-w-0 flex-1 truncate text-[12px] text-[#777]">
          {summary} · {cap} · {settings.running} running now
        </span>
        <ChevronDown className={cn("h-4 w-4 text-[#777] transition-transform", open && "rotate-180")} />
      </button>
      {open && (
        <div className="animate-expand-in space-y-4 border-t border-white/[0.06] px-4 py-4">
          <label className="flex flex-wrap items-center gap-2 text-[13px] text-[#aaa]">
            Runs the lab starts by itself (watch, schedules, approvals) wait while
            <input
              type="number"
              min={0}
              max={32}
              defaultValue={settings.max_auto_runs}
              onBlur={(e) => {
                const value = Number(e.target.value);
                if (value !== settings.max_auto_runs) void save({ max_auto_runs: value });
              }}
              className="w-16 rounded-md border border-white/[0.1] bg-black px-2 py-1 text-[13px] text-white outline-none focus:border-white/30"
            />
            lab runs are going (0 = no cap). Your own scans never wait.
          </label>

          {(["one_day", "zero_day"] as const).map((kind) => {
            const r = settings.auto_approve[kind];
            return (
              <div key={kind} className="rounded-lg border border-white/[0.06] p-3">
                <label className="flex cursor-pointer items-center gap-2.5 text-[13px] text-[#ededed]">
                  <input
                    type="checkbox"
                    className="accent-[#34d399]"
                    checked={r.enabled}
                    onChange={(e) => rule(kind, { enabled: e.target.checked })}
                  />
                  Approve {KIND_LABEL[kind]} by itself
                  <span className="text-[12px] text-[#777]">
                    · {settings.approved_today[kind]} today
                  </span>
                </label>
                {r.enabled && (
                  <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-2 pl-6 text-[12.5px] text-[#aaa]">
                    <span className="flex items-center gap-1.5">
                      score at least
                      <input
                        type="number"
                        min={0}
                        max={500}
                        defaultValue={r.min_score}
                        onBlur={(e) => Number(e.target.value) !== r.min_score && rule(kind, { min_score: Number(e.target.value) })}
                        className="w-16 rounded-md border border-white/[0.1] bg-black px-2 py-0.5 text-white outline-none focus:border-white/30"
                      />
                    </span>
                    <span className="flex items-center gap-1.5">
                      at most
                      <input
                        type="number"
                        min={1}
                        max={50}
                        defaultValue={r.per_day}
                        onBlur={(e) => Number(e.target.value) !== r.per_day && rule(kind, { per_day: Number(e.target.value) })}
                        className="w-14 rounded-md border border-white/[0.1] bg-black px-2 py-0.5 text-white outline-none focus:border-white/30"
                      />
                      a day
                    </span>
                    {kind === "one_day" && (
                      <label className="flex cursor-pointer items-center gap-1.5">
                        <input
                          type="checkbox"
                          className="accent-[#34d399]"
                          checked={r.kev_only}
                          onChange={(e) => rule(kind, { kev_only: e.target.checked })}
                        />
                        only CVEs in CISA KEV
                      </label>
                    )}
                  </div>
                )}
              </div>
            );
          })}

          {settings.history.length > 0 && (
            <div className="space-y-1">
              <p className="text-[12px] font-medium text-[#777]">Approved by itself</p>
              {settings.history.slice(0, 6).map((h, i) => (
                <p key={h.at + i} className="truncate text-[12px] text-[#aaa]">
                  <span className="tabular-nums text-[#666]">{formatTimeAgo(h.at)}</span> · {h.what}
                  {h.ok ? "" : <span className="text-[#f87171]"> · failed: {h.error}</span>}
                </p>
              ))}
            </div>
          )}
          {error && <p className="text-[12px] text-[#f87171]">{error}</p>}
        </div>
      )}
    </div>
  );
}
