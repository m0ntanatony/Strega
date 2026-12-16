import { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, ArrowUpCircle, Check, ExternalLink, Loader2, RefreshCw } from "lucide-react";
import { fetchVersion, versionAction, type VersionStatus } from "@/data/serverSource";
import { cn, formatTimeAgo } from "@/lib/utils";
import { Card, Field, inputClass } from "@/components/web/LaunchScanView";

const MODES: { id: VersionStatus["config"]["mode"]; label: string; hint: string }[] = [
  { id: "off", label: "Off", hint: "Never contact GitHub." },
  { id: "check", label: "Check only", hint: "Look for updates every 6 hours; install with the button." },
  { id: "auto", label: "Install when idle", hint: "Also install an update between 03:00 and 06:00 when no scan runs." },
];

function short(sha?: string | null): string {
  return sha ? sha.slice(0, 12) : "unknown";
}

function commitUrl(repo: string | null | undefined, sha: string | null | undefined): string | null {
  return repo && sha && repo.startsWith("https://github.com/") ? `${repo}/commit/${sha}` : null;
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-1.5 text-sm">
      <span className="text-[#888]">{label}</span>
      <span className="min-w-0 truncate text-right text-[#ddd]">{children}</span>
    </div>
  );
}

/** Settings -> Version: what runs here, whether something newer exists, and updating. */
export default function VersionSettings() {
  const [status, setStatus] = useState<VersionStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"check" | "update" | "save" | null>(null);
  const [confirmScans, setConfirmScans] = useState<string[] | null>(null);
  const [showLog, setShowLog] = useState(false);
  // While an update runs the server restarts: keep asking until it answers again.
  const [waiting, setWaiting] = useState(false);
  const waitingRef = useRef(false);
  const startedFromRef = useRef<string | null>(null);

  const load = useCallback(async () => {
    try {
      const next = await fetchVersion(true);
      setStatus(next);
      setError(null);
      return next;
    } catch {
      if (!waitingRef.current) setError("Could not load version information.");
      return null;
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    const running = waiting || status?.updater.busy;
    if (!running) return;
    const timer = setInterval(async () => {
      const next = await load();
      if (next && !next.updater.busy) {
        waitingRef.current = false;
        setWaiting(false);
        // Back on a new version: load its UI too.
        if (next.updater.last?.state === "ok" && next.running.commit && next.running.commit !== startedFromRef.current) {
          window.location.reload();
        }
      }
    }, 2500);
    return () => clearInterval(timer);
  }, [waiting, status?.updater.busy, load]);

  const act = async (action: "check" | "update", body: Record<string, unknown> = {}) => {
    setBusy(action);
    setError(null);
    try {
      const res = await versionAction(action, body);
      if (res.status === 409 && action === "update") {
        setConfirmScans(res.data.scans ?? []);
        return;
      }
      if (!res.ok) {
        setError(res.data.error ?? "That did not work.");
        return;
      }
      setStatus(res.data);
      setConfirmScans(null);
      if (action === "update") {
        startedFromRef.current = status?.running.commit ?? null;
        waitingRef.current = true;
        setWaiting(true);
        setShowLog(true);
      }
    } catch {
      setError("The server did not answer.");
    } finally {
      setBusy(null);
    }
  };

  if (!status) {
    return error ? (
      <p className="text-sm text-red-300">{error}</p>
    ) : (
      <p className="flex items-center gap-2 text-sm text-[#888]">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading…
      </p>
    );
  }

  const { running, web, engine, updater, config } = status;
  const last = updater.last;
  const updating = waiting || updater.busy;
  const repoLabel = (config.repo ?? "").replace("https://github.com/", "");

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex items-center justify-between gap-3">
          <h2 className="text-base font-semibold text-white">This server</h2>
          {running.source === "checkout" && <span className="text-xs text-[#777]">Running from a checkout</span>}
        </div>
        <div className="divide-y divide-[#1c1c1c]">
          <Row label="Strega (web)">
            {commitUrl(running.repo ?? config.repo, running.commit) ? (
              <a
                href={commitUrl(running.repo ?? config.repo, running.commit)!}
                target="_blank"
                rel="noreferrer"
                className="font-mono text-sky-300 hover:underline"
              >
                {short(running.commit)}
              </a>
            ) : (
              <span className="font-mono">{short(running.commit)}</span>
            )}
            {running.built_at && <span className="text-[#777]"> · built {formatTimeAgo(running.built_at)}</span>}
          </Row>
          <Row label="Strix engine">
            <span className="font-mono">{running.engine_version}</span>
          </Row>
          <Row label="Sandbox image">
            <span className="font-mono text-xs">{running.sandbox_image}</span>
          </Row>
        </div>
      </Card>

      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white">Updates</h2>
            <p className="mt-0.5 text-xs text-[#777]">
              {status.checked_at ? `Checked ${formatTimeAgo(status.checked_at)}` : "Not checked yet"}
              {config.mode === "off" && " · automatic checks are off"}
            </p>
          </div>
          <button
            onClick={() => void act("check")}
            disabled={busy !== null}
            className="flex items-center gap-2 rounded-lg border border-[#333] px-3 py-1.5 text-sm text-[#ccc] hover:border-[#555] hover:text-white disabled:opacity-50"
          >
            <RefreshCw className={cn("h-3.5 w-3.5", busy === "check" && "animate-spin")} /> Check now
          </button>
        </div>

        {status.errors.length > 0 && (
          <ul className="space-y-1 rounded-lg border border-amber-500/20 bg-amber-500/[0.06] px-3 py-2 text-xs text-amber-200/90">
            {status.errors.map((e) => (
              <li key={e}>{e}</li>
            ))}
          </ul>
        )}

        {/* strix web: the repository this server updates from. */}
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-sm">
            <span className="font-medium text-white">Strega</span>
            {repoLabel && <span className="font-mono text-xs text-[#777]">{repoLabel}@{config.branch}</span>}
          </div>
          {web.head == null ? (
            <p className="text-sm text-[#888]">{config.repo ? "Newest commit unknown: check now." : "Set the repository below to look for updates."}</p>
          ) : web.update_available ? (
            <div className="space-y-2">
              <p className="flex items-center gap-2 text-sm text-sky-300">
                <ArrowUpCircle className="h-4 w-4" />
                {web.ahead_by ? `${web.ahead_by} newer commit${web.ahead_by === 1 ? "" : "s"}` : "A newer version"} available
                <span className="font-mono text-xs text-[#777]">→ {short(web.head)}</span>
              </p>
              {web.commits && web.commits.length > 0 && (
                <ul className="max-h-48 space-y-1 overflow-y-auto rounded-lg border border-[#1f1f1f] bg-black/40 px-3 py-2">
                  {web.commits.map((c) => (
                    <li key={c.sha} className="flex gap-2 text-xs">
                      <span className="font-mono text-[#666]">{c.sha.slice(0, 7)}</span>
                      <span className="min-w-0 truncate text-[#ccc]">{c.title}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : web.relation === "behind" ? (
            <p className="text-sm text-[#888]">This server runs a build newer than {config.branch}.</p>
          ) : (
            <p className="flex items-center gap-2 text-sm text-emerald-300/90">
              <Check className="h-4 w-4" /> Up to date
            </p>
          )}
        </div>

        {/* The engine: usestrix/strix releases, merged into the repository by its CI. */}
        <div className="space-y-1.5 border-t border-[#1c1c1c] pt-4">
          <div className="flex items-center gap-2 text-sm">
            <span className="font-medium text-white">Strix engine</span>
            <span className="font-mono text-xs text-[#777]">usestrix/strix releases</span>
          </div>
          {engine.latest ? (
            <p className="text-sm text-[#bbb]">
              Latest release{" "}
              {engine.url ? (
                <a href={engine.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-mono text-sky-300 hover:underline">
                  {engine.latest} <ExternalLink className="h-3 w-3" />
                </a>
              ) : (
                <span className="font-mono">{engine.latest}</span>
              )}
              {engine.published_at && <span className="text-[#777]"> · {formatTimeAgo(engine.published_at)}</span>}
              {" — "}
              {!engine.update_available ? (
                <span className="text-emerald-300/90">this server runs it</span>
              ) : engine.in_repo ? (
                <span className="text-sky-300">merged into {repoLabel || "the repository"}: update to get it</span>
              ) : (
                <span className="text-amber-200/90">
                  not merged into {repoLabel || "the repository"} yet (its engine-release-sync workflow merges it)
                </span>
              )}
            </p>
          ) : (
            <p className="text-sm text-[#888]">Latest release unknown: check now.</p>
          )}
        </div>

        <div className="space-y-3 border-t border-[#1c1c1c] pt-4">
          {!updater.available ? (
            <p className="text-xs text-[#888]">
              Updating from here needs a git checkout or the docker compose deployment (deploy/web): {updater.reason}
            </p>
          ) : confirmScans ? (
            <div className="space-y-2 rounded-lg border border-amber-500/25 bg-amber-500/[0.06] p-3">
              <p className="flex items-center gap-2 text-sm text-amber-200">
                <AlertTriangle className="h-4 w-4" />
                {confirmScans.length} scan{confirmScans.length === 1 ? " is" : "s are"} running. Updating restarts the server and stops {confirmScans.length === 1 ? "it" : "them"}; stopped scans can be resumed.
              </p>
              <div className="flex gap-2">
                <button
                  onClick={() => void act("update", { stop_scans: true })}
                  disabled={busy !== null}
                  className="rounded-lg bg-amber-500/90 px-3 py-1.5 text-sm font-medium text-black hover:bg-amber-400 disabled:opacity-50"
                >
                  Stop scans and update
                </button>
                <button onClick={() => setConfirmScans(null)} className="rounded-lg px-3 py-1.5 text-sm text-[#aaa] hover:text-white">
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <button
                onClick={() => void act("update")}
                disabled={busy !== null || updating || !config.repo}
                className={cn(
                  "flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium disabled:opacity-50",
                  web.update_available ? "bg-sky-500 text-black hover:bg-sky-400" : "border border-[#333] text-[#ccc] hover:border-[#555] hover:text-white"
                )}
              >
                {updating ? <Loader2 className="h-4 w-4 animate-spin" /> : <ArrowUpCircle className="h-4 w-4" />}
                {updating ? "Updating…" : "Update now"}
              </button>
              <span className="text-xs text-[#777]">
                {updater.mode === "checkout"
                  ? `Pulls ${config.branch} into ${updater.checkout ?? "the checkout"} and restarts the server. The UI is back in seconds.`
                  : `Pulls ${config.branch} into ${updater.checkout ?? "the checkout"} and rebuilds the container. The UI is back in a few minutes.`}
              </span>
            </div>
          )}
          {error && <p className="text-sm text-red-300">{error}</p>}
          {updating && waiting && (
            <p className="text-xs text-[#888]">Waiting for the server to come back…</p>
          )}
        </div>
      </Card>

      {last && (
        <Card>
          <div className="flex items-center justify-between gap-3">
            <h2 className="text-base font-semibold text-white">Last update</h2>
            <button onClick={() => setShowLog((v) => !v)} className="text-xs text-[#888] hover:text-white">
              {showLog ? "Hide log" : "Show log"}
            </button>
          </div>
          <p className="text-sm">
            <span
              className={cn(
                "font-medium",
                last.state === "ok" ? "text-emerald-300" : last.state === "running" ? "text-sky-300" : "text-red-300"
              )}
            >
              {last.state === "ok" ? "Updated" : last.state === "running" ? `Running: ${last.step ?? ""}` : last.state === "lost" ? "Interrupted" : "Failed"}
            </span>
            <span className="text-[#888]">
              {" "}
              {short(last.from)} → {short(last.to ?? last.target)}
              {last.started_at && ` · ${formatTimeAgo(last.started_at)}`}
              {last.reason === "automatic" && " · automatic"}
            </span>
          </p>
          {last.error && <p className="text-sm text-red-300/90">{last.error}. The running version was kept.</p>}
          {showLog && (
            <pre className="max-h-80 overflow-auto rounded-lg border border-[#1f1f1f] bg-black p-3 font-mono text-[11px] leading-relaxed text-[#aaa]">
              {status.log || "No output."}
            </pre>
          )}
        </Card>
      )}

      <UpdateSettings config={config} onSaved={setStatus} />
    </div>
  );
}

function UpdateSettings({
  config,
  onSaved,
}: {
  config: VersionStatus["config"];
  onSaved: (status: VersionStatus) => void;
}) {
  const [mode, setMode] = useState(config.mode);
  const [repo, setRepo] = useState(config.repo ?? "");
  const [branch, setBranch] = useState(config.branch);
  const [token, setToken] = useState("");
  const [clearToken, setClearToken] = useState(false);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  const dirty =
    mode !== config.mode || repo !== (config.repo ?? "") || branch !== config.branch || token !== "" || clearToken;

  const save = async () => {
    setSaving(true);
    setMessage(null);
    const values: Record<string, unknown> = { mode, repo, branch };
    if (token) values.token = token;
    else if (clearToken) values.token = "";
    try {
      const res = await versionAction("config", { values });
      if (!res.ok) {
        setMessage({ ok: false, text: res.data.error ?? "Not saved." });
        return;
      }
      onSaved(res.data);
      setToken("");
      setClearToken(false);
      setRepo(res.data.config.repo ?? "");
      setMessage({ ok: true, text: "Saved." });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <h2 className="text-base font-semibold text-white">Update settings</h2>
      <Field label="Automatic updates">
        <div className="grid gap-2 sm:grid-cols-3" role="radiogroup" aria-label="Automatic updates">
          {MODES.map((m) => (
            <button
              key={m.id}
              role="radio"
              aria-checked={mode === m.id}
              onClick={() => setMode(m.id)}
              className={cn(
                "rounded-lg border px-3 py-2 text-left transition-colors",
                mode === m.id ? "border-sky-500/60 bg-sky-500/[0.08]" : "border-[#2a2a2a] hover:border-[#444]"
              )}
            >
              <span className="block text-sm font-medium text-white">{m.label}</span>
              <span className="block text-[11px] leading-snug text-[#888]">{m.hint}</span>
            </button>
          ))}
        </div>
      </Field>
      <div className="grid gap-4 sm:grid-cols-[1fr_10rem]">
        <Field label="Repository" hint="The Strega repository this server updates from (https URL or owner/name).">
          <input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="owner/strix-web" className={inputClass} />
        </Field>
        <Field label="Branch">
          <input value={branch} onChange={(e) => setBranch(e.target.value)} className={inputClass} />
        </Field>
      </div>
      <Field label="GitHub token" hint="Only for a private repository: read access to its contents. Stored on the server, never shown again.">
        <div className="flex gap-2">
          <input
            type="password"
            value={token}
            onChange={(e) => {
              setToken(e.target.value);
              setClearToken(false);
            }}
            placeholder={clearToken ? "Will be removed" : config.token_set ? "Set (type to replace)" : "Not set"}
            autoComplete="off"
            className={inputClass}
          />
          {config.token_set && !clearToken && (
            <button onClick={() => { setClearToken(true); setToken(""); }} className="flex-shrink-0 rounded-lg border border-[#333] px-3 text-sm text-[#aaa] hover:text-white">
              Remove
            </button>
          )}
        </div>
      </Field>
      <div className="flex items-center gap-3">
        <button
          onClick={() => void save()}
          disabled={!dirty || saving}
          className="rounded-lg bg-white px-4 py-2 text-sm font-semibold text-black hover:bg-[#ddd] disabled:opacity-40"
        >
          {saving ? "Saving…" : "Save"}
        </button>
        {message && <span className={cn("text-sm", message.ok ? "text-emerald-300" : "text-red-300")}>{message.text}</span>}
      </div>
    </Card>
  );
}
