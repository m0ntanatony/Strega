import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { useUrlParam } from "@/lib/urlState";
import {
  AlertTriangle,
  ArrowLeft,
  Boxes,
  Bug,
  Eye,
  FileCode2,
  GitBranch,
  ListChecks,
  Loader2,
  Play,
  BookOpen,
  KeyRound,
  Package,
  RefreshCw,
  Rocket,
  Search,
  Server,
  Upload,
  Settings2,
  Pin,
  PinOff,
  Sparkles,
  Square,
  Trash2,
} from "lucide-react";
import {
  checkLabWatch,
  clearLabOob,
  fetchLabCampaigns,
  fetchLabMemory,
  fetchLabOob,
  forgetLabMemory,
  startLabCampaign,
  stopLabCampaign,
  addLabDocUrl,
  addLabVersion,
  deleteLabDist,
  describeLabDist,
  deleteLabDoc,
  deleteLabKeyFile,
  fetchLabDistFromUrl,
  saveLabKeyFile,
  saveLabNotes,
  deployLab,
  fetchLabCompose,
  fetchLabHosts,
  fetchLabDeployLog,
  fetchLabProject,
  fetchLabRefs,
  fetchLabSetup,
  labProjectAction,
  launchLab,
  resolveLabAdvisory,
  setLabWatch,
  startLabSetup,
  stopLabSetup,
  pinLab,
  teardownLab,
  updateLabProject,
  uploadLabDist,
  fetchLabInbox,
  importLabDist,
  type InboxFile,
  type UploadProgress,
  uploadLabDoc,
  uploadLabKey,
  type LabAdvisory,
  type LabCampaign,
  type LabMemory,
  type LabOob,
  type LabComposeCandidate,
  type LabDeployMode,
  type LabDeployment,
  type LabHost,
  type LabDisk,
  type LabDist,
  type LabVersionDetails,
  type LabProject,
  type LabRef,
  type LabSoftware,
  type LabRun,
  type LabSetupStatus,
} from "@/data/serverSource";
import { inputClass } from "@/components/web/LaunchScanView";
import { cn } from "@/lib/utils";
import { Badge, DiskWarning, formatBytes } from "./LabView";

const PHASED_KEY = "strega.lab.phased";

type Tab = "setup" | "one_day" | "zero_day" | "watch" | "runs";
const TAB_IDS: readonly Tab[] = ["setup", "one_day", "zero_day", "watch", "runs"];

const TABS: { id: Tab; label: string; icon: typeof Bug }[] = [
  { id: "setup", label: "Setup", icon: Settings2 },
  { id: "one_day", label: "1-day", icon: Bug },
  { id: "zero_day", label: "0-day", icon: Search },
  { id: "watch", label: "Watch", icon: Eye },
  { id: "runs", label: "Runs", icon: ListChecks },
];

const KIND_LABEL: Record<string, string> = {
  one_day: "1-day",
  zero_day: "0-day",
  watch_diff: "commit review",
  silent_fix: "silent fix",
};

interface Refs {
  default_branch: string | null;
  tags: LabRef[];
  branches: LabRef[];
}

export default function LabProjectView({
  id,
  onBack,
  onOpenRun,
  onLaunched,
  onDeleted,
}: {
  id: string;
  onBack: () => void;
  onOpenRun: (run: string) => void;
  onLaunched: (run: string) => void;
  onDeleted: () => void;
}) {
  const [project, setProject] = useState<LabProject | null>(null);
  const [runs, setRuns] = useState<LabRun[]>([]);
  const [disk, setDisk] = useState<LabDisk | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [tab, setTab] = useUrlParam<Tab>("labtab", "setup", TAB_IDS);
  const [refs, setRefs] = useState<Refs | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const data = await fetchLabProject(id);
      setProject(data.project);
      setRuns(data.runs);
      setDisk(data.disk);
      setLoadError(null);
    } catch {
      setLoadError("Could not load this project.");
    }
  }, [id]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 3000);
    return () => window.clearInterval(timer);
  }, [load]);

  const ready = project?.state === "ready";
  useEffect(() => {
    if (!ready) return;
    fetchLabRefs(id)
      .then(setRefs)
      .catch(() => setRefs(null));
  }, [id, ready]);

  const act = async (label: string, fn: () => Promise<{ ok: boolean; error?: string }>) => {
    setBusy(label);
    setActionError(null);
    const res = await fn();
    setBusy(null);
    if (!res.ok) setActionError((res as { error: string }).error);
    void load();
    return res.ok;
  };

  if (!project) {
    return (
      <div className="space-y-4">
        <BackButton onBack={onBack} />
        {loadError ? <p className="text-sm text-red-400">{loadError}</p> : <Loader2 className="h-5 w-5 animate-spin text-[#666]" />}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <BackButton onBack={onBack} />
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <h1 className="truncate text-2xl font-semibold text-white">{project.name}</h1>
          <a
            href={project.repo_url.startsWith("https://") ? project.repo_url : undefined}
            target="_blank"
            rel="noreferrer"
            className="font-mono text-sm text-[#888] hover:text-white"
          >
            {project.repo_url}
          </a>
        </div>
        <div className="flex flex-wrap gap-2">
          <SmallButton
            onClick={() => void act("fetch", () => labProjectAction("fetch", id))}
            disabled={!ready || busy !== null}
            busy={busy === "fetch"}
            icon={RefreshCw}
          >
            Fetch updates
          </SmallButton>
          <SmallButton
            tone="danger"
            onClick={async () => {
              if (!window.confirm(`Delete ${project.name}, its clone and checkouts? Runs are kept.`)) return;
              if (await act("delete", () => labProjectAction("delete", id))) onDeleted();
            }}
            disabled={busy !== null}
            busy={busy === "delete"}
            icon={Trash2}
          >
            Delete
          </SmallButton>
        </div>
      </div>

      <DiskWarning disk={disk} />
      {actionError && <ErrorBox>{actionError}</ErrorBox>}

      {project.state === "cloning" && (
        <div className="flex items-center gap-2 rounded-lg border border-white/[0.08] px-3 py-2 text-sm text-[#aaa]">
          <Loader2 className="h-4 w-4 animate-spin" /> Cloning the repository (history only; files download on demand)…
        </div>
      )}
      {project.state === "error" && (
        <ErrorBox>
          Clone failed: {project.error}{" "}
          <button className="underline" onClick={() => void act("reclone", () => labProjectAction("reclone", id))}>
            Try again
          </button>
        </ErrorBox>
      )}

      <div className="flex gap-1 border-b border-white/[0.08]" role="tablist">
        {TABS.map((t) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={cn(
              "-mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm transition-colors",
              tab === t.id ? "border-white text-white" : "border-transparent text-[#888] hover:text-white"
            )}
          >
            <t.icon className="h-4 w-4" />
            {t.label}
            {t.id === "runs" && runs.length > 0 && <span className="text-[11px] text-[#666]">{runs.length}</span>}
          </button>
        ))}
      </div>

      {!ready && tab !== "runs" ? (
        <p className="text-sm text-[#666]">Available once the repository is cloned.</p>
      ) : tab === "setup" ? (
        <SetupTab project={project} refs={refs} reload={load} />
      ) : tab === "one_day" ? (
        project.kind === "product" ? (
          <VendorOneDayTab project={project} refs={refs} onLaunched={onLaunched} />
        ) : (
          <OneDayTab project={project} refs={refs} onLaunched={onLaunched} />
        )
      ) : tab === "zero_day" ? (
        <ZeroDayTab project={project} refs={refs} onLaunched={onLaunched} />
      ) : tab === "watch" ? (
        <WatchTab project={project} refs={refs} reload={load} onOpenRun={onOpenRun} />
      ) : (
        <RunsTab runs={runs} onOpenRun={onOpenRun} />
      )}
    </div>
  );
}

// -- Setup ------------------------------------------------------------------------

/** The three kinds, in the order the hunt falls back through them. */
const SOFTWARE_KINDS: { value: LabSoftware; label: string; hint: string }[] = [
  { value: "service", label: "Service", hint: "Deployed and tested over HTTP." },
  { value: "library", label: "Library", hint: "Linked or imported by other code." },
  { value: "local", label: "Local binary", hint: "Run on a host, often setuid." },
];

/**
 * What kind of software this project is: what the classification decided, and
 * the operator's override of it.
 *
 * The kind decides how a hunt reaches the software at all, so it is the first
 * thing Setup asks. A choice saves at once rather than waiting for the Save
 * below it, which belongs to the deployment recipe and means nothing for the
 * two kinds that are never deployed.
 */
function SoftwareCard({ project, reload }: { project: LabProject; reload: () => Promise<void> }) {
  // Every project made before the lab knew about kinds has no value at all.
  const chosen: LabSoftware = project.software ?? "service";
  const [saving, setSaving] = useState<LabSoftware | null>(null);
  const [error, setError] = useState<string | null>(null);
  const labelId = useId();

  const choose = async (value: LabSoftware) => {
    if (value === chosen || saving) return;
    setSaving(value);
    setError(null);
    const res = await updateLabProject(project.id, { software: value });
    if (!res.ok) setError(res.error);
    await reload();
    setSaving(null);
  };

  const move = (e: KeyboardEvent<HTMLElement>, at: number) => {
    const step = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const next = SOFTWARE_KINDS[(at + step + SOFTWARE_KINDS.length) % SOFTWARE_KINDS.length];
    const group = (e.currentTarget as HTMLElement).parentElement;
    (group?.querySelector(`[data-software="${next.value}"]`) as HTMLElement | null)?.focus();
    void choose(next.value);
  };

  return (
    <Card title="Software" icon={Boxes}>
      <span id={labelId} className="sr-only">
        Software
      </span>
      <div role="radiogroup" aria-labelledby={labelId} className="flex flex-wrap gap-2">
        {SOFTWARE_KINDS.map((kind, at) => {
          const picked = kind.value === chosen;
          return (
            <button
              key={kind.value}
              type="button"
              role="radio"
              aria-checked={picked}
              tabIndex={picked ? 0 : -1}
              data-software={kind.value}
              onClick={() => void choose(kind.value)}
              onKeyDown={(e) => move(e, at)}
              className={cn(
                "flex-1 rounded-lg border px-3 py-2 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#a99bd1]",
                picked ? "border-white/40 bg-white/[0.08]" : "border-white/[0.1] hover:bg-white/[0.04]"
              )}
            >
              <span className="flex items-center gap-1.5 text-sm font-medium text-white">
                {kind.label}
                {saving === kind.value && <Loader2 className="h-3.5 w-3.5 animate-spin text-[#888]" />}
              </span>
              <span className="block text-[12px] text-[#777]">{kind.hint}</span>
            </button>
          );
        })}
      </div>
      <p className="text-[12px] text-[#777]">
        A service is deployed and tested over HTTP, the way the lab has always worked. A library and a local binary
        cannot be deployed, so a hunt builds a <span className="text-[#aaa]">bench</span> inside the scan&apos;s own
        sandbox instead: the vulnerable build and the fixed build side by side, plus — for a library — a small consumer
        app that really uses it, to attack through.
      </p>
      {error && <ErrorBox>{error}</ErrorBox>}
    </Card>
  );
}

/** How this software is installed: the notes, the vendor's docs, the licence. */
function InstallCard({ project, reload }: { project: LabProject; reload: () => Promise<void> }) {
  const [notes, setNotes] = useState(project.install_notes ?? "");
  const [savingNotes, setSavingNotes] = useState(false);
  const [savedAt, setSavedAt] = useState<number | null>(null);
  const [url, setUrl] = useState("");
  const [fetching, setFetching] = useState<"doc" | "dist" | null>(null);
  const [keyPath, setKeyPath] = useState("");
  const [keyText, setKeyText] = useState("");
  const [savingKey, setSavingKey] = useState(false);
  const keyInput = useRef<HTMLInputElement | null>(null);
  const [error, setError] = useState<string | null>(null);
  const docInput = useRef<HTMLInputElement | null>(null);
  const docs = project.docs ?? [];
  const keys = project.key_files ?? [];

  const run = async (what: "doc" | "dist") => {
    if (!url.trim()) return;
    setFetching(what);
    setError(null);
    const res =
      what === "doc"
        ? await addLabDocUrl(project.id, url.trim())
        : await fetchLabDistFromUrl(project.id, url.trim());
    setFetching(null);
    if (!res.ok) setError(res.error);
    else {
      setUrl("");
      await reload();
    }
  };

  return (
    <Card title="How it is installed" icon={BookOpen}>
      <p className="max-w-3xl text-[12px] leading-relaxed text-[#888]">
        Vendor software installs by instructions, not by a command: download this build, put the
        licence there, run the installer with these flags. Tell the setup agent that here &mdash;
        what each file is for, what to run, which port it answers on &mdash; and it works from your
        words instead of guessing. Point the lab at the vendor&apos;s documentation as well, if
        there is any. What the vendor wrote is read as material, never as instructions to the
        model.
      </p>

      <Field label="Your own notes on installing it">
        <textarea
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          rows={5}
          spellCheck={false}
          placeholder={
            "It installs from the vendor's own repository: install.sh reads the key from\nrepo-key.txt and the version from --version, then listens on 8080.\nAdmin login: admin / the password in ADMIN_PASSWORD."
          }
          className={cn(inputClass, "font-mono text-[12px] leading-relaxed")}
        />
      </Field>
      <div className="flex items-center gap-3">
        <button
          onClick={async () => {
            setSavingNotes(true);
            const res = await saveLabNotes(project.id, notes);
            setSavingNotes(false);
            if (!res.ok) setError(res.error);
            else {
              setSavedAt(Date.now());
              await reload();
            }
          }}
          disabled={savingNotes}
          className="inline-flex items-center gap-2 rounded-lg border border-white/20 px-3 py-1.5 text-[13px] text-white hover:bg-white/[0.06] disabled:opacity-40"
        >
          {savingNotes ? "Saving…" : "Save notes"}
        </button>
        {savedAt !== null && !savingNotes && <span className="text-[12px] text-[#666]">Saved.</span>}
      </div>

      <div className="h-px bg-white/[0.06]" />

      <Field label="Documentation, or the download the vendor publishes">
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://vendor.example/docs/install"
            className={cn(inputClass, "font-mono sm:flex-1")}
          />
          <button
            onClick={() => void run("doc")}
            disabled={fetching !== null || !url.trim()}
            className="whitespace-nowrap rounded-lg border border-white/20 px-3 py-1.5 text-[13px] text-white hover:bg-white/[0.06] disabled:opacity-40"
          >
            {fetching === "doc" ? "Reading…" : "Read as docs"}
          </button>
          <button
            onClick={() => void run("dist")}
            disabled={fetching !== null || !url.trim()}
            className="whitespace-nowrap rounded-lg border border-white/20 px-3 py-1.5 text-[13px] text-white hover:bg-white/[0.06] disabled:opacity-40"
          >
            {fetching === "dist" ? "Downloading…" : "Download as a version"}
          </button>
          <button
            onClick={() => docInput.current?.click()}
            className="whitespace-nowrap rounded-lg border border-white/20 px-3 py-1.5 text-[13px] text-white hover:bg-white/[0.06]"
          >
            Upload a document
          </button>
        </div>
      </Field>
      <input
        ref={docInput}
        type="file"
        className="hidden"
        onChange={async (e) => {
          const file = e.target.files?.[0];
          if (!file) return;
          setError(null);
          const res = await uploadLabDoc(project.id, file);
          if (!res.ok) setError(res.error);
          else await reload();
          if (docInput.current) docInput.current.value = "";
        }}
      />

      {docs.length > 0 && (
        <div className="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08]">
          {docs.map((doc) => (
            <div key={doc.id} className="flex items-center justify-between gap-3 px-3 py-2">
              <div className="min-w-0">
                <div className="truncate text-[13px] text-[#ededed]">{doc.title}</div>
                <div className="truncate text-[11px] tabular-nums text-[#666]">
                  {doc.origin} · {doc.chars.toLocaleString()} characters
                </div>
              </div>
              <button
                onClick={async () => {
                  const res = await deleteLabDoc(project.id, doc.id);
                  if (!res.ok) setError(res.error);
                  else await reload();
                }}
                className="shrink-0 text-[12px] text-[#777] hover:text-red-400"
              >
                Remove
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="h-px bg-white/[0.06]" />

      <Field label="Licence or key material">
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
          <button
            onClick={() => keyInput.current?.click()}
            disabled={savingKey}
            className="h-fit whitespace-nowrap rounded-lg border border-white/20 px-3 py-1.5 text-[13px] text-white hover:bg-white/[0.06] disabled:opacity-40"
          >
            {savingKey ? "Keeping…" : "Upload a file"}
          </button>
          <span className="text-[12px] text-[#666]">or paste a short one</span>
          <input
            value={keyPath}
            onChange={(e) => setKeyPath(e.target.value)}
            placeholder="licence.xml"
            spellCheck={false}
            aria-label="Name of the key file"
            className={cn(inputClass, "font-mono sm:w-48")}
          />
          <textarea
            value={keyText}
            onChange={(e) => setKeyText(e.target.value)}
            rows={1}
            spellCheck={false}
            placeholder="Paste the key or licence"
            aria-label="The key or licence"
            className={cn(inputClass, "font-mono text-[12px] sm:w-72 sm:flex-1")}
          />
          <button
            onClick={async () => {
              setSavingKey(true);
              setError(null);
              const res = await saveLabKeyFile(project.id, keyPath.trim(), keyText);
              setSavingKey(false);
              if (!res.ok) setError(res.error);
              else {
                setKeyPath("");
                setKeyText("");
                await reload();
              }
            }}
            disabled={savingKey || !keyPath.trim() || !keyText.trim()}
            className="h-fit whitespace-nowrap rounded-lg border border-white/20 px-3 py-1.5 text-[13px] text-white hover:bg-white/[0.06] disabled:opacity-40"
          >
            Keep it
          </button>
        </div>
      </Field>
      <input
        ref={keyInput}
        type="file"
        multiple
        className="hidden"
        onChange={async (e) => {
          const files = Array.from(e.target.files ?? []);
          if (!files.length) return;
          setSavingKey(true);
          setError(null);
          for (const file of files) {
            const res = await uploadLabKey(project.id, file);
            if (!res.ok) setError(res.error);
          }
          setSavingKey(false);
          await reload();
          if (keyInput.current) keyInput.current.value = "";
        }}
      />
      <p className="text-[11px] text-[#666]">
        For a licence or a repository key. Kept as it was sent, written into every slot at
        deploy, and nowhere else: not into the compose document, not into the deploy log, and
        never shown here again. The setup agent is given the file&apos;s path, to hand it to the
        installer, and cannot read what it holds &mdash; so the installer itself does not belong
        here. Put it under Versions, or upload it as a document.
      </p>
      {keys.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {keys.map((key) => (
            <span
              key={key.path}
              className="inline-flex items-center gap-2 rounded-lg border border-white/[0.08] bg-white/[0.02] px-2.5 py-1 font-mono text-[12px] text-[#aaa]"
            >
              <KeyRound className="h-3 w-3 text-amber-400" />
              {key.path}
              <button
                onClick={async () => {
                  const res = await deleteLabKeyFile(project.id, key.path);
                  if (!res.ok) setError(res.error);
                  else await reload();
                }}
                className="text-[#666] hover:text-red-400"
              >
                ×
              </button>
            </span>
          ))}
        </div>
      )}

      {error && <div className="text-[12px] text-red-400">{error}</div>}
    </Card>
  );
}

/** "4m 10s", "1h 05m": time left on an upload. */
function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`;
}

/**
 * Versions of a vendor build that are not image tags: a file the vendor ships, or a name with
 * instructions. One installer often installs several versions, which is why a version says which
 * one it is and how to install it -- the setup agent reads that for every version.
 */
function DistCard({ project, reload }: { project: LabProject; reload: () => Promise<void> }) {
  const input = useRef<HTMLInputElement | null>(null);
  const inputSize = useRef(0);
  const [version, setVersion] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<UploadProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [inbox, setInbox] = useState<{ dir: string; files: InboxFile[] } | null>(null);
  const [importing, setImporting] = useState<string | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const dists = Object.values(project.dists ?? {});
  const details = (): LabVersionDetails => ({
    ...(version.trim() ? { version: version.trim() } : {}),
    ...(note.trim() ? { note: note.trim() } : {}),
  });

  const loadInbox = useCallback(() => {
    fetchLabInbox().then(setInbox, () => setInbox(null));
  }, []);
  useEffect(loadInbox, [loadInbox]);

  const settled = async (res: { ok: boolean; error?: string }) => {
    if (!res.ok) setError(res.error ?? null);
    else {
      setVersion("");
      setNote("");
      await reload();
    }
  };

  const send = async (file: File) => {
    setBusy(true);
    setError(null);
    setProgress(null);
    await settled(await uploadLabDist(project.id, file, setProgress, details()));
    setBusy(false);
    setProgress(null);
    if (input.current) input.current.value = "";
  };

  const take = async (name: string) => {
    setImporting(name);
    setError(null);
    await settled(await importLabDist(project.id, name, details()));
    setImporting(null);
    loadInbox();
  };

  const add = async () => {
    setBusy(true);
    setError(null);
    await settled(await addLabVersion(project.id, version.trim(), note.trim()));
    setBusy(false);
  };

  const save = async (id: string) => {
    const res = await describeLabDist(project.id, id, draft.trim());
    if (!res.ok) setError(res.error);
    else {
      setEditing(null);
      await reload();
    }
  };

  const pct = Math.round((progress?.fraction ?? 0) * 100);
  const left =
    progress && progress.rate > 0 && progress.fraction < 1
      ? ((1 - progress.fraction) * (inputSize.current || 0)) / progress.rate
      : 0;
  const buttonClass =
    "inline-flex flex-shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-lg border px-4 py-2 text-sm disabled:opacity-40";

  return (
    <Card title="Versions" icon={Package}>
      <p className="max-w-3xl text-[12px] leading-relaxed text-[#888]">
        Software that ships as a download rather than an image: the vendor&apos;s{" "}
        <span className="font-mono text-[#aaa]">.tar.gz</span> or{" "}
        <span className="font-mono text-[#aaa]">.zip</span>, or only an installer script and a key
        for its repository. An archive is unpacked into its own slot and any other file is put
        there as it is; a version can also be a name and your instructions alone. Each slot runs
        one version, and &ldquo;Set up with AI&rdquo; works out how to run all of them from the
        first. A key or licence is not a version: the agent is shown a version&rsquo;s files, so
        keep those under &ldquo;How it is installed&rdquo;.
      </p>

      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="Version" hint="Such as 4.1.0. Left empty, the file's name is the version.">
          <input
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            placeholder="4.1.0"
            spellCheck={false}
            className={cn(inputClass, "font-mono")}
          />
        </Field>
        <Field
          label="What the setup agent should know about this version"
          className="sm:col-span-2"
          hint="Which release it is, what to run, and where it reads its key."
        >
          <textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            rows={3}
            spellCheck={false}
            placeholder={
              "The vulnerable release. Run install.sh --version 4.1.0; it reads its\nrepository key from repo-key.txt and listens on 8080."
            }
            className={cn(inputClass, "font-mono text-[12px] leading-relaxed")}
          />
        </Field>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <input
          ref={input}
          type="file"
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) {
              inputSize.current = file.size;
              void send(file);
            }
          }}
        />
        <button
          onClick={() => input.current?.click()}
          disabled={busy || !!importing}
          className={cn(buttonClass, "border-white/20 text-white hover:bg-white/[0.06]")}
        >
          <Upload className="h-3.5 w-3.5" />
          {!busy
            ? "Upload a file as this version"
            : progress?.phase === "checking"
              ? "Taking it in…"
              : `Sending ${pct}%`}
        </button>
        <button
          onClick={() => void add()}
          disabled={busy || !!importing || !version.trim()}
          title="The installer is fetched while the image is built"
          className={cn(buttonClass, "border-white/15 text-[#ccc] hover:bg-white/[0.06] hover:text-white")}
        >
          Add this version without a file
        </button>
        {busy && (
          <div className="flex items-center gap-3">
            <div className="h-1 w-56 overflow-hidden rounded-full bg-white/[0.08]">
              <div
                className={
                  progress?.phase === "checking"
                    ? "h-full w-full animate-pulse bg-emerald-400/60"
                    : "h-full bg-emerald-400 transition-[width]"
                }
                style={progress?.phase === "checking" ? undefined : { width: `${pct}%` }}
              />
            </div>
            {progress && progress.phase !== "checking" && progress.rate > 0 && (
              <span className="text-[11px] tabular-nums text-[#888]">
                {formatBytes(progress.rate)}/s
                {left > 0 ? ` · ${formatDuration(left)} left` : ""}
              </span>
            )}
          </div>
        )}
      </div>
      {progress?.note && <div className="text-[12px] text-[#eab308]">{progress.note}</div>}
      {progress?.phase === "checking" && (
        <div className="text-[12px] text-[#888]">
          All sent. The server is taking it in; a big archive takes a minute.
        </div>
      )}
      {busy && progress?.phase !== "checking" && (
        <div className="text-[11px] text-[#666]">
          If the connection drops it carries on by itself; if this tab closes, pick the same file
          again and it continues from where it stopped.
        </div>
      )}

      <div className="rounded-lg border border-white/[0.06] bg-white/[0.015] px-3 py-2.5">
        <div className="flex items-center justify-between gap-3">
          <div className="text-[12px] text-[#aaa]">
            Very large file? Copy it to the server instead and import it here. It takes the version
            and instructions above.
          </div>
          <button
            type="button"
            onClick={loadInbox}
            className="flex-shrink-0 text-[11px] text-[#888] hover:text-white"
          >
            Refresh
          </button>
        </div>
        {inbox && (
          <div className="mt-1 break-all font-mono text-[11px] text-[#777]">
            scp install.sh you@server:{inbox.dir}/
            <span className="text-[#555]"> (or rsync --partial, which resumes)</span>
          </div>
        )}
        {inbox && inbox.files.length > 0 && (
          <div className="mt-2 divide-y divide-white/[0.05]">
            {inbox.files.map((f) => (
              <div key={f.name} className="flex items-center justify-between gap-3 py-1.5">
                <div className="min-w-0">
                  <div className="truncate font-mono text-[12px] text-[#ededed]">{f.name}</div>
                  <div className="text-[11px] tabular-nums text-[#666]">{formatBytes(f.size)}</div>
                </div>
                <button
                  type="button"
                  disabled={busy || !!importing}
                  onClick={() => void take(f.name)}
                  className="flex-shrink-0 rounded-md border border-white/15 px-2.5 py-1 text-[12px] text-white hover:bg-white/[0.06] disabled:opacity-40"
                >
                  {importing === f.name ? "Taking it in…" : "Import"}
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {error && <div className="text-[12px] text-red-400">{error}</div>}

      {dists.length === 0 ? (
        <div className="text-[12px] text-[#666]">
          No versions yet. Upload what the vendor gave, or describe how one is installed.
        </div>
      ) : (
        <div className="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08]">
          {dists.map((dist) => {
            const fromFile = !!dist.version && dist.version !== dist.name;
            return (
              <div key={dist.id} className="px-3 py-2.5">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="truncate font-mono text-[12px] text-[#ededed]">
                      {dist.version ?? dist.name}
                      {fromFile && <span className="text-[#666]"> · {dist.name}</span>}
                    </div>
                    <div className="text-[11px] tabular-nums text-[#666]">
                      {dist.size ? formatBytes(dist.size) : "no file"} ·{" "}
                      {new Date(dist.added).toLocaleString()}
                    </div>
                  </div>
                  <div className="flex shrink-0 gap-3 text-[12px]">
                    <button
                      onClick={() => {
                        setEditing(dist.id);
                        setDraft(dist.note ?? "");
                      }}
                      className="text-[#888] hover:text-white"
                    >
                      {dist.note ? "Instructions" : "Add instructions"}
                    </button>
                    <button
                      onClick={async () => {
                        const res = await deleteLabDist(project.id, dist.id);
                        if (!res.ok) setError(res.error);
                        else await reload();
                      }}
                      className="text-[#777] hover:text-red-400"
                    >
                      Remove
                    </button>
                  </div>
                </div>
                {editing === dist.id ? (
                  <div className="mt-2 space-y-2">
                    <textarea
                      value={draft}
                      onChange={(e) => setDraft(e.target.value)}
                      rows={3}
                      spellCheck={false}
                      autoFocus
                      className={cn(inputClass, "w-full font-mono text-[12px] leading-relaxed")}
                    />
                    <div className="flex gap-4">
                      <button
                        onClick={() => void save(dist.id)}
                        className="text-white hover:underline"
                      >
                        Save
                      </button>
                      <button
                        onClick={() => setEditing(null)}
                        className="text-[#888] hover:text-white"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                ) : (
                  dist.note && (
                    <p className="mt-1.5 line-clamp-3 whitespace-pre-wrap text-[12px] text-[#999]">
                      {dist.note}
                    </p>
                  )
                )}
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
}

function SetupTab({ project, refs, reload }: { project: LabProject; refs: Refs | null; reload: () => Promise<void> }) {
  const [mode, setMode] = useState<LabDeployMode>(project.deploy.mode);
  const [composeFile, setComposeFile] = useState(project.deploy.compose_file ?? "");
  const [entry, setEntry] = useState(project.deploy.entry_service ?? "");
  const [port, setPort] = useState(project.deploy.port ? String(project.deploy.port) : "");
  const [image, setImage] = useState(project.deploy.image ?? "");
  const detectedPort =
    project.deploy.detected_for && project.deploy.detected_for === image.trim() ? project.deploy.detected_port : null;
  const [env, setEnv] = useState(
    Object.entries(project.deploy.env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n")
  );
  const [recipeText, setRecipeText] = useState(project.deploy.recipe?.compose ?? "");
  const recipeStamp = project.deploy.recipe?.generated_at ?? "";
  useEffect(() => {
    // The setup agent wrote a new deployment: show it.
    if (!recipeStamp) return;
    setRecipeText(project.deploy.recipe?.compose ?? "");
    setEntry(project.deploy.entry_service ?? "");
    setPort(project.deploy.port ? String(project.deploy.port) : "");
    setMode(project.deploy.mode);
  }, [recipeStamp]);
  const [autoTeardown, setAutoTeardown] = useState(project.deploy.auto_teardown !== false);
  const [verify, setVerify] = useState(project.deploy.verify_findings !== false);
  const [oobDns, setOobDns] = useState(project.deploy.oob_dns === true);
  const [fixtures, setFixtures] = useState(project.deploy.fixtures ?? "");
  const [host, setHost] = useState(project.deploy.host ?? "");
  const [hosts, setHosts] = useState<LabHost[]>([]);
  useEffect(() => {
    fetchLabHosts()
      .then((d) => setHosts(d.hosts))
      .catch(() => undefined);
  }, []);
  const [candidates, setCandidates] = useState<LabComposeCandidate[] | null>(null);
  const [detecting, setDetecting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [deployRef, setDeployRef] = useState("");
  const [deploying, setDeploying] = useState(false);

  const detect = async () => {
    setDetecting(true);
    try {
      const data = await fetchLabCompose(project.id);
      setCandidates(data.candidates);
      const first = data.candidates[0];
      if (first && !composeFile) {
        setComposeFile(first.file);
        const svc = pickEntry(first);
        if (svc) {
          setEntry(svc.name);
          if (svc.ports[0]) setPort(String(svc.ports[0]));
        }
      }
    } catch {
      setCandidates([]);
    }
    setDetecting(false);
  };

  useEffect(() => {
    if (mode === "compose" && candidates === null) void detect();
  }, [mode]);

  const services = candidates?.find((c) => c.file === composeFile)?.services ?? [];
  const onlyInfra = services.length > 0 && services.every((s) => s.infra);
  const entryIsInfra = services.find((s) => s.name === entry)?.infra ?? false;

  const save = async () => {
    setSaving(true);
    setMessage(null);
    const res = await updateLabProject(project.id, {
      deploy: {
        mode,
        compose_file: composeFile || null,
        entry_service: entry || null,
        port: port || null,
        image: image || null,
        env,
        auto_teardown: autoTeardown,
        verify_findings: verify,
        oob_dns: oobDns,
        fixtures,
        host: host || null,
        ...(mode === "auto" && project.deploy.recipe && recipeText !== project.deploy.recipe.compose
          ? { recipe: { ...project.deploy.recipe, compose: recipeText, edited: true, verified: false } }
          : {}),
      },
    });
    setSaving(false);
    setMessage(res.ok ? { ok: true, text: "Saved." } : { ok: false, text: res.error });
    void reload();
    return res.ok;
  };

  const deployments = Object.entries(project.deployments ?? {});

  return (
    <div className="space-y-6">
      <SoftwareCard project={project} reload={reload} />
      {project.kind === "product" && <InstallCard project={project} reload={reload} />}
      {project.kind === "product" && <DistCard project={project} reload={reload} />}
      <Card title="How the app runs" icon={Server}>
        <div className="flex flex-wrap gap-2">
          {(
            [
              ["compose", "Compose file", "Run the project's docker-compose file."],
              ["image", "Docker image", "Run a published image of the project."],
              ["auto", "Set up with AI", "The model reads the docs and writes the deployment."],
              ["none", "Source only", "No running app; agents read the code."],
            ] as const
          ).map(([value, label, hint]) => (
            <button
              key={value}
              onClick={() => setMode(value)}
              className={cn(
                "flex-1 rounded-lg border px-3 py-2 text-left transition-colors",
                mode === value ? "border-white/40 bg-white/[0.08]" : "border-white/[0.1] hover:bg-white/[0.04]"
              )}
            >
              <div className="text-sm font-medium text-white">{label}</div>
              <div className="text-[12px] text-[#777]">{hint}</div>
            </button>
          ))}
        </div>

        {mode === "compose" && (
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Compose file">
              <div className="flex gap-2">
                <select value={composeFile} onChange={(e) => setComposeFile(e.target.value)} className={inputClass}>
                  <option value="">{detecting ? "Looking…" : "Pick a file"}</option>
                  {(candidates ?? []).map((c) => (
                    <option key={c.file} value={c.file}>
                      {c.file}
                    </option>
                  ))}
                  {composeFile && !candidates?.some((c) => c.file === composeFile) && (
                    <option value={composeFile}>{composeFile}</option>
                  )}
                </select>
                <button onClick={() => void detect()} title="Look again" className="text-[#888] hover:text-white">
                  <RefreshCw className={cn("h-4 w-4", detecting && "animate-spin")} />
                </button>
              </div>
              {candidates?.length === 0 && (
                <p className="mt-1 text-[12px] text-amber-300">No compose file found on the default branch.</p>
              )}
            </Field>
            <Field label="Entry service" hint="The service the agents attack.">
              {services.length > 0 ? (
                <select
                  value={entry}
                  onChange={(e) => {
                    setEntry(e.target.value);
                    const svc = services.find((s) => s.name === e.target.value);
                    if (svc?.ports[0]) setPort(String(svc.ports[0]));
                  }}
                  className={inputClass}
                >
                  <option value="">Pick a service</option>
                  {services.map((s) => (
                    <option key={s.name} value={s.name}>
                      {s.name}
                      {s.ports.length ? ` (port ${s.ports.join(", ")})` : ""}
                    </option>
                  ))}
                </select>
              ) : (
                <input value={entry} onChange={(e) => setEntry(e.target.value)} className={inputClass} placeholder="web" />
              )}
            </Field>
            <Field label="Port inside the container">
              <input value={port} onChange={(e) => setPort(e.target.value)} className={inputClass} placeholder="80" />
            </Field>
            {(onlyInfra || entryIsInfra) && (
              <p className="text-[12px] text-amber-300 sm:col-span-3">
                {onlyInfra
                  ? "This compose file only runs supporting services (databases, caches): the application itself is not in it. Pick another compose file, a Docker image, or Source only and let the agents run the app in their sandbox."
                  : "The entry service looks like a database or cache. The agents attack the entry service, so pick the application."}
              </p>
            )}
          </div>
        )}

        {mode === "image" && (
          <div className="grid gap-3 sm:grid-cols-3">
            <p className="text-[12px] text-[#777] sm:col-span-3">
              The same image runs for every version. For a 1-day that compares the vulnerable and patched versions, use
              a compose file that builds from the source, or Source only.
            </p>
            <Field label="Image" className="sm:col-span-2">
              <input
                value={image}
                onChange={(e) => setImage(e.target.value)}
                className={inputClass}
                placeholder="gitea/gitea:1.21.0"
              />
            </Field>
            <Field
              label="Port inside the container"
              hint={
                detectedPort && !port.trim()
                  ? `Empty: ${detectedPort}, the port the image declares.`
                  : "Empty: the port the image declares."
              }
            >
              <input
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className={inputClass}
                placeholder={detectedPort ? String(detectedPort) : "auto"}
              />
            </Field>
          </div>
        )}

        {mode === "auto" && (
          <AutoSetup
            project={project}
            refs={refs}
            reload={reload}
            recipeText={recipeText}
            setRecipeText={setRecipeText}
            entry={entry}
            setEntry={setEntry}
            port={port}
            setPort={setPort}
            saveFirst={save}
          />
        )}

        {mode !== "none" && (
          <>
            <Field
              label="Run on"
              hint={
                host
                  ? "The app is built and runs on that host; scans reach it here at the same private URL."
                  : "Add other machines under Lab → Lab hosts."
              }
            >
              <select value={host} onChange={(e) => setHost(e.target.value)} className={inputClass}>
                <option value="">This machine</option>
                {hosts.map((h) => (
                  <option key={h.name} value={h.name} disabled={!h.trusted || !!h.error}>
                    {h.name} ({h.user}@{h.host})
                    {!h.trusted ? " · key not confirmed" : h.error ? " · not usable" : ""}
                  </option>
                ))}
                {host && !hosts.some((h) => h.name === host) && <option value={host}>{host} (removed)</option>}
              </select>
            </Field>
            <Field
              label="Environment"
              hint="KEY=VALUE per line, for the compose file or the container (admin passwords, feature flags)."
            >
              <textarea
                value={env}
                onChange={(e) => setEnv(e.target.value)}
                rows={3}
                className={cn(inputClass, "font-mono text-[12px]")}
                placeholder={"ADMIN_PASSWORD=lab-admin\nSIGNUP_ENABLED=true"}
              />
            </Field>
            <Field
              label="Test accounts and data"
              hint="Given to every hunt. Two tenants and a victim are what authorization bugs need; the agents make their own if this is empty."
            >
              <textarea
                value={fixtures}
                onChange={(e) => setFixtures(e.target.value)}
                rows={3}
                className={cn(inputClass, "font-mono text-[12px]")}
                placeholder={"attacker@lab.test / lab-pass (org A, member)\nvictim@lab.test / lab-pass (org B, owner; has a private project 'secret')\nadmin@lab.test / lab-admin"}
              />
            </Field>
            <label className="flex items-start gap-2 text-sm text-[#ccc]">
              <input type="checkbox" checked={verify} onChange={(e) => setVerify(e.target.checked)} className="mt-1" />
              <span>
                Check findings with a fresh agent before the run ends
                <span className="block text-[12px] text-[#666]">
                  Inside the same run, a sub-agent that did not write the exploits re-runs each one against the
                  instance and says which reproduce. The agent that wrote an exploit is the worst judge of whether it
                  runs.
                </span>
              </span>
            </label>
            <label className="flex items-start gap-2 text-sm text-[#ccc]">
              <input type="checkbox" checked={oobDns} onChange={(e) => setOobDns(e.target.checked)} className="mt-1" />
              <span>
                Let the app resolve names through the lab listener
                <span className="block text-[12px] text-[#666]">
                  Catches DNS-only callbacks (blind SSRF that never completes a request). The listener forwards
                  everything else to Docker&apos;s resolver; if the app&apos;s name resolution misbehaves, turn this
                  off.
                </span>
              </span>
            </label>
            <label className="flex items-center gap-2 text-sm text-[#ccc]">
              <input type="checkbox" checked={autoTeardown} onChange={(e) => setAutoTeardown(e.target.checked)} />
              Tear deployments down when their scan ends (frees disk; resuming brings them back)
            </label>
            <p className="text-[12px] text-[#666]">
              The lab refuses compose files that reach the host (privileged containers, host networking, the Docker
              socket, mounts outside the repository, external volumes) and removes published ports: the app is
              reachable only on this project&apos;s private network.
            </p>
          </>
        )}

        <div className="flex items-center gap-3">
          <button
            onClick={() => void save()}
            disabled={saving}
            className="inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2 text-sm font-medium text-black hover:opacity-90 disabled:opacity-40"
          >
            {saving && <Loader2 className="h-4 w-4 animate-spin" />} Save
          </button>
          {message && <span className={cn("text-[13px]", message.ok ? "text-emerald-400" : "text-red-400")}>{message.text}</span>}
        </div>
      </Card>

      <Card title="Deployments" icon={Rocket}>
        {project.deploy.mode !== "none" && (
          <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
            <Field label="Start a version now (slot: target)" className="flex-1">
              <RefPicker refs={refs} value={deployRef} onChange={setDeployRef} />
            </Field>
            <button
              onClick={async () => {
                setDeploying(true);
                const res = await deployLab(project.id, "target", deployRef || refs?.default_branch || "HEAD");
                setDeploying(false);
                if (!res.ok) setMessage({ ok: false, text: res.error });
                void reload();
              }}
              disabled={deploying}
              className="inline-flex flex-shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-lg border border-white/20 px-4 py-2 text-sm text-white hover:bg-white/[0.06] disabled:opacity-40"
            >
              {deploying ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />} Deploy
            </button>
          </div>
        )}
        {deployments.length === 0 ? (
          <p className="text-[13px] text-[#666]">
            Nothing running. Scans bring up the versions they need and (by default) tear them down when they end.
          </p>
        ) : (
          <div className="space-y-3">
            {deployments.map(([slot, d]) => (
              <DeploymentRow key={slot} projectId={project.id} slot={slot} deployment={d} reload={reload} />
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

const SETUP_TONE: Record<string, "emerald" | "amber" | "red" | "neutral"> = {
  running: "amber",
  done: "emerald",
  failed: "red",
  stopped: "neutral",
};

function AutoSetup({
  project,
  refs,
  reload,
  recipeText,
  setRecipeText,
  entry,
  setEntry,
  port,
  setPort,
  saveFirst,
}: {
  project: LabProject;
  refs: Refs | null;
  reload: () => Promise<void>;
  recipeText: string;
  setRecipeText: (v: string) => void;
  entry: string;
  setEntry: (v: string) => void;
  port: string;
  setPort: (v: string) => void;
  saveFirst: () => Promise<boolean>;
}) {
  const recipe = project.deploy.recipe ?? null;
  const setupState = project.setup?.state;
  const [ref, setRef] = useState("");
  const [hint, setHint] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<LabSetupStatus | null>(null);
  const [showLog, setShowLog] = useState(false);
  // The record can be behind what is running: a server restart loses the agent's thread
  // and leaves the record saying "running". The server's own answer about the run wins,
  // once the page has one.
  const running = (status?.state ?? setupState) === "running";

  useEffect(() => {
    if (!running && !showLog && !setupState) return;
    let cancelled = false;
    const pull = () =>
      fetchLabSetup(project.id)
        .then((s) => !cancelled && setStatus(s))
        .catch(() => undefined);
    void pull();
    const timer = running ? window.setInterval(pull, 2000) : undefined;
    return () => {
      cancelled = true;
      if (timer) window.clearInterval(timer);
    };
  }, [project.id, running, showLog, setupState]);

  const start = async (repair: boolean) => {
    setBusy(true);
    setError(null);
    setStatus(null); // what the last run ended as says nothing about this one
    // The agent deploys with the saved host and environment: save edits first.
    if (!(await saveFirst())) {
      setBusy(false);
      return;
    }
    const res = await startLabSetup(project.id, { ref: ref || undefined, hint: hint || undefined, repair });
    setBusy(false);
    if (!res.ok) setError(res.error);
    else setShowLog(true);
    void reload();
  };

  const state = status?.state ?? setupState;
  return (
    <div className="space-y-4 rounded-lg border border-white/[0.08] p-3">
      <p className="text-[12px] text-[#777]">
        The configured model reads{" "}
        {project.kind === "product" ? (
          <>
            what the vendor shipped, your notes and where the key files are. When the vendor gives
            only an installer and a key, it has the lab run that installer in a throwaway container
            to fetch the product, then deploys the vendor&apos;s own compose file or writes one
          </>
        ) : (
          <>the README, install docs and build files, and writes a compose file that builds this version from source</>
        )}
        . It deploys that in a <span className="font-mono">setup</span> slot, and when the build or the app fails it
        reads the logs and tries again, up to 5 times. The result is checked like any compose file: nothing
        privileged, nothing from the host.
      </p>
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="Version to set up">
          <RefPicker refs={refs} value={ref} onChange={setRef} />
        </Field>
        <Field label="Hint for the model (optional)" className="sm:col-span-2">
          <input
            value={hint}
            onChange={(e) => setHint(e.target.value)}
            className={inputClass}
            placeholder="Use the docker/ folder; the admin UI is on /admin; skip the mail server"
          />
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {running ? (
          <SmallButton
            tone="danger"
            icon={Square}
            busy={busy}
            onClick={async () => {
              setBusy(true);
              setStatus(null);
              await stopLabSetup(project.id);
              setBusy(false);
              void reload();
            }}
          >
            Stop
          </SmallButton>
        ) : (
          <>
            <SmallButton icon={Sparkles} busy={busy} disabled={busy} onClick={() => void start(false)}>
              {recipe ? "Generate again" : "Generate deployment"}
            </SmallButton>
            {recipe && (
              <SmallButton icon={RefreshCw} disabled={busy} onClick={() => void start(true)}>
                Fix the current one
              </SmallButton>
            )}
          </>
        )}
        {state && (
          <Badge tone={SETUP_TONE[state] ?? "neutral"}>
            {running && <Loader2 className="h-3 w-3 animate-spin" />}
            {state === "running" ? `working${status?.attempts ? `, deploy ${status.attempts}` : ""}` : state}
          </Badge>
        )}
        {state && (
          <button onClick={() => setShowLog((v) => !v)} className="text-[12px] text-[#888] hover:text-white">
            {showLog ? "Hide agent log" : "Agent log"}
          </button>
        )}
      </div>
      {error && <p className="text-[13px] text-red-400">{error}</p>}
      {!running && status?.error && <p className="text-[13px] text-red-400">{status.error}</p>}
      {showLog && <AgentLog text={status?.log ?? "Loading…"} />}

      {recipe ? (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-[12px] text-[#888]">
            <span className="font-medium text-[#ccc]">Generated deployment</span>
            {recipe.verified ? (
              <Badge tone="emerald">worked{recipe.for_sha ? ` on ${recipe.for_sha.slice(0, 12)}` : ""}</Badge>
            ) : (
              <Badge tone="amber">{recipe.edited ? "edited, not tried yet" : "not working yet"}</Badge>
            )}
            {recipe.model && <span>by {recipe.model}</span>}
          </div>
          {recipe.credentials && (
            <p className="text-[13px] text-[#ccc]">
              Login: <span className="font-mono text-sky-300">{recipe.credentials}</span>{" "}
              <span className="text-[12px] text-[#666]">(scans are told this)</span>
            </p>
          )}
          {recipe.notes && <p className="whitespace-pre-wrap text-[12px] text-[#888]">{recipe.notes}</p>}
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Entry service">
              <input value={entry} onChange={(e) => setEntry(e.target.value)} className={inputClass} />
            </Field>
            <Field label="Port inside the container">
              <input value={port} onChange={(e) => setPort(e.target.value)} className={inputClass} />
            </Field>
          </div>
          <Field label="Compose file" hint="Paths are relative to the repository. Edit and Save to use your changes.">
            <textarea
              value={recipeText}
              onChange={(e) => setRecipeText(e.target.value)}
              rows={Math.min(24, Math.max(8, recipeText.split("\n").length + 1))}
              spellCheck={false}
              className={cn(inputClass, "font-mono text-[12px]")}
              disabled={running}
            />
          </Field>
        </div>
      ) : (
        !running && <p className="text-[13px] text-[#666]">No deployment generated yet.</p>
      )}
    </div>
  );
}

function AgentLog({ text }: { text: string }) {
  const [box, setBox] = useState<HTMLPreElement | null>(null);
  const [follow, setFollow] = useState(true);
  useEffect(() => {
    // Follow the end while it grows, unless the reader scrolled up.
    if (box && follow) box.scrollTop = box.scrollHeight;
  }, [box, text, follow]);
  return (
    <pre
      ref={setBox}
      onScroll={(e) => {
        const el = e.currentTarget;
        setFollow(el.scrollHeight - el.scrollTop - el.clientHeight < 40);
      }}
      className="max-h-80 overflow-auto whitespace-pre-wrap rounded-md bg-black p-2 font-mono text-[11px] text-[#aaa] scrollbar-thin"
    >
      {text || "(empty)"}
    </pre>
  );
}

const STATE_TONE: Record<string, "emerald" | "amber" | "red" | "neutral"> = {
  up: "emerald",
  deploying: "amber",
  stopping: "amber",
  failed: "red",
};

function DeploymentRow({
  projectId,
  slot,
  deployment,
  reload,
}: {
  projectId: string;
  slot: string;
  deployment: LabDeployment;
  reload: () => Promise<void>;
}) {
  const [showLog, setShowLog] = useState(deployment.state === "failed");
  const [log, setLog] = useState<{ log: string; app_log: string | null } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!showLog) return;
    let cancelled = false;
    const pull = () =>
      fetchLabDeployLog(projectId, slot, deployment.state === "up")
        .then((l) => !cancelled && setLog(l))
        .catch(() => undefined);
    void pull();
    const timer = deployment.state === "deploying" ? window.setInterval(pull, 2500) : undefined;
    return () => {
      cancelled = true;
      if (timer) window.clearInterval(timer);
    };
  }, [showLog, projectId, slot, deployment.state]);

  return (
    <div className="rounded-lg border border-white/[0.08] p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium text-white">{slot}</span>
        <Badge tone={STATE_TONE[deployment.state] ?? "neutral"}>
          {deployment.state === "deploying" && <Loader2 className="h-3 w-3 animate-spin" />}
          {deployment.state}
        </Badge>
        <span className="font-mono text-[12px] text-[#888]">{deployment.sha.slice(0, 12)}</span>
        {deployment.url && <span className="font-mono text-[12px] text-sky-300">{deployment.url}</span>}
        {deployment.host && <Badge tone="purple">on {deployment.host}</Badge>}
        {deployment.keep && <Badge tone="purple">kept up</Badge>}
        <span className="ml-auto flex gap-2">
          <SmallButton onClick={() => setShowLog((v) => !v)} icon={FileCode2}>
            {showLog ? "Hide log" : "Log"}
          </SmallButton>
          <SmallButton
            icon={deployment.keep ? PinOff : Pin}
            busy={busy}
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              const res = await pinLab(projectId, slot, !deployment.keep);
              setBusy(false);
              setError(res.ok ? null : res.error);
              void reload();
            }}
          >
            {deployment.keep ? "Let it go idle" : "Keep up"}
          </SmallButton>
          <SmallButton
            tone="danger"
            icon={Square}
            busy={busy}
            disabled={busy || deployment.state === "deploying"}
            onClick={async () => {
              setBusy(true);
              const res = await teardownLab(projectId, slot);
              setBusy(false);
              setError(res.ok ? null : res.error);
              void reload();
            }}
          >
            Tear down
          </SmallButton>
        </span>
      </div>
      {deployment.error && <p className="mt-2 text-[13px] text-red-400">{deployment.error}</p>}
      {error && <p className="mt-2 text-[13px] text-red-400">{error}</p>}
      {deployment.containers && deployment.containers.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-2 text-[11px]">
          {deployment.containers.map((c) => (
            <Badge key={c.service} tone={c.state === "running" ? "emerald" : c.state === "exited" ? "red" : "neutral"}>
              {c.service}: {c.health ?? c.state}
            </Badge>
          ))}
        </div>
      )}
      {(deployment.notes ?? []).length > 0 && (
        <ul className="mt-2 list-disc pl-5 text-[12px] text-[#777]">
          {(deployment.notes ?? []).map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      )}
      {showLog && (
        <div className="mt-2 space-y-2">
          <LogBox text={log?.log ?? "Loading…"} />
          {log?.app_log && (
            <>
              <div className="text-[11px] uppercase tracking-wide text-[#555]">App output</div>
              <LogBox text={log.app_log} />
            </>
          )}
        </div>
      )}
    </div>
  );
}

// -- 1-day ------------------------------------------------------------------------

function OneDayTab({
  project,
  refs,
  onLaunched,
}: {
  project: LabProject;
  refs: Refs | null;
  onLaunched: (run: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [resolving, setResolving] = useState(false);
  const [advisory, setAdvisory] = useState<LabAdvisory | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [fix, setFix] = useState("");
  const [patchedRef, setPatchedRef] = useState("");
  const [reproduce, setReproduce] = useState(true);
  const [notes, setNotes] = useState("");
  const [mode, setMode] = useState<"quick" | "standard" | "deep">("standard");
  const [budget, setBudget] = useState("10");
  const [launching, setLaunching] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);

  const resolve = async () => {
    if (!query.trim()) return;
    setResolving(true);
    setLookupError(null);
    const res = await resolveLabAdvisory(query.trim());
    setResolving(false);
    if (!res.ok) {
      setAdvisory(null);
      setLookupError(res.error);
      return;
    }
    const found = res.data as unknown as LabAdvisory;
    setAdvisory(found);
    const ours = found.fixes.find((f) => sameRepo(f.repo_url, project.repo_url)) ?? found.fixes[0];
    if (ours) setFix(ours.sha);
  };

  const foreign = advisory?.fixes.length
    ? !advisory.fixes.some((f) => sameRepo(f.repo_url, project.repo_url))
    : false;

  const launch = async () => {
    setLaunching(true);
    setLaunchError(null);
    const res = await launchLab({
      id: project.id,
      kind: "one_day",
      fix: fix.trim(),
      patched_ref: patchedRef || undefined,
      reproduce,
      advisory: advisory && advisory.source === "osv" ? advisory : null,
      instruction: notes,
      scan_mode: mode,
      max_budget_usd: budget ? Number(budget) : null,
    });
    setLaunching(false);
    if (!res.ok) setLaunchError(res.error);
    else onLaunched(String(res.data.run));
  };

  return (
    <div className="space-y-5">
      <Card title="Start from a known vulnerability" icon={Bug}>
        <p className="text-[13px] text-[#888]">
          Paste a CVE or GHSA ID, or the URL of the fixing commit. The lab finds the fix, runs the version before it and
          the fixed one side by side, and the agents reproduce the bug, then hunt for bypasses of the fix and variants
          elsewhere in the code.
        </p>
        <div className="flex gap-2">
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void resolve()}
            placeholder="CVE-2024-12345 · GHSA-xxxx-xxxx-xxxx · https://github.com/org/repo/commit/…"
            className={inputClass}
          />
          <button
            onClick={() => void resolve()}
            disabled={!query.trim() || resolving}
            className="inline-flex flex-shrink-0 items-center gap-2 whitespace-nowrap rounded-lg border border-white/20 px-4 py-2 text-sm text-white hover:bg-white/[0.06] disabled:opacity-40"
          >
            {resolving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />} Look up
          </button>
        </div>
        {lookupError && <ErrorBox>{lookupError}</ErrorBox>}
        {advisory && <AdvisoryCard advisory={advisory} fix={fix} onPick={setFix} />}
        {foreign && (
          <ErrorBox>
            The fix commits belong to another repository ({advisory?.fixes[0]?.repo_url}). Add that repository as a
            project, or paste a commit of this project.
          </ErrorBox>
        )}
      </Card>

      <Card title="What to run" icon={GitBranch}>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Fix commit" hint="Its parent becomes the vulnerable version.">
            <input
              value={fix}
              onChange={(e) => setFix(e.target.value)}
              className={cn(inputClass, "font-mono")}
              placeholder="commit sha"
            />
          </Field>
          <Field label="Patched version" hint="Where to hunt bypasses; default is the fix commit itself.">
            <RefPicker refs={refs} value={patchedRef} onChange={setPatchedRef} emptyLabel="The fix commit" />
          </Field>
        </div>
        <label className="flex items-center gap-2 text-sm text-[#ccc]">
          <input type="checkbox" checked={reproduce} onChange={(e) => setReproduce(e.target.checked)} />
          Also run the vulnerable version to reproduce the original bug first
        </label>
        <Field label="Notes for the agents (optional)">
          <textarea
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            rows={3}
            className={inputClass}
            placeholder="Test account: admin / lab-admin. Focus on the API, the web UI is identical."
          />
        </Field>
        <ScanOptions mode={mode} setMode={setMode} budget={budget} setBudget={setBudget} />
        {launchError && <ErrorBox>{launchError}</ErrorBox>}
        <LaunchButton onClick={() => void launch()} disabled={!fix.trim() || launching} busy={launching}>
          Start 1-day hunt
        </LaunchButton>
      </Card>
    </div>
  );
}

/**
 * A 1-day on a vendor build: no fix commit and no diff, so the two versions
 * are named by the vendor's tags (or uploaded distributions) and the agents
 * work black-box between them. The CVE tracker fills this in by itself for
 * a CVE whose product is on Docker Hub; this is the same thing by hand.
 */
function VendorOneDayTab({
  project,
  refs,
  onLaunched,
}: {
  project: LabProject;
  refs: Refs | null;
  onLaunched: (run: string) => void;
}) {
  const [advisoryId, setAdvisoryId] = useState("");
  const [vulnerable, setVulnerable] = useState("");
  const [fixed, setFixed] = useState("");
  const [notes, setNotes] = useState("");
  const [mode, setMode] = useState<"quick" | "standard" | "deep">("standard");
  const [budget, setBudget] = useState("10");
  const [launching, setLaunching] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);

  const launch = async () => {
    setLaunching(true);
    setLaunchError(null);
    const id = advisoryId.trim();
    const res = await launchLab({
      id: project.id,
      kind: "one_day",
      vulnerable: vulnerable.trim(),
      fix: fixed.trim(),
      reproduce: true,
      advisory: id ? { id, aliases: [], cwes: [], summary: "" } : null,
      instruction: notes,
      scan_mode: mode,
      max_budget_usd: budget ? Number(budget) : null,
    });
    setLaunching(false);
    if (!res.ok) setLaunchError(res.error);
    else onLaunched(String(res.data.run));
  };

  return (
    <div className="space-y-5">
      <Card title="Reproduce a known vulnerability" icon={Bug}>
        <p className="text-[13px] text-[#888]">
          A vendor build has no source and no fix commit. Name the version that is vulnerable and the first one that is
          fixed: the lab runs both side by side, the agents reproduce the bug on the first and check whether it still
          works on the second. Leave the fixed version empty if the vendor publishes none. What the project&rsquo;s
          install notes say about the CVE is handed to the agents too.
        </p>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Advisory (optional)" hint="CVE or vendor advisory id.">
            <input
              value={advisoryId}
              onChange={(e) => setAdvisoryId(e.target.value)}
              className={cn(inputClass, "font-mono")}
              placeholder="CVE-2023-22527"
            />
          </Field>
          <Field label="Vulnerable version">
            <RefPicker refs={refs} value={vulnerable} onChange={setVulnerable} />
          </Field>
          <Field label="Fixed version" hint="Optional.">
            <RefPicker refs={refs} value={fixed} onChange={setFixed} emptyLabel="None" />
          </Field>
        </div>
        <Field label="Notes for the agents (optional)">
          <textarea
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            rows={3}
            className={inputClass}
            placeholder="The setup wizard needs a licence: use the trial key in the install notes."
          />
        </Field>
        <ScanOptions mode={mode} setMode={setMode} budget={budget} setBudget={setBudget} />
        {launchError && <ErrorBox>{launchError}</ErrorBox>}
        <LaunchButton
          onClick={() => void launch()}
          disabled={!(vulnerable.trim() || fixed.trim()) || launching}
          busy={launching}
        >
          Start 1-day hunt
        </LaunchButton>
      </Card>
    </div>
  );
}

function AdvisoryCard({ advisory, fix, onPick }: { advisory: LabAdvisory; fix: string; onPick: (sha: string) => void }) {
  return (
    <div className="space-y-2 rounded-lg border border-white/[0.08] bg-black/40 p-3 text-[13px]">
      {advisory.id && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-white">{advisory.id}</span>
          {advisory.aliases.slice(0, 3).map((a) => (
            <span key={a} className="font-mono text-[#888]">
              {a}
            </span>
          ))}
          {advisory.cwes.map((c) => (
            <Badge key={c} tone="purple">
              {c}
            </Badge>
          ))}
        </div>
      )}
      {advisory.summary && <div className="text-white">{advisory.summary}</div>}
      {advisory.details && <p className="line-clamp-4 whitespace-pre-line text-[#999]">{advisory.details}</p>}
      {advisory.packages.length > 0 && (
        <div className="text-[12px] text-[#888]">
          {advisory.packages
            .map((p) => {
              const range = p.ranges.find((r) => r.type !== "GIT") ?? p.ranges[0];
              return `${p.ecosystem ?? ""} ${p.name ?? ""}${range?.fixed ? ` · fixed in ${range.fixed}` : ""}`.trim();
            })
            .join(" | ")}
        </div>
      )}
      {advisory.fixes.length === 0 ? (
        <p className="text-amber-300">No fix commit recorded. Paste the fixing commit below.</p>
      ) : (
        <div className="space-y-1">
          <div className="text-[11px] uppercase tracking-wide text-[#555]">Fix commits</div>
          {advisory.fixes.map((f) => (
            <label key={f.sha} className="flex items-center gap-2 font-mono text-[12px] text-[#ccc]">
              <input type="radio" checked={fix === f.sha} onChange={() => onPick(f.sha)} />
              {f.sha.slice(0, 12)} <span className="truncate text-[#666]">{f.repo_url}</span>
            </label>
          ))}
        </div>
      )}
    </div>
  );
}

// -- 0-day ------------------------------------------------------------------------

function ZeroDayTab({
  project,
  refs,
  onLaunched,
}: {
  project: LabProject;
  refs: Refs | null;
  onLaunched: (run: string) => void;
}) {
  const [ref, setRef] = useState("");
  const [focus, setFocus] = useState("");
  const [mode, setMode] = useState<"quick" | "standard" | "deep">("deep");
  const [budget, setBudget] = useState("25");
  const [launching, setLaunching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // One run by default: phases start a map run, a run per area and a verify
  // run. Ticking the box is remembered, as is unticking it.
  const [phased, setPhasedState] = useState(() => {
    try {
      return window.localStorage.getItem(PHASED_KEY) === "1";
    } catch {
      return false;
    }
  });
  const setPhased = (on: boolean) => {
    setPhasedState(on);
    try {
      window.localStorage.setItem(PHASED_KEY, on ? "1" : "0");
    } catch {
      /* private mode: the choice lasts this page only */
    }
  };
  const [parallel, setParallel] = useState("3");
  const [campaigns, setCampaigns] = useState<LabCampaign[]>([]);

  const loadCampaigns = useCallback(async () => {
    try {
      setCampaigns((await fetchLabCampaigns(project.id)).campaigns);
    } catch {
      /* the list is a convenience; the hunt is on the server either way */
    }
  }, [project.id]);

  useEffect(() => {
    void loadCampaigns();
    const timer = window.setInterval(() => void loadCampaigns(), 5000);
    return () => window.clearInterval(timer);
  }, [loadCampaigns]);

  const launch = async () => {
    setLaunching(true);
    setError(null);
    const res = phased
      ? await startLabCampaign({
          id: project.id,
          ref: ref || undefined,
          focus,
          parallel: Number(parallel) || 3,
          max_budget_usd: budget ? Number(budget) : null,
        })
      : await launchLab({
          id: project.id,
          kind: "zero_day",
          ref: ref || undefined,
          focus,
          scan_mode: mode,
          max_budget_usd: budget ? Number(budget) : null,
        });
    setLaunching(false);
    if (!res.ok) setError(res.error);
    else if (phased) void loadCampaigns();
    else onLaunched(String(res.data.run));
  };

  return (
    <Card title="Hunt unknown vulnerabilities" icon={Search}>
      <p className="text-[13px] text-[#888]">
        One run, one team: the lead agent maps the attack surface from the source, hands each area to a sub-agent that
        reviews backwards from the dangerous sinks and proves what it finds on the running instance, and has a fresh
        sub-agent re-run every exploit before it finishes. The lab runs the static pass itself and tells them what this
        project has already published and what earlier hunts here covered.
      </p>
      {campaigns.length > 0 && <CampaignList project={project} campaigns={campaigns} onChanged={loadCampaigns} />}
      <div className="space-y-2 rounded-lg border border-white/[0.08] bg-white/[0.02] p-3">
        <label className="flex items-start gap-2 text-[13px] text-[#ddd]">
          <input type="checkbox" checked={phased} onChange={(e) => setPhased(e.target.checked)} className="mt-0.5" />
          <span>
            Run it in phases (several runs)
            <span className="block text-[12px] text-[#777]">
              Off: one run. On: one cheap run maps the attack surface, then one run per area (up to 8) reviews it in
              parallel, then one run re-runs the exploits. A single deep run over a large project is a lottery; this is not. The campaign belongs to the
              server: closing the tab does not stop it.
            </span>
          </span>
        </label>
      </div>
      <Field label="Version">
        <RefPicker refs={refs} value={ref} onChange={setRef} emptyLabel="Latest release (recommended)" />
      </Field>
      <Field label="Focus areas (optional)" hint="Features, endpoints or bug classes to prioritise.">
        <textarea
          value={focus}
          onChange={(e) => setFocus(e.target.value)}
          rows={4}
          className={inputClass}
          placeholder={"File import and archive handling\nWebhooks (SSRF)\nOrg/team permission checks"}
        />
      </Field>
      {project.deploy.mode === "none" && (
        <p className="text-[12px] text-amber-300">
          No deployment is configured: the agents get the source only. Set one up under Setup to prove findings on a
          live instance.
        </p>
      )}
      {phased ? (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Areas reviewed at once" hint="Each one is a run of its own.">
            <input value={parallel} onChange={(e) => setParallel(e.target.value)} className={inputClass} />
          </Field>
          <Field label="Budget per run (USD)">
            <input value={budget} onChange={(e) => setBudget(e.target.value)} className={inputClass} placeholder="no limit" />
          </Field>
        </div>
      ) : (
        <ScanOptions mode={mode} setMode={setMode} budget={budget} setBudget={setBudget} />
      )}
      {error && <ErrorBox>{error}</ErrorBox>}
      <LaunchButton onClick={() => void launch()} disabled={launching} busy={launching}>
        {phased ? "Start phased hunt" : "Start 0-day hunt"}
      </LaunchButton>
      <Knowledge project={project} />
    </Card>
  );
}

/** What the lab knows about this project, and what its listener caught. */
function Knowledge({ project }: { project: LabProject }) {
  const [open, setOpen] = useState(false);
  const [memory, setMemory] = useState<LabMemory | null>(null);
  const [oob, setOob] = useState<LabOob | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const [m, o] = await Promise.allSettled([fetchLabMemory(project.id), fetchLabOob(project.id)]);
    if (m.status === "fulfilled") setMemory(m.value);
    if (o.status === "fulfilled") setOob(o.value);
  }, [project.id]);

  useEffect(() => {
    if (open) void load();
  }, [open, load]);

  const leads = (memory?.memory.surfaces ?? []).filter((s) => s.outcome === "needs_follow_up");
  const counts = memory?.summary;

  return (
    <div className="space-y-3 rounded-lg border border-white/[0.08] bg-white/[0.02] p-3">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 text-left text-[13px] text-[#ccc] hover:text-white">
        <ListChecks className="h-4 w-4 text-[#888]" />
        What the lab knows
        {counts && (
          <span className="text-[12px] text-[#777]">
            {counts.surfaces} surface{counts.surfaces === 1 ? "" : "s"} reviewed
            {counts.open_leads > 0 && `, ${counts.open_leads} open`}
            {counts.findings > 0 && `, ${counts.findings} reported`}
          </span>
        )}
        <span className="ml-auto text-[11px] text-[#666]">{open ? "hide" : "show"}</span>
      </button>
      {open && (
        <div className="space-y-3">
          {!memory && <p className="text-[12px] text-[#666]">Loading ...</p>}
          {memory && counts?.runs === 0 && (
            <p className="text-[12px] text-[#666]">
              Nothing yet. After a hunt finishes, what it reviewed and reported is kept here and handed to the next
              one, so a second hunt starts from the gaps instead of from zero.
            </p>
          )}
          {leads.length > 0 && (
            <div className="space-y-1">
              <p className="text-[12px] font-medium text-[#aaa]">Left unfinished, the next hunt starts here</p>
              {leads.slice(0, 8).map((lead, index) => (
                <p key={index} className="text-[12px] text-[#888]">
                  <span className="text-[#ccc]">{lead.surface}</span>
                  {lead.risk_area && <span className="text-[#666]"> [{lead.risk_area}]</span>}
                  {lead.evidence && <span className="text-[#666]"> — {lead.evidence}</span>}
                </p>
              ))}
            </div>
          )}
          {(memory?.memory.findings.length ?? 0) > 0 && (
            <div className="space-y-1">
              <p className="text-[12px] font-medium text-[#aaa]">Already reported from this lab</p>
              {memory?.memory.findings.slice(-8).map((finding, index) => (
                <p key={index} className="text-[12px] text-[#888]">
                  <span className="text-[#ccc]">{finding.title}</span>
                  {finding.file && <span className="text-[#666]"> ({finding.file})</span>}
                </p>
              ))}
            </div>
          )}
          {(memory?.advisories.length ?? 0) > 0 && (
            <p className="text-[12px] text-[#777]">
              {memory?.advisories.length} published advisor{memory?.advisories.length === 1 ? "y" : "ies"} for this
              project are listed in every hunt's instruction, so a fixed bug is not reported as new.
            </p>
          )}
          <div className="space-y-1">
            <p className="text-[12px] font-medium text-[#aaa]">
              Out-of-band listener{oob?.running ? "" : " (not running)"}
            </p>
            <p className="text-[12px] text-[#777]">
              {oob?.host ? (
                <>
                  Blind callbacks land at <code className="text-[#aaa]">http://{oob.host}/</code>, reachable only from
                  the lab network.
                </>
              ) : (
                "Starts with the deployment."
              )}
            </p>
            {(oob?.hits.length ?? 0) > 0 ? (
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded bg-black p-2 font-mono text-[11px] text-[#aaa] scrollbar-thin">
                {oob?.hits
                  .slice(-20)
                  .map((hit) => `${hit.at} ${hit.kind} ${hit.method ?? ""} ${hit.path ?? hit.name ?? ""} from ${hit.source ?? "?"}`)
                  .join("\n")}
              </pre>
            ) : (
              <p className="text-[12px] text-[#666]">No callbacks recorded.</p>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <SmallButton onClick={() => void load()} icon={RefreshCw}>
              Refresh
            </SmallButton>
            {(oob?.hits.length ?? 0) > 0 && (
              <SmallButton
                onClick={() => {
                  setBusy(true);
                  void clearLabOob(project.id).then(() => {
                    setBusy(false);
                    void load();
                  });
                }}
                busy={busy}
              >
                Clear callbacks
              </SmallButton>
            )}
            {(counts?.runs ?? 0) > 0 && (
              <SmallButton
                onClick={() => {
                  setBusy(true);
                  void forgetLabMemory(project.id).then(() => {
                    setBusy(false);
                    void load();
                  });
                }}
                busy={busy}
                tone="danger"
              >
                Forget everything
              </SmallButton>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function CampaignList({
  project,
  campaigns,
  onChanged,
}: {
  project: LabProject;
  campaigns: LabCampaign[];
  onChanged: () => void;
}) {
  const [stopping, setStopping] = useState<string | null>(null);
  const stop = async (id: string) => {
    setStopping(id);
    await stopLabCampaign(project.id, id);
    setStopping(null);
    onChanged();
  };
  const phases: LabCampaign["phase"][] = ["map", "review", "verify"];
  return (
    <div className="space-y-2">
      {campaigns.slice(0, 5).map((campaign) => {
        const reached = phases.indexOf(campaign.phase);
        return (
          <div key={campaign.id} className="space-y-2 rounded-lg border border-white/[0.08] bg-white/[0.02] p-3">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={campaign.state === "working" ? "sky" : campaign.state === "done" ? "emerald" : "amber"}>
                {campaign.state === "working" ? campaign.phase : campaign.state}
              </Badge>
              <span className="text-[13px] text-white">{campaign.ref}</span>
              <span className="text-[12px] text-[#777]">
                {campaign.runs.length} run{campaign.runs.length === 1 ? "" : "s"}
                {campaign.areas.length > 0 && `, ${campaign.areas.length} areas`}
              </span>
              <div className="ml-auto">
                {campaign.state === "working" && (
                  <SmallButton onClick={() => void stop(campaign.id)} icon={Square} busy={stopping === campaign.id} tone="danger">
                    Stop
                  </SmallButton>
                )}
              </div>
            </div>
            <div className="flex items-center gap-1.5">
              {phases.map((phase, index) => (
                <span
                  key={phase}
                  className={cn(
                    "rounded px-1.5 py-0.5 text-[11px]",
                    campaign.state === "working" && index === reached
                      ? "bg-sky-500/20 text-sky-200"
                      : index < reached || campaign.phase === "done"
                        ? "bg-emerald-500/10 text-emerald-300/80"
                        : "bg-white/[0.04] text-[#666]"
                  )}
                >
                  {phase}
                </span>
              ))}
            </div>
            {campaign.note && <p className="text-[12px] text-amber-300">{campaign.note}</p>}
            {campaign.areas.length > 0 && (
              <p className="text-[12px] text-[#777]">{campaign.areas.map((a) => a.name).join(" · ")}</p>
            )}
          </div>
        );
      })}
    </div>
  );
}

// -- Watch ------------------------------------------------------------------------

function WatchTab({
  project,
  refs,
  reload,
  onOpenRun,
}: {
  project: LabProject;
  refs: Refs | null;
  reload: () => Promise<void>;
  onOpenRun: (run: string) => void;
}) {
  const watch = project.watch;
  const [branch, setBranch] = useState(watch.branch ?? "");
  const [interval, setIntervalHours] = useState(String(watch.interval_hours ?? 6));
  // The policy a project has today: an unset one means what watching used to
  // mean on its own, so the control opens showing what is actually happening.
  const current = (kind: "zero_day" | "one_day") => {
    const set = project.testing?.[kind]?.mode;
    if (set) return set;
    if (!watch.enabled) return "off";
    if (kind === "zero_day" && watch.security_only) return "off";
    return "commit";
  };
  const [zeroMode, setZeroMode] = useState<"off" | "commit" | "timer">(current("zero_day"));
  const [oneMode, setOneMode] = useState<"off" | "commit">(current("one_day") === "off" ? "off" : "commit");
  const [everyDays, setEveryDays] = useState(String(project.testing?.zero_day?.every_days ?? 14));
  const [deploy, setDeploy] = useState(!!watch.deploy);
  const [perScan, setPerScan] = useState(String(watch.per_scan_budget ?? 5));
  const [daily, setDaily] = useState(String(watch.daily_budget ?? 20));
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  const run = async (label: string, fn: () => Promise<{ ok: boolean; error?: string; data?: Record<string, unknown> }>) => {
    setBusy(label);
    setMessage(null);
    const res = await fn();
    setBusy(null);
    if (!res.ok) setMessage({ ok: false, text: (res as { error: string }).error });
    void reload();
    return res;
  };

  const save = () =>
    run("save", () =>
      updateLabProject(project.id, {
        watch: {
          branch: branch || null,
          interval_hours: interval,
          deploy,
          per_scan_budget: perScan,
          daily_budget: daily,
        },
        testing: {
          zero_day: { mode: zeroMode, ...(zeroMode === "timer" ? { every_days: everyDays } : {}) },
          one_day: { mode: oneMode },
        },
      })
    );

  return (
    <div className="space-y-5">
      <Card title="Watch new commits" icon={Eye}>
        <p className="text-[13px] text-[#888]">
          The lab fetches the branch on a schedule and acts on what has landed, as set below. Turning it on starts from
          the current head; history is not back-scanned.
        </p>
        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={async () => {
              if (!watch.enabled) await save();
              await run("toggle", () => setLabWatch(project.id, !watch.enabled));
            }}
            disabled={busy !== null}
            className={cn(
              "inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium disabled:opacity-40",
              watch.enabled ? "border border-white/20 text-white hover:bg-white/[0.06]" : "bg-white text-black hover:opacity-90"
            )}
          >
            {busy === "toggle" && <Loader2 className="h-4 w-4 animate-spin" />}
            {watch.enabled ? "Stop watching" : "Start watching"}
          </button>
          {watch.enabled && (
            <SmallButton
              icon={RefreshCw}
              busy={busy === "check"}
              disabled={busy !== null}
              onClick={async () => {
                const res = await run("check", () => checkLabWatch(project.id));
                const entry = res.ok ? (res.data?.entry as { message?: string } | undefined) : undefined;
                if (entry?.message) setMessage({ ok: true, text: entry.message });
              }}
            >
              Check now
            </SmallButton>
          )}
          {watch.enabled && (
            <span className="text-[12px] text-[#777]">
              Reviewed up to <span className="font-mono">{watch.last_reviewed?.slice(0, 10) ?? "—"}</span>
              {watch.last_checked && <> · last checked {new Date(watch.last_checked).toLocaleString()}</>}
            </span>
          )}
        </div>
        {message && <p className={cn("text-[13px]", message.ok ? "text-emerald-400" : "text-red-400")}>{message.text}</p>}

        <div className="grid gap-3 sm:grid-cols-4">
          <Field label="Branch">
            <select value={branch} onChange={(e) => setBranch(e.target.value)} className={inputClass}>
              <option value="">Default ({project.default_branch ?? "?"})</option>
              {(refs?.branches ?? []).map((b) => (
                <option key={b.name} value={b.name}>
                  {b.name}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Every (hours)">
            <input value={interval} onChange={(e) => setIntervalHours(e.target.value)} className={inputClass} />
          </Field>
          <Field label="Budget per scan ($)">
            <input value={perScan} onChange={(e) => setPerScan(e.target.value)} className={inputClass} />
          </Field>
          <Field label="Daily cap ($)">
            <input value={daily} onChange={(e) => setDaily(e.target.value)} className={inputClass} />
          </Field>
        </div>
        <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
          <p className="text-[13px] font-medium text-white">What to run, and when</p>
          <p className="mt-0.5 text-[12px] text-[#888]">
            The two kinds answer to different signals, so they are set separately. A 1-day follows commits: a fix that
            lands before its advisory is a 1-day for everyone still on the last release. A 0-day hunt is work you choose
            to spend — on every commit, on a clock, or not at all.
          </p>
          <div className="mt-3 grid gap-3 sm:grid-cols-3">
            <Field label="1-day: silent security fixes">
              <select value={oneMode} onChange={(e) => setOneMode(e.target.value as "off" | "commit")} className={inputClass}>
                <option value="commit">Hunt on every commit that looks like a fix</option>
                <option value="off">Off</option>
              </select>
            </Field>
            <Field label="0-day: hunt the codebase">
              <select
                value={zeroMode}
                onChange={(e) => setZeroMode(e.target.value as "off" | "commit" | "timer")}
                className={inputClass}
              >
                <option value="commit">Review each batch of commits</option>
                <option value="timer">Run a campaign on a timer</option>
                <option value="off">Off</option>
              </select>
            </Field>
            {zeroMode === "timer" && (
              <Field label="Campaign every (days)">
                <input value={everyDays} onChange={(e) => setEveryDays(e.target.value)} className={inputClass} />
              </Field>
            )}
          </div>
          {zeroMode === "timer" && (
            <p className="mt-2 text-[12px] text-[#777]">
              A scheduled campaign runs whether or not anything was committed — that is the point of it. It still waits
              for a free slot, free disk, and the project&apos;s budget.
            </p>
          )}
        </div>
        <label className="flex items-center gap-2 text-sm text-[#ccc]">
          <input
            type="checkbox"
            checked={deploy}
            disabled={project.deploy.mode === "none"}
            onChange={(e) => setDeploy(e.target.checked)}
          />
          Deploy the app for watch scans (slower; without it they review the source only)
        </label>
        <div>
          <SmallButton onClick={() => void save()} busy={busy === "save"} disabled={busy !== null}>
            Save watch settings
          </SmallButton>
        </div>
      </Card>

      <Card title="History" icon={ListChecks}>
        {watch.history.length === 0 ? (
          <p className="text-[13px] text-[#666]">No checks yet.</p>
        ) : (
          <div className="divide-y divide-white/[0.06]">
            {watch.history.map((h, i) => (
              <div key={`${h.at}-${i}`} className="py-2 text-[13px]">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={h.status === "launched" ? "emerald" : h.status === "skipped" ? "amber" : "neutral"}>
                    {h.status}
                  </Badge>
                  <span className="text-[#ccc]">{h.message}</span>
                  <span className="ml-auto text-[11px] text-[#555]">{new Date(h.at).toLocaleString()}</span>
                </div>
                {(h.suspects ?? []).length > 0 && (
                  <ul className="mt-1 space-y-0.5 pl-1 text-[12px] text-amber-200/80">
                    {(h.suspects ?? []).map((s) => (
                      <li key={s.sha}>
                        <span className="font-mono">{s.sha.slice(0, 10)}</span> {s.subject}
                      </li>
                    ))}
                  </ul>
                )}
                {h.runs.length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-2">
                    {h.runs.map((r) => (
                      <button key={r} onClick={() => onOpenRun(r)} className="font-mono text-[12px] text-sky-300 hover:underline">
                        {r}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

// -- Runs -------------------------------------------------------------------------

function RunsTab({ runs, onOpenRun }: { runs: LabRun[]; onOpenRun: (run: string) => void }) {
  if (runs.length === 0) return <p className="text-sm text-[#666]">No lab scans for this project yet.</p>;
  return (
    <div className="divide-y divide-white/[0.06] rounded-xl border border-white/[0.08]">
      {runs.map((r) => (
        <button
          key={r.run}
          onClick={() => onOpenRun(r.run)}
          className="flex w-full flex-wrap items-center gap-2 px-4 py-3 text-left transition-colors hover:bg-white/[0.04]"
        >
          <Badge tone={r.kind === "zero_day" ? "purple" : r.kind === "one_day" || r.kind === "silent_fix" ? "amber" : "sky"}>
            {KIND_LABEL[r.kind] ?? r.kind}
          </Badge>
          <span className="min-w-0 flex-1 truncate text-sm text-white">{r.title ?? r.run}</span>
          <span className={cn("text-[12px]", r.active ? "text-emerald-400" : r.state === "failed" ? "text-red-400" : "text-[#777]")}>
            {r.active ? (r.state === "preparing" ? "preparing" : "running") : r.state}
          </span>
          {r.error && <span className="w-full truncate text-[12px] text-red-400">{r.error}</span>}
        </button>
      ))}
    </div>
  );
}

// -- shared bits ---------------------------------------------------------------------

/** The application service: built from the repo, else exposed, never a database. */
function pickEntry(candidate: LabComposeCandidate) {
  const apps = candidate.services.filter((s) => !s.infra);
  return (
    apps.find((s) => s.build && s.ports.length > 0) ??
    apps.find((s) => s.ports.length > 0) ??
    apps.find((s) => s.build) ??
    apps[0] ??
    candidate.services[0]
  );
}

function sameRepo(a: string, b: string): boolean {
  const key = (u: string) => u.trim().replace(/\/+$/, "").replace(/\.git$/, "").replace(/^https:\/\//, "").toLowerCase();
  return key(a) === key(b);
}

function RefPicker({
  refs,
  value,
  onChange,
  emptyLabel,
}: {
  refs: Refs | null;
  value: string;
  onChange: (v: string) => void;
  emptyLabel?: string;
}) {
  const [custom, setCustom] = useState(false);
  const known = useMemo(
    () => new Set([...(refs?.branches ?? []), ...(refs?.tags ?? [])].map((r) => r.name)),
    [refs]
  );
  // A vendor build has nothing to list until it has run something: the
  // registry is not enumerated, so the first version is typed in.
  const nothingToPick =
    refs !== null && (refs.branches ?? []).length === 0 && (refs.tags ?? []).length === 0;
  if (custom || nothingToPick || (value && !known.has(value))) {
    return (
      <div className="flex gap-2">
        <input
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className={cn(inputClass, "font-mono")}
          placeholder={nothingToPick ? "version, such as 8.5.4" : "branch, tag or commit"}
        />
        <button
          onClick={() => {
            setCustom(false);
            onChange("");
          }}
          disabled={nothingToPick}
          className={cn(
            "text-[12px] text-[#888] hover:text-white",
            nothingToPick && "hidden"
          )}
        >
          List
        </button>
      </div>
    );
  }
  // A vendor build has versions rather than branches: an image tag, a file, a name.
  const vendor = refs !== null && (refs.branches ?? []).length === 0;
  return (
    <select
      value={value}
      onChange={(e) => (e.target.value === "__custom" ? setCustom(true) : onChange(e.target.value))}
      className={inputClass}
    >
      <option value="">
        {emptyLabel ?? (vendor ? "The newest version" : `Default branch (${refs?.default_branch ?? "HEAD"})`)}
      </option>
      {(refs?.tags ?? []).length > 0 && (
        <optgroup label={vendor ? "Versions" : "Releases and tags"}>
          {(refs?.tags ?? []).slice(0, 80).map((t) => (
            <option key={`t-${t.name}`} value={t.name}>
              {t.name}
            </option>
          ))}
        </optgroup>
      )}
      {(refs?.branches ?? []).length > 0 && (
        <optgroup label="Branches">
          {(refs?.branches ?? []).slice(0, 80).map((b) => (
            <option key={`b-${b.name}`} value={b.name}>
              {b.name}
            </option>
          ))}
        </optgroup>
      )}
      <option value="__custom">{vendor ? "Another version…" : "Another commit…"}</option>
    </select>
  );
}

function ScanOptions({
  mode,
  setMode,
  budget,
  setBudget,
}: {
  mode: "quick" | "standard" | "deep";
  setMode: (m: "quick" | "standard" | "deep") => void;
  budget: string;
  setBudget: (b: string) => void;
}) {
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <Field label="Depth">
        <select value={mode} onChange={(e) => setMode(e.target.value as typeof mode)} className={inputClass}>
          <option value="quick">Quick</option>
          <option value="standard">Standard</option>
          <option value="deep">Deep</option>
        </select>
      </Field>
      <Field label="Budget (USD)">
        <input value={budget} onChange={(e) => setBudget(e.target.value)} className={inputClass} placeholder="no limit" />
      </Field>
    </div>
  );
}

export function Card({ title, icon: Icon, children }: { title: string; icon: typeof Bug; children: ReactNode }) {
  return (
    <section className="space-y-4 rounded-xl border border-white/[0.08] bg-white/[0.02] p-4">
      <h2 className="flex items-center gap-2 text-sm font-medium text-white">
        <Icon className="h-4 w-4 text-[#888]" /> {title}
      </h2>
      {children}
    </section>
  );
}

export function Field({
  label,
  hint,
  className,
  children,
}: {
  label: string;
  hint?: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <label className={cn("block min-w-0 space-y-1", className)}>
      <span className="block text-[12px] font-medium text-[#aaa]">{label}</span>
      {children}
      {hint && <span className="block text-[11px] text-[#666]">{hint}</span>}
    </label>
  );
}

export function SmallButton({
  onClick,
  children,
  icon: Icon,
  busy,
  disabled,
  tone = "default",
}: {
  onClick: () => void;
  children: ReactNode;
  icon?: typeof Bug;
  busy?: boolean;
  disabled?: boolean;
  tone?: "default" | "danger";
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className={cn(
        "inline-flex flex-shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border px-2.5 py-1 text-[12px] transition-colors disabled:opacity-40",
        tone === "danger"
          ? "border-red-500/30 text-red-300 hover:bg-red-500/10"
          : "border-white/15 text-[#ccc] hover:bg-white/[0.06] hover:text-white"
      )}
    >
      {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : Icon ? <Icon className="h-3.5 w-3.5" /> : null}
      {children}
    </button>
  );
}

function LaunchButton({
  onClick,
  disabled,
  busy,
  children,
}: {
  onClick: () => void;
  disabled: boolean;
  busy: boolean;
  children: ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className="inline-flex items-center gap-2 whitespace-nowrap rounded-lg bg-emerald-500 px-4 py-2 text-sm font-medium text-black transition-opacity hover:opacity-90 disabled:opacity-40"
    >
      {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Rocket className="h-4 w-4" />}
      {children}
    </button>
  );
}

function ErrorBox({ children }: { children: ReactNode }) {
  return (
    <div className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/[0.06] px-3 py-2 text-[13px] text-red-300">
      <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" />
      <span className="min-w-0 break-words">{children}</span>
    </div>
  );
}

function LogBox({ text }: { text: string }) {
  return (
    <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-md bg-black p-2 font-mono text-[11px] text-[#aaa] scrollbar-thin">
      {text || "(empty)"}
    </pre>
  );
}

function BackButton({ onBack }: { onBack: () => void }) {
  return (
    <button onClick={onBack} className="flex items-center gap-1 text-[13px] text-[#888] hover:text-white">
      <ArrowLeft className="h-4 w-4" /> All projects
    </button>
  );
}
