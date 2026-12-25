import { useCallback, useEffect, useState, type FormEvent } from "react";
import { AlertTriangle, ChevronRight, Eye, FlaskConical, GitBranch, HardDrive, Loader2, Plus, Server } from "lucide-react";
import {
  createLabProduct,
  createLabProject,
  fetchLab,
  type LabDisk,
  type LabProjectSummary,
} from "@/data/serverSource";
import { inputClass } from "@/components/web/LaunchScanView";
import { cn } from "@/lib/utils";
import { useUrlParam } from "@/lib/urlState";
import LabProjectView from "./LabProject";
import LabHostsPanel from "./LabHosts";
import LabResearchPanel, { TabStrip, type ResearchTab } from "./LabResearch";

/**
 * The research lab: open-source projects the operator hunts 0-days and
 * 1-days in. Each project is a repository the server clones; its versions run
 * privately on a Docker network only the scan's sandbox joins.
 */
export default function LabView({
  onOpenRun,
  onLaunched,
  openFinding,
  onFindingShown,
}: {
  onOpenRun: (run: string) => void;
  onLaunched: (run: string) => void;
  /** A finding's folder, clicked on the Overview: open the Files tab at it. */
  openFinding?: string | null;
  onFindingShown?: () => void;
}) {
  // In the address bar, so a reload stays on the project.
  const [selected, setSelected] = useUrlParam<string>("project", "");
  const [tab, setTab] = useState<ResearchTab>("deploys");
  const [suggestions, setSuggestions] = useState(0);
  // A folder opened from inside the lab (the exploit register), as opposed
  // to one handed in from the Overview.
  const [folder, setFolder] = useState<string | null>(null);

  // Arriving from a finding means the question is "what did it say", not
  // "what shall I deploy": the page opens on the answer.
  useEffect(() => {
    if (openFinding) setTab("files");
  }, [openFinding]);

  if (selected) {
    return (
      <LabProjectView
        id={selected}
        onBack={() => setSelected("")}
        onOpenRun={onOpenRun}
        onLaunched={onLaunched}
        onDeleted={() => setSelected("")}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold text-white">
            <FlaskConical className="h-6 w-6 text-emerald-400" /> Research lab
          </h1>
          <p className="mt-1 max-w-3xl text-sm text-[#888]">
            Hunt 0-days and 1-days in open-source software. The lab clones a project, runs the versions you pick on a
            private Docker network, and points the agents at the source and those instances only.
          </p>
        </div>
        <TabStrip
          tab={tab}
          setTab={setTab}
          counts={{ deploys: null, suggestions, exploits: null, files: null }}
        />
      </div>

      {tab === "deploys" ? (
        <ProjectList onOpen={setSelected} />
      ) : (
        <LabResearchPanel
          tab={tab}
          counts={setSuggestions}
          onOpenProject={setSelected}
          focus={openFinding ?? folder}
          onFocusShown={() => {
            setFolder(null);
            onFindingShown?.();
          }}
          onOpenFolder={(path) => {
            setFolder(path);
            setTab("files");
          }}
          onOpenRun={onOpenRun}
        />
      )}
    </div>
  );
}

export function formatBytes(bytes: number): string {
  const gb = bytes / 1024 ** 3;
  if (gb >= 1) return `${gb.toFixed(1)} GB`;
  const mb = bytes / 1024 ** 2;
  if (mb >= 1) return `${Math.round(mb)} MB`;
  // A vendor's whole delivery can be one installer script of a few hundred bytes.
  const kb = bytes / 1024;
  return kb >= 1 ? `${Math.round(kb)} KB` : `${Math.round(bytes)} B`;
}

export function DiskWarning({ disk }: { disk: LabDisk | null }) {
  if (!disk || disk.free >= disk.minimum) return null;
  return (
    <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/[0.06] px-3 py-2 text-[13px] text-amber-200">
      <HardDrive className="mt-0.5 h-4 w-4 flex-shrink-0" />
      <span>
        Only {formatBytes(disk.free)} free. The lab needs at least {formatBytes(disk.minimum)} to clone or deploy
        (STRIX_LAB_MIN_FREE_GB). Free some space first.
      </span>
    </div>
  );
}

function ProjectList({ onOpen }: { onOpen: (id: string) => void }) {
  const [projects, setProjects] = useState<LabProjectSummary[] | null>(null);
  const [disk, setDisk] = useState<LabDisk | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [repoUrl, setRepoUrl] = useState("");
  const [name, setName] = useState("");
  const [adding, setAdding] = useState(false);
  // Source, or a vendor build with no source to read.
  const [kind, setKind] = useState<"source" | "product">("source");
  const [addError, setAddError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const data = await fetchLab();
      setProjects(data.projects);
      setDisk(data.disk);
      setLoadError(null);
    } catch {
      setLoadError("Could not load the lab.");
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 4000);
    return () => window.clearInterval(timer);
  }, [load]);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (!repoUrl.trim() || adding) return;
    setAdding(true);
    setAddError(null);
    const res =
      kind === "product"
        ? await createLabProduct(repoUrl.trim(), name.trim() || undefined)
        : await createLabProject(repoUrl.trim(), name.trim() || undefined);
    setAdding(false);
    if (!res.ok) {
      setAddError(res.error);
      return;
    }
    setRepoUrl("");
    setName("");
    const project = res.data.project as { id: string } | undefined;
    if (project?.id) onOpen(project.id);
    else void load();
  };

  return (
    <div className="space-y-6">
      <DiskWarning disk={disk} />

      <form onSubmit={add} className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <span className="text-sm font-medium text-white">Add a project</span>
          <div className="flex gap-0.5 rounded-lg border border-white/[0.08] p-0.5">
            {([
              { key: "source" as const, label: "Open source" },
              { key: "product" as const, label: "Vendor build" },
            ]).map((option) => (
              <button
                key={option.key}
                type="button"
                onClick={() => {
                  setKind(option.key);
                  setAddError(null);
                }}
                className={cn(
                  "rounded-md px-2.5 py-1 text-[12px] transition-colors",
                  kind === option.key
                    ? "bg-white/[0.08] text-[#ededed]"
                    : "text-[#777] hover:text-[#aaa]"
                )}
              >
                {option.label}
              </button>
            ))}
          </div>
        </div>
        <p className="mb-3 max-w-2xl text-[12px] leading-relaxed text-[#777]">
          {kind === "source"
            ? "A git repository. The lab clones it, runs the versions you pick, and the agents read the source."
            : "Software a vendor lets you install but not read \u2014 Confluence, Jira, Nexus, an enterprise build. Give the image; a version is its tag. The lab runs two versions side by side, but there is no source and no diff, so the hunt is black-box."}
        </p>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            placeholder={kind === "source" ? "https://github.com/org/project" : "atlassian/confluence"}
            className={cn(inputClass, "sm:flex-[2]")}
            aria-label={kind === "source" ? "Repository URL" : "Vendor image"}
          />
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Name (optional)"
            className={cn(inputClass, "sm:flex-1")}
            aria-label="Project name"
          />
          <button
            type="submit"
            disabled={!repoUrl.trim() || adding}
            className="inline-flex flex-shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-lg bg-white px-4 py-2 text-sm font-medium text-black transition-opacity hover:opacity-90 disabled:opacity-40"
          >
            {adding ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />} Add
          </button>
        </div>
        {addError && <p className="mt-2 text-[13px] text-red-400">{addError}</p>}
      </form>

      {loadError && <p className="text-sm text-red-400">{loadError}</p>}

      {projects && projects.length === 0 && (
        <p className="py-10 text-center text-sm text-[#666]">No projects yet. Add a repository to start.</p>
      )}

      <div className="grid gap-3 md:grid-cols-2">
        {(projects ?? []).map((p) => (
          <ProjectCard key={p.id} project={p} onOpen={() => onOpen(p.id)} />
        ))}
      </div>

      <LabHostsPanel />
    </div>
  );
}

function ProjectCard({ project, onOpen }: { project: LabProjectSummary; onOpen: () => void }) {
  const deployments = Object.entries(project.deployments);
  const up = deployments.filter(([, d]) => d.state === "up").length;
  return (
    <button
      onClick={onOpen}
      className="group flex flex-col gap-3 rounded-xl border border-white/[0.08] bg-white/[0.02] p-4 text-left transition-colors hover:border-white/20 hover:bg-white/[0.04]"
    >
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <div className="truncate text-[15px] font-medium text-white">{project.name}</div>
          <div className="truncate font-mono text-[12px] text-[#666]">
            {project.kind === "product" ? project.image : project.repo_url}
          </div>
        </div>
        <ChevronRight className="h-4 w-4 flex-shrink-0 text-[#555] transition-colors group-hover:text-white" />
      </div>
      <div className="flex flex-wrap items-center gap-2 text-[11px]">
        {project.state !== "ready" ? (
          <Badge tone={project.state === "error" ? "red" : "amber"}>
            {project.state === "cloning" ? (
              <>
                <Loader2 className="h-3 w-3 animate-spin" /> cloning
              </>
            ) : (
              <>
                <AlertTriangle className="h-3 w-3" /> clone failed
              </>
            )}
          </Badge>
        ) : (
          <Badge tone="neutral">
            <GitBranch className="h-3 w-3" /> {project.default_branch ?? "?"}
          </Badge>
        )}
        <Badge tone={project.deploy_mode === "none" ? "neutral" : "sky"}>
          <Server className="h-3 w-3" />
          {project.deploy_mode === "none"
            ? "source only"
            : `${project.deploy_mode}${project.host ? ` on ${project.host}` : ""}${up ? ` · ${up} up` : ""}`}
        </Badge>
        {project.watch.enabled && (
          <Badge tone="emerald">
            <Eye className="h-3 w-3" /> watching
          </Badge>
        )}
        <span className="ml-auto text-[#666]">
          {project.runs} run{project.runs === 1 ? "" : "s"}
          {project.active_runs > 0 && <span className="text-emerald-400"> · {project.active_runs} active</span>}
        </span>
      </div>
    </button>
  );
}

export function Badge({
  tone,
  children,
}: {
  tone: "neutral" | "sky" | "emerald" | "amber" | "red" | "purple";
  children: React.ReactNode;
}) {
  const tones = {
    neutral: "bg-white/[0.06] text-[#aaa]",
    sky: "bg-sky-500/10 text-sky-300",
    emerald: "bg-emerald-500/10 text-emerald-300",
    amber: "bg-amber-500/10 text-amber-300",
    red: "bg-red-500/10 text-red-300",
    purple: "bg-purple-500/10 text-purple-300",
  };
  return <span className={cn("inline-flex items-center gap-1 rounded px-1.5 py-0.5", tones[tone])}>{children}</span>;
}
