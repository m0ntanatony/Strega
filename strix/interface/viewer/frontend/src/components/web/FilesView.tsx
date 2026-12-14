import { useCallback, useEffect, useState } from "react";
import {
  ChevronRight,
  Download,
  File as FileIcon,
  Folder,
  RefreshCw,
  FolderOpen,
} from "lucide-react";
import { fetchFileContent, fetchFiles, type FileEntry, type FileListing } from "@/data/serverSource";
import { cn } from "@/lib/utils";

/**
 * The workspace of the scan you are looking at, and only that scan.
 *
 * This reads inside the run's own sandbox container, so it exists exactly as
 * long as the scan does: when the container is gone the tab says so rather
 * than showing a stale copy. Nothing outside `/workspace` is reachable.
 */

export function FilesView({ run }: { run: string }) {
  const [listing, setListing] = useState<FileListing | null>(null);
  const [path, setPath] = useState<string>("/workspace");
  const [open, setOpen] = useState<{ path: string; text: string; binary: boolean; truncated: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(
    async (target: string) => {
      setLoading(true);
      try {
        const next = await fetchFiles(run, target);
        setListing(next);
        setPath(next.path);
        setError(null);
      } catch (e) {
        setError(e instanceof Error ? e.message : "Could not read the workspace.");
      } finally {
        setLoading(false);
      }
    },
    [run]
  );

  useEffect(() => {
    void load("/workspace");
  }, [load]);

  const openEntry = async (entry: FileEntry) => {
    if (entry.dir) {
      setOpen(null);
      await load(entry.path);
      return;
    }
    try {
      setOpen(await fetchFileContent(run, entry.path));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not read that file.");
    }
  };

  const crumbs = path.replace(/^\/workspace\/?/, "").split("/").filter(Boolean);

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <nav className="flex min-w-0 flex-1 items-center gap-1 text-xs text-[#888]">
          <button
            type="button"
            onClick={() => void load("/workspace")}
            className="shrink-0 transition-colors hover:text-white"
          >
            workspace
          </button>
          {crumbs.map((part, i) => (
            <span key={part + i} className="flex min-w-0 items-center gap-1">
              <ChevronRight className="h-3 w-3 shrink-0 text-[#555]" aria-hidden="true" />
              <button
                type="button"
                onClick={() => void load("/workspace/" + crumbs.slice(0, i + 1).join("/"))}
                className="truncate transition-colors hover:text-white"
              >
                {part}
              </button>
            </span>
          ))}
        </nav>
        <button
          type="button"
          onClick={() => void load(path)}
          aria-label="Refresh"
          className="rounded p-1.5 text-[#888] transition-colors hover:bg-white/[0.06] hover:text-white"
        >
          <RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} aria-hidden="true" />
        </button>
        <a
          href={`/api/files/download?run=${encodeURIComponent(run)}`}
          className="inline-flex items-center gap-1.5 rounded border border-[#2a2a2a] px-2.5 py-1 text-[11px] text-[#bbb] transition-colors hover:border-[#444] hover:text-white"
        >
          <Download className="h-3 w-3" aria-hidden="true" />
          Download all
        </a>
      </div>

      {error ? (
        <Unavailable message={error} />
      ) : (
        <div className="grid gap-3 lg:grid-cols-[minmax(0,300px)_1fr]">
          <div className="rounded-lg border border-[#222]">
            {listing && listing.entries.length === 0 ? (
              <p className="px-4 py-10 text-center text-xs text-[#777]">This folder is empty.</p>
            ) : (
              <ul className="divide-y divide-[#161616]">
                {listing?.entries.map((entry) => (
                  <li key={entry.path}>
                    <button
                      type="button"
                      onClick={() => void openEntry(entry)}
                      className={cn(
                        "flex w-full items-center gap-2 px-3 py-2 text-left text-xs transition-colors hover:bg-white/[0.03]",
                        open?.path === entry.path && "bg-white/[0.05]"
                      )}
                    >
                      {entry.dir ? (
                        <Folder className="h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
                      ) : (
                        <FileIcon className="h-3.5 w-3.5 shrink-0 text-[#666]" aria-hidden="true" />
                      )}
                      <span className="min-w-0 flex-1 truncate text-[#ddd]">{entry.name}</span>
                      {!entry.dir && (
                        <span className="shrink-0 tabular-nums text-[10px] text-[#666]">
                          {bytes(entry.size)}
                        </span>
                      )}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="min-w-0 rounded-lg border border-[#222]">
            {open ? (
              <>
                <div className="flex items-center gap-2 border-b border-[#1d1d1d] px-3 py-2">
                  <p className="truncate font-mono text-[11px] text-[#aaa]">{open.path}</p>
                  {open.truncated && (
                    <span className="ml-auto shrink-0 text-[10px] text-amber-400">
                      first 2 MB
                    </span>
                  )}
                </div>
                {open.binary ? (
                  <p className="px-4 py-10 text-center text-xs text-[#777]">
                    That file is binary. Use <span className="text-[#aaa]">Download all</span> to
                    get it.
                  </p>
                ) : (
                  <pre className="max-h-[60vh] overflow-auto scrollbar-thin px-3 py-2.5 font-mono text-[11px] leading-relaxed text-[#ccc]">
                    {open.text}
                  </pre>
                )}
              </>
            ) : (
              <p className="px-4 py-16 text-center text-xs text-[#777]">
                Pick a file to read it.
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function Unavailable({ message }: { message: string }) {
  return (
    <div className="rounded-lg border border-[#222] px-4 py-16 text-center">
      <FolderOpen className="mx-auto h-5 w-5 text-[#555]" aria-hidden="true" />
      <p className="mt-3 text-sm text-white">No workspace to show</p>
      <p className="mx-auto mt-1.5 max-w-sm text-xs leading-relaxed text-[#888]">{message}</p>
    </div>
  );
}

function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export default FilesView;
