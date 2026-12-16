import { useCallback, useEffect, useState, type FormEvent } from "react";
import { AlertTriangle, Check, ChevronDown, ChevronUp, Copy, Cpu, Loader2, Plus, RefreshCw, Server, ShieldCheck, Trash2 } from "lucide-react";
import { addLabHost, fetchLabHosts, labHostAction, setUpLabHost, type HostSetup, type LabHost } from "@/data/serverSource";
import { inputClass } from "@/components/web/LaunchScanView";
import { cn } from "@/lib/utils";
import { Badge, formatBytes } from "./LabView";
import { Card, Field, SmallButton } from "./LabProject";

/**
 * Other machines the lab can run apps on, over SSH. The lab logs in with its
 * own key; the operator confirms each host's key fingerprint once, and every
 * connection after that checks it.
 */
export default function LabHostsPanel() {
  const [hosts, setHosts] = useState<LabHost[] | null>(null);
  const [keys, setKeys] = useState({ main: "", relay: "" });
  const [users, setUsers] = useState<Record<string, string[]>>({});
  const [loadError, setLoadError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [open, setOpen] = useState(false);
  // An admin password typed in "Add a host", waiting for the operator to
  // confirm the host key. Held in this page only, and dropped once used.
  const [pending, setPending] = useState<Record<string, HostSetup>>({});

  const load = useCallback(async () => {
    try {
      const data = await fetchLabHosts();
      setHosts(data.hosts);
      setKeys({ main: data.public_key, relay: data.relay_public_key });
      setUsers(data.users);
      setLoadError(null);
    } catch {
      setLoadError("Could not load the lab hosts.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Setting a host up is a page of instructions you read once and never
  // again, so it is folded away: the page below it is the one in daily use.
  const count = hosts?.length ?? 0;
  return (
    <Card title="Lab hosts" icon={Server}>
      <div className="flex flex-wrap items-center gap-2">
        <p className="max-w-2xl flex-1 text-[13px] text-[#888]">
          {count
            ? `${count} machine${count === 1 ? "" : "s"} this lab can deploy apps on, besides this one.`
            : "Apps run on this machine. Another Linux box with Docker can take them instead."}
        </p>
        <SmallButton icon={open ? ChevronUp : ChevronDown} onClick={() => setOpen((v) => !v)}>
          {open ? "Hide" : count ? "Manage" : "Set one up"}
        </SmallButton>
      </div>

      {open && (
        <p className="max-w-3xl text-[13px] text-[#888]">
          Run a project&apos;s app on another Linux machine with Docker, chosen per project in Setup. Scans still run
          here and reach the app at the same private URL, through an SSH tunnel. A host with KVM can later run Windows
          targets.
        </p>
      )}
      {loadError && <p className="text-[13px] text-red-400">{loadError}</p>}

      {open && (hosts ?? []).map((h) => (
        <HostRow
          key={h.name}
          host={h}
          users={users[h.name] ?? []}
          reload={load}
          setup={pending[h.name]}
          onSetupUsed={() => setPending(({ [h.name]: _used, ...rest }) => rest)}
        />
      ))}

      {!open ? null : adding || (hosts && hosts.length === 0) ? (
        <AddHost
          keys={keys}
          onDone={(name, setup) => {
            if (setup) setPending((p) => ({ ...p, [name]: setup }));
            setAdding(false);
            void load();
          }}
          onCancel={hosts?.length ? () => setAdding(false) : undefined}
        />
      ) : (
        <SmallButton icon={Plus} onClick={() => setAdding(true)}>
          Add a host
        </SmallButton>
      )}
    </Card>
  );
}

function setupCommands(keys: { main: string; relay: string }, user: string): string {
  const u = user || "strixlab";
  return [
    `# On the host, as root (Debian/Ubuntu with Docker installed):`,
    `useradd -m -s /bin/bash ${u}`,
    `usermod -aG docker ${u}            # Docker access is root-equivalent: use a machine meant for this`,
    `getent group kvm >/dev/null && usermod -aG kvm ${u}`,
    `install -d -m 700 -o ${u} -g ${u} ~${u}/.ssh`,
    `# The lab's key (runs Docker) and the relays' key (tunnels only):`,
    `echo '${keys.main}' >> ~${u}/.ssh/authorized_keys`,
    `echo 'command="/bin/false",restrict,port-forwarding ${keys.relay}' >> ~${u}/.ssh/authorized_keys`,
    `chown ${u}: ~${u}/.ssh/authorized_keys && chmod 600 ~${u}/.ssh/authorized_keys`,
    `sshd -T | grep -i allowtcpforwarding   # must say yes or local`,
  ].join("\n");
}

function AddHost({
  keys,
  onDone,
  onCancel,
}: {
  keys: { main: string; relay: string };
  onDone: (name: string, setup: HostSetup | null) => void;
  onCancel?: () => void;
}) {
  const [name, setName] = useState("");
  const [user, setUser] = useState("strixlab");
  const [address, setAddress] = useState("");
  const [port, setPort] = useState("22");
  const [byPassword, setByPassword] = useState(true);
  const [login, setLogin] = useState("root");
  const [password, setPassword] = useState("");
  const [installDocker, setInstallDocker] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const commands = setupCommands(keys, user.trim());

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const clean = name.trim();
    const res = await addLabHost({ name: clean, user: user.trim(), host: address.trim(), port: Number(port) || 22 });
    setBusy(false);
    if (!res.ok) setError(res.error);
    else onDone(clean, byPassword ? { login: login.trim() || "root", password, install_docker: installDocker } : null);
  };

  return (
    <form onSubmit={submit} className="space-y-3 rounded-lg border border-white/[0.08] p-3">
      <div className="flex flex-wrap gap-1.5 text-[12px]">
        {[
          { on: true, label: "Set it up for me" },
          { on: false, label: "I'll run the commands" },
        ].map((o) => (
          <button
            key={o.label}
            type="button"
            onClick={() => setByPassword(o.on)}
            className={cn(
              "rounded-md border px-2.5 py-1",
              byPassword === o.on ? "border-white/30 bg-white/[0.06] text-white" : "border-white/[0.08] text-[#888] hover:text-white"
            )}
          >
            {o.label}
          </button>
        ))}
      </div>
      <div className="text-[12px] font-medium text-[#aaa]">{byPassword ? "The machine" : "Then add it (after step 1 below)"}</div>
      <div className="grid gap-2 sm:grid-cols-[1fr_1fr_2fr_90px]">
        <Field label="Name">
          <input value={name} onChange={(e) => setName(e.target.value.toLowerCase())} className={inputClass} placeholder="vps" />
        </Field>
        <Field label="Lab user">
          <input value={user} onChange={(e) => setUser(e.target.value)} className={inputClass} />
        </Field>
        <Field label="Address">
          <input value={address} onChange={(e) => setAddress(e.target.value)} className={inputClass} placeholder="203.0.113.7" />
        </Field>
        <Field label="SSH port">
          <input value={port} onChange={(e) => setPort(e.target.value)} className={inputClass} />
        </Field>
      </div>
      {byPassword ? (
        <div className="space-y-2">
          <p className="max-w-3xl text-[12px] text-[#888]">
            The lab logs in once with the machine&apos;s admin password, after you confirm its host key. It creates
            the lab user above, adds it to the docker group, installs Docker if it is missing (Debian/Ubuntu), and
            installs its own keys. The password is used for that one login and stored nowhere; every login after
            that uses the lab&apos;s key. Docker access is root-equivalent: use a machine meant for this.
          </p>
          <div className="grid gap-2 sm:grid-cols-[1fr_2fr]">
            <Field label="Admin login (root or a sudo user)">
              <input value={login} onChange={(e) => setLogin(e.target.value)} className={inputClass} autoComplete="off" />
            </Field>
            <Field label="Its password">
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={inputClass}
                autoComplete="new-password"
              />
            </Field>
          </div>
          <label className="flex items-center gap-2 text-[12px] text-[#aaa]">
            <input type="checkbox" checked={installDocker} onChange={(e) => setInstallDocker(e.target.checked)} />
            Install Docker and compose if they are missing
          </label>
        </div>
      ) : (
      <div className="space-y-1">
        <div className="flex items-center gap-2 text-[12px] font-medium text-[#aaa]">
          1. Let the lab log in
          <button
            type="button"
            onClick={() => {
              void navigator.clipboard.writeText(commands).then(() => {
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1500);
              });
            }}
            className="ml-auto inline-flex items-center gap-1 text-[11px] text-[#888] hover:text-white"
          >
            {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />} {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <pre className="overflow-x-auto whitespace-pre rounded-md bg-black/40 p-2 font-mono text-[11px] leading-relaxed text-[#bbb]">
          {commands}
        </pre>
      </div>
      )}
      <div className="flex items-center gap-2">
        <button
          type="submit"
          disabled={busy || !name.trim() || !address.trim() || (byPassword && !password)}
          className="inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2 text-sm font-medium text-black hover:opacity-90 disabled:opacity-40"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />} Add and read its keys
        </button>
        {onCancel && (
          <button type="button" onClick={onCancel} className="text-sm text-[#888] hover:text-white">
            Cancel
          </button>
        )}
        {error && <span className="text-[13px] text-red-400">{error}</span>}
      </div>
    </form>
  );
}

function HostRow({
  host,
  users,
  reload,
  setup,
  onSetupUsed,
}: {
  host: LabHost;
  users: string[];
  reload: () => Promise<void>;
  setup?: HostSetup;
  onSetupUsed: () => void;
}) {
  const [busy, setBusy] = useState<"trust" | "check" | "remove" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [did, setDid] = useState<string[]>([]);
  const caps = host.caps;

  const act = async (action: "trust" | "check" | "remove") => {
    if (action === "remove" && !window.confirm(`Remove the lab host ${host.name}?`)) return;
    setBusy(action);
    let res = await labHostAction(action, host.name);
    if (res.ok && action === "trust" && setup) {
      // The key is pinned now, so the password goes only to this machine.
      res = await setUpLabHost(host.name, setup);
      onSetupUsed();
      const done = (res.ok ? (res.data as { host?: LabHost }).host?.setup : null) ?? [];
      setDid(done);
    }
    setBusy(null);
    setError(res.ok ? null : res.error);
    await reload();
  };

  return (
    <div className="space-y-2 rounded-lg border border-white/[0.08] p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium text-white">{host.name}</span>
        <span className="font-mono text-[12px] text-[#888]">
          {host.user}@{host.host}
          {host.port !== 22 ? `:${host.port}` : ""}
        </span>
        {!host.trusted ? (
          <Badge tone="amber">
            <AlertTriangle className="h-3 w-3" /> key not confirmed
          </Badge>
        ) : host.error ? (
          <Badge tone="red">
            <AlertTriangle className="h-3 w-3" /> not usable
          </Badge>
        ) : caps ? (
          <Badge tone="emerald">
            <ShieldCheck className="h-3 w-3" /> ready
          </Badge>
        ) : null}
        <span className="ml-auto flex gap-2">
          {host.trusted && (
            <SmallButton icon={RefreshCw} busy={busy === "check"} disabled={busy !== null} onClick={() => void act("check")}>
              Check
            </SmallButton>
          )}
          <SmallButton tone="danger" icon={Trash2} busy={busy === "remove"} disabled={busy !== null} onClick={() => void act("remove")}>
            Remove
          </SmallButton>
        </span>
      </div>

      {!host.trusted && (
        <div className="space-y-2 rounded-md border border-amber-500/20 bg-amber-500/[0.04] p-2 text-[12px] text-[#ccc]">
          <p>
            Compare these with the host&apos;s own keys before confirming (on the host:{" "}
            <code className="font-mono text-[11px]">for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $k; done</code>
            ):
          </p>
          <ul className="space-y-0.5 font-mono text-[11px] text-[#bbb]">
            {host.fingerprints.map((f) => (
              <li key={f}>{f}</li>
            ))}
          </ul>
          <SmallButton icon={ShieldCheck} busy={busy === "trust"} disabled={busy !== null} onClick={() => void act("trust")}>
            {setup ? `They match: trust and set it up as ${setup.login}` : "They match: trust and connect"}
          </SmallButton>
        </div>
      )}

      {host.trusted && caps && (
        <div className="flex flex-wrap gap-1.5 text-[11px]">
          <Badge tone={caps.docker ? "neutral" : "red"}>Docker {caps.docker ?? "missing"}</Badge>
          <Badge tone={caps.compose ? "neutral" : "red"}>compose {caps.compose ?? "missing"}</Badge>
          {caps.cpus != null && (
            <Badge tone="neutral">
              <Cpu className="h-3 w-3" /> {caps.cpus} CPUs
            </Badge>
          )}
          {caps.mem_gb != null && <Badge tone="neutral">{caps.mem_gb} GB RAM</Badge>}
          {caps.free_bytes != null && <Badge tone="neutral">{formatBytes(caps.free_bytes)} free</Badge>}
          <Badge tone={caps.kvm ? "emerald" : "neutral"}>
            {caps.kvm ? "KVM: Windows VMs possible" : caps.kvm_device ? "KVM: no access for this user" : "no KVM"}
          </Badge>
          {host.checked_at && <span className="self-center text-[#666]">checked {new Date(host.checked_at).toLocaleString()}</span>}
        </div>
      )}
      {did.length > 0 && <p className="text-[12px] text-emerald-300/80">Set up: {did.join("; ")}.</p>}
      {host.error && <p className="text-[12px] text-red-400">{host.error}</p>}
      {host.trusted && (host.error || !caps) && (
        <PasswordSetup
          host={host}
          onDone={async (done) => {
            setDid(done);
            await reload();
          }}
        />
      )}
      {users.length > 0 && <p className={cn("text-[12px] text-[#888]")}>Used by {users.join(", ")}</p>}
      {error && <p className="text-[12px] text-red-400">{error}</p>}
    </div>
  );
}

/** Set a confirmed host up (again) with its admin password: for a first try that failed. */
function PasswordSetup({ host, onDone }: { host: LabHost; onDone: (done: string[]) => Promise<void> }) {
  const [open, setOpen] = useState(false);
  const [login, setLogin] = useState("root");
  const [password, setPassword] = useState("");
  const [installDocker, setInstallDocker] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) {
    return (
      <button type="button" onClick={() => setOpen(true)} className="text-[12px] text-[#888] underline-offset-2 hover:text-white hover:underline">
        Set it up with the admin password
      </button>
    );
  }
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    const res = await setUpLabHost(host.name, { login: login.trim() || "root", password, install_docker: installDocker });
    setBusy(false);
    setPassword("");
    if (!res.ok) {
      setError(res.error);
      return;
    }
    setError(null);
    setOpen(false);
    await onDone((res.data as { host?: LabHost }).host?.setup ?? []);
  };
  return (
    <form onSubmit={submit} className="flex flex-wrap items-end gap-2 text-[12px]">
      <Field label="Admin login">
        <input value={login} onChange={(e) => setLogin(e.target.value)} className={cn(inputClass, "w-32")} autoComplete="off" />
      </Field>
      <Field label="Password (used once, not kept)">
        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className={cn(inputClass, "w-56")}
          autoComplete="new-password"
        />
      </Field>
      <label className="mb-2 flex items-center gap-1.5 text-[#aaa]">
        <input type="checkbox" checked={installDocker} onChange={(e) => setInstallDocker(e.target.checked)} /> install Docker
      </label>
      <button
        type="submit"
        disabled={busy || !password}
        className="mb-1 inline-flex items-center gap-1.5 rounded-md border border-white/[0.12] px-2.5 py-1 text-[12px] text-white disabled:opacity-40"
      >
        {busy ? <Loader2 className="h-3 w-3 animate-spin" /> : <ShieldCheck className="h-3 w-3" />} Set up
      </button>
      {error && <span className="mb-2 text-red-400">{error}</span>}
    </form>
  );
}
