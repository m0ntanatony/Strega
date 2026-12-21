# Bench hunts: automatic 1-day and 0-day for libraries and local binaries

Design, 2026-12-20. Repo `/root/bug-bounty/tools/strix`, branch `web-ui`.

## Why

The lab hunts web applications well and automatically: the scout ranks CVEs from
the local mirror, auto-approval starts hunts, the watcher turns silent security
fixes into 1-days, campaigns split a 0-day into map/review/verify, and the
harvester writes each finding out as a folder with a runnable exploit.

Every one of those steps assumes the target is a service that answers on a port.
Two large classes of software are therefore unreachable today:

- **Libraries and dependencies** — libxml2, zlib, an npm or PyPI package. They
  get into the lab as a source project, the setup agent cannot deploy them, and
  the hunt degrades to agents reading code with nothing to run. Most CVEs in the
  mirror are of this kind.
- **Local binaries** — `sudo`, polkit, other setuid or daemon programs. There is
  nothing to deploy and nothing to point a URL at, so they never enter the lab
  at all.

The operator wants both hunted automatically, for 1-days (a known fix) and
0-days (new bugs), to the same standard as the web hunts.

## What a bench is

A **bench** is what replaces "the app is running at this URL" for software that
is not a service. It has three parts, all built by the agents inside their own
sandbox:

1. **The vulnerable build** of the library or binary.
2. **The fixed build** of the same thing, beside it.
3. **A consumer app** — a small real program that uses the dependency the way
   real software uses it, with an HTTP page in front of it.

The exploit is then an ordinary attack on a real program, not a crash in a
synthetic harness.

## Goals

- A 1-day or 0-day hunt against a library or a local binary runs end to end with
  no human step, started the same way web hunts are started today.
- The result is a **working exploit**: code execution, data theft, or root on the
  box — demonstrated through a real program. (The operator chose this over the
  cheaper "crash reproducer" bar.)
- The exploit is re-runnable by someone else, later, from a clean machine.
- A privilege-escalation claim is sound: it must not be possible to get the same
  result without the bug.

## Non-goals

- Kernel vulnerabilities. They need a VM with KVM, which this host does not have.
  They stay out until the remote-lab-host work lands.
- Replacing the web-app path. It keeps working exactly as it does now.
- Fuzzing infrastructure as a product. Agents may fuzz, but no corpus service,
  no persistent fuzzing fleet.

## Anti-goals

Things that would make this a failure even if it technically ran:

- **A "root" that proves nothing.** The sandbox runs as `pentester` with
  passwordless sudo. A hunt that reports "I got root" by way of a shell that
  could already run `sudo su` is worse than no result, because it reads as a
  finding. This is the single biggest risk in the chosen approach, and the
  design below exists mostly to close it.
- **A bench that exists only as sandbox state.** If the only record is a
  container that gets thrown away, nothing can be verified or re-used.
- **A synthetic harness passed off as an exploit.** `main(){ parse(input); }`
  crashing under a sanitizer is a lead, not a finding.

## Constraints

Established by reading the code, not assumed:

- **Sandbox image** (`containers/Dockerfile`): `kalilinux/kali-rolling`, final
  user `pentester`, passwordless sudo, `gcc`, `libc6-dev`, `gdb`, python3,
  node/npm, golang, curl/wget/git. Network is available, so the setup AI can
  install anything else it needs.
- **Capabilities**: Docker defaults plus `NET_ADMIN` and `NET_RAW`. Defaults
  include `CAP_SYS_CHROOT`, so `chroot` works; they exclude `CAP_SYS_ADMIN`, so
  `mount` does not. A chroot therefore cannot have `/proc` mounted inside it.
  Not quite unconditional: `docker_client.py` (~235) adds `SYS_ADMIN` and
  `apparmor:unconfined` when a sandbox manifest asks for FUSE or SYS_ADMIN. No
  such manifest applies to an ordinary scan, so the bench skill states the limit
  plainly rather than hedging it — but if bench hunts ever run under such a
  manifest, that paragraph and the chroot advice need revisiting.
- **No Docker inside the sandbox.** No socket, no nested daemon, no podman.
- **`/workspace` persists** across a stop/resume in a named volume
  (`strix-workspace-<run>`), and is deleted with the run. A long bench build
  survives a restart.
- **Disk is the binding resource.** The host has been near full. A bench build
  (toolchain, two source trees, two installs, an app) is gigabytes, and the
  workspace volume lives until the run is deleted.
- **The lab's safety rules are unchanged**: nothing fetched is auto-run outside
  the sandbox, public PoCs are reading material for a person, exploits against
  live third-party targets only when provably non-crashing. A bench is the
  operator's own sandbox, so exploitation inside it is unrestricted.

## Approaches

**A. Teach the lab's deployment machinery about target kinds.** Libraries and
binaries become lab projects with a new deploy mode; the bench is a container on
the lab network; agents reach it over SSH as they reach a deployed app over HTTP.
Trades: faithful distro environments with full `/proc` and a clean privilege
boundary (the sandbox is not the box being attacked), at the cost of new
deployment machinery, a relay, and SSH key handling.

**B. A separate "native lab" beside the web lab**, with its own projects, pages
and pipeline. Rejected: it duplicates the vulnerable/fixed pair choice, the
scout, the verifier and the harvester, and it contradicts the project's rule of
improving what exists rather than rewriting it.

**C. Build the bench inside the agents' own sandbox.** No deployment, no compose,
no relay: the run's sandbox is the workbench. The setup AI installs and builds
both versions and the consumer app there. Trades: much less machinery and it
reuses the source-only hunt path almost unchanged, but the attacker and the
target share one machine, so a privilege-escalation proof needs its own
construction (below), and no `mount` means a distro chroot is imperfect.

**Chosen: C**, by the operator. The design below adds the one thing C needs to be
sound — a real privilege boundary inside the sandbox — and keeps A in reserve for
when a remote lab host with KVM exists.

## Design

### Target kinds

Every hunt target gets a kind. It decides the instructions, the bench and the
proof.

| Kind | What it is | Bench | Proof |
|---|---|---|---|
| `service` | deployable app (today) | lab deployment, URL | HTTP exploit against the instance |
| `library` | linked or imported by other code | both builds + consumer app | exploit through the consumer app |
| `local` | binary run on a host, often setuid or a daemon | both builds + an unprivileged user | root, as a user who cannot otherwise get it |

Decided cheaply first, by the model only when that is unclear — the same shape as
the existing vendor lookup's `ask_ai=False` fast path:

- An OSV ecosystem (npm, PyPI, Go, Maven, crates.io) or a build file that
  produces a library (`configure.ac` with `libtool`, `Cargo.toml` with a `lib`
  target, a `package.json` with no start script) → `library`.
- A CPE of a known binary package, or a CWE in the privilege family (CWE-250,
  CWE-269, CWE-271) with no network component in the vector → `local`.
- A working lab deployment, or an advisory whose vector is network with a web
  CWE → `service`.
- Otherwise the configured model is asked once, with the advisory text and the
  repository's top-level file list, and must answer with one of the three.

The kind is stored on the project and on the scout candidate, and is editable by
the operator in the UI.

### The bench is a script, not a state

**This is the load-bearing rule of the design.** The agents do not merely build
things in the sandbox; they write `bench/build.sh`, which rebuilds the whole
bench from nothing in a fresh sandbox, and everything else runs against what that
script produced.

It makes three separate things work:

- **Verification.** The existing verify run re-runs each exploit before teardown
  in a clean context. It can only do that if it can rebuild the bench.
- **Re-use.** The harvester already writes findings as folders with the exploit,
  pinned dependencies and a README. `build.sh` is what makes such a folder
  runnable on a machine that never saw this lab.
- **Resumes.** A bench lost to a restart is rebuilt by running one script.

`build.sh` must be idempotent, pin every version it fetches, and take
`--prefix`-style target directories rather than writing to fixed system paths.

### Building, by the setup AI

The AI responsible for deployment picks the base and builds everything, as the
operator asked. Two paths, in order of preference:

1. **From upstream source, in the sandbox's own filesystem.** The AI fetches the
   vulnerable release tarball and the fixed one, builds both, and installs them
   to separate prefixes (`/opt/bench/vuln`, `/opt/bench/fixed`). This is the
   default: it needs no chroot, so `/proc`, `/sys` and ptrace all behave
   normally, and it works for `sudo`, libxml2, zlib, openssl and nearly
   everything else, at any version.
2. **A distro root, when the distro's own build matters** — the CVE is in a
   distro patch, or only `.deb`/`.rpm` artifacts exist. The AI installs
   `debootstrap` (it has sudo and network) and makes a root of the distro it
   picks, or unpacks the specific old package with `dpkg -x`. `chroot` works;
   `mount` does not, so `/proc` is unavailable inside a chroot and anything
   needing it must use path 1 instead. The AI is told this limit explicitly so it
   chooses path 1 by default and falls back knowingly.

Builds are made the way the software is really shipped: distro-default hardening,
ASLR left on. An exploit that only works with protections off is not finished.

### The consumer app: a PoC page that is universal for the dependency

For a `library` target the AI also writes a small real program that uses the
dependency the way real software does, with a page in front of it — the
operator's "landing". One app shape serves any dependency of a given type: a page
with an input that flows into the library's own entry point.

- libxml2 → a page that accepts an uploaded XML document and parses it.
- an image codec → a page that accepts an upload and renders a thumbnail.
- an npm template or parser → an Express page that takes a field and calls it.

Rules:

- It uses the library's **ordinary public API**, the way the library's own
  documentation shows. No reaching into internals to make a bug reachable that
  real callers could not reach.
- It is built **twice**, once against each build, and served on two ports, so the
  same exploit can be fired at both.
- It is part of `build.sh`.

For a `local` target there is no page; the consumer is the shell of an
unprivileged user.

### Proving a local privilege escalation

The sandbox's own user, `pentester`, has passwordless sudo. Nothing run as
`pentester` can demonstrate anything. So the bench creates its own privilege
boundary:

- `build.sh` creates a user, `victim`, with a home directory, no sudo entry, and
  membership of no group but its own.
- The vulnerable binary is installed setuid root under the bench prefix.
- The exploit is run **only** as that user, through `setpriv` or `su - victim`,
  never from the agent's own shell.
- The proof is an artifact only root could create: a file written to
  `/root/strix-proof-<run-id>` containing the run id, read back afterwards.

The verifier does not take the claim at face value. Before it accepts a `local`
finding it checks, as its own step:

- `sudo -l -U victim` lists nothing,
- `id victim` shows no privileged group,
- the same exploit run against the **fixed** build fails,
- and the proof file exists with the right contents, and did not exist before.

A finding that fails any of those checks is recorded as not reproduced.

### What counts as finished

The operator chose the working-exploit bar, so:

- **Finished**: the exploit achieves real impact through a real program — command
  execution, file read of something it should not reach, or root as `victim` —
  on the vulnerable build, and the identical attempt fails on the fixed build.
- **Partial, and filed as such**: a crash under a sanitizer, a reachable
  assertion, a memory-safety report with no control. This is recorded as progress
  (it is genuine information and must not be thrown away), the coverage row says
  what was achieved, and **the goal stays open** so the hunt keeps working toward
  the exploit rather than finishing on the crash.
- The attack-chaining and coverage rules of `finish_scan` are unchanged and still
  apply.

### Automatic

Nothing new is needed in the scheduling; the existing pieces gain a kind:

- The **scout** already ranks 1-day candidates from the mirror by severity, KEV,
  EPSS and whether a fix commit exists. It tags each candidate with its kind.

  Corrected during implementation: this section first claimed the scout drops
  candidates that have no deployable product. It does not — a candidate with a
  repository and a fix commit was always kept. What really lost library CVEs was
  the class vocabulary behind `_worth_hunting`: memory-safety words were absent
  from `research_pocs.CLASSES` entirely, so a use-after-free was *unrecognised*
  and survived only as KEV or high-EPSS, while privilege escalation sat inside
  `auth`, which the filter drops as somebody else's work. Both classes benches
  exist for were discarded before anything asked what kind of software they were
  in. `memory` and `privesc` are now classes of their own and count as the lab's
  own work for every target, not only for benches.
- **Auto-approval** starts them under the existing cap on self-started runs, the
  daily count and the monthly limit.
- The **watcher** keeps turning security fixes in tracked projects into 1-days;
  for a `library` project those now become bench hunts instead of degrading.
- The **campaign** phases (map, review, verify) work unchanged for a 0-day on a
  library: the map inventories the API surface, the review runs own areas of it,
  the verify run rebuilds the bench and re-runs each exploit.

### Disk

A bench is large and workspace volumes persist until a run is deleted, on a host
that has been near full. So:

- The existing free-disk minimum is checked before a bench hunt starts, against a
  higher floor than a service hunt needs.
- `build.sh` builds into the workspace, and the hunt deletes build trees once the
  installs exist.
- The lab's existing reaper gains the orphaned workspace volumes of deleted runs.

## Known gaps after the first implementation

- **`launch_watch_diff` has no bench.** The watcher's silent-fix path goes
  through `one_day_instruction` and so is covered, but its ordinary commit
  review gets only a one-line note: no bench block and no `bench` skill. A
  commit review on a library project therefore still has nothing to run.
- **The proof file's run id is a placeholder.** `run_name` is minted inside
  `_launch`, after the instruction text is built, so the instruction says
  `/root/strix-proof-<run id>` literally. Agents can read their own run id, and
  the skill says the same thing, so the two agree — but inlining it would mean
  minting the name earlier.
- **`guess`'s file-list signal is unused at scout time**, because the scout has
  no checkout and would need a call per candidate to get one. It costs a few
  more model questions than it needs to.
- **None of this has been run against a real bench.** The operator will test it
  on a host with room; this one has 3 GB free against a 20 GB floor.

## What is left to the builder

- Exact storage of the kind (project record, scout candidate) and its UI control.
- The precise wording of the bench skill and of the instruction text; follow the
  voice of `strix/skills/research/one_day.md`.
- Whether the bench skill is one file or splits `library` and `local`.
- The disk floor's number.
- How the verify run is told to rebuild a bench (an argument on the verify
  launch, versus the instruction naming `bench/build.sh`).

## Calls made here, not by the operator

- The `victim` user and the four verifier checks. Approach C is unsound without
  them, and the operator's choice of C is what makes them necessary.
- Source build as the default path and chroot as a knowing fallback, because the
  missing `CAP_SYS_ADMIN` makes a chroot's `/proc` unavailable.
- Reusing the existing source-only 1-day path and the campaign phases rather than
  adding hunt kinds.
- Crashes filed as partial progress with the goal left open, rather than
  discarded or treated as finished.
- Kernel bugs out of scope until a KVM host exists.
