---
name: bench
description: Build a bench for software that is not a service - the vulnerable build, the fixed build and a real consumer app, rebuilt from nothing by bench/build.sh, with a privilege boundary that makes a root claim mean something
---

# The Bench: Hunting Libraries and Local Binaries

Your target is not a service. There is no URL and nothing was deployed for you:
it is a library other programs link or import (libxml2, zlib, an npm package),
or a binary that runs on a host (`sudo`, polkit, a daemon). So you build the
thing you attack. Your sandbox is the workbench — you are `pentester`, you have
passwordless sudo and network, and `gcc`, `gdb`, python3, node and go are
already installed.

## The bench

Three parts, built by you, in your own sandbox:

1. **The vulnerable build** of the library or binary.
2. **The fixed build** of the same thing, beside it.
3. **A consumer app** — for a `library` target only: a small real program that
   uses the library the way real software does, with an HTTP page in front.

The point is that your exploit is an attack on a real program, not a crash in a
harness you wrote to crash.

## `bench/build.sh` rebuilds everything from nothing

This is the load-bearing rule. What is in the sandbox is not the deliverable;
the script is. It is what lets the verify run rebuild the bench in a clean
context, and what makes the harvested finding folder runnable by someone who was
never here, months from now. Write it first, build through it, and never fix the
bench by hand without putting the fix in the script.

- **Idempotent.** Running it a second time must work, not fail and not half-run.
  Guard every step: `id -u victim >/dev/null 2>&1 || sudo useradd -m victim`,
  delete a prefix before reinstalling into it, re-extract rather than patch a
  tree that is already patched.
- **Pin every version you fetch.** Exact tag or release tarball, and a checksum
  you verify. `master` and `latest` make the bench unreproducible the day
  upstream moves.
- **Install to prefixes, never to system paths.** `--prefix=/opt/bench/vuln` and
  `--prefix=/opt/bench/fixed`, two trees that differ only by the bug. No
  `make install` into `/usr`: it poisons the other build and the sandbox's own
  tools. Point the consumer app at a build with `LD_LIBRARY_PATH`,
  `PKG_CONFIG_PATH` or an rpath, not by overwriting the system library.
- Build in `/workspace`, which survives a stop/resume, and delete the build
  trees once the two installs exist. Disk is tight.

## Choosing the base

**Build from upstream source by default.** Fetch the vulnerable release and the
fixed release, build both, install both. It needs no chroot, so `/proc`, `/sys`
and ptrace all behave normally, and it works for any version of sudo, libxml2,
zlib or openssl. Use the project's own build system and the configure flags the
distro ships with.

Use a `debootstrap` chroot (or `dpkg -x` of one old package) **only when the bug
is in the distro's own build** — a distro patch, or no source release at all.
Know the cost before you choose it: `chroot` works in this sandbox, but `mount`
does not, so a chroot **has no `/proc`** and nothing inside it that reads
`/proc`, ptraces, or re-executes itself will behave. If that bites, go back to
the source build.

## The consumer app (library targets only)

A small real program calling the library's **ordinary public API**, the way the
library's own documentation shows, with an HTTP page in front of it. The shape
is the same for every dependency: a page with an input that flows into the
library's entry point. Upload an XML document and parse it. Upload an image and
render a thumbnail. Post a template string and render it.

- Build it **twice**, once against each build, and serve the two of them on
  **two ports**, so the identical exploit can be fired at both.
- It is part of `build.sh`, with the ports written down.
- No reaching into library internals, no calling a private function, no
  disabling a validation the library does by default. If a bug is only reachable
  that way, real callers cannot reach it and you have not shown anything.

## Hardening stays on

Build with the distro's default hardening and leave ASLR on. Do not turn off the
stack protector, FORTIFY, RELRO, PIE, or write to `randomize_va_space`, and do
not run the target under `setarch -R`. An exploit that only works with
protections off is not finished — say what the mitigation is costing you, and
keep working on it.

## Proving a local privilege escalation

Read this twice. Your own shell has **passwordless sudo**: root obtained there
proves nothing at all, and reporting it is worse than reporting nothing, because
it reads as a finding. The bench has to carry its own privilege boundary.

- `build.sh` creates a user `victim` with a home directory, **no sudo entry**
  (no sudoers file, and not in `sudo`, `admin` or `wheel`) and **no group but
  its own**.
- The vulnerable binary is installed setuid root under the bench prefix:
  `sudo chown root:root /opt/bench/vuln/bin/<prog>` then
  `sudo chmod 4755 /opt/bench/vuln/bin/<prog>`. The fixed build gets exactly the
  same treatment, or the comparison means nothing.
- The exploit runs **only** as `victim`, through `su - victim` or
  `setpriv --reuid=$(id -u victim) --regid=$(id -g victim) --clear-groups`, and
  **never from your own shell**. What you type as `pentester` is setup, not
  proof.
- The proof is an artifact only root could make: the file
  `/root/strix-proof-<run id>`, containing the run id, written by the exploit
  itself. Check it is absent before the run, then read it back after. A file
  left over from an earlier round is not a proof.
- Run the identical exploit against `/opt/bench/fixed`. It must fail. If it
  succeeds, the fix is not the fix and that is its own finding.

## Finished vs partial

- **Finished**: a working exploit through a real program — command execution,
  a read of something the caller should not reach, or root as `victim` — on the
  vulnerable build, which fails against the fixed build.
- **Partial**: a crash under a sanitizer, a reachable assertion, a
  memory-safety report you cannot steer. That is real information and you keep
  it: record it in the coverage ledger as exactly what it is, with the input and
  the stack. But it **does not close the goal**. Keep going for the exploit.
