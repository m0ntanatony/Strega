<div align="center">

# 🧙‍♀️ Strega

### Strix, after dark.

A home-lab fork of [Strix](https://github.com/usestrix/strix) with a permanent web UI:
the agents live on your server, hunt on their own, and you check in once a day.

</div>

---

In Roman myth a *strix* was a night creature that slipped in where it was not
wanted; Italian folklore turned it into the *strega*, the witch. The
[upstream project](https://github.com/usestrix/strix) summons its agents for one
scan at a time from a terminal. **Strega** keeps the same engine and gives it a
house: one Docker container behind a password, running all the time, with a
research lab next to it. Scans, findings, exploits and lab deployments all stay
there between visits.

<div align="center">
  <img src=".github/strega-overview.png" alt="The Strega overview" width="1000">
</div>

## What the fork adds

**A web UI for everything the CLI does**
- Launch, steer, stop and resume scans. Chat with the agents, approve their actions and
  watch the traffic.
- Triage findings: edit, re-check, export, and keep evidence and screenshots with each
  finding.
- **Goals:** a scan keeps going until the goals you set are met, instead of stopping at the
  first report.
- A real shell and a file browser inside the scan you're looking at.
- Settings, MCP servers, skills, notifications (Telegram, ntfy, webhooks), a monthly spending
  limit and self-updates, all from the browser.

**An Overview built around three modes**
- **Active scans:** pentests and bug bounty targets you start.
- **0-lab:** new high and critical bugs in open-source and vendor software. The lab suggests
  targets and you approve them.
- **1-lab:** reproduce published CVEs and test whether their fixes hold, reopening the ones
  that don't.

**A research lab**
- **Projects:** clone a repository, or add a vendor product. A vendor's version is whatever it
  ships: a Docker image tag, an archive, only an installer script, or a name and your
  instructions for it. Each version says which release it is and how it is installed, and the
  licence or repository key it needs is uploaded as a file. Uploads resume, run in parallel
  pieces, and accept multi-GB archives (there's also an inbox you can `rsync` into).
- **Deployments:** an AI setup agent deploys any version on a private network, working from
  your notes, the vendor's documentation and what it shipped. When a vendor gives only an
  installer and a key, the agent has the lab run that installer in a throwaway container (no
  Docker inside it, keys mounted read-only, nothing started) to fetch the product, and deploys
  the vendor's own compose file. Two versions run side by side for a 1-day, and idle deployments
  are torn down automatically.
- **Hunts:** 0-day hunts against a version, 1-day hunts against a fix, and verification runs
  that re-check every exploit.
- **PoC register:** our own 0-days get `HHV-YYYY-NNNN` ids; 1-days keep their CVE. Every
  exploit lives in a local git repository with its evidence.
- **Focus:** the classes that matter on a server, i.e. path traversal and LFI to RCE, SSRF
  and SSRF to RCE, RCE and SQL injection.

**A CVE tracker**
- **Local data:** a full copy of NVD, with EPSS scores and the CISA KEV list, searched on
  your server in milliseconds. When NVD's bulk feeds stall, it catches up from NVD's API.
- **Exploits:** Exploit-DB, Metasploit and Vulhub entries, nuclei templates, and every
  GitHub proof of concept for each CVE, with a filter for CVEs that have a public exploit.
  These are links for you to read; nothing is run automatically.
- **One-click 1-day hunts:** for open-source CVEs with a known fixing commit.
- **Vendor products:** for closed-source CVEs, it finds the vendor's Docker image, picks the
  last vulnerable and first fixed version, and sets up a lab project.

**Made for local models**
- Works with whatever model you configure, and cost tracking assumes it may be free.
- Auto-approval of lab suggestions is opt-in and off by default.
- Notifications never include a finding's details. The web password, tokens and the lab's
  SSH key never reach a scan process.

## Install

You need Linux with Docker Engine 24+ and the Compose plugin (or macOS with Docker Desktop),
and about 10 GB of disk plus room for lab deployments.

```bash
git clone git@github.com:m0ntanatony/strix-web.git strega && cd strega
bash deploy/web/install.sh
```

The script:
1. writes `deploy/web/.env` with a random password;
2. builds the image and starts the container;
3. prints the address, user and password.

Sign in, open **Settings → General**, and set the model and its key.

To update:

```bash
git pull && bash deploy/web/install.sh
```

The fork is private, so give the in-app updater a GitHub token if you want it to update
itself.

### Optional keys

All of these go in **Settings → General → Integrations**. Each field there says where to
get its key.

| Key | What it adds | Cost |
|---|---|---|
| `STRIX_GITHUB_TOKEN` | Faster GitHub exploit search, plus code search for exploit files inside other repos | free |
| `NVD_API_KEY` | A faster catch-up when NVD's bulk feeds stall | free |
| `EXA_API_KEY` or `PERPLEXITY_API_KEY` | Web search for the agents and for CVE write-ups | free tier / paid |

## Documentation

- [`deploy/web/README.md`](deploy/web/README.md) covers everything about the web UI:
  setup, reverse proxy, goals, the Overview, the CVE tracker, the research lab,
  troubleshooting and uninstalling.
- [`README.upstream.md`](README.upstream.md) is upstream's README: the `strix` CLI,
  targets, scan modes, CI/CD and configuration. All of it still works in this fork.
- [docs.strix.ai](https://docs.strix.ai) has upstream's full documentation.

## Relationship to Strix

Strega is an unofficial fork, not affiliated with or endorsed by the Strix team.
- The agent engine, tools and sandbox are theirs, and the web UI is built on their
  viewer. Engine changes in this fork are kept small, so upstream updates merge.
- Use it only against systems you own or are authorised to test.
- Licensed under [Apache 2.0](LICENSE), like upstream. Credit for Strix goes to its
  authors at [usestrix/strix](https://github.com/usestrix/strix).
