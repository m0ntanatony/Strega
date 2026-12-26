# Strega: install and setup

Strega is this fork's permanent web panel for Strix (see the [README](../../README.md)): launch and steer scans, triage findings, and
run the research lab (0-days and 1-days in open-source projects). It runs as one
Docker container next to the scan sandboxes.

## Quick start

```bash
git clone <this repository> strega && cd strega
bash deploy/web/install.sh
```

The script checks Docker, writes `deploy/web/.env` with a random password and
the data folder `~/strix-web-data`, builds the image, starts the container and
waits until it answers. It then prints the address, user and password.

Then sign in, go to **Settings → General** and set the model and its API key.
Start with **New scan**, or open the **Research lab**.

To choose the first-run settings, put them in front of the command:

```bash
STRIX_DATA_DIR=/opt/strix-web/data STRIX_WEB_PORT=8420 bash deploy/web/install.sh
```

Running `install.sh` again keeps `.env` and only rebuilds and restarts.

## Requirements

- **Linux:** Docker Engine 24 or later with the Compose plugin (`docker compose version`).
- **macOS:** Docker Desktop.
  - The container uses host networking, so turn that on in Docker Desktop's
    settings (version 4.34 or later).
  - Apple Silicon works for scans and Linux lab apps.
  - It can't run Windows lab targets.
- **Disk:**
  - About 10 GB for the images.
  - Room for lab clones and deployments: the lab refuses to clone or deploy
    below `STRIX_LAB_MIN_FREE_GB`, 5 GB by default.
- **Model:** an API key for a supported model, or a local OpenAI-compatible
  endpoint.

## Reaching it from another machine

By default the panel listens on `127.0.0.1` only. Use one of these:

- **SSH tunnel** (simplest):
  1. On your machine, run `ssh -L 8420:127.0.0.1:8420 user@server`.
  2. Open <http://127.0.0.1:8420>.
- **Reverse proxy with TLS:** run the proxy on the same server and set these in
  `.env`, then run `install.sh` again:

  ```
  STRIX_WEB_SECURE_COOKIES=1
  STRIX_WEB_TRUST_PROXY=1
  ```

  A Caddy example:

  ```
  strix.example.com {
      reverse_proxy 127.0.0.1:8420
  }
  ```

  Uploaded vendor distributions travel in 32 MB pieces, four at a time, so a
  proxy must accept request bodies of at least that size. Caddy and
  Cloudflare do by default; nginx needs `client_max_body_size 128m;` (its
  default is 1 MB).

- **Very large distributions (several GB):** skip the browser. Copy the file
  into the data folder's `inbox/` and press Import on the project:

  ```
  rsync --partial --progress confluence-9.2.1.tar.gz you@server:/opt/strix-web/data/inbox/
  ```

  `rsync --partial` resumes an interrupted copy. Importing moves the file
  into place, so it takes seconds plus a checksum. Browser uploads resume
  too: pick the same file again after a reload and it carries on.
  `STRIX_LAB_MAX_DIST_GB` (64 by default) caps the size.

- **`STRIX_WEB_HOST=0.0.0.0`:** listens on every interface. Only behind a
  firewall you control: the panel can start scans against any target.

## Configuration

Everything is in `deploy/web/.env`. Every option is listed, with comments, in
[`.env.example`](.env.example).

| Setting | What it does |
| --- | --- |
| `STRIX_DATA_DIR` | Runs, logs, settings, lab clones. Mounted at the same path inside the container. Back this folder up. |
| `STRIX_WEB_PASSWORD` / `STRIX_WEB_PASSWORD_HASH` | The login. Generate a hash with `docker run --rm -i strix-web strix web --hash-password`. |
| `STRIX_LLM`, `LLM_API_KEY` | Optional. They override what you save in **Settings → General**. |
| `LLM_MAX_OUTPUT_TOKENS` | Most tokens one model reply may use, thinking included (also in Settings). Empty: the model's known limit, or 32000 for a model LiteLLM does not know on an `anthropic/` route. Lower it if your provider refuses the request. |
| `STRIX_TRAFFIC_MAX_MB` | Size limit for one scan's recorded traffic (default 1024). |
| `STRIX_LAB_*` | Lab limits: free-disk minimum, per-container memory and CPU, how long an app gets to start. |
| `STRIX_WEB_FEEDS` | `0` switches off the exploit feed, so the UI makes no outbound requests at all. Default on. |

**Settings, MCP servers and skills:** what you save in the UI (Settings →
General, MCP servers, Skills) is kept in the data folder, so it survives
rebuilds.

## Updating

- **From the UI:** go to Settings → Version → **Update now**. It pulls the
  newest commit into this checkout and rebuilds the container. If the
  repository is private, save a GitHub token on that page first.
- **By hand:** run `git pull`, then `bash deploy/web/install.sh`.

A failed build keeps the running container and shows its log on the same page.
When that log ends with "The UI build's native parts did not all install", a
download failed while the image was being built. Nothing half-done is kept, so
**Update now** again.

## Goals: keeping a scan going until it is actually done

A scan normally ends when its lead agent decides it is finished. **Goals**
(on the New scan form, one per line) change what "finished" means.

The goals go to the lead agent with its instructions, so it works toward them
from the start. From then on the server reviews what the scan has filed --
findings, coverage rows, the agents' notes -- and does two things with it:

- **Judges the goals.** A goal is met only when the review cites a finding id
  or coverage entry that really exists; citations that match nothing are
  dropped, so a goal cannot be closed by assertion.
- **Turns each new fact into the next test.** Every *lead* is one hypothesis:
  what was found, and the action that follows. A token found in a repository
  becomes "call the API with it and list what it reaches"; a newly found host
  becomes "enumerate and test this host"; a confirmed bug becomes "what does
  this give access to next". A lead already proposed or answered is never
  proposed again.

Open leads reach the agents two ways. While the scan is running they are sent
to its lead agent over the control channel, so a fact becomes work while the
agents that found it are still alive. When the scan stops with a goal open,
the **same run** is picked back up (never a new one, so findings stay
together) with the goals, what is missing, and every open lead as its work
list. Each lead carries a tag (`[h3]`) that the agents put on the coverage
row that closes it.

It settles when every goal is met or waived. It gives up on its own only when
it is stuck — three rounds in a row that file nothing new and answer no lead —
or at a round cap, if you set one on the form; left empty there is none.
Stopping the scan holds the goals rather than resuming them.

The Goals panel on the run shows where it stands: each goal with the evidence
that proved it or what is still missing, and the leads with the action each
one calls for. **Waive** settles a goal that cannot be met (the access it
needs does not exist) and blocks its leads, **Continue** picks the pursuit
back up, and **Edit** changes the goals mid-run — a goal already met keeps its
verdict while its wording is unchanged, and leads survive the edit.

Reviews of a running scan are model calls, one per scan at most every five
minutes.

**Lab runs get goals too**, so a hunt no longer stops at its first dead end:

- a 1-day: reproduce it on the vulnerable build and file it; test the patched
  build with the exploit and its variants, and file a bypass if one works;
- a 0-day hunt or a campaign's area review: every entry point that reaches a
  dangerous sink has a coverage verdict or a finding, and every server-side
  high/critical candidate is either proven and filed or recorded with why it
  is not exploitable;
- a commit-watch review: every security-relevant change has a finding or a
  verdict;
- a silent fix: a verdict on whether it is a fix, and if so a reproduction.

Each is a verdict per surface rather than "find a bug", so it can actually be
closed. Map and verify runs get none: a map is a quick inventory by design,
and a verifier pushed to try again is a verifier pushed to say yes. Lab runs
are capped at 8 rounds, on top of the stuck rule. While a run is between
rounds its app stays up and its verifier waits; both happen once the goals
settle. `STRIX_LAB_GOALS=0` turns this off.

Goals are a web-UI loop: the engine only ever sees them as instructions and
steering messages.

## Not giving up

Three things keep scans from stopping short:

- **Revival.** The engine retries a model call that fails for a moment; it
  cannot outlive a local model server that is down for ten minutes or a
  provider rate-limiting for an hour. When a scan stops on one of those --
  read from the engine's own exit reason or the last lines of its log -- the
  server resumes it by itself after 2, then 10, then 30 minutes, at most three
  times a day. A scan you stopped, one that completed, or one that failed for
  any other reason is left alone, and the monthly limit (if set) postpones it.
  While it waits it is not under Needs you.
- **Leads survive the wind-down.** As an agent nears its turn limit it is told
  to write every promising lead it will not finish into the coverage ledger
  (`needs_follow_up`, with what to try next) instead of dropping it, so a
  resume or the goals loop picks it up.
- **Memory across scans.** A new scan of a host scanned before starts from what
  those scans know: their findings as you triaged them (dismissed ones are not
  carried), the surfaces they tested, and the leads they left open, newest
  verdict first, from the last five runs. It is framed as a record, not
  instructions. Untick **Start from what earlier scans of this target found**
  on New scan to start clean.

## Files and Terminal: inside the scan you are looking at

Two tabs on a running scan, both scoped to **that scan and nothing else**:

- **Files** -- the agents' workspace, as it is right now. Click through it,
  read any text file, and *Download all* pulls the whole thing as a tar.gz.
- **Terminal** -- a shell in the same sandbox container the agents work in,
  starting in `/workspace`. Up to four at once.

Both reach the run's container by its `strix-run-id` label, which the web UI
sets when it starts the scan, so they exist exactly as long as the scan does.
When the container is gone the tabs say so rather than showing a stale copy.
There is no browsing of the host and no way to reach another run's container;
paths are confined to `/workspace` and commands are always argument lists, so
a filename can never turn into a command.

The terminal is a shell, not a terminal emulator: Ctrl-C and Ctrl-D work and
colour renders, but a full-screen program such as `vim` or `top` will not draw
properly. Use it for the things you would actually type -- `curl`, `cat`,
`grep`, re-running a payload by hand.

**Worth knowing before you open it:** anyone who can log into this web UI can
run commands in a scan's sandbox. That is the same trust boundary as the rest
of the UI, and the blast radius is the container rather than the host, but it
is a real shell. The password is the only thing in front of it.

## Dashboard

The first thing you see: a security score, open issues, issues found, fix rate
and scan count, with findings over time by severity, open issues by severity, a
year of testing activity, and your recent scans.

Nothing new is stored for it. Every number is derived from the `run.json` and
`vulnerabilities.json` each scan already writes, plus your triage, so the
Dashboard can never disagree with the **Issues** tab -- mark something fixed or
dismissed there and it stops counting against you here. Dismissed findings
(duplicate, false positive, accepted) count on neither side of the fix rate.

The score is 100 less what is still open, weighted by severity. It is a
consistent ordering of your own runs over time, not a claim about how secure a
target is -- there is no honest absolute number for that. Open issues and the
score cover every run rather than the selected window, because a critical from
two months ago is no less open today; **Issues found** and **Scans** follow the
window you pick.

## The Overview

The page the instance opens on, and the only one worth reading if you look in
once a day or once a week. It answers four questions and nothing else: what
needs you, what the three modes did, what it cost, and what is coming.

The window at the top right -- 24 hours, 7 days, 30 days -- governs the whole
page: the figures, the findings and the cost all answer for the same stretch
of time. It is deliberately a stretch of time and not "since you were last
here": more than one person reads an instance, and a mark that moves when
anybody opens the page hides from the second reader exactly what the first
came to see.

**Needs you** is the first thing, and only appears when something is waiting.
What broke comes first: a scan that failed or stopped unexpectedly (with the
reason the engine recorded), a scan that "completed" with its goals still
open, a scan waiting on an approval, a job that never started, a 1-day
reproduction that failed. Then what the lab asks for: suggestions to approve,
a deployment that has failed three times, a CVE mirror more than three days
stale, the month's limit reached. Each row carries the button that deals with
it -- Open, Resume where the run can be resumed, and Dismiss, which puts it
away until the same thing happens again.

Findings from active scans are listed beside the lab's, and open the scan's
issue; ones you dismissed as false positives stop counting. Exploits can be
marked **reported** from the Exploits tab, with a ticket or URL; a 0-day whose
report names one of the project's published advisories is flagged as a
possible duplicate.

**The cost card** counts in dollars or in tokens, whichever you set it to. On
a subscription the dollar figure reads near zero and only the tokens are real;
on a metered key the opposite. The month to date sits under it against the one
limit, with what the month is on pace to reach.

### Notifications

**Settings → Notifications** sends what matters to your own channel, so the
page is not the only way to find out: Telegram (a bot token and chat id),
ntfy, Discord, Slack, or any webhook (JSON). Per channel, pick any of:

- **Findings** -- a reproduced high or critical, or a high/critical from an
  active scan;
- **Something broke** -- whatever lands under Needs you that broke or is
  blocked;
- **Daily digest** -- once a day at the hour you set.

Messages carry a title, a severity, the identifier and a link back (set the
instance's address for that). A finding's description, target and exploit are
never sent. Turning a channel on does not replay the past; **Test** sends one
message at once and shows the error if it fails. Channel secrets live in
`<data>/.web/notify.json` (mode 0600) and are shown only as their last
characters.

### The monthly limit

Optional. **No limit written means no limit**: on local models a token costs
nothing, and the lab should simply work. When there is money to protect, set
one on the cost card (**Set a limit**); once the month reaches it, nothing the
lab starts by itself -- a commit watch, a scheduled campaign, an approved
reproduction -- begins until the month turns or the limit is raised. Active
scans you start yourself are never refused by the limit, but they count
towards it.

Everything a run costs is read from its own record, so a scheduled campaign's
map, area reviews and verify runs all count -- which they did not before.

### Deployments look after themselves

A deployment is somebody else's software running: a container or two, a
database beside it, a few gigabytes of checkout. The lab brings up what a run
needs when the run is prepared, and takes it down when the run ends.

What that misses is everything that does not end tidily -- a run that died
without its exit hook, a restart mid-scan, a project whose auto-teardown you
turned off a month ago, an app you deployed by hand from Setup and forgot. A
sweep every ten minutes takes those down once they have been idle for three
hours. If the disk is near the floor the lab already refuses to work below,
the grace drops to fifteen minutes, because by then the choice is not between
keeping an app and tidying up, it is between keeping an app and the next scan
running at all.

Two things are never swept: an app a run is using, and an app you pinned.
**Keep up** on the deployment card is how you say "I am in the middle of
looking at this"; press it again to let the app go idle.

Nothing is ever started by the sweep. Bringing an app up means running
somebody else's code, and that follows from a run, never from a guess.

### What is already written for a CVE

Open any CVE and the page asks three sources what exists for it:

- **a nuclei template**, linked to the file in projectdiscovery's repository --
  a check somebody has reviewed and knows runs, though it usually only proves
  a version is affected rather than exploiting anything;
- **proof-of-concept repositories** from the PoC-in-GitHub index, most-starred
  first. Somebody else's code: read it before running it, and never run it
  outside the lab;
- **references the advisory itself tagged "Exploit"** -- normally the most
  reliable of the three.

The lookup happens when the CVE is opened, not on every search, and the answer
is kept for a week -- "nobody has published one" included, so a quiet CVE is
not asked about every visit. With `STRIX_WEB_FEEDS=0` the page says it could
not look, rather than claiming nothing exists.

The research lab uses the same index as a fallback when GitHub's own search is
rate-limited, which on an unauthenticated server it usually is -- before, "no
exploit exists" and "I was rate limited" looked identical from the inside.

## What's new in the wild

Under the Dashboard, what everyone else found today:

- **CISA KEV** -- vulnerabilities known to be exploited, newest first, with the
  US federal remediation deadline and whether ransomware crews are using them.
- **NVD** -- how many CVEs were published in the last 7 and 30 days.
- **nuclei-templates** -- whether projectdiscovery ships a template for a CVE,
  so you can tell at a glance which of these you can test for right now.
- **PoC-in-GitHub** -- recently published proof-of-concept repositories.

This is the only part of the web UI that reaches the network. None of those
sources is told anything about you: no targets, no run names, no account, and a
generic `strix-web-feed/1.0` User-Agent. Your findings never leave the machine.
The server fetches on a half-hourly timer and the UI reads its cache, so a page
load never waits on the network and a source being down only costs its own row.

Set `STRIX_WEB_FEEDS=0` in `deploy/web/.env` to turn it off; the UI then makes
no outbound requests at all.

## The CVE tracker

Every published CVE -- about 425,000 of them -- held on this server and
searched locally. Nothing on the page waits on NVD.

**Search.** Free text (full-text, so the last word matches as you type), a CVE
id or part of one, or the software itself -- `product=struts` finds
vulnerabilities *in* Struts rather than everything that mentions it. Narrow by
vendor, affected version, severity, weakness class, publication window,
minimum CVSS, minimum EPSS, whether CISA lists it as exploited, whether it is
used in ransomware, and whether a nuclei template exists. Every filter works
across the whole corpus and they all compose; results are newest first, paged
40 at a time. The KEV, nuclei and severity tags in the list are clickable:
they become filters. A typical search answers in 1-90 ms, the worst (a word
that appears in 300,000 descriptions) in about a third of a second.

**One CVE.** Description, CVSS score and vector, weakness classes (click one
to list every CVE with it), EPSS, the affected version ranges with the
advisory's own vendor first, KEV status with the federal remediation deadline,
nuclei coverage, and the references.

**Build a 1-day, in one click.** For open-source software OSV publishes the
commit that fixed the bug. Where there is one, **Build the PoC** runs the whole
chain without asking anything else: find or clone the repository, have the
setup agent work out how to deploy the *vulnerable* version, then launch agents
to reproduce the bug on it, write a runnable exploit, and test that exploit
against the patched build. The card shows which stage it is
at and opens the run when the agents start. If the app cannot be deployed, it
says so and the agents work from the source instead -- a harness that triggers
the bug at the vulnerable commit and not at the fix. Where there is no public
fixing commit -- usual for closed-source products -- it says so rather than
offering a button that cannot work.

A hunt belongs to the server, not to the page that started it. Close the tab,
shut the laptop, restart the container: the hunt carries on, and one left in
the middle is picked up again when the server comes back. Hunts under way are
listed at the top of the tracker, so one started an hour ago from another
machine is still a click away, and while a deployment is being built the card
shows the setup agent's log -- which attempt it is on, which build step --
because a deployment can take half an hour and a spinner alone looks exactly
like something that has died. Several hunts run at once; the number that may
be *building* at the same time is capped, at two by default, so a handful of
clicks cannot bury the machine under parallel docker builds. Set
`STRIX_WEB_HUNT_DEPLOYS` to change it. A hunt waiting its turn says so.

While a hunt works, the card offers two ways out. **Stop** ends it: the build
under way is killed rather than left to finish, and what has already been done
is kept, so starting again carries on from there. **Carry on without
deploying** gives up on the deployment and sets the agents to work from the
source there and then, instead of waiting out the 45-minute limit -- useful
when the app is the kind that was never going to come up. Stopping the setup
agent from the lab page does the same to the hunt waiting on it.

Which version is the vulnerable one takes a little care. An advisory names
"the commit that fixed it", but for a great many of them that commit is the
release -- *Bump to v4.17.21*, *[maven-release-plugin] prepare release
2.3.1-rc1* -- and the fix itself landed days earlier, so the release's parent
is already fixed. A commit that changes only release metadata is therefore not
treated as the fix: the lab looks for the commit that cites the advisory, and
failing that uses the release before it, which is vulnerable by definition.
Whatever it settles on is written into the hunt's notes and into the agents'
instructions, which also tell them to check that the vulnerable build really
is before trusting a proof-of-concept.

Every lab run -- 1-day, 0-day and commit review alike -- is asked for the same
deliverable: each vulnerability reported comes with one production-grade
exploit, written to be run on an engagement by someone who was not there. The
target is an argument and nothing of the lab is left in it; it says which
versions it covers and what the target has to look like; it is built like a
tool rather than a snippet, with `--help`, timeouts and a bounded retry, a
quiet default and a machine-readable mode, a proxy option, and documented exit
codes for vulnerable, not vulnerable and could not tell; and it proves impact
with a marker payload instead of damage, giving the same answer run twice. An
exploit that only works against the lab instance has to be reported as exactly
that.

### The local database

`<data>/.web/cves/cves.db` is a full copy of NVD, built from NVD's **bulk JSON
feeds**: static files, no API key, no rate limit. The first build downloads
about 245 MB and takes a few minutes, newest year first, so this year's CVEs
are searchable almost immediately and the rest fill in behind them. It ends up
around 1.3 GB. After that only the rolling "modified" and "recent" files are
read, every two hours, plus FIRST's daily EPSS file (3 MB); CISA's KEV
catalogue and the nuclei template list come from the exploit feed's own cycle.
A build that is interrupted resumes -- a year whose file has not changed is
skipped.

The page shows what it holds ("424,876 CVEs · synced 12 min ago") and, while
the first build runs, a banner saying how far it has got. The agents' search
says the same thing in its answer, so "no results" is never mistaken for "no
vulnerabilities".

Why a local copy: NVD's REST API allows five requests per thirty seconds
without a key, which is fine for one person clicking around, useless for an
agent mid-scan, and dead when NVD is. SQL also composes filters that the REST
API cannot express at all ("known exploited, used in ransomware, in this
vendor's product, above this CVSS"). The API is now used for exactly one
thing: a CVE published since the last sync, looked up one record at a time.
`NVD_API_KEY` is optional and raises that one path's rate limit.

With `STRIX_WEB_FEEDS=0` nothing is fetched at all -- no build, no OSV
lookups -- and whatever is already stored stays searchable.

### The agents can use it too

Two tools are available to every scan agent, in every mode:

- `cve_search` -- find published CVEs by product, vendor, version, severity,
  weakness or free text. The moment an agent fingerprints a banner, a framework
  version or a lockfile entry, it can ask what is already known to be wrong
  with it instead of guessing from a training cutoff.
- `cve_lookup` -- the full record for one CVE, including the fixing commit
  where one exists, which is the most useful thing there is for building a
  working exploit.

Both read the same local database, so a search costs nothing, takes
milliseconds and keeps working when NVD does not. Neither will ever return a
CVE that does not exist: an unknown id comes back as an error, not an
invention.

### The globe

Each dot is a vulnerability from the feed, placed at its **vendor's
headquarters** -- the only location these sources actually publish. It is not
where anything is being exploited; CISA does not say that and NVD does not
either. Vendors whose headquarters we do not know get no dot rather than an
invented one, and the panel says how many that leaves out. Drag to turn it (it
keeps spinning after a flick), hover a dot for what it is, click to open the
CVE. The dashboard's globe works the same way.

## Traffic and evidence

- **Traffic tab:** every request the agents send through the scan's proxy
  (Caido) is copied into the run folder while the scan runs, so it stays
  after the sandbox is gone. Filter by method, status or host, search URLs,
  headers and bodies, copy a request as curl, download the raw message.
- **Evidence:** "Evidence for…" on a request links it to a finding. Agents
  link the requests that prove a finding, and attach screenshots taken with
  the sandbox browser. On the issue page you can paste or drop your own
  screenshots. The PDF report includes both.

## Research lab

- **Projects:** Lab → **Deploys** → **Add a project** takes a git URL. The lab
  clones it and runs the versions you pick on a private Docker network that
  only the scan's sandbox joins.
- **Vendor builds** (**Add a project** → **Vendor build**) are for software you
  can install but not read: Confluence, Jira, Nexus, an enterprise edition.
  A version is either an image tag (`atlassian/confluence` → `8.5.4`, typed in
  Setup where a branch would go) or a file the vendor ships: upload the
  `.tar.gz`, `.zip`, `.war` or `.jar` under **Versions you have uploaded** and
  the lab unpacks it into the slot, where the compose file inside it — or
  **Set up with AI**, which reads what is in the archive — runs it. Software
  with no published image at all needs no image: name it and upload.
- **How it is installed** (vendor builds): vendor software installs by
  instructions, not by a command. Write your own notes ("download X, licence
  goes in conf/licence.xml, run bin/setup.sh --silent, it listens on 8080"),
  point the lab at the vendor's documentation URL or upload the manual
  (`.md`, `.txt`, `.html`, `.pdf`, …), and **Set up with AI** works from all
  of it. The same box downloads the vendor's distribution straight onto the
  server, so a large build never goes through your browser. Documentation is
  read as material, never as instructions to the model, and a deployment that
  asks for privileges, host networking, the Docker socket or outside mounts
  is refused however the manual words it. URLs that resolve to a private or
  link-local address are refused outright.
- **Licence and key material** is written into every slot at deploy and
  nowhere else: not into the compose document, not into the deploy log, and
  never served back to the browser. The setup agent is told the path and told
  not to read it. Two versions still run side by side
  for a 1-day pair, but there is no source and no diff, so the hunt is
  black-box and the agents are told so. Windows-only software (IIS, Exchange)
  is not covered: that needs a lab host with KVM.
- **The page is tabbed:** Deploys (projects and hosts), Worth hunting (what to
  go after next), Exploits (the PoC register), Files (the research repository).
  A finding on the Overview opens its own folder under Files.
- **How the app runs** (project → Setup): the project's compose file, a
  published Docker image, **Set up with AI**, or source only.
- **Set up with AI** is for projects with no compose file or image that works.
  1. The model configured in Settings reads the README, the install docs and
     the build files, and writes a compose file that builds the chosen version
     from source.
  2. The lab deploys it in a `setup` slot. When the build fails, the app
     crashes, or nothing answers on the port, the model gets the logs, can read
     more files, and tries again: up to 5 times (`STRIX_LAB_AUTODEPLOY_ATTEMPTS`).
  3. Once the app answers, the compose file is saved with the project and used
     for every version, and scans are told the login it set up.

  You can give a hint, ask it to fix the current file after a new version
  broke it, or edit the file yourself and Save. The model only reads files and
  writes the compose file; it runs nothing itself. Its file goes through the
  same checks as a repository's compose file: no privileged containers, host
  network, Docker socket or mounts outside the repository. Text in the
  repository can try to steer the model, and those checks are what limit the
  result.
- **Lab hosts:** to run apps on another Linux machine with Docker, open Lab →
  **Lab hosts** → **Add a host**.
  1. Run the commands shown there on the machine. They create a `strixlab`
     user in the `docker` group and install two keys: the lab's key, and a
     tunnel-only key for its relays.
  2. Confirm the host key fingerprints.
  3. In a project's Setup, pick the host under **Run on**.

  Scans keep running here and reach the app at the same private URL.

### Hunting 0-days

A 0-day hunt is the **0-day** tab of a project. It aims at the **latest
release tag** by default, not the default branch: what users run is a release,
and a branch moves under you.

- **Run it in phases** (on by default) splits the hunt the way a team would: a
  cheap run maps the attack surface and records what it found, then one run per
  area reviews that area in parallel and proves what it finds, then the exploits
  are re-run. One agent told to find unknown bugs in a large project has to map,
  choose, review and prove inside one budget, and usually spends it all on the
  first thing it sees. The campaign belongs to the server: closing the tab does
  not stop it, a restart picks it up again, and **Stop** stops it and its runs.
  `STRIX_WEB_LAB_PARALLEL` sets how many areas are reviewed at once (default 3).
- **The static pass is the lab's job, not the hunt's.** Before a hunt starts,
  the server runs opengrep and gitleaks over that commit in the sandbox image,
  caches the result per commit, puts a digest in the instruction and leaves the
  full output in `.strix-lab/static-baseline.json` in the checkout. Deterministic
  work does not belong in a model's budget, and two hunts over one commit now
  start from the same leads.
- **What the lab remembers.** When a hunt ends, what it reviewed (the agents'
  coverage ledger) and what it reported is kept with the project, and the next
  hunt is told: these surfaces were closed, these leads were left unfinished
  (start here), these findings are already filed, and this is what changed in
  the code since. Without it every hunt re-maps the same routes and can report
  the same bug twice. Lab → project → 0-day → **What the lab knows** shows it,
  and can forget it.
- **Known issues are named up front.** The project's own published advisories
  (GitHub's per-repository advisory list) go into every hunt's instruction, so
  a bug that upstream fixed years ago is not written up as new.
- **Findings are checked by another run.** When a hunt reports something, the
  lab starts a separate run, with no history of the first, that re-runs each
  exploit against the same instance *before* it is torn down and says which ones
  reproduce. The agent that wrote an exploit is the worst judge of whether it
  runs. Turn it off per project with **Check findings in a separate run**.
- **Blind bugs have somewhere to call.** A listener runs on the project's lab
  network at `oob.<project>.lab` (ports 80 and 8080, read back from 9001).
  Nothing else on that network reaches the internet, so a hit with the agent's
  token in it can only have come from the target. Optionally the app's own
  resolver can be pointed at it (**Let the app resolve names through the lab
  listener**) so DNS-only callbacks are recorded too; it forwards every other
  name to Docker's resolver.
- **Test accounts** (project → Setup) are handed to every hunt. Cross-tenant and
  authorization bugs need a victim with something to steal, and an agent that
  has to invent that spends the budget on registration flows.

### What the lab knows, and what it suggests hunting next

The lab used to begin every hunt as though nothing had ever been published
about the target. Three things changed that, and they all write to one place.

**A git repository on the server, at `<data>/research`.** Not a database: real
files, committed as the work happens, so `git log` shows how the lab's picture
of a target changed. Lab → **The lab's notebook** reads it in the browser, and
`docker compose exec web git -C /data/research log` reads it from a shell.

**Every reported finding becomes a folder that works somewhere else.** The
exploit is written out as a real script with its dependencies pinned, next to a
README that says how to run it and what it proved, the evidence, and a
`meta.json` for machines. Copy the folder onto an engagement machine and it
runs there. When the verification run finishes, its verdict is written onto the
same folder, so a finding carries whether anybody other than its author has
seen the exploit work.

**A 1-day reads what is already published before it reads the diff.** The CVE
mirror has always carried each advisory's references, with NVD's tags marking
which is an analysis and which is a tracker entry; nothing opened them. Now the
best few are fetched, stored under `cves/<CVE-ID>/writeups/`, and handed to the
agents -- together with the public proof-of-concepts for that CVE, as a
yardstick: write your own, then check it does at least what theirs does. The
lab's own exploit is filed beside them, with the list it should be measured
against. Fetched pages are given to the agents as data, clearly marked, never
as instructions.

**A project's own documents are read.** Its README, SECURITY.md, architecture
and configuration docs are read straight out of the clone -- no checkout needed
-- into a profile that every 0-day hunt is given. They say what the thing is
for and which of its features are dangerous, which is the context an agent
otherwise spends budget rediscovering.

**The lab suggests what to hunt next, for both labs.** Target choice decides
yield more than anything the agents do, and it was being made from memory. A
scout rebuilds a ranked list every few hours:

- *1-day candidates* come out of the local mirror: recent, severe, exploited in
  the wild or likely to be -- and, the part that decides whether a hunt can
  start at all, with a fix commit in a repository the lab can clone. Anything
  without one is not offered.
- *0-day candidates* are codebases worth a hunt of their own: a project that
  has produced several CVEs recently, a project already set up in the lab, and
  -- when its SECURITY.md says so -- one that pays a bounty.

Only the bugs this lab is for are offered: server-side and high impact --
injection, SSRF, the traversal and inclusion chains, deserialization, and
unrestricted upload, which on a web application is a webshell away from being
an RCE. A cross-site scripting bug is real work and somebody else's. A CVE
whose advisory says nothing recognisable is offered only when it is being
exploited, because then the class is worth finding out. How widely a project
is deployed moves it up the list; an archived one drops off it.

Each candidate also says **how often it is worth running**, which is the half
that turns an opinion into something to do:

- A published vulnerability is a single pass -- reproduce it, keep the exploit.
  What changes is urgency: in CISA's exploited catalogue with a high EPSS means
  reproduce the published exploit first.
- A codebase in the lab, still moving, that has had CVEs is worth watching
  every commit: a silent security fix is a 1-day nobody has published an
  advisory for yet.
- One that barely moves gets a fortnightly pass; one nobody has ever hunted
  gets a single pass, and how it goes decides the rest.

Every candidate says why it is there, in words. **Hunt this** starts the 1-day;
**Start a campaign** clones the repository if needed and starts a phased 0-day;
**Use this schedule** puts the suggested cadence into effect for a project
already in the lab; the **x** says never suggest this again. Nothing starts on its own: the list is
built automatically, spending is still your decision. The same list is written
to `targets/candidates.md` in the repository, so it is readable without the UI.

With `STRIX_WEB_FEEDS=0` none of this reaches the network: no write-ups, no
PoC lookups, no SECURITY.md, and no OSV lookups -- so 1-day candidates are
limited to CVEs whose fix commit the mirror already knows. The repository, the
finding folders and the profiles still work, because they are built from what
is already on the server.
A query derived from an unpublished finding is never sent to a third party --
asking a search engine whether a project sanitizes archive paths is the
disclosure.

### On its own: the cap, and auto-approval

**On its own**, at the top of Worth hunting, says what the lab may start by
itself.

- **A cap on lab runs at once** (default 2; 0 for none). The commit watch, the
  timers and auto-approved suggestions wait while that many lab runs are
  going: on local models the money is free but the GPU is not, and four deep
  hunts at once make each slower than one. Your own scans and the verifier a
  hunt starts for its findings never wait.
- **Auto-approval, per kind, off by default.** Turn it on for 1-day
  reproductions or 0-day hunts and the scout's best suggestions above a score
  are approved without you, at most so many a day (1-days: only CVEs in CISA
  KEV unless you untick it). It checks every ten minutes, never approves the
  same suggestion twice, and respects the monthly limit if one is set. What it
  approved, and what failed, is listed there.

### Exploits, under names, and how often each project is tested

**Every exploit the lab holds is in one register**, in the repository as
`pocs/index.json` and as a readable `pocs/README.md`, and in the browser under
Lab → **Exploits this lab holds**. Our own discoveries get an internal
identifier -- `HHV-2026-0001` -- allocated once and carried by the finding's
folder, because a bug with no CVE still needs a name and titles get rewritten.
Reproductions keep their CVE. Everything is tagged by bug class, so "what do we
have for SSRF" is a question the register answers.

The status column is the one that matters and is not self-assessed: an exploit
reads as **reproduced** only when a separate verification run has seen it work,
**did not reproduce** when one could not, and **not checked** when nobody but
its author has seen it run.

**Each project is tested on its own schedule, set for each kind of bug
separately**, under the project's Watch tab:

- *1-day: silent security fixes* -- on every commit that looks like one, or
  off.
- *0-day: hunt the codebase* -- review each batch of commits, run a campaign on
  a timer (every N days, whether or not anything was committed), or off.

A scheduled campaign still waits for a free slot, free disk and the project's
budget, and the daily cap applies as before. Projects set up before this
existed keep the behaviour they had.

## Troubleshooting

- **Panel logs:** `docker logs -f strix-web`.
- **Why each scan stopped:** `sh deploy/web/why-stopped.sh "$STRIX_DATA_DIR"`.
- **A scan's own output:** open the scan, then **Log**.
- **Lab deployments:** open the project, then **Setup → Deployments → Log**.
  Failed deployments show the app's logs there.
- **Containers left behind by an interrupted scan:**
  `docker ps -a --filter label=strix-run-id`.

## Uninstall

```bash
docker compose -f deploy/web/docker-compose.yml down
docker image rm strix-web:latest
```

The data folder (`STRIX_DATA_DIR`) is left alone. Delete it yourself if you
no longer need the runs.
