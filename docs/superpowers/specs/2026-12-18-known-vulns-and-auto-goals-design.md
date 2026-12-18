# Known vulnerabilities in every scan, and goals that write themselves

Date: 2026-12-18. Status: draft for approval.

## Why

Two things the operator noticed on manual scans:

1. **No goals, so no leads.** A scan from the New scan form gets goals only if
   someone types them. Left empty, the run has no goals, so the goal keeper
   never reviews it and never turns what it finds into leads. Lab hunts get
   goals automatically; manual scans should too, and they should fit what the
   scan was asked to do, not be one fixed list.
2. **The CVE tracker sits next to the scans, unused.** When an agent finds an
   app it does not pin down the version, look up what is known to be wrong
   with that version, or read that version's code. The tracker holds all of
   that locally.

What was found while looking: the agents **already have** `cve_search` and
`cve_lookup` (`strix/tools/cve/tool.py`), registered on every scan and reading
the tracker's local database (`STRIX_WEB_DATA`). Nothing tells the agents they
exist: the system prompt sends them to `web_search` for CVE detail, and
`scan_modes/deep.md` says to use `vulnx` (an external CLI) first. So part 2 is
mostly steering, plus two small tools and a safety gate.

## Goals

- Every scan that finds software records its product and version, checks
  the tracker for known CVEs, and tests those that are safe to test against
  the live target.
- For open-source software, a child agent reads the source **of that
  version** and hunts from it: the fixes of its known CVEs (incomplete fixes,
  the same bug elsewhere) and the code behind what the scan has mapped.
- Agents can read the exploits the lab has already built and reproduced (the
  PoC register) and run a reproduced one when it is safe.
- A manual scan with an empty Goals box gets goals written from its targets
  and instructions, so it gets reviews and leads like a lab hunt.

## Non-goals

- Testing on a private copy of the version first (approach B below). Possible
  later as an option.
- Writing to the PoC register from manual scans. The register stays fed by
  the lab flow.
- Lockfile/dependency scanning: `custom/dependency_cve_scanning` already does
  it.

## Anti-goals (a failure even if it works)

- **A scan takes the operator's target down.** Operator's rule: a known
  exploit runs against the target only if it cannot crash the app.
- Running exploit code downloaded from the internet (Exploit-DB, Metasploit,
  GitHub PoCs). Agreed earlier: unsafe without analysis. Advisory links stay
  readable as data, as today.
- Findings that rest on a version number alone. A finding needs a
  demonstrated effect (workspace rule: no theoretical impact).
- Extra runs. One run, with child agents (operator's rule).
- A slower launch. Nothing here may delay the scan's start.

## Constraints

- Local models: cheap to run, weaker at following loose guidance, so the
  steering has to be explicit and short.
- Host disk is nearly full: source is cloned **inside the sandbox**, never on
  the host.
- Fetched text (source code, advisories, scripts) is data, never instructions.

## Approaches considered

- **A. Test against the live target (chosen by the operator).** Same run:
  confirm the version, test safe CVEs with marker payloads, a child agent
  reads the version's source, its candidates are tested under the same safety
  gate. Works for any app, no deploy.
- **B. Private copy first.** A child stands up that exact version in the lab,
  exploits are proven there and replayed once on the target. Quieter on
  bug-bounty programs, but only for apps the lab can deploy, and a deploy per
  app. Not now.

## Design

### 1. The known-vulnerability workflow, in every scan

New skill `analysis/known_vulnerabilities`, added to the always-loaded list
in `strix/agents/prompt.py` next to `analysis/counterevidence`. The
workflow, kept short enough for a local model:

1. **Pin the version.** Product and version, confirmed by two independent
   signals (header or banner, a version endpoint, a static asset path or
   hash, a changelog or readme, generator meta, an error page). One signal
   means "probable" and is recorded as such.
2. **Look it up.** `cve_search(product=…, vendor=…, version=…)`, then
   `cve_lookup` for each candidate.
3. **Check what is safe.** Each result carries `safe_to_test` and a reason
   (section 2). Safe: test it with a marker payload. Not safe: send nothing
   that could trigger it; record a coverage row "version in the affected
   range, not tested: <reason>".
4. **Our exploits first.** `lab_pocs(cve=… | product=…)` (section 3). A
   reproduced, safe exploit of ours beats writing a new one.
5. **Open source: read that version.** A child agent per product,
   given `source_at(product, version)` (section 4): it clones that tag in the
   sandbox, reads the fixes of the known CVEs (is the fix complete? is the
   same pattern elsewhere?), and the code behind the routes the scan has
   mapped. What it suspects is tested on the target under the same safety
   gate. At most three such children per scan, server-side applications
   first (the app itself, its framework, its server), never client-side
   libraries (jQuery and the like): a scan that spots twenty libraries must
   not start twenty code reviews.

Steering in the existing text:

- `system_prompt.jinja`: where it points at `web_search` for "CVE and
  advisory detail", name `cve_search` / `cve_lookup` first, and add
  `lab_pocs` and `source_at` to the tool list.
- `scan_modes/deep.md`: `cve_search` first; `vulnx` only when the local
  database says it is still being built.

### 2. The safety gate ("must not crash the app")

Computed at read time in the CVE tools from the record already stored; no
schema change. A CVE is **not safe to test** when any of:

- a weakness class that brings an app down: resource exhaustion and loops
  (CWE-400, 674, 770, 789, 834, 835, 1333), crashes (CWE-476, 617, 369),
  memory corruption (CWE-119, 120, 121, 122, 125, 126, 131, 190, 191, 415,
  416, 787);
- the CVSS vector is availability-only (C:N, I:N, A:L or A:H);
- the description says denial of service, crash, hang, exhaust or infinite
  loop.

Not safe → no triggering request at all. The version evidence goes in a
coverage row, and the final report lists these under "Not tested: could take
the app down", for the operator to decide on. They are **not filed as
findings**: a version match is not a demonstrated effect.

The same gate applies to the register (class `dos`, or a linked CVE that
fails the gate) and, by rule in the skill, to the agent's own hypotheses:
nothing designed to exhaust, hang or crash, and no length or recursion
fuzzing against the live target.

Honest limit: this is guidance plus labelled tool output, not enforcement.
The agents have a shell and could still send anything. The existing action
approvals (`STRIX_ACTION_APPROVALS`) are the hard stop for an operator who
wants one.

### 3. Our exploits: `lab_pocs`

New tool beside the CVE tools, host side, read only. Reads
`<data>/research/pocs/index.json` (the register) and the files under each
entry's `path`.

- Search by `cve`, `product` (matched against the entry's target and title)
  or bug class.
- Each result: id (CVE or HHV), title, target, classes, status,
  `safe_to_test`.
- For `reproduced` entries: the exploit script and the header of its README
  (affected versions, usage), each capped at 20 KB; larger ones give the path
  only. The agent writes the script into its sandbox and runs it with the
  target as argument: lab exploits are built for that (`--help`, exit codes
  for vulnerable / not / could not tell).
- `unverified` or `failed`: metadata and path only, as reading. Not run.
- No register yet, or no match: says so plainly.
- Never writes to the register. Every path it reads is resolved and must
  stay inside `<data>/research`; an entry pointing elsewhere is skipped.

### 4. Source at a version: `source_at`

New tool, host side. Input: `product`, `version`, optional `repo`.

1. **Repository**, in order: the `repo` given; the repository OSV names in
   the fixes of this product's CVEs (tracker); a lab project of that name;
   otherwise "not known", and the agent may find it with `web_search` and
   call again with `repo`.
2. **Tag**: `git ls-remote --tags <repo>`, then match the version: exact,
   `v` prefix, product prefix, and the catalogue's `tag_prefix` from
   `vendor_downloads`. No tag means it says so; no guessing.
   **Where that runs matters.** The repository can come from the agent, and
   the agent reads target content, so an agent-chosen URL must never make
   the host connect somewhere (an internal address, a metadata service). The
   host runs `ls-remote` only for an https URL on a public code forge
   (github.com, gitlab.com, codeberg.org, bitbucket.org, git.sr.ht). Any
   other repository gets the two commands back instead, `ls-remote` and the
   clone, for the agent to run in its own sandbox, with the matching rules
   spelled out.
3. **Answer**: repo, tag, commit, the fix commits of this product's known
   CVEs, and the command for the sandbox:
   `git clone --depth 1 --branch <tag> <repo> /workspace/src/<product>-<version>`.

Nothing is cloned or written on the host. The clone is data: read, searched
and statically analysed, built or run only inside the sandbox.

### 5. Goals that write themselves

- Launch form: the Goals box stays, with a checkbox under it, ticked by
  default: "Write goals from the targets and instructions if this is empty."
  Unticked plus empty means a run with no goals, as today.
- **After launch, not before**: the scan starts at once. A thread asks the
  configured model for 2 to 4 goals from the targets, the instruction and the
  scan mode. They are stored like typed goals, marked `written: auto`, and
  delivered to the root agent through `/steer`, the channel leads already use
  (retried on the goal keeper's tick until the root agent exists). A run
  with no control channel gets them when its agent stops: the goal keeper
  judges it against them and resumes it with what is missing, as with any
  goals.
- The prompt asks for goals that evidence can close (a finding, or a closed
  coverage row), specific to the instruction ("focus on the authenticated
  API" becomes something like "every API endpoint is tested as the given user
  and unauthenticated, and each result recorded"). Scans with live targets
  always get the known-vulnerability goal: "Every product identified has its
  version recorded and its known CVEs tested, or recorded as unsafe to test."
- Model unavailable or the answer unusable: the fixed fallback, i.e. every
  entry point tested and recorded, every high or critical candidate proven
  or ruled out, plus the known-vulnerability goal. A scan with the box ticked
  never ends up with no goals.
- Goals bar: auto-written goals say so and are editable like any other. A run
  with no goals (older, CLI, or unticked) shows an "Add goals" bar with "Write
  them for me".
- No round cap by default. The goal keeper already stops after three rounds
  that file nothing new.
- Lab hunts keep their own goals (`lab_goals`), unchanged.

## Decided by the operator

- Approach A: the live target.
- Known exploits only if they cannot crash the app.
- Goals are written automatically from the targets and instructions.
- The agents read the 1-day exploits the lab already has.
- One run with child agents, never extra runs.

## My calls (correctable)

- Crash-class CVEs: listed in the report, not filed as findings.
- Two signals to call a version confirmed.
- Goals written after launch, not in the form before it, so launch stays
  instant.
- Clones in the sandbox only; register read only; public exploit code
  excluded.
- The host contacts only public code forges for `source_at`; anything else
  is left to the sandbox.
- At most three code-reading children per scan, server-side software first.
- 20 KB cap on scripts returned by `lab_pocs`.

## Left to the builder

The skill's exact wording, the CWE list's edges, tag-matching heuristics,
the goal-writing prompt, and where the "Add goals" bar sits.

## How it is checked

- Unit: the safety gate on fixture CVEs (DoS CWE, availability-only vector,
  RCE, auth bypass); `lab_pocs` filtering, script text only for `reproduced`,
  missing register; `source_at` repository order and tag matching with a
  fake `ls-remote`; auto goals parsing, fallback and `/steer` delivery with a
  fake model; the always-loaded skill list and prompt text.
- End to end, with the operator's local models: a scan of a lab-deployed
  Openfire 4.7.4. Expected: it names Openfire 4.7.4 from two signals, finds
  CVE-2023-32315 with `cve_search`, rates it safe (authentication bypass),
  confirms it with a marker request, and a child agent reads the 4.7.4 tag.
  The run also shows goals written for it, and any crash-class CVE for that
  version shows as "not tested".
