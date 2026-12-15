# Overview, one spending limit, and labs that work from approved suggestions

Status: pieces 1 and 3 built · 2026-12-14, updated 2026-12-15 · mockup: `2026-12-14-overview-mockup.png`

## Why

The instance mostly runs unattended. Its owner looks in once a day or once a week, approves what the lab
proposes, and sometimes starts an active scan for a pentest or a bug bounty. The current dashboard
answers questions that don't matter for that (security score, fix rate, scan counts). Behind it, three
defects make unattended running unsafe or misleading:

- timer campaigns spend without being counted against any cap;
- a bypass found by a 1-day run is filed under the CVE as a plain reproduction, and a second finding
  from the same run overwrites the first;
- the stale CVE mirror, failing deploys and scans refused by the coverage gate are visible only
  inside individual runs.

## The three modes

| Mode | Started by | Produces |
|---|---|---|
| Active scan | the owner, always by hand | findings on the owner's authorized targets |
| 0-lab | owner approves a suggested target or schedule | new high/critical server-side bugs (HHV ids) |
| 1-lab | owner approves a suggested CVE | a reproduction under the CVE, or a **reopen**: a bypass or variant that works on the patched version (new HHV id, linked to the CVE) |

Nothing in the labs starts on its own judgement. Schedules the owner approved (commit watch, timers)
keep running without asking again, within the limit.

## Decisions taken

1. **Data comes from the records that already exist.** One server call assembles the overview from
   runs, campaigns, the exploit register, the scout's list, watch history, the feed cache and the
   mirror's sync state. No separate activity log.
2. **Suggestions need approval.** Approving one is the only way a new lab target, campaign or CVE
   reproduction enters the queue.
3. **One monthly limit**, in USD or tokens, whichever the owner sets it in.
4. **One window governs the whole page**: `24 hours | 7 days | 30 days`, top right, rolling.
   Not "since your last visit" -- several people read one instance, and a mark that moves when
   anybody opens the page hides from the second reader what the first came to see. The cost card
   keeps the one choice that is only meaningful there, `usd | tokens`. Both are kept on the server,
   so the phone and the desktop agree.
5. Sidebar: Overview · Modes (Active scans, 0-lab, 1-lab) · Library (Exploits, CVE tracker, Research) ·
   **Running now** (live runs, with a red dot for a failing one) · Settings at the bottom.
6. "Research" is the existing git-style research repository (project profiles, write-ups, finished PoC
   folders) under its own name.

## Piece 1: money and correctness

### Spend ledger and the limit
- Every run already writes `llm_usage` (cost and token counts) to its `run.json`. A new
  `spend.py` sums them by mode and period: the mode comes from the run's origin (active scan, lab
  project run, campaign, 1-day pair), which the run record gets as an explicit `mode` field when it is
  started.
- Campaign runs (map, review areas, verify) are listed in the campaign record and logged into the
  project's watch history, so `spent_today()` and the busy check see them. This fixes the uncounted
  timer campaigns.
- `settings.limit = {"amount": 150, "unit": "usd"|"tokens"}` in the web data dir. The guard is
  checked before **every** lab start (commit watch, timer, campaign step, approved suggestion,
  verify run). Past the limit nothing new starts; running work finishes. Active scans are not blocked
  by the limit (the owner started them deliberately) but count towards it and show a warning when
  started past it.
- No limit set: approved lab work does not start, and "Needs you" says so. This is the safe default.
- A campaign also gets its own ceiling (sum of its runs), checked before each step.

### 1-day filing
- The vulnerability report tool gains an optional `works_on_patched: bool` field; the 1-day
  instructions require it on every finding.
- Harvesting a 1-day run:
  - `works_on_patched` true → new HHV id, kind `zero_day`, `bypass_of: <CVE>`, status
    `reopened` until a verify run reproduces it.
  - otherwise → filed under the CVE. Several such findings from one run are merged into the one
    register entry (the best evidence kept, the others listed), never overwritten.
  - field missing (older runs) → fall back to the text the instructions already ask for
    ("works on PATCHED").

## Piece 2: approved suggestions

- A suggestion queue (`<data>/.web/suggestions.json`): each entry has kind (`zero_day_target`,
  `zero_day_schedule`, `one_day_cve`), what, why (the scout's reasons), an estimated cost and a
  state `pending | approved | dismissed | started | done`.
- The scout and the CVE feed fill it; an entry already dismissed is not suggested again unless its
  signals change (newly in KEV, EPSS jump ≥ 0.2, new public exploit).
- Approve / dismiss one, approve all. Approved entries start when a slot is free and the limit allows,
  KEV first, then by the scout's score.
- The existing "Use this schedule" and "Reproduce" buttons become approvals of the same queue.

## Piece 3: the Overview and the sidebar

- `GET /api/overview` returns, since the last visit (recorded when the page is opened):
  - `needs_you`: pending suggestions; active scans refused by the coverage gate (owed cells,
    untested accounts); deploys failing repeatedly; mirror stale > 3 days or sync errors; disk below
    the deploy minimum; limit reached or no limit set.
  - `modes`: per mode, running/queued counts, findings, spend, the latest two items.
  - `spend`: for the cost card's period and for the month to date, in both units, split by mode;
    the limit and the month's projection.
  - `coming_up`: next watch checks, timers, approved work waiting for a slot; free slots, free disk.
  - `findings`: new findings across modes (id, severity, class, mode, verified status, when).
  - `wild`: the in-the-wild feed with each CVE's lab state (suggested, approved, reproduced,
    reopened, can't hunt + reason, skipped + reason).
- `GET/PUT /api/prefs` for the cost card's unit and period.
- New state the backend has to start recording: mirror sync errors, deploy failure counts per project.
- The page replaces the current dashboard; the old figures go. Layout per the mockup on ≥1600px wide,
  single column below.

## Built so far

- **Piece 1** (commit `cc02e34`): `spend.py` -- the ledger and the one monthly limit, in dollars
  or tokens; campaign runs counted and seen by the busy check; `works_on_patched` on reports, a
  bypass filed under its own HHV id with `bypass_of`, and findings sharing an id merged rather than
  overwritten.
- **Piece 3** (commits `1371356`, `0a16ede`): `overview.py` and `GET /api/overview`, the Overview
  page in place of the dashboard, the sidebar's Library group, and the research lab grouped by
  system instead of by hunt kind.
- Corrections the live page forced: spend per mode lives only on the cost card, because two
  windows disagreed with each other; and (commit `5b876e6`) the "since your last visit" mark was
  dropped entirely in favour of a rolling window, because it assumed a single reader.

## Still to build

- **Piece 2**: the suggestion queue proper -- approve/dismiss with memory, "approve all", and
  approved work starting when a slot and the limit allow. Today the Overview counts the scout's
  list as what is waiting, and each suggestion is still acted on one at a time in the lab.

## Out of scope

Notifications to the phone, an activity log, remote lab hosts and Windows targets (own plan), a
credential vault.

## Testing

- Ledger: sums by mode and period from fixture run records, in USD and tokens; campaign runs counted.
- Limit: every start path refuses past the limit and with no limit set; active scans warn but start.
- Filing: bypass gets an HHV id and `bypass_of`; two plain reproductions in one run merge; old runs
  fall back to text.
- Suggestions: dismissed entries stay dismissed until a signal changes; approval order.
- Overview endpoint: each "needs you" condition from fixtures; prefs round-trip; 401 unauthenticated.
- UI checked in a browser at 1920×1080 and 1366×768 against the mockup.
