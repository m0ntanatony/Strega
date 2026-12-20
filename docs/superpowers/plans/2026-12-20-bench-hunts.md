# Bench Hunts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the lab hunt libraries and local binaries automatically, 1-day and 0-day, by having agents build a bench — vulnerable build, fixed build and a consumer app — inside their own sandbox.

**Architecture:** A new `software` axis (`service` / `library` / `local`) on lab projects and scout candidates, decided by cheap local signals with one model question as fallback. When a hunt's project is `library` or `local`, `lab.py` attaches a new `research/bench` skill and a bench block to the instruction instead of degrading to "not deployed (source only)". The bench is a rebuild script, so the existing verify run and the existing harvester both keep working.

**Tech Stack:** Python 3.12+ (strict mypy, ruff), pytest; React/TS/Tailwind v4 for the one UI control.

**Spec:** `docs/superpowers/specs/2026-12-20-bench-hunts-design.md`

## Global Constraints

- Branch `web-ui` in `/root/bug-bounty/tools/strix`. Push is the operator's step, not a task's.
- `.venv/bin/ruff check strix tests` and `.venv/bin/mypy strix/` must pass; mypy is strict and currently clean on 215 files.
- Run tests per file: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider <file>`. Never run the bare suite; it takes over 10 minutes.
- `ruff format` only files you create.
- The field name is `software`; `kind` is already taken on projects (`source` / `product`) and on scout candidates (`one_day` / `zero_day`).
- Values are exactly `"service"`, `"library"`, `"local"`. `service` is the default and preserves today's behaviour everywhere.
- Commit messages end with the two trailer lines used on this branch (`Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>` and the `Claude-Session:` line); copy them from `git log -1`.
- No new third-party dependency.
- Nothing in these tasks may run a fetched exploit outside a sandbox, or weaken `sanitize_compose`.

## Review Focus

1. **A `local` exploit run from the agent's own shell.** `pentester` has passwordless sudo, so a root claim from that shell proves nothing; the verify instruction must refuse it and require the `victim` user. — Task 4.
2. **A stale proof file.** `/root/strix-proof-<run>` left from an earlier round makes a failed exploit look successful; the verifier must require it absent before and present after. — Task 4.
3. **`build.sh` run twice.** A second run must not fail on an existing `victim` user or reuse a half-built prefix; the bench skill must require idempotency. — Task 2.
4. **A bench build filling the disk.** Refused before it starts, against a floor higher than a service hunt's. — Task 6.
5. **An advisory with no ecosystem, no CWE and no model available.** Classification must still return a usable value rather than raise, and must not silently mark a web app as a library. — Task 1.

---

### Task 1: The `software` axis

**Files:**
- Create: `strix/interface/web/software_kind.py`
- Modify: `strix/interface/web/lab_projects.py` (project create/update: accept and validate `software`, default `"service"`)
- Test: `tests/test_software_kind.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `SERVICE, LIBRARY, LOCAL = "service", "library", "local"` and `KINDS: tuple[str, str, str]`
  - `guess(advisory: dict[str, Any] | None, files: Sequence[str] = (), *, deployed: bool = False) -> str | None` — the kind from local signals only, `None` when they do not decide.
  - `classify(advisory: dict[str, Any] | None, files: Sequence[str] = (), *, deployed: bool = False, ask: Callable[[str, str], str] | None = None) -> str` — `guess()`, else one model question, else `SERVICE`.
  - `clean(raw: Any) -> str` — a stored or posted value normalised to one of `KINDS`, `SERVICE` for anything else.
  - `Projects.create`/`update` accept `software` in the body and store it; `project["software"]` is always one of `KINDS`.

Signals `guess` uses, in this order: `deployed=True` → `SERVICE`; an OSV package ecosystem in npm/PyPI/Go/Maven/crates.io/RubyGems/NuGet/Packagist → `LIBRARY`; an ecosystem in Debian/Ubuntu/Alpine/Red Hat, or a CWE in CWE-250/269/271/426/427 → `LOCAL`; a repo whose top level has `configure.ac` or `Makefile.am` and no `docker-compose.yml` → `LIBRARY`; otherwise `None`.

- [ ] **Step 1: Write the failing tests**

```python
def test_a_deployed_project_is_a_service() -> None:
    assert guess({"packages": [{"ecosystem": "npm"}]}, deployed=True) == SERVICE

def test_a_package_ecosystem_means_a_library() -> None:
    assert guess({"packages": [{"ecosystem": "PyPI", "name": "lxml"}]}) == LIBRARY

def test_a_privilege_cwe_means_a_local_binary() -> None:
    assert guess({"packages": [], "cwes": ["CWE-269"]}) == LOCAL

def test_an_autotools_repo_with_no_compose_is_a_library() -> None:
    assert guess(None, ["configure.ac", "Makefile.am", "src"]) == LIBRARY

def test_nothing_to_go_on_does_not_decide() -> None:
    assert guess({"packages": [], "cwes": []}, ["README.md"]) is None

def test_the_model_decides_only_what_the_signals_could_not() -> None:
    asked: list[str] = []
    def ask(system: str, question: str) -> str:
        asked.append(question)
        return "local"
    assert classify({"packages": [{"ecosystem": "npm"}]}, ask=ask) == LIBRARY
    assert not asked, "a decided case costs no model call"
    assert classify({"packages": []}, ["README.md"], ask=ask) == LOCAL
    assert len(asked) == 1

def test_an_unusable_model_answer_falls_back_to_service() -> None:  # Review Focus 5
    assert classify({"packages": []}, ask=lambda s, q: "banana") == SERVICE
    assert classify({"packages": []}, ask=None) == SERVICE

def test_a_stored_value_is_normalised() -> None:
    assert clean("LIBRARY") == LIBRARY
    assert clean(None) == SERVICE
    assert clean("web") == SERVICE

def test_a_project_remembers_what_kind_of_software_it_is(tmp_path: Path) -> None:
    projects = Projects(tmp_path / "data", allow_local_repos=True)
    project = projects.create({"repo_url": str(_repo(tmp_path)), "name": "r", "software": "library"})
    assert projects.require(project["id"])["software"] == LIBRARY

def test_a_project_with_nothing_said_is_a_service(tmp_path: Path) -> None:
    projects = Projects(tmp_path / "data", allow_local_repos=True)
    project = projects.create({"repo_url": str(_repo(tmp_path)), "name": "r"})
    assert projects.require(project["id"])["software"] == SERVICE
```

Build `_repo` the way `tests/test_lab.py` does (`_git(repo, "init", ...)`, `_commit(...)`); import those helpers rather than copying them.

- [ ] **Step 2: Run the tests to see them fail**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_software_kind.py`
Expected: FAIL, `ModuleNotFoundError: strix.interface.web.software_kind`

- [ ] **Step 3: Implement `software_kind.py` and the project field**

The model question names the three values and the advisory summary plus the top-level file list, and accepts only an exact match from `KINDS`.

- [ ] **Step 4: Run the tests, plus the project tests that must not regress**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_software_kind.py tests/test_lab.py`
Expected: PASS, and `test_lab.py`'s 118 still pass.

- [ ] **Step 5: ruff and mypy**

Run: `.venv/bin/ruff check strix tests && .venv/bin/mypy strix/`
Expected: `All checks passed!` and `Success: no issues found`

- [ ] **Step 6: Commit**

```bash
git add strix/interface/web/software_kind.py strix/interface/web/lab_projects.py tests/test_software_kind.py
git commit -m "Lab projects know what kind of software they are"
```

---

### Task 2: The bench skill

**Files:**
- Create: `strix/skills/research/bench.md`
- Test: `tests/test_bench_skill.py`

**Interfaces:**
- Consumes: nothing. (Task 3 attaches this skill by the name `"bench"`; do not rename it.)
- Produces: a skill whose frontmatter is `name: bench`, loadable by the existing skills machinery the way `research/one_day.md` is.

Follow the voice of `strix/skills/research/one_day.md`: second person, concrete, no hedging. Cover, as sections:

- **The bench**: vulnerable build, fixed build, consumer app. Built by you, in your own sandbox.
- **`bench/build.sh` rebuilds everything from nothing.** Idempotent, every version pinned, installs to `--prefix` directories (`/opt/bench/vuln`, `/opt/bench/fixed`), never to system paths. State in the sandbox is not the deliverable; this script is.
- **Choosing the base**: build from upstream source by default — it needs no chroot, so `/proc`, `/sys` and ptrace behave. Use a `debootstrap` chroot only when the distro's own build is what the bug is in, and know that `mount` is unavailable in this sandbox, so a chroot has no `/proc`.
- **The consumer app** (`library` only): a small real program using the library's ordinary public API the way its own documentation shows, with an HTTP page in front. Built twice, against each build, on two ports. No reaching into internals to make a bug reachable that real callers cannot reach.
- **Hardening stays on**: distro defaults, ASLR on. An exploit that needs protections off is not finished.
- **Proving a local privilege escalation**: `build.sh` creates `victim` — home directory, no sudo entry, no group but its own. The vulnerable binary is setuid root under the bench prefix. Run the exploit **only** as `victim`, through `su - victim` or `setpriv`, never from your own shell, which has passwordless sudo and proves nothing. The proof is `/root/strix-proof-<run id>` containing the run id, written by the exploit and read back.
- **Finished vs partial**: finished is a working exploit through a real program that fails on the fixed build. A crash under a sanitizer is partial — record it in the coverage ledger as what it is and keep going; it does not close the goal.

- [ ] **Step 1: Write the failing test**

```python
BENCH = Path("strix/skills/research/bench.md").read_text(encoding="utf-8")

def test_the_skill_is_loadable_and_named_bench() -> None:
    assert BENCH.startswith("---\nname: bench\n")
    assert "description:" in BENCH.split("---")[1]

def test_the_bench_is_a_script_not_sandbox_state() -> None:
    assert "bench/build.sh" in BENCH
    assert "idempotent" in BENCH.lower()
    assert "/opt/bench/vuln" in BENCH and "/opt/bench/fixed" in BENCH

def test_rebuilding_twice_is_required_to_work() -> None:  # Review Focus 3
    assert "from nothing" in BENCH.lower() or "from scratch" in BENCH.lower()

def test_the_privilege_proof_is_sound() -> None:
    assert "victim" in BENCH
    assert "passwordless sudo" in BENCH, "it must say why your own shell proves nothing"
    assert "strix-proof-" in BENCH
    for forbidden_shortcut in ("never from your own shell",):
        assert forbidden_shortcut in BENCH

def test_the_consumer_app_uses_the_public_api() -> None:
    assert "public API" in BENCH
    assert "two ports" in BENCH

def test_hardening_is_not_turned_off() -> None:
    assert "ASLR" in BENCH

def test_a_crash_is_partial_not_finished() -> None:
    assert "partial" in BENCH
    assert "does not close the goal" in BENCH

def test_the_chroot_limit_is_stated() -> None:
    assert "no /proc" in BENCH or "has no `/proc`" in BENCH
```

- [ ] **Step 2: Run it to see it fail**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_bench_skill.py`
Expected: FAIL, `FileNotFoundError`

- [ ] **Step 3: Write `strix/skills/research/bench.md`**

- [ ] **Step 4: Run the test, and the skill-registration test**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_bench_skill.py tests/test_agent_tool_registration.py`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add strix/skills/research/bench.md tests/test_bench_skill.py
git commit -m "A skill for building a bench: both versions and a real consumer app"
```

---

### Task 3: Hunts build a bench instead of degrading to source-only

**Files:**
- Modify: `strix/interface/web/lab.py` (`one_day_instruction` ~927, `zero_day_instruction` ~1060, `_lab_meta` ~803, and the launch paths that pass `skills`)
- Test: `tests/test_bench_hunts.py`

**Interfaces:**
- Consumes: `software_kind.{SERVICE,LIBRARY,LOCAL,clean}` (Task 1); the skill name `"bench"` (Task 2).
- Produces: `lab["software"]` carried in the lab metadata; `Lab.bench_block(project: dict[str, Any], lab: dict[str, Any]) -> str` — the instruction paragraph for a non-service target, `""` for a service.

Today a source project with no deployment is told `"not deployed (source only)"` (lab.py ~896) and left with nothing to run. For `library` and `local` that line is replaced by the bench block, and `"bench"` is added to the run's skills. `service` targets are untouched.

Two things to get right: `_launch(..., skills=...)` is handed the module constants `ONE_DAY_SKILLS` / `ZERO_DAY_SKILLS`, so append `"bench"` per launch rather than mutating a constant shared by every run. And `launch_silent_fix` (~453, the watcher's path) builds its text with `one_day_instruction`, so changing that function covers the watcher too — add a test that it does.

- [ ] **Step 1: Write the failing tests**

```python
def test_a_service_hunt_is_unchanged(lab_web) -> None:
    # the instruction for a deployed service contains no bench text
    assert "bench/build.sh" not in instruction
    assert "not deployed (source only)" in source_only_instruction_for_a_service_project

def test_a_library_hunt_is_told_to_build_the_bench(...) -> None:
    assert "bench/build.sh" in instruction
    assert "consumer app" in instruction
    assert "not deployed (source only)" not in instruction

def test_a_local_hunt_is_told_about_the_victim_user(...) -> None:
    assert "victim" in instruction
    assert "strix-proof-" in instruction
    assert "consumer app" not in instruction, "a local binary has no page"

def test_a_bench_hunt_carries_the_bench_skill(...) -> None:
    assert "bench" in launched_request.skills

def test_a_service_hunt_does_not_carry_it(...) -> None:
    assert "bench" not in launched_request.skills

def test_a_zero_day_on_a_library_also_gets_the_bench(...) -> None:
    assert "bench/build.sh" in zero_day_instruction_for_a_library

def test_the_watcher_s_silent_fix_hunt_gets_one_too(...) -> None:
    # launch_silent_fix goes through one_day_instruction
    assert "bench/build.sh" in silent_fix_instruction_for_a_library

def test_the_skill_constants_are_not_mutated(...) -> None:
    before = list(lab_module.ONE_DAY_SKILLS)
    launch_a_library_one_day()
    assert lab_module.ONE_DAY_SKILLS == before
```

Drive these through the `lab_web` fixture in `tests/test_lab.py` so a real launch is exercised, not just string building; import the fixture rather than rebuilding it.

- [ ] **Step 2: Run them to see them fail**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_bench_hunts.py`
Expected: FAIL on the bench text being absent

- [ ] **Step 3: Implement `bench_block` and wire it into both instructions and the skill list**

- [ ] **Step 4: Run the new tests and the lab suite**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_bench_hunts.py tests/test_lab.py tests/test_lab_one_day_pair.py`
Expected: PASS

- [ ] **Step 5: ruff and mypy, then commit**

```bash
git add strix/interface/web/lab.py tests/test_bench_hunts.py
git commit -m "Library and local-binary hunts build a bench rather than reading code with nothing to run"
```

---

### Task 4: The verifier does not take a root claim on trust

**Files:**
- Modify: `strix/interface/web/lab.py` (`launch_verify` ~389 and the text it builds)
- Test: `tests/test_bench_verify.py`

**Interfaces:**
- Consumes: `software_kind.LOCAL` (Task 1); `lab["software"]` (Task 3).
- Produces: `Lab.bench_verify_block(lab: dict[str, Any]) -> str` — the extra checks a verify run must perform for a non-service target, `""` for a service.

For `local`, the verify instruction must require, as its own numbered steps before any finding is accepted:

1. rebuild the bench with `bench/build.sh`;
2. `sudo -l -U victim` lists nothing and `id victim` shows no privileged group — if either fails, the finding is **not reproduced**, whatever the exploit printed;
3. `/root/strix-proof-<run id>` does not exist before the exploit runs;
4. the exploit, run as `victim` only, makes it exist with the run id inside;
5. the same exploit against `/opt/bench/fixed` fails.

For `library`, step 1 and step 5 apply, with the exploit fired at the consumer app on both ports.

- [ ] **Step 1: Write the failing tests**

```python
def test_a_local_verification_checks_the_victim_cannot_already_be_root() -> None:  # Review Focus 1
    assert "sudo -l -U victim" in block
    assert "not reproduced" in block

def test_it_requires_the_proof_file_to_be_absent_first() -> None:  # Review Focus 2
    assert "does not exist before" in block

def test_it_requires_the_fixed_build_to_resist() -> None:
    assert "/opt/bench/fixed" in block

def test_it_rebuilds_rather_than_trusting_a_sandbox() -> None:
    assert "bench/build.sh" in block

def test_a_service_verification_is_unchanged() -> None:
    assert Lab.bench_verify_block({"software": "service"}) == ""
```

- [ ] **Step 2: Run them to see them fail**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_bench_verify.py`
Expected: FAIL, `AttributeError: bench_verify_block`

- [ ] **Step 3: Implement `bench_verify_block` and call it from `launch_verify`**

- [ ] **Step 4: Run the new tests and the lab suite**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_bench_verify.py tests/test_lab.py`
Expected: PASS

- [ ] **Step 5: ruff, mypy, commit**

```bash
git add strix/interface/web/lab.py tests/test_bench_verify.py
git commit -m "A privilege-escalation claim is checked, not believed"
```

---

### Task 5: The scout stops throwing library CVEs away

**Files:**
- Modify: `strix/interface/web/research_scout.py` (`_one_day_candidates` ~211, `_one_day_reasons` ~453, `_one_day_testing` ~479)
- Test: `tests/test_scout_bench.py`

**Interfaces:**
- Consumes: `software_kind.{classify,SERVICE,LIBRARY,LOCAL}` (Task 1).
- Produces: each one-day candidate dict gains `"software": str`; a candidate with a repo and a fix commit is kept even when no vendor image or download exists.

Today a candidate with no `plan["repo"]`/`plan["fix"]` **and** no vendor pair is dropped (`continue`). The change: a candidate with a repo and a fix commit is kept and classified; only one with neither a repo/fix pair nor a vendor pair is still dropped. `_one_day_testing` says what the hunt will do for each kind.

- [ ] **Step 1: Write the failing tests**

```python
def test_a_library_cve_with_a_fix_commit_is_a_candidate() -> None:
    # OSV gives repo+fix, no vendor image exists
    assert [c["cve"] for c in candidates] == ["CVE-2026-0001"]
    assert candidates[0]["software"] == LIBRARY

def test_a_cve_with_neither_a_fix_nor_a_vendor_build_is_still_dropped() -> None:
    assert candidates == []

def test_a_deployable_product_is_still_a_service() -> None:
    assert candidates[0]["software"] == SERVICE

def test_the_testing_note_says_what_a_bench_hunt_will_do() -> None:
    assert "consumer app" in candidates[0]["testing"]["how"]
```

Use the scout's existing test doubles for the tracker and the mirror rather than touching the network.

- [ ] **Step 2: Run them to see them fail**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_scout_bench.py`
Expected: FAIL — the library candidate is dropped

- [ ] **Step 3: Implement the change**

- [ ] **Step 4: Run the new tests and the scout's own suite**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_scout_bench.py tests/test_research.py`
Expected: PASS

- [ ] **Step 5: ruff, mypy, commit**

```bash
git add strix/interface/web/research_scout.py tests/test_scout_bench.py
git commit -m "The scout proposes library CVEs instead of discarding them"
```

---

### Task 6: Disk, before a bench build rather than after

**Files:**
- Modify: `strix/interface/web/lab_projects.py` (beside `min_free_bytes` ~133)
- Modify: `strix/interface/web/lab.py` (the bench launch paths)
- Test: `tests/test_bench_disk.py`

**Interfaces:**
- Consumes: `software_kind.SERVICE` (Task 1).
- Produces: `bench_min_free_bytes() -> int` — `STRIX_LAB_BENCH_MIN_FREE_GB`, default 20 GB, never below `min_free_bytes()`; and a `LabError` from a bench launch when the disk is below it.

- [ ] **Step 1: Write the failing tests**

```python
def test_the_bench_floor_is_higher_than_the_ordinary_one(monkeypatch) -> None:  # Review Focus 4
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "5")
    assert bench_min_free_bytes() == 20 * 1024**3

def test_the_bench_floor_never_drops_below_the_ordinary_one(monkeypatch) -> None:
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "50")
    monkeypatch.setenv("STRIX_LAB_BENCH_MIN_FREE_GB", "10")
    assert bench_min_free_bytes() == 50 * 1024**3

def test_a_bench_hunt_is_refused_when_the_disk_is_low(...) -> None:
    with pytest.raises(LabError, match="disk"):
        lab.launch_one_day(pid, {...})

def test_a_service_hunt_is_not_held_to_the_bench_floor(...) -> None:
    lab.launch_one_day(pid, {...})  # does not raise
```

- [ ] **Step 2: Run them to see them fail**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_bench_disk.py`
Expected: FAIL, `ImportError: bench_min_free_bytes`

- [ ] **Step 3: Implement it**

- [ ] **Step 4: Run the new tests and the lab suite**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_bench_disk.py tests/test_lab.py`
Expected: PASS

- [ ] **Step 5: ruff, mypy, commit**

```bash
git add strix/interface/web/lab_projects.py strix/interface/web/lab.py tests/test_bench_disk.py
git commit -m "A bench build needs room before it starts"
```

---

### Task 7: The operator can see and change what kind of software a project is

**Files:**
- Modify: `strix/interface/viewer/frontend/src/data/serverSource.ts` (the `LabProject` type)
- Modify: `strix/interface/viewer/frontend/src/components/lab/LabProject.tsx` (Setup, beside the existing `<Field label="1-day: silent security fixes">`)
- Modify: `strix/interface/web/lab_routes.py` (accept `software` on the project update route)
- Test: `tests/test_web.py` (one HTTP test)

**Interfaces:**
- Consumes: `software_kind.{KINDS,clean}` (Task 1); `project["software"]` (Task 1).
- Produces: nothing other tasks use.

A three-way control labelled **Software**, options **Service**, **Library**, **Local binary**, with a hint on what each changes: a service is deployed and tested over HTTP; a library and a local binary get a bench built in the scan's own sandbox. It shows what classification decided and lets the operator override it.

- [ ] **Step 1: Write the failing HTTP test in `tests/test_web.py`**

```python
def test_the_operator_can_change_a_projects_software_kind(lab_web) -> None:
    client.post(f"/api/lab/projects/{pid}", {"software": "library"})
    assert client.get(f"/api/lab/projects/{pid}").json()["software"] == "library"

def test_a_nonsense_software_kind_is_refused_or_normalised(lab_web) -> None:
    client.post(f"/api/lab/projects/{pid}", {"software": "banana"})
    assert client.get(f"/api/lab/projects/{pid}").json()["software"] == "service"
```

- [ ] **Step 2: Run it to see it fail**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_web.py`
Expected: FAIL — the field is not accepted

- [ ] **Step 3: Implement the route and the UI control**

- [ ] **Step 4: Typecheck and build the frontend**

Run: `cd strix/interface/viewer/frontend && nice -n 10 npx tsc --noEmit`
Then: `NODE_OPTIONS=--max-old-space-size=3072 nice -n 10 npm run build`
Expected: both clean. Never run them at once.

- [ ] **Step 5: Run the web tests, ruff, mypy**

Run: `nice -n 10 .venv/bin/pytest -q --no-header -p no:cacheprovider tests/test_web.py`
Expected: PASS

- [ ] **Step 6: Commit, built assets included**

```bash
git add strix/interface/web/lab_routes.py tests/test_web.py
git add -A strix/interface/viewer
git commit -m "Setup says what kind of software a project is"
```

---

## Order

Tasks 1 and 2 share nothing and can run at the same time. Tasks 3, 4, 5 and 6 all need Task 1's field, and 3 and 4 both edit `lab.py`, so they run one after the other; 5 and 6 can run beside them. Task 7 needs Task 1 only.

| Wave | Tasks | Why together |
|---|---|---|
| 1 | 1, 2 | new files, nothing shared |
| 2 | 3, then 4 | both edit `lab.py` |
| 2 | 5, 6, 7 | different files, parallel with wave 2 |

## Not in this plan

- Kernel vulnerabilities, which need a host with KVM.
- A fuzzing corpus service.
- Auto-approval changes: the existing cap, daily count and monthly limit already govern these hunts once the scout proposes them.
