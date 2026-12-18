"""Goals: the web UI keeps a scan going until the operator's goals are met."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import goals as goal_rules
from strix.interface.web.control import ScanControlServer
from strix.interface.web.goals import GoalKeeper, clean_goals, clean_rounds
from strix.interface.web.jobs import JobManager, LaunchError, LaunchRequest


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


# A stand-in for ``strix -n`` that finishes on its own: it records the argv of
# every round and, from the round named in ``file-on-round``, files a finding
# and a coverage row -- what the judge reads.
_FAKE_SCAN = r"""
import json, os, pathlib, sys
resume = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--resume=")]
name = os.environ.get("STRIX_RUN_NAME") or resume[0]
run = pathlib.Path("strix_runs") / name
run.mkdir(parents=True, exist_ok=True)
rounds = sorted(pathlib.Path(".").glob("argv-*.json"))
index = len(rounds) + 1
pathlib.Path(f"argv-{index}.json").write_text(json.dumps(sys.argv[1:]))
file_on = int((pathlib.Path("file-on-round").read_text() or "0") or 0)
record = {"run_name": name, "status": "completed", "end_time": "later"}
if file_on and index >= file_on:
    (run / "vulnerabilities.json").write_text(json.dumps([
        {"id": "v1", "title": "Token in repo history", "severity": "high"},
    ]))
    (run / "coverage.json").write_text(json.dumps({"entries": [
        {"entry_id": "c1", "surface": "public repos (118)", "outcome": "reported"},
    ]}))
    record["scan_results"] = {"executive_summary": "Drained every repo."}
(run / "run.json").write_text(json.dumps(record))
"""


@pytest.fixture
def jobs(tmp_path: Path) -> Iterator[JobManager]:
    script = tmp_path / "fake_scan.py"
    script.write_text(_FAKE_SCAN, encoding="utf-8")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "file-on-round").write_text("0", encoding="utf-8")
    manager = JobManager(data_dir, strix_command=[sys.executable, str(script)])
    yield manager
    manager.shutdown()


def _rounds(data_dir: Path) -> list[list[str]]:
    return [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(data_dir.glob("argv-*.json"))
    ]


def _wait(predicate: Any, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("condition not met in time")


def _scripted(replies: list[dict[str, Any]]) -> Any:
    """A judge that answers from a list, repeating the last answer when it runs out."""
    seen: list[str] = []

    def ask(system: str, question: str) -> str:
        del system
        seen.append(question)
        reply = replies[min(len(seen) - 1, len(replies) - 1)]
        return json.dumps(reply)

    ask.seen = seen  # type: ignore[attr-defined]
    return ask


# -- parsing -------------------------------------------------------------------


def test_goals_are_parsed_from_a_list_or_from_lines() -> None:
    assert clean_goals(["  find   secrets ", "", "test them"]) == [
        "find secrets",
        "test them",
    ]
    assert clean_goals("one\n\ntwo\n") == ["one", "two"]
    assert clean_goals(None) == []
    with pytest.raises(ValueError, match="At most"):
        clean_goals([f"goal {i}" for i in range(goal_rules.MAX_GOALS + 1)])
    with pytest.raises(ValueError, match="limited to"):
        clean_goals(["x" * (goal_rules.MAX_GOAL_CHARS + 1)])
    # 0 (or blank) means no round cap at all; a negative cap is rejected.
    assert clean_rounds(0) == 0
    assert clean_rounds("") == 0
    with pytest.raises(ValueError, match="between 0 and"):
        clean_rounds(-1)


def test_the_goals_ride_along_with_the_scan_instruction() -> None:
    request = LaunchRequest.from_payload(
        {
            "targets": ["https://example.com"],
            "instruction": "Stay off the admin panel.",
            "goals": ["Read every public repo for secrets"],
            "goal_rounds": 4,
        }
    )
    assert request.goals == ["Read every public repo for secrets"]
    assert request.goal_rounds == 4
    task = request.task()
    assert "Stay off the admin panel." in task
    assert "Read every public repo for secrets" in task
    assert "is not finished until every goal" in task
    # The engine only ever sees it as the instruction; no new CLI flag.
    assert f"--instruction={task}" in request.argv()
    assert not [arg for arg in request.argv() if arg.startswith("--goal")]
    # And a retry keeps them.
    assert LaunchRequest.from_payload(request.public()).goals == request.goals


def test_a_scan_without_goals_is_unchanged() -> None:
    request = LaunchRequest.from_payload({"targets": ["https://example.com"]})
    assert request.goals == []
    assert request.task() == ""
    assert not [arg for arg in request.argv() if arg.startswith("--instruction")]


# -- judging -------------------------------------------------------------------


def test_a_goal_is_only_met_when_its_evidence_was_really_filed() -> None:
    state = goal_rules.new_state(["Find secrets", "Prove impact"], 5)
    payload = {
        "findings": [{"id": "v1", "title": "Token in CI log"}],
        "coverage_rows": [{"entry_id": "c1", "surface": "repos", "outcome": "reported"}],
    }
    ask = _scripted(
        [
            {
                "goals": [
                    {"id": "g1", "met": True, "evidence": ["v1"]},
                    # Claims the goal is met but cites nothing that exists.
                    {"id": "g2", "met": True, "evidence": ["v9"], "missing": "nothing"},
                ],
                "progress": "One down.",
            }
        ]
    )
    state = goal_rules.review(state, payload, ask)
    assert state["goals"][0]["met"] is True
    assert state["goals"][0]["evidence"] == ["v1"]
    assert state["goals"][1]["met"] is False
    assert state["goals"][1]["evidence"] == []
    assert state["progress"] == "One down."
    assert [goal["text"] for goal in goal_rules.open_goals(state)] == ["Prove impact"]


def test_the_judge_reads_findings_coverage_and_the_summary(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "run.json").write_text(
        json.dumps(
            {
                "status": "completed",
                "scan_results": {"executive_summary": "Found a token."},
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps([{"id": "v1", "title": "Token", "severity": "high"}]), encoding="utf-8"
    )
    (run_dir / "coverage.json").write_text(
        json.dumps(
            {
                "entries": [{"entry_id": "c1", "surface": "repos (118)", "outcome": "reported"}],
                "gaps": ["query injection never examined"],
            }
        ),
        encoding="utf-8",
    )
    payload, counts = goal_rules._summarize(run_dir)
    assert counts == {"findings": 1, "coverage": 1}
    assert payload["findings"][0]["id"] == "v1"
    assert payload["coverage_rows"][0]["entry_id"] == "c1"
    assert payload["final_summary"] == "Found a token."
    assert payload["coverage_gaps"] == ["query injection never examined"]


# -- the loop ------------------------------------------------------------------


def test_an_unmet_goal_resumes_the_scan_with_what_is_missing(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent
    (data_dir / "file-on-round").write_text("2", encoding="utf-8")
    ask = _scripted(
        [
            {
                "goals": [
                    {
                        "id": "g1",
                        "met": False,
                        "evidence": [],
                        "missing": "117 of the 118 repos were never read",
                    }
                ],
                "new": [
                    {
                        "goal": "g1",
                        "from": ["c1"],
                        "lead": "118 public repos enumerated, 1 read",
                        "test": "clone them all and run a secret scanner over the history",
                    }
                ],
                "progress": "Enumerated but not drained.",
            },
            {"goals": [{"id": "g1", "met": True, "evidence": ["v1"]}], "progress": "Drained."},
        ]
    )
    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    run = jobs.launch(
        LaunchRequest.from_payload(
            {
                "targets": ["https://gitlab.example.com"],
                "goals": ["Read every public repo for secrets"],
                "goal_rounds": 5,
            }
        )
    )
    keeper.adopt(run)

    _wait(lambda: (keeper.status(run) or {}).get("state") == "reached")
    status = keeper.status(run) or {}
    assert status["met"] == 1
    assert status["round"] == 2
    assert status["goals"][0]["evidence"] == ["v1"]

    rounds = _rounds(data_dir)
    assert len(rounds) == 2, rounds
    # Round 1 carried the goals; round 2 resumed the same run with the gap.
    first = " ".join(rounds[0])
    assert "Read every public repo for secrets" in first
    second = " ".join(rounds[1])
    assert f"--resume={run}" in rounds[1]
    assert "117 of the 118 repos were never read" in second
    assert "clone them all and run a secret scanner" in second
    assert "[h1]" in second, "the lead carries the tag that closes it"
    assert "do not start over" in second
    # One run, not two: findings stay together.
    assert {path.name for path in jobs.runs_dir.iterdir()} == {run}


def test_goals_already_met_in_the_first_round_do_not_resume_anything(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent
    (data_dir / "file-on-round").write_text("1", encoding="utf-8")
    ask = _scripted([{"goals": [{"id": "g1", "met": True, "evidence": ["c1"]}]}])
    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    run = jobs.launch(
        LaunchRequest.from_payload(
            {"targets": ["https://example.com"], "goals": ["Review the login flow"]}
        )
    )
    keeper.adopt(run)
    _wait(lambda: (keeper.status(run) or {}).get("state") == "reached")
    keeper.wait(run)
    assert len(_rounds(data_dir)) == 1


def test_pursuit_stops_at_the_round_limit_and_the_operator_can_extend_it(
    jobs: JobManager,
) -> None:
    data_dir = jobs.runs_dir.parent
    ask = _scripted([{"goals": [{"id": "g1", "met": False, "missing": "everything"}]}])
    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    run = jobs.launch(
        LaunchRequest.from_payload(
            {
                "targets": ["https://example.com"],
                "goals": ["Find an RCE"],
                "goal_rounds": 1,
            }
        )
    )
    keeper.adopt(run)
    _wait(lambda: (keeper.status(run) or {}).get("state") == "stopped")
    status = keeper.status(run) or {}
    assert "1-round limit" in status["error"]
    assert len(_rounds(data_dir)) == 1

    # Continue gives it another stretch, from the same run.
    keeper.resume_pursuit(run, extra_rounds=2)
    _wait(lambda: len(_rounds(data_dir)) == 2)
    assert f"--resume={run}" in _rounds(data_dir)[1]


def test_a_stuck_pursuit_gives_up(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent
    ask = _scripted([{"goals": [{"id": "g1", "met": False, "missing": "no progress"}]}])
    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    run = jobs.launch(
        LaunchRequest.from_payload(
            {"targets": ["https://example.com"], "goals": ["Find an RCE"], "goal_rounds": 20}
        )
    )
    keeper.adopt(run)
    _wait(lambda: (keeper.status(run) or {}).get("state") == "stopped")
    status = keeper.status(run) or {}
    assert "filed nothing new and answered no lead" in status["error"]
    assert len(_rounds(data_dir)) == goal_rules.STUCK_ROUNDS


def test_stopping_the_scan_puts_its_goals_on_hold(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent
    keeper = GoalKeeper(data_dir, jobs, ask=_scripted([{"goals": []}]))
    run = "held"
    (jobs.runs_dir / run).mkdir(parents=True)
    (jobs.runs_dir / run / "run.json").write_text(
        json.dumps({"run_name": run, "status": "stopped"}), encoding="utf-8"
    )
    keeper.start(run, ["Find an RCE"], 5)
    jobs._update_job(run, run_name=run, state="stopped")
    keeper.on_scan_exit(run)
    keeper.wait(run)
    assert (keeper.status(run) or {})["state"] == "paused"
    assert not _rounds(data_dir)


def test_a_failing_judge_pauses_instead_of_resuming_blindly(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent

    def ask(system: str, question: str) -> str:
        del system, question
        raise RuntimeError("model gateway is down")

    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    run = jobs.launch(
        LaunchRequest.from_payload(
            {"targets": ["https://example.com"], "goals": ["Find an RCE"]}
        )
    )
    keeper.adopt(run)
    _wait(lambda: (keeper.status(run) or {}).get("state") == "paused")
    assert "gateway is down" in (keeper.status(run) or {})["error"]
    assert len(_rounds(data_dir)) == 1


def test_waiving_a_goal_settles_it(jobs: JobManager) -> None:
    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=_scripted([{"goals": []}]))
    run = "waived"
    (jobs.runs_dir / run).mkdir(parents=True)
    (jobs.runs_dir / run / "run.json").write_text("{}", encoding="utf-8")
    keeper.start(run, ["Impossible without a credential"], 5)
    keeper.waive(run, "g1")
    status = keeper.status(run) or {}
    assert status["state"] == "reached"
    assert status["goals"][0]["waived"] is True
    with pytest.raises(LaunchError, match="Unknown goal"):
        keeper.waive(run, "g7")
    with pytest.raises(LaunchError, match="Every goal is met"):
        keeper.resume_pursuit(run)


def test_editing_goals_keeps_the_verdict_on_the_ones_that_did_not_change(
    jobs: JobManager,
) -> None:
    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=_scripted([{"goals": []}]))
    run = "edited"
    (jobs.runs_dir / run).mkdir(parents=True)
    (jobs.runs_dir / run / "run.json").write_text("{}", encoding="utf-8")
    keeper.start(run, ["Find secrets", "Find an RCE"], 5)
    state = keeper.store.read(run) or {}
    state["goals"][0]["met"] = True
    state["goals"][0]["evidence"] = ["v1"]
    keeper.store.write(run, state)

    keeper.set_goals(run, ["Find secrets", "Take over an account"])
    after = keeper.status(run) or {}
    assert [goal["text"] for goal in after["goals"]] == ["Find secrets", "Take over an account"]
    assert after["goals"][0]["met"] is True
    assert after["goals"][1]["met"] is False
    # Nothing is running, so it waits for the operator rather than resuming.
    assert after["state"] == "paused"

    assert keeper.set_goals(run, [])["goals"] is None
    assert keeper.status(run) is None


# -- leads: each new fact becomes the next test ---------------------------------


def test_each_new_fact_becomes_a_lead_with_the_action_that_follows() -> None:
    state = goal_rules.new_state(["Find secrets and prove what they unlock"])
    payload = {
        "findings": [],
        "coverage_rows": [
            {"entry_id": "c1", "surface": "gitlab public projects (118)", "outcome": "reported"}
        ],
        "notes": [{"id": "n1", "title": "token", "content": "glpat-… in ci.yml of repo acme/api"}],
    }
    ask = _scripted(
        [
            {
                "goals": [{"id": "g1", "met": False, "missing": "the token was never used"}],
                "new": [
                    {
                        "goal": "g1",
                        "from": ["n1"],
                        "lead": "a GitLab token sits in acme/api's CI config",
                        "test": "call /api/v4/user and /api/v4/projects and list what it reaches",
                    },
                    {
                        "goal": "g1",
                        "from": ["c1"],
                        "lead": "117 of the 118 repos were never read",
                        "test": "clone them all and scan the full history for secrets",
                    },
                ],
                "progress": "A token is in hand but untested.",
            }
        ]
    )
    state = goal_rules.review(state, payload, ask)
    leads = goal_rules.open_leads(state)
    assert [lead["id"] for lead in leads] == ["h1", "h2"]
    assert leads[0]["from"] == ["n1"]
    assert "api/v4/user" in leads[0]["test"]
    # The lead is work, so it is not delivered until something sends it.
    assert all(not lead["sent"] for lead in leads)


def test_the_same_lead_is_never_opened_twice() -> None:
    state = goal_rules.new_state(["Find secrets"])
    payload = {"findings": [], "coverage_rows": [], "notes": [{"id": "n1", "title": "t"}]}
    proposal = {
        "goals": [],
        "new": [
            {
                "goal": "g1",
                "from": ["n1"],
                "lead": "a GitLab token sits in acme/api",
                "test": "call the GitLab API with the token and list what it reaches",
            }
        ],
    }
    # The same lead, reworded, on a later round.
    again = {
        "goals": [],
        "new": [
            {
                "goal": "g1",
                "from": ["n1"],
                "lead": "the GitLab token in acme/api",
                "test": "use the token to call the GitLab API and list what it can reach",
            },
            {
                "goal": "g1",
                "from": ["n1"],
                "lead": "the runner registration endpoint is open",
                "test": "register a runner and read the jobs it is handed",
            },
        ],
    }
    state = goal_rules.review(state, payload, _scripted([proposal]))
    state = goal_rules.review(state, payload, _scripted([again]))
    tests = [lead["test"] for lead in goal_rules.open_leads(state)]
    assert len(tests) == 2, tests
    assert any("register a runner" in t for t in tests)


def test_a_lead_is_answered_only_by_evidence_that_was_filed() -> None:
    state = goal_rules.new_state(["Find secrets"])
    state["leads"] = [
        {
            "id": f"h{i}",
            "goal": "g1",
            "from": [],
            "lead": f"lead {i}",
            "test": f"test {i}",
            "status": "open",
            "evidence": [],
            "note": "",
            "sent": True,
        }
        for i in (1, 2, 3)
    ]
    state["lead_seq"] = 3
    payload = {"findings": [{"id": "v1", "title": "token works"}], "coverage_rows": [], "notes": []}
    ask = _scripted(
        [
            {
                "goals": [],
                "answered": [
                    {"id": "h1", "status": "confirmed", "evidence": ["v1"]},
                    # Claims it was checked, but points at nothing that exists.
                    {"id": "h2", "status": "refuted", "evidence": ["v9"]},
                    # Blocked is the reviewer's own call and needs no citation.
                    {"id": "h3", "status": "blocked", "note": "needs an account we do not have"},
                ],
            }
        ]
    )
    state = goal_rules.review(state, payload, ask)
    by_id = {lead["id"]: lead for lead in state["leads"]}
    assert by_id["h1"]["status"] == "confirmed"
    assert by_id["h2"]["status"] == "open", "an uncitable answer does not close a lead"
    assert by_id["h3"]["status"] == "blocked"
    assert by_id["h3"]["note"] == "needs an account we do not have"
    assert state["answered_now"] == 2


def test_answering_a_lead_counts_as_progress_even_with_nothing_newly_filed() -> None:
    state = goal_rules.new_state(["Find an RCE"])
    state["last_filed"] = {"findings": 1, "coverage": 2}
    state["answered_now"] = 1
    GoalKeeper._mark_progress(state, {"findings": 1, "coverage": 2})
    assert state["stuck_rounds"] == 0

    state["answered_now"] = 0
    GoalKeeper._mark_progress(state, {"findings": 1, "coverage": 2})
    assert state["stuck_rounds"] == 1


def test_leads_for_a_met_or_waived_goal_are_not_pursued(jobs: JobManager) -> None:
    state = goal_rules.new_state(["Find secrets", "Find an RCE"])
    state["goals"][0]["met"] = True
    payload = {"findings": [], "coverage_rows": [], "notes": []}
    ask = _scripted(
        [
            {
                "goals": [],
                "new": [
                    {"goal": "g1", "lead": "more secrets", "test": "keep looking for secrets"},
                    {"goal": "g2", "lead": "an upload form", "test": "test the upload for RCE"},
                ],
            }
        ]
    )
    state = goal_rules.review(state, payload, ask)
    assert [lead["goal"] for lead in goal_rules.open_leads(state)] == ["g2"]

    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=ask)
    run = "waiver"
    (jobs.runs_dir / run).mkdir(parents=True)
    (jobs.runs_dir / run / "run.json").write_text("{}", encoding="utf-8")
    keeper.store.write(run, state)
    keeper.waive(run, "g2")
    stored = keeper.store.read(run) or {}
    assert [lead["status"] for lead in stored["leads"]] == ["blocked"]
    assert stored["state"] == "reached"

    # Taking the waive back reopens the goal and its leads; it waits on hold.
    keeper.unwaive(run, "g2")
    stored = keeper.store.read(run) or {}
    assert stored["goals"][1]["waived"] is False
    assert [lead["status"] for lead in stored["leads"]] == ["open"]
    assert stored["leads"][0]["sent"] is False
    assert stored["state"] == "paused"
    with pytest.raises(LaunchError, match="not waived"):
        keeper.unwaive(run, "g2")


def test_leads_survive_a_goal_edit(jobs: JobManager) -> None:
    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=_scripted([{"goals": []}]))
    run = "kept"
    (jobs.runs_dir / run).mkdir(parents=True)
    (jobs.runs_dir / run / "run.json").write_text("{}", encoding="utf-8")
    keeper.start(run, ["Find secrets", "Find an RCE"], 0)
    state = keeper.store.read(run) or {}
    state["leads"] = [
        {
            "id": "h1", "goal": "g1", "from": [], "lead": "a token", "test": "use it",
            "status": "open", "evidence": [], "note": "", "sent": True,
        },
        {
            "id": "h2", "goal": "g2", "from": [], "lead": "an upload", "test": "test it",
            "status": "open", "evidence": [], "note": "", "sent": True,
        },
    ]
    state["lead_seq"] = 2
    keeper.store.write(run, state)

    # "Find an RCE" is dropped; its lead goes with it, the other one stays.
    keeper.set_goals(run, ["Find secrets", "Take over an account"])
    stored = keeper.store.read(run) or {}
    assert [lead["id"] for lead in stored["leads"]] == ["h1"]
    assert stored["leads"][0]["goal"] == stored["goals"][0]["id"]
    # Ids keep counting up, so a dropped lead is never proposed under an old id.
    assert stored["lead_seq"] == 2


def test_the_reviewer_reads_the_agents_notes(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"status": "running"}), encoding="utf-8")
    (run_dir / ".state" / "notes.json").write_text(
        json.dumps(
            {"n1": {"title": "GitLab token", "category": "credential", "content": "glpat-xxx"}}
        ),
        encoding="utf-8",
    )
    payload, _counts = goal_rules._summarize(run_dir)
    assert payload["notes"] == [
        {"id": "n1", "title": "GitLab token", "category": "credential", "content": "glpat-xxx"}
    ]
    # A note is citable, so a lead may be built on it.
    assert "n1" in goal_rules._known_ids(payload)


# -- live: leads reach a scan that is still running -----------------------------


class _FakeCoordinator:
    """Just enough of the coordinator for the control channel to steer."""

    _lock = asyncio.Lock()

    def __init__(self) -> None:
        self.names: dict[str, str] = {}
        self.parent_of: dict[str, str | None] = {"root": None, "child": "root"}
        self.runtimes: dict[str, Any] = {}
        self.statuses = {"root": "running", "child": "running"}
        self.action_approvals = None
        self.sent: list[tuple[str, dict[str, Any]]] = []

    def _unreachable_locked(self, agent_id: str) -> bool:
        del agent_id
        return False

    async def send(self, agent_id: str, message: dict[str, Any]) -> bool:
        self.sent.append((agent_id, message))
        return True


def test_a_running_scan_is_handed_its_new_leads_without_waiting_for_it_to_stop(
    jobs: JobManager,
) -> None:
    data_dir = jobs.runs_dir.parent
    run = "live-run"
    run_dir = jobs.runs_dir / run
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps({"run_name": run, "status": "running"}), encoding="utf-8"
    )
    (run_dir / ".state" / "notes.json").write_text(
        json.dumps({"n1": {"title": "token", "content": "glpat-xxx in acme/api"}}),
        encoding="utf-8",
    )
    # A live scan, as the job manager sees one: this process is alive.
    jobs._update_job(run, run_name=run, state="running", pid=os.getpid())

    ask = _scripted(
        [
            {
                "goals": [{"id": "g1", "met": False, "missing": "the token was never used"}],
                "new": [
                    {
                        "goal": "g1",
                        "from": ["n1"],
                        "lead": "a GitLab token is in acme/api",
                        "test": "call the GitLab API with it and list what it reaches",
                    }
                ],
                "progress": "A token is in hand.",
            },
            # The second review has nothing new to add.
            {"goals": [{"id": "g1", "met": False}], "new": []},
        ]
    )
    keeper = GoalKeeper(data_dir, jobs, ask=ask, review_seconds=0)
    keeper.start(run, ["Find secrets and prove what they unlock"], 0)

    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    coordinator = _FakeCoordinator()
    control = ScanControlServer(run_dir, coordinator, loop)
    control.start()
    try:
        keeper.tick()
        keeper.wait(run)
        assert coordinator.sent, "the root agent was never handed the lead"
        agent_id, message = coordinator.sent[0]
        assert agent_id == "root", "only the root agent takes a work list"
        assert "call the GitLab API with it" in message["content"]
        assert "[h1]" in message["content"]
        assert "NEW LEADS" in message["content"]

        # Delivered once: a second look does not re-send it.
        keeper.tick()
        keeper.wait(run)
        assert len(coordinator.sent) == 1
        stored = keeper.store.read(run) or {}
        assert stored["leads"][0]["sent"] is True
        assert stored["state"] == "pursuing", "reviewing a live scan does not end it"
        # The scan is still running, so nothing was resumed behind its back.
        assert not _rounds(data_dir)
    finally:
        control.stop()
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=5)
        loop.close()


def test_a_dead_control_channel_does_not_break_the_review(jobs: JobManager) -> None:
    """The scan ended between the look and the steer: the exit hook takes over."""
    data_dir = jobs.runs_dir.parent
    run = "gone"
    run_dir = jobs.runs_dir / run
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"status": "running"}), encoding="utf-8")
    jobs._update_job(run, run_name=run, state="running", pid=os.getpid())
    ask = _scripted(
        [
            {
                "goals": [{"id": "g1", "met": False}],
                "new": [{"goal": "g1", "lead": "x", "test": "look at the admin API"}],
            }
        ]
    )
    keeper = GoalKeeper(data_dir, jobs, ask=ask, review_seconds=0)
    keeper.start(run, ["Find an RCE"], 0)
    keeper.tick()
    keeper.wait(run)
    stored = keeper.store.read(run) or {}
    # The lead is recorded and still undelivered, so the resume will carry it.
    assert stored["leads"][0]["test"] == "look at the admin API"
    assert stored["leads"][0]["sent"] is False
    assert stored["state"] == "pursuing"


def test_live_reviews_can_be_switched_off(
    jobs: JobManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    """STRIX_GOAL_REVIEW_SECONDS=0 leaves only the review when the scan stops."""
    monkeypatch.setenv("STRIX_GOAL_REVIEW_SECONDS", "0")
    run = "quiet"
    run_dir = jobs.runs_dir / run
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"status": "running"}), encoding="utf-8")
    jobs._update_job(run, run_name=run, state="running", pid=os.getpid())

    def ask(system: str, question: str) -> str:
        del system, question
        raise AssertionError("a running scan must not be reviewed when it is off")

    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=ask)
    keeper.start(run, ["Find an RCE"], 0)
    keeper.tick()
    keeper.wait(run)
    assert (keeper.status(run) or {})["leads"] == []


def _raw(replies: list[str]) -> Any:
    """A judge that answers with raw text, as a local model might."""
    seen: list[Any] = []

    def ask(system: str, question: Any) -> str:
        del system
        seen.append(question)
        return replies[min(len(seen) - 1, len(replies) - 1)]

    ask.seen = seen  # type: ignore[attr-defined]
    return ask


def _one_goal() -> dict[str, Any]:
    return {
        "goals": [{"id": "g1", "text": "Prove the bypass", "met": False}],
        "leads": [],
    }


def test_an_unescaped_payload_in_the_verdict_is_repaired() -> None:
    payload = {"findings": [{"id": "v1", "title": "Bypass"}]}
    reply = (
        '{"goals": [{"id": "g1", "met": true, "evidence": ["v1"]}], '
        '"new": [{"goal": "g1", "from": ["v1"], "lead": "sign-in takes an object", '
        '"test": "call session/sign-in with {"id":{}} and {"id":"<token>"}"}], '
        '"progress": "Proved."}'
    )
    ask = _raw([reply])
    state = goal_rules.review(_one_goal(), payload, ask)
    assert state["goals"][0]["met"] is True
    assert state["progress"] == "Proved."
    assert len(ask.seen) == 1  # repaired, not asked again


def test_an_unreadable_verdict_is_asked_for_again_with_the_error() -> None:
    payload = {"findings": [{"id": "v1", "title": "Bypass"}]}
    good = json.dumps({"goals": [{"id": "g1", "met": True, "evidence": ["v1"]}]})
    ask = _raw(["I think g1 is met: {{{ evidence v1", good])
    state = goal_rules.review(_one_goal(), payload, ask)
    assert state["goals"][0]["met"] is True
    retry = ask.seen[1]
    assert isinstance(retry, list)
    assert "not valid JSON" in retry[-1]["content"]


def test_a_verdict_unreadable_twice_says_so_plainly() -> None:
    ask = _raw(["{{{ nothing", "still {{{ nothing"])
    with pytest.raises(goal_rules.ReviewUnreadableError, match="broken JSON twice"):
        goal_rules.review(_one_goal(), {"findings": []}, ask)


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ('{"a": "x",}', {"a": "x"}),
        ('{"a": [1, 2,], "b": "y"}', {"a": [1, 2], "b": "y"}),
        ('{"a": {"b": "cut off', {"a": {"b": "cut off"}}),
        ('{"a": "say "hi" now", "b": 1}', {"a": 'say "hi" now', "b": 1}),
        ('{"a": "one\ntwo"}', {"a": "one\ntwo"}),
        ('{"a": 1} trailing words {not json}', {"a": 1}),
        ('```json\n{"a": "x"}\n```', {"a": "x"}),
    ],
)
def test_json_replies_are_repaired(reply: str, expected: dict[str, Any]) -> None:
    from strix.interface.web.llm import json_object  # noqa: PLC0415

    assert json_object(reply) == expected


# -- goals written for the operator ----------------------------------------------


def test_goals_are_written_from_the_instruction() -> None:
    seen: list[tuple[str, Any]] = []

    def ask(system: str, user: Any) -> str:
        seen.append((system, user))
        return '{"goals": ["Every API endpoint is tested as alice and unauthenticated"]}'

    goals = goal_rules.write_goals(
        {
            "targets": ["https://app.example"],
            "instruction": "Focus on the authenticated API",
            "scan_mode": "deep",
        },
        ask,
    )
    assert goals[0].startswith("Every API endpoint")
    assert goals[-1] == goal_rules.KNOWN_VULNS_GOAL
    # The model is told what the operator asked for, and nothing else.
    system, user = seen[0]
    assert '{"goals"' in system
    assert "Focus on the authenticated API" in str(user)
    assert "https://app.example" in str(user)


def test_the_known_vulnerability_goal_is_for_live_targets_only() -> None:
    def ask(system: str, user: Any) -> str:
        del system, user
        return '{"goals": ["Every route handler is reviewed for missing authorization"]}'

    code = goal_rules.write_goals(
        {
            "targets": ["./src", "git@github.com:acme/api.git", "https://github.com/acme/api"],
            "instruction": "",
            "scan_mode": "deep",
        },
        ask,
    )
    assert goal_rules.KNOWN_VULNS_GOAL not in code
    host = goal_rules.write_goals(
        {"targets": ["app.example.com"], "instruction": "", "scan_mode": "deep"}, ask
    )
    assert host[-1] == goal_rules.KNOWN_VULNS_GOAL

    # Never twice, and never more than four in all.
    def already(system: str, user: Any) -> str:
        del system, user
        goals = [f"goal {i}" for i in range(6)]
        return json.dumps({"goals": [*goals, goal_rules.KNOWN_VULNS_GOAL]})

    goals = goal_rules.write_goals(
        {"targets": ["https://a"], "instruction": "", "scan_mode": "quick"}, already
    )
    assert goals.count(goal_rules.KNOWN_VULNS_GOAL) == 1
    assert 2 <= len(goals) <= 4


def test_junk_from_the_model_falls_back() -> None:  # Review Focus 4
    context = {"targets": ["https://a"], "instruction": "", "scan_mode": "quick"}
    many = '{"goals": [' + ",".join(f'"g{i}"' for i in range(30)) + "]}"
    for reply in ("sure! here are goals", many, '{"goals": []}', '{"goals": [{"a": 1}]}'):
        assert goal_rules.write_goals(context, _writer(reply)) == goal_rules.FALLBACK_GOALS

    def down(system: str, user: Any) -> str:
        del system, user
        raise RuntimeError("No model configured")

    assert goal_rules.write_goals(context, down) == goal_rules.FALLBACK_GOALS
    assert goal_rules.KNOWN_VULNS_GOAL in goal_rules.FALLBACK_GOALS
    assert len(goal_rules.FALLBACK_GOALS) == 3


_WRITTEN = '{"goals": ["Every login form is tested for credential stuffing"]}'


def _writer(reply: str = _WRITTEN) -> Any:
    calls: list[Any] = []

    def ask(system: str, user: Any) -> str:
        del system
        calls.append(user)
        return reply

    ask.calls = calls  # type: ignore[attr-defined]
    return ask


def test_auto_goals_are_only_kept_when_none_were_typed() -> None:
    request = LaunchRequest.from_payload({"targets": ["https://example.com"], "auto_goals": True})
    assert request.auto_goals is True
    assert request.public()["auto_goals"] is True
    # Nothing about them reaches the scan at launch: they are written later.
    assert request.task() == ""
    typed = LaunchRequest.from_payload(
        {"targets": ["https://example.com"], "auto_goals": True, "goals": ["Find an RCE"]}
    )
    assert typed.auto_goals is False
    assert LaunchRequest.from_payload({"targets": ["https://example.com"]}).auto_goals is False


def test_a_launch_with_auto_goals_gets_them_after_it_starts(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent
    ask = _writer()
    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    run = jobs.launch(
        LaunchRequest.from_payload(
            {
                "targets": ["https://example.com"],
                "instruction": "Stay on the customer portal",
                "auto_goals": True,
            }
        )
    )
    keeper.wait(run)
    state = keeper.store.read(run) or {}
    assert state["written"] == "auto"
    assert state["goals_sent"] is False
    assert [goal["text"] for goal in state["goals"]] == [
        "Every login form is tested for credential stuffing",
        goal_rules.KNOWN_VULNS_GOAL,
    ]
    assert (keeper.status(run) or {})["written"] == "auto"
    assert "Stay on the customer portal" in str(ask.calls[0])
    # The scan was not held back for them: its argv carries no goals.
    _wait(lambda: bool(_rounds(data_dir)))
    assert "OPERATOR GOALS" not in " ".join(_rounds(data_dir)[0])


def test_no_auto_goals_unless_asked(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent

    def ask(system: str, user: Any) -> str:
        del system, user
        raise AssertionError("no goals were asked for")

    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    run = jobs.launch(LaunchRequest.from_payload({"targets": ["https://example.com"]}))
    keeper.wait(run)
    assert keeper.store.read(run) is None


def test_goals_are_not_written_for_a_run_deleted_meanwhile(jobs: JobManager) -> None:
    """Review Focus 5: the writer finishing late must not bring a ghost run back."""
    data_dir = jobs.runs_dir.parent
    release = threading.Event()
    asked = threading.Event()

    def ask(system: str, user: Any) -> str:
        del system, user
        asked.set()
        release.wait(20)
        return '{"goals": ["Every form is tested"]}'

    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    run = jobs.launch(
        LaunchRequest.from_payload({"targets": ["https://example.com"], "auto_goals": True})
    )
    assert asked.wait(20)
    jobs.stop(run)
    _wait(lambda: not jobs.is_active(run))
    assert jobs.delete(run)
    keeper.forget(run)
    release.set()
    keeper.wait(run)
    assert keeper.store.read(run) is None
    assert not (keeper.store.dir / f"{run}.json").exists()


def test_typed_goals_are_never_overwritten_by_the_writer(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent
    release = threading.Event()

    def ask(system: str, user: Any) -> str:
        del system, user
        release.wait(20)
        return '{"goals": ["Every form is tested"]}'

    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    run = jobs.launch(
        LaunchRequest.from_payload({"targets": ["https://example.com"], "auto_goals": True})
    )
    keeper.set_goals(run, ["Find an RCE"])
    release.set()
    keeper.wait(run)
    state = keeper.store.read(run) or {}
    assert [goal["text"] for goal in state["goals"]] == ["Find an RCE"]
    assert "written" not in state


def _live_run(jobs: JobManager, run: str) -> None:
    run_dir = jobs.runs_dir / run
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"status": "running"}), encoding="utf-8")
    jobs._update_job(run, run_name=run, state="running", pid=os.getpid())


def _fake_control(sent: list[tuple[Any, str, Any]], *, root: bool = True) -> Any:
    def call(run_dir: Any, path: str, payload: Any = None, *, timeout: float = 0) -> Any:
        del timeout
        if path == "/agents":
            agents = [{"agent_id": "root", "parent_id": None, "reachable": True}] if root else []
            return {"agents": agents}
        sent.append((run_dir, path, payload))
        return {"ok": True}

    return call


def test_auto_goals_are_steered_to_the_running_scan(
    jobs: JobManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Delivery does not depend on live reviews, which are switched off here.
    monkeypatch.setenv("STRIX_GOAL_REVIEW_SECONDS", "0")
    run = "auto-live"
    _live_run(jobs, run)
    sent: list[tuple[Any, str, Any]] = []
    monkeypatch.setattr(goal_rules, "call_control", _fake_control(sent, root=False))
    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=_writer())
    state = goal_rules.new_state(["Every login form is tested", goal_rules.KNOWN_VULNS_GOAL])
    state.update(written="auto", goals_sent=False)
    keeper.store.write(run, state)

    # No root agent yet: nothing is sent, and it is tried again next time.
    keeper.tick()
    assert sent == []
    assert (keeper.store.read(run) or {})["goals_sent"] is False

    monkeypatch.setattr(goal_rules, "call_control", _fake_control(sent))
    keeper.tick()
    assert len(sent) == 1
    assert sent[0][1] == "/steer"
    assert sent[0][2]["agent_id"] == "root"
    assert "OPERATOR GOALS" in sent[0][2]["message"]
    assert "Every login form is tested" in sent[0][2]["message"]
    assert (keeper.store.read(run) or {})["goals_sent"] is True

    # Once only.
    keeper.tick()
    assert len(sent) == 1


def test_a_dead_control_channel_leaves_auto_goals_for_the_next_tick(
    jobs: JobManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_GOAL_REVIEW_SECONDS", "0")
    run = "auto-gone"
    _live_run(jobs, run)

    def dead(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raise goal_rules.ControlUnavailableError("gone")

    monkeypatch.setattr(goal_rules, "call_control", dead)
    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=_writer())
    state = goal_rules.new_state(["Every login form is tested"])
    state.update(written="auto", goals_sent=False)
    keeper.store.write(run, state)
    keeper.tick()
    assert (keeper.store.read(run) or {})["goals_sent"] is False


def test_goals_can_be_written_for_a_cli_run(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent
    run = "cli-run"
    run_dir = jobs.runs_dir / run
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps(
            {
                "run_name": run,
                "status": "completed",
                "end_time": "later",
                "targets_info": [{"original": "https://shop.example"}],
                "instruction": "Only the checkout flow",
                "scan_mode": "quick",
            }
        ),
        encoding="utf-8",
    )
    ask = _writer()
    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    assert keeper.write_for(run) == {"ok": True, "goals": None}
    keeper.wait(run)
    question = str(ask.calls[0])
    assert "https://shop.example" in question
    assert "Only the checkout flow" in question
    assert "quick" in question
    state = keeper.store.read(run) or {}
    assert state["written"] == "auto"
    # Nothing is running, so they wait for Continue like goals set by hand.
    assert state["state"] == "paused"
    with pytest.raises(LaunchError, match="already has goals"):
        keeper.write_for(run)


def test_goals_are_written_once_at_a_time(jobs: JobManager) -> None:
    data_dir = jobs.runs_dir.parent
    run = "cli-slow"
    run_dir = jobs.runs_dir / run
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps({"status": "completed", "targets_info": [{"original": "https://a.example"}]}),
        encoding="utf-8",
    )
    release = threading.Event()
    calls: list[Any] = []

    def ask(system: str, user: Any) -> str:
        del system
        calls.append(user)
        release.wait(20)
        return '{"goals": ["Every form is tested"]}'

    keeper = GoalKeeper(data_dir, jobs, ask=ask)
    keeper.write_for(run)
    with pytest.raises(LaunchError, match="already being written"):
        keeper.write_for(run)
    release.set()
    keeper.wait(run)
    assert len(calls) == 1
    assert (keeper.store.read(run) or {})["written"] == "auto"
