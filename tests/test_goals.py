"""Goals: the web UI keeps a scan going until the operator's goals are met."""

from __future__ import annotations

import json
import sys
import time
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import goals as goal_rules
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
    with pytest.raises(ValueError, match="between 1 and"):
        clean_rounds(0)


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
                    {
                        "id": "g2",
                        "met": True,
                        "evidence": ["v9"],
                        "missing": "nothing",
                        "next_steps": "none",
                    },
                ],
                "progress": "One down.",
            }
        ]
    )
    state = goal_rules.judge(state, payload, ask)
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
                        "next_steps": "clone them all and run a secret scanner over the history",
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
    assert "1 rounds" in status["error"]
    assert len(_rounds(data_dir)) == 1

    # Continue gives it another stretch, from the same run.
    keeper.resume_pursuit(run, extra_rounds=2)
    _wait(lambda: len(_rounds(data_dir)) == 2)
    assert f"--resume={run}" in _rounds(data_dir)[1]


def test_quiet_rounds_stop_the_pursuit(jobs: JobManager) -> None:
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
    assert "no new finding" in status["error"]
    # Round 1 plus one more that also filed nothing, then it gives up.
    assert len(_rounds(data_dir)) == goal_rules.STALL_ROUNDS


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
