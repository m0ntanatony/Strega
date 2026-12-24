"""A scan with goals open is not let go: its finish is held for the goal check.

Before, ``finish_scan`` ended the process and the goal keeper started a new
one -- a new sandbox, a cold start, a pause the operator could see. Now the
finish waits for the verdict, and with goals still open the root agent hears
what is missing and carries on in the same process.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from typing import TYPE_CHECKING, Any

from strix.core import finish_gate
from strix.interface.web.goals import GoalKeeper
from strix.interface.web.jobs import LaunchRequest
from tests.test_goals import _rounds, _scripted, _wait, jobs  # noqa: F401 - fixture


if TYPE_CHECKING:
    from pathlib import Path

    from strix.interface.web.jobs import JobManager


def _answer_in_thread(run_dir: Path, *, finish: bool, message: str = "") -> threading.Thread:
    def answer() -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            request = finish_gate.pending_request(run_dir)
            if request:
                finish_gate.decide(run_dir, request["id"], finish=finish, message=message)
                return
            time.sleep(0.02)

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    return thread


# -- the engine's side ---------------------------------------------------------


def test_without_a_hold_the_finish_is_not_delayed(tmp_path: Path) -> None:
    started = time.monotonic()
    assert asyncio.run(finish_gate.ask(tmp_path, poll=0.01)) is None
    assert time.monotonic() - started < 0.5
    assert finish_gate.pending_request(tmp_path) is None


def test_a_held_finish_is_refused_with_what_to_do_instead(tmp_path: Path) -> None:
    finish_gate.hold(tmp_path, pid=os.getpid())
    thread = _answer_in_thread(tmp_path, finish=False, message="OPEN GOAL: read every repo")
    refusal = asyncio.run(finish_gate.ask(tmp_path, poll=0.01))
    thread.join()
    assert refusal == "OPEN GOAL: read every repo"
    # The exchange leaves nothing behind for the next finish to trip over.
    assert finish_gate.pending_request(tmp_path) is None


def test_a_held_finish_goes_ahead_when_the_check_says_so(tmp_path: Path) -> None:
    finish_gate.hold(tmp_path, pid=os.getpid())
    thread = _answer_in_thread(tmp_path, finish=True)
    assert asyncio.run(finish_gate.ask(tmp_path, poll=0.01)) is None
    thread.join()


def test_nobody_answering_never_keeps_a_scan_forever(tmp_path: Path) -> None:
    finish_gate.hold(tmp_path, pid=os.getpid(), wait_seconds=0.2)
    started = time.monotonic()
    assert asyncio.run(finish_gate.ask(tmp_path, poll=0.01)) is None
    assert time.monotonic() - started < 2
    assert finish_gate.pending_request(tmp_path) is None


def test_a_hold_left_by_a_server_that_died_is_ignored(tmp_path: Path) -> None:
    finish_gate.hold(tmp_path, pid=2**22 + 12345)  # no such process
    started = time.monotonic()
    assert asyncio.run(finish_gate.ask(tmp_path, poll=0.01)) is None
    assert time.monotonic() - started < 0.5


def test_a_hold_released_while_waiting_lets_the_scan_finish(tmp_path: Path) -> None:
    finish_gate.hold(tmp_path, pid=os.getpid())
    threading.Timer(0.1, finish_gate.release, args=(tmp_path,)).start()
    started = time.monotonic()
    assert asyncio.run(finish_gate.ask(tmp_path, poll=0.01)) is None
    assert time.monotonic() - started < 2


# -- the goal keeper's side -----------------------------------------------------


def _running(jobs: JobManager, run: str) -> Path:  # noqa: F811
    run_dir = jobs.runs_dir / run
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps({"run_name": run, "status": "running"}), encoding="utf-8"
    )
    jobs._update_job(run, run_name=run, state="running", pid=os.getpid())
    return run_dir


_OPEN = {
    "goals": [{"id": "g1", "met": False, "missing": "117 of the 118 repos were never read"}],
    "new": [
        {
            "goal": "g1",
            "from": [],
            "lead": "118 repos enumerated, 1 read",
            "test": "clone them all and scan the history for secrets",
        }
    ],
    "progress": "Enumerated, not drained.",
}


def test_a_scan_pursuing_goals_is_held_and_one_that_is_not_is_let_go(
    jobs: JobManager,  # noqa: F811
) -> None:
    run_dir = _running(jobs, "held")
    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=_scripted([_OPEN]), review_seconds=0)
    keeper.start("held", ["Read every public repo for secrets"], 0)
    keeper.check_finishes()
    assert finish_gate.held(run_dir) is not None

    keeper.waive("held", "g1")
    keeper.check_finishes()
    assert finish_gate.held(run_dir) is None


def test_a_scan_that_has_not_started_is_not_held(
    jobs: JobManager,  # noqa: F811
) -> None:
    """The hold is a file in the run directory, and a job has none until it starts.

    A job counts as active from the moment it is reserved -- "preparing", for
    as long as a lab app takes to come up. Holding it then made the run
    directory first. The engine only names its run when it starts, and refuses
    a name whose directory exists, so it took another: the job kept the old
    name, never got a run, and stayed in the list as a log-only row beside the
    real scan (see ``test_launch_name``).
    """
    name = jobs.reserve(LaunchRequest(targets=["https://app.example"], goals=["Find an RCE"]))
    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=_scripted([_OPEN]), review_seconds=0)
    keeper.adopt(name)
    assert (keeper.store.read(name) or {})["state"] == "pursuing"
    assert jobs.is_active(name)

    keeper.check_finishes()

    assert not (jobs.runs_dir / name).exists()

    _running(jobs, name)  # the engine has named its run
    keeper.check_finishes()
    assert finish_gate.held(jobs.runs_dir / name) is not None


def test_open_goals_keep_the_scan_going_in_the_same_process(
    jobs: JobManager,  # noqa: F811
) -> None:
    run = "same-process"
    run_dir = _running(jobs, run)
    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=_scripted([_OPEN]), review_seconds=0)
    keeper.start(run, ["Read every public repo for secrets"], 0)
    keeper.check_finishes()

    async def finish() -> str | None:
        return await finish_gate.ask(run_dir, poll=0.02)

    answer: list[str | None] = []
    engine = threading.Thread(target=lambda: answer.append(asyncio.run(finish())))
    engine.start()
    _wait(lambda: finish_gate.pending_request(run_dir) is not None)
    keeper.check_finishes()
    keeper.wait(run)
    engine.join(10)

    refusal = answer[0] or ""
    assert "you tried to finish" in refusal.lower()
    assert "117 of the 118 repos were never read" in refusal
    assert "clone them all and scan the history" in refusal
    state = keeper.store.read(run) or {}
    assert state["state"] == "pursuing"
    assert state["round"] == 2
    assert all(lead["sent"] for lead in state["leads"])
    # Nothing was started: the same scan carries on.
    assert not _rounds(jobs.runs_dir.parent)


def test_met_goals_let_the_held_scan_finish_and_settle_once(
    jobs: JobManager,  # noqa: F811
) -> None:
    run = "met"
    run_dir = _running(jobs, run)
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps([{"id": "v1", "title": "Token in history", "severity": "high"}]),
        encoding="utf-8",
    )
    met = {"goals": [{"id": "g1", "met": True, "evidence": ["v1"]}], "progress": "Done."}
    ask = _scripted([met])
    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=ask, review_seconds=0)
    settled: list[str] = []
    keeper.settle_hooks.append(settled.append)
    keeper.start(run, ["Read every public repo for secrets"], 0)
    keeper.check_finishes()

    answer: list[str | None] = ["unset"]
    engine = threading.Thread(
        target=lambda: answer.__setitem__(0, asyncio.run(finish_gate.ask(run_dir, poll=0.02)))
    )
    engine.start()
    _wait(lambda: finish_gate.pending_request(run_dir) is not None)
    keeper.check_finishes()
    keeper.wait(run)
    engine.join(10)

    assert answer[0] is None
    assert (keeper.store.read(run) or {})["state"] == "reached"
    assert settled == [run]
    assert finish_gate.held(run_dir) is None
    # The exit that follows does not judge it a second time.
    calls = len(ask.seen)
    keeper.on_scan_exit(run)
    keeper.wait(run)
    assert len(ask.seen) == calls


def test_a_failed_check_lets_the_scan_finish_and_the_exit_path_takes_over(
    jobs: JobManager,  # noqa: F811
) -> None:
    run = "judge-down"
    run_dir = _running(jobs, run)

    def broken(system: str, question: str) -> Any:
        del system, question
        raise RuntimeError("model server down")

    keeper = GoalKeeper(jobs.runs_dir.parent, jobs, ask=broken, review_seconds=0)
    keeper.start(run, ["Read every public repo for secrets"], 0)
    keeper.check_finishes()
    answer: list[str | None] = ["unset"]
    engine = threading.Thread(
        target=lambda: answer.__setitem__(0, asyncio.run(finish_gate.ask(run_dir, poll=0.02)))
    )
    engine.start()
    _wait(lambda: finish_gate.pending_request(run_dir) is not None)
    keeper.check_finishes()
    keeper.wait(run)
    engine.join(10)
    assert answer[0] is None
    assert (keeper.store.read(run) or {})["state"] == "pursuing"
