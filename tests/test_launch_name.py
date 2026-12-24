"""A scan started from the web runs under the name its job was given.

The web server names a run when it reserves the job, and tells the engine the
name through ``STRIX_RUN_NAME``. The engine honours it unless the directory
already exists -- and the goal keeper's finish check used to create that
directory (its hold file lives in the run's ``.state``) in the two seconds
between reserving the job and the engine resolving its name.

The engine then generated a name of its own. The job kept the old one and
never got a run, so it stayed in the list for good as a row with nothing but
its log, beside the real scan under a name four characters different.
"""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING

import pytest

from strix.interface.scan_setup import _requested_run_name
from strix.interface.web.goals import GoalKeeper
from strix.interface.web.jobs import JobManager, LaunchRequest
from tests.test_goals import _scripted, _wait


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


# Resolves its name exactly as the engine does: the launcher's, unless the
# directory exists; then one of its own.
_FAITHFUL_SCAN = """import json, pathlib, sys
from strix.interface.scan_setup import _requested_run_name
from strix.interface.utils import generate_run_name

resume = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--resume=")]
name = resume[0] if resume else (_requested_run_name() or generate_run_name([]))
run = pathlib.Path("strix_runs") / name
run.mkdir(parents=True, exist_ok=True)
(run / "run.json").write_text(json.dumps({"run_name": name, "status": "completed"}))
"""


@pytest.fixture
def jobs(tmp_path: Path) -> Iterator[JobManager]:
    script = tmp_path / "faithful_scan.py"
    script.write_text(_FAITHFUL_SCAN, encoding="utf-8")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    manager = JobManager(data_dir, strix_command=[sys.executable, str(script)])
    yield manager
    manager.shutdown()


def _keeper(jobs: JobManager) -> GoalKeeper:
    met = {"goals": [{"id": "g1", "met": True, "evidence": []}], "progress": "Done."}
    return GoalKeeper(jobs.runs_dir.parent, jobs, ask=_scripted([met]), review_seconds=0)


def _runs(jobs: JobManager) -> list[str]:
    return sorted(d.name for d in jobs.runs_dir.iterdir() if (d / "run.json").is_file())


def _request() -> LaunchRequest:
    return LaunchRequest(targets=["https://app.example"], goals=["Find an RCE"])


# -- the whole launch ---------------------------------------------------------


def test_a_launch_with_goals_runs_under_its_job_name(jobs: JobManager) -> None:
    keeper = _keeper(jobs)
    # The goal keeper's poll fires between reserving the job and the engine
    # resolving its name. Here it is a launch hook, so it always does. (A hook
    # that raises is logged and skipped by ``launch``, so this one must not.)
    jobs.launch_hooks.append(lambda _name: keeper.check_finishes())

    name = jobs.launch(_request())

    _wait(lambda: not jobs.is_active(name))
    keeper.wait(name)  # the exit review, should it have started one
    assert keeper.store.read(name) is not None  # the goals were picked up
    assert jobs.pending_jobs() == []
    assert _runs(jobs) == [name]


def test_a_directory_made_before_the_scan_starts_does_not_rename_it(jobs: JobManager) -> None:
    def make_it(name: str) -> None:
        (jobs.runs_dir / name / ".state").mkdir(parents=True)

    jobs.launch_hooks.append(make_it)

    name = jobs.launch(LaunchRequest(targets=["https://app.example"]))

    _wait(lambda: not jobs.is_active(name))
    assert jobs.pending_jobs() == []
    assert _runs(jobs) == [name]


# -- the engine's side --------------------------------------------------------


def test_the_launchers_name_is_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "strix_runs").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_RUN_NAME", "app-example_1a2b")

    assert _requested_run_name() == "app-example_1a2b"


def test_a_directory_that_holds_no_run_does_not_take_the_name_away(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whatever made the directory -- a hold file, an empty folder -- it is not a run."""
    (tmp_path / "strix_runs" / "app-example_1a2b" / ".state").mkdir(parents=True)
    (tmp_path / "strix_runs" / "app-example_1a2b" / ".state" / "finish-hold.json").touch()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_RUN_NAME", "app-example_1a2b")

    assert _requested_run_name() == "app-example_1a2b"


def test_a_name_that_already_holds_a_run_is_left_to_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    taken = tmp_path / "strix_runs" / "app-example_1a2b"
    taken.mkdir(parents=True)
    (taken / "run.json").write_text(json.dumps({"run_name": "app-example_1a2b"}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_RUN_NAME", "app-example_1a2b")

    assert _requested_run_name() is None


def test_anything_else_in_the_directory_still_counts_as_taken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the launcher's own state directory is known to be no run."""
    stranger = tmp_path / "strix_runs" / "app-example_1a2b"
    stranger.mkdir(parents=True)
    (stranger / "notes.md").write_text("someone's folder", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_RUN_NAME", "app-example_1a2b")

    assert _requested_run_name() is None
