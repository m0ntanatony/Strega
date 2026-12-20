"""What kind of software a target is: a service, a library or a local binary.

This axis routes a hunt -- deploy an app, or build a bench -- so each test here
stands for a whole run going the right way or the wrong way. The last two drive
a real project record, because the value has to survive being stored.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.interface.web.lab_projects import Projects
from strix.interface.web.software_kind import (
    LIBRARY,
    LOCAL,
    SERVICE,
    classify,
    clean,
    guess,
)
from tests.test_lab import _commit, _git


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "upstream"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"README.md": "a library\n"}, "initial")
    return repo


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

    def ask(_system: str, question: str) -> str:
        asked.append(question)
        return "local"

    assert classify({"packages": [{"ecosystem": "npm"}]}, ask=ask) == LIBRARY
    assert not asked, "a decided case costs no model call"
    assert classify({"packages": []}, ["README.md"], ask=ask) == LOCAL
    assert len(asked) == 1


def test_an_unusable_model_answer_falls_back_to_service() -> None:  # Review Focus 5
    assert classify({"packages": []}, ask=lambda _s, _q: "banana") == SERVICE
    assert classify({"packages": []}, ask=None) == SERVICE


def test_a_stored_value_is_normalised() -> None:
    assert clean("LIBRARY") == LIBRARY
    assert clean(None) == SERVICE
    assert clean("web") == SERVICE


def test_a_project_remembers_what_kind_of_software_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "0")
    projects = Projects(tmp_path / "data", allow_local_repos=True)
    project = projects.create(
        {"repo_url": str(_repo(tmp_path)), "name": "r", "software": "library"}
    )
    assert projects.require(project["id"])["software"] == LIBRARY


def test_a_project_with_nothing_said_is_a_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "0")
    projects = Projects(tmp_path / "data", allow_local_repos=True)
    project = projects.create({"repo_url": str(_repo(tmp_path)), "name": "r"})
    assert projects.require(project["id"])["software"] == SERVICE
