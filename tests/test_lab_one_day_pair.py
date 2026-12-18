"""A 1-day's two builds: the vulnerable one must not already carry the fix.

Each test is a real repository shaped like one where the old choice -- the
named commit and its parent -- deployed the fix on both sides.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from tests.test_lab import _commit, _git, _projects_for


if TYPE_CHECKING:
    from pathlib import Path

VULNERABLE = "def run(x):\n    return eval(x)\n"
FIXED = "def run(x):\n    return int(x)\n"


def _content(repo: Path, sha: str, name: str) -> str:
    return _git(repo, "show", f"{sha}:{name}") + "\n"


def test_the_last_commit_of_a_pull_request_brings_the_whole_pull_request(
    tmp_path: Path,
) -> None:
    """Advisories often link the PR's last commit; its parent has the fix already."""
    repo = tmp_path / "pr"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    before = _commit(repo, {"app.py": VULNERABLE}, "initial")
    _git(repo, "checkout", "-q", "-b", "fix-injection")
    _commit(repo, {"app.py": FIXED}, "Use int() instead of eval()")
    last = _commit(repo, {"tests/test_app.py": "assert run('1') == 1\n"}, "Add a regression test")
    _git(repo, "checkout", "-q", "main")
    _commit(repo, {"docs/notes.md": "unrelated\n"}, "Unrelated work on main")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com",
         "merge", "-q", "--no-ff", "-m", "Merge pull request #12", "fix-injection")  # fmt: skip
    merge = _git(repo, "rev-parse", "HEAD")
    _commit(repo, {"docs/later.md": "later\n"}, "Later work")
    projects, pid = _projects_for(tmp_path, repo)

    refs = projects.one_day_refs(pid, last)

    assert refs["kind"] == "pr"
    assert refs["fix"] == merge
    assert refs["vulnerable"] == projects.commit_info(pid, merge)["parents"][0]
    assert _content(repo, refs["vulnerable"], "app.py") == VULNERABLE
    assert _content(repo, refs["fix"], "app.py") == FIXED
    assert "pull request" in refs["note"]
    assert before != refs["vulnerable"]  # main moved on before the merge: that is kept


def test_a_commit_on_the_main_line_still_uses_its_parent(tmp_path: Path) -> None:
    repo = tmp_path / "linear"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"app.py": VULNERABLE}, "initial")
    fix = _commit(repo, {"app.py": FIXED}, "Fix it")
    _commit(repo, {"docs/x.md": "x\n"}, "After")
    projects, pid = _projects_for(tmp_path, repo)
    refs = projects.one_day_refs(pid, fix)
    assert (refs["kind"], refs["fix"]) == ("patch", fix)
    assert refs["vulnerable"] == projects.commit_info(pid, fix)["parents"][0]


def test_a_release_that_bumps_a_version_in_code_is_still_a_release(tmp_path: Path) -> None:
    repo = tmp_path / "bump"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"app.py": VULNERABLE, "mypkg/__init__.py": '__version__ = "1.0.0"\n'},
            "initial")  # fmt: skip
    _git(repo, "tag", "v1.0.0")
    _commit(repo, {"app.py": FIXED}, "Fix injection")
    release = _commit(
        repo,
        {"mypkg/__init__.py": '__version__ = "1.0.1"\n', "CHANGELOG.md": "1.0.1\n"},
        "Release 1.0.1",
    )
    _git(repo, "tag", "v1.0.1")
    projects, pid = _projects_for(tmp_path, repo)

    assert projects.fixes_code(pid, release) is False
    refs = projects.one_day_refs(pid, release)
    assert refs["kind"] == "release"
    assert _content(repo, refs["vulnerable"], "app.py") == VULNERABLE


def test_a_real_change_next_to_a_version_line_is_still_code(tmp_path: Path) -> None:
    repo = tmp_path / "mixed"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"mypkg/__init__.py": '__version__ = "1.0.0"\nDEBUG = True\n'}, "initial")
    both = _commit(repo, {"mypkg/__init__.py": '__version__ = "1.0.1"\nDEBUG = False\n'}, "Fix")
    projects, pid = _projects_for(tmp_path, repo)
    assert projects.fixes_code(pid, both) is True


def test_a_vulnerable_build_holding_one_of_the_advisorys_fixes_moves_back(
    tmp_path: Path,
) -> None:
    """The advisory names a follow-up first; the first fix is older still."""
    repo = tmp_path / "followup"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"app.py": VULNERABLE}, "initial")
    first = _commit(repo, {"app.py": FIXED}, "Fix injection")
    follow_up = _commit(repo, {"app.py": FIXED + "# also reject long input\n"}, "Harden run()")
    projects, pid = _projects_for(tmp_path, repo)

    refs = projects.one_day_refs(pid, follow_up, advisory_fixes=[follow_up, first, "deadbeef"])

    assert refs["kind"] == "range"
    assert refs["fix"] == follow_up  # the patched build has every fix
    assert _content(repo, refs["vulnerable"], "app.py") == VULNERABLE
    assert first[:10] in refs["note"]
