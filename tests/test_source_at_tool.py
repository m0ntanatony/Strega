"""``source_at``: the code of the version a scan found, cloned in the sandbox, never on the host."""

from __future__ import annotations

import json
import subprocess
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import cves
from strix.tools.cve import source, tool
from strix.tools.cve.source import FORGES, find_repo, forge_url, git_tags, match_tag, source_for


if TYPE_CHECKING:
    from pathlib import Path

TAGS = ["v4.7.3", "v4.7.4", "v4.7.5", "openfire-4.6.0", "release-2.4.0"]
OPENFIRE = "https://github.com/igniterealtime/Openfire"


def _never(repo: str) -> list[str]:
    raise AssertionError(f"the host must not contact {repo}")


@pytest.fixture(autouse=True)
def tracker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> cves.CveTracker:
    """A tracker over the test's own folder; OSV and NVD unreachable."""
    monkeypatch.setenv("STRIX_WEB_DATA", str(tmp_path))
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    found = cves.CveTracker(tmp_path)
    monkeypatch.setattr(tool, "_tracker", found)
    return found


def _seed_openfire(tracker: cves.CveTracker) -> None:
    tracker.db.store(
        [
            {
                "cve": "CVE-2023-32315",
                "published": "2023-05-26",
                "severity": "high",
                "description": "Path traversal in the Openfire admin console",
                "affected": [{"vendor": "igniterealtime", "product": "openfire", "versions": "*"}],
                "osv": {
                    "id": "CVE-2023-32315",
                    "fixes": [{"repo": f"{OPENFIRE}.git", "fix": "5d6ffc1"}],
                },
            },
            {
                "cve": "CVE-2019-18394",
                "published": "2019-10-24",
                "severity": "critical",
                "description": "SSRF in Openfire FaviconServlet",
                "affected": [{"vendor": "igniterealtime", "product": "openfire", "versions": "*"}],
                "osv": {
                    "id": "CVE-2019-18394",
                    "fixes": [{"repo": "https://github.com/someone/else", "fix": "abc1234"}],
                },
            },
        ]
    )


# -- matching a tag ---------------------------------------------------------------------


def test_the_exact_tag_is_found() -> None:
    assert match_tag(TAGS, "4.7.4") == "v4.7.4"


def test_a_product_prefixed_tag_is_found() -> None:
    assert match_tag(TAGS, "4.6.0", product="openfire") == "openfire-4.6.0"


def test_a_release_or_catalogue_prefix_is_found() -> None:
    assert match_tag(TAGS, "2.4.0") == "release-2.4.0"
    assert match_tag(["rel/2.4.0"], "2.4.0", prefix="rel/") == "rel/2.4.0"


def test_the_match_ignores_case_but_returns_the_tag_as_listed() -> None:
    assert match_tag(["Openfire_4.6.0"], "4.6.0", product="openfire") == "Openfire_4.6.0"


def test_a_loose_version_is_not_guessed() -> None:
    """Review focus 3: ``2.4`` is not ``release-2.4.0``; ``4.7.4-beta`` is not ``v4.7.4``."""
    assert match_tag(TAGS, "2.4") == ""
    assert match_tag(TAGS, "4.7.4-beta") == ""
    assert match_tag(TAGS, "") == ""


# -- where the host may connect ----------------------------------------------------------


def test_only_public_forges_are_contacted_from_the_host() -> None:
    calls: list[str] = []
    out = source_for(
        "app", "1.0", repo="https://10.0.0.5/app.git", ls_remote=lambda r: calls.append(r) or []
    )
    assert calls == []
    assert out["commands"][0].startswith("git ls-remote --tags")
    assert "/workspace/src/app-1.0" in out["commands"][1]
    assert out["matching"]
    assert not forge_url("http://github.com/a/b")
    assert not forge_url("https://u:p@github.com/a/b")


@pytest.mark.parametrize(
    "repo",
    [
        "http://github.com/a/b",
        "https://u:p@github.com/a/b",
        "https://token@github.com/a/b",
        "https://github.com:8443/a/b",
        "https://github.com.evil.test/a/b",
        "https://169.254.169.254/latest",
        "https://localhost/a/b",
        "git@github.com:a/b.git",
        "ssh://git@github.com/a/b",
        "file:///etc",
        "https://github.com",
        "https://github.com/",
        "https://github.com/a/b?x=1",
        "https://github.com/a/b c",
        "",
    ],
)
def test_anything_but_a_plain_forge_url_is_refused(repo: str) -> None:
    assert not forge_url(repo)
    out = source_for("app", "1.0", repo=repo, ls_remote=_never) if repo else None
    if out is not None:
        assert "commands" in out


@pytest.mark.parametrize("host", sorted(FORGES))
def test_the_public_forges_are_allowed(host: str) -> None:
    assert forge_url(f"https://{host}/someone/project")
    assert forge_url(f"https://{host.upper()}/someone/project.git")


def test_git_tags_refuses_a_non_forge_url_without_running_git(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_git(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("git must not run")

    monkeypatch.setattr(subprocess, "run", no_git)
    with pytest.raises(ValueError, match="public code forge"):
        git_tags("https://10.0.0.5/app.git")


def test_git_tags_runs_ls_remote_without_prompts_or_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}
    listing = (
        "1111111111111111111111111111111111111111\trefs/tags/v4.7.4\n"
        "2222222222222222222222222222222222222222\trefs/tags/v4.7.4^{}\n"
        "3333333333333333333333333333333333333333\trefs/tags/v4.7.5\n"
    )

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen["argv"], seen["kwargs"] = argv, kwargs
        return subprocess.CompletedProcess(argv, 0, stdout=listing, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    tags = git_tags(OPENFIRE)
    assert tags == [
        "v4.7.4\t2222222222222222222222222222222222222222",  # the peeled commit, not the tag object
        "v4.7.5\t3333333333333333333333333333333333333333",
    ]
    argv = seen["argv"]
    assert argv[0] == "git"
    assert argv[-3:] == ["ls-remote", "--tags", OPENFIRE]
    assert "http.followRedirects=false" in argv
    assert seen["kwargs"]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert seen["kwargs"]["timeout"] == 30
    assert seen["kwargs"].get("shell", False) is False


# -- the answer ---------------------------------------------------------------------------


def test_a_forge_repo_gets_the_clone_command() -> None:
    out = source_for("openfire", "4.7.4", repo=OPENFIRE, ls_remote=lambda _r: TAGS)
    assert out["tag"] == "v4.7.4"
    assert out["clone"] == (
        "git clone --depth 1 --branch v4.7.4 "
        "https://github.com/igniterealtime/Openfire /workspace/src/openfire-4.7.4"
    )
    assert "data" in out["note"]


def test_the_commit_of_the_tag_is_given() -> None:
    out = source_for("openfire", "4.7.4", repo=OPENFIRE, ls_remote=lambda _r: ["v4.7.4\tdeadbeef"])
    assert out["tag"] == "v4.7.4"
    assert out["commit"] == "deadbeef"


def test_the_fixes_of_known_cves_in_that_repo_come_along(tracker: cves.CveTracker) -> None:
    _seed_openfire(tracker)
    out = source_for("openfire", "4.7.4", repo=OPENFIRE, ls_remote=lambda _r: TAGS)
    assert out["fixes"] == [{"cve": "CVE-2023-32315", "commit": "5d6ffc1"}]


def test_no_matching_tag_says_so() -> None:
    out = source_for("openfire", "9.9.9", repo=OPENFIRE, ls_remote=lambda _r: TAGS)
    assert out["tag"] == ""
    assert "No tag" in out["note"]
    assert "clone" not in out


def test_the_catalogue_prefix_is_used() -> None:
    """Openfire's catalogue entry says its tags start with "v"."""
    out = source_for("Openfire", "4.7.5", repo=OPENFIRE, ls_remote=lambda _r: ["v4.7.5"])
    assert out["tag"] == "v4.7.5"
    assert out["clone"].endswith("/workspace/src/openfire-4.7.5")


def test_a_failed_ls_remote_falls_back_to_the_sandbox() -> None:
    def broken(_repo: str) -> list[str]:
        raise OSError("could not resolve host")

    out = source_for("openfire", "4.7.4", repo=OPENFIRE, ls_remote=broken)
    assert out["commands"][0].startswith("git ls-remote --tags")
    assert "could not resolve host" in out["note"]


def test_the_clone_path_cannot_be_steered() -> None:
    out = source_for("../../etc x;rm", "1.0", repo="https://10.0.0.5/a", ls_remote=_never)
    assert out["commands"][1].endswith(" /workspace/src/etcxrm-1.0")


@pytest.mark.parametrize("version", ["1.0/../..", "1.0; id", "-x", "a" * 80])
def test_a_version_that_is_not_one_is_refused(version: str) -> None:
    out = source_for("app", version, repo=OPENFIRE, ls_remote=_never)
    assert "not a version" in out["error"]


def test_a_shell_metacharacter_in_the_repo_is_quoted() -> None:
    out = source_for("app", "1.0", repo="https://10.0.0.5/a;id", ls_remote=_never)
    assert "'https://10.0.0.5/a;id'" in out["commands"][0]


def test_a_version_is_required() -> None:
    assert "error" in source_for("openfire", "", repo=OPENFIRE, ls_remote=_never)


def test_an_unknown_repo_says_so_and_points_at_web_search() -> None:
    out = source_for("nothing-known", "1.0", ls_remote=_never)
    assert out["repo"] == ""
    assert "web_search" in out["note"]


# -- finding the repository ---------------------------------------------------------------


def test_the_repo_comes_from_stored_osv_fixes(tmp_path: Path, tracker: cves.CveTracker) -> None:
    _seed_openfire(tracker)
    # The two CVEs name different repos; the product's own wins on a tie by recency.
    assert find_repo("openfire", data_dir=tmp_path) == OPENFIRE


def test_the_repo_comes_from_osv_when_not_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Db:
        def get(self, cve: str) -> dict[str, Any]:
            return {"cve": cve, "osv": None}

    class Stub:
        db = Db()

        def search(self, wanted: cves.Query, **_k: Any) -> dict[str, Any]:
            assert wanted.product == "openfire"
            return {"total": 1, "rows": [{"cve": "CVE-2023-32315"}]}

        def osv(self, _cve: str) -> dict[str, Any]:
            return {"fixes": [{"repo": "R", "fix": "abc"}]}

    monkeypatch.setattr(tool, "_tracker", Stub())
    assert find_repo("openfire", data_dir=tmp_path) == "R"


def test_osv_is_asked_for_at_most_three_cves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []

    class Db:
        def get(self, cve: str) -> dict[str, Any]:
            return {"cve": cve, "osv": None}

    class Stub:
        db = Db()

        def search(self, _wanted: cves.Query, **_k: Any) -> dict[str, Any]:
            return {"total": 9, "rows": [{"cve": f"CVE-2024-{i:04d}"} for i in range(9)]}

        def osv(self, cve: str) -> None:
            asked.append(cve)

    monkeypatch.setattr(tool, "_tracker", Stub())
    assert find_repo("thing", data_dir=tmp_path) == ""
    assert len(asked) == 3


def test_a_lab_project_of_that_name_is_used(tmp_path: Path) -> None:
    projects = tmp_path / ".web" / "lab" / "projects"
    projects.mkdir(parents=True)
    (projects / "p1.json").write_text(
        json.dumps({"id": "p1", "name": "Gitea", "repo_url": "https://github.com/go-gitea/gitea"})
    )
    assert find_repo("gitea", data_dir=tmp_path) == "https://github.com/go-gitea/gitea"
    assert find_repo("gite", data_dir=tmp_path) == ""


def test_the_repo_found_is_used_by_source_for(tracker: cves.CveTracker) -> None:
    _seed_openfire(tracker)
    seen: list[str] = []
    out = source_for("openfire", "4.7.4", ls_remote=lambda r: seen.append(r) or TAGS)
    assert seen == [OPENFIRE]
    assert out["repo"] == OPENFIRE


def test_the_tool_answers_in_json() -> None:
    answer = json.loads(source.answer("openfire", "4.7.4", repo="https://10.0.0.5/x"))
    assert answer["commands"]
