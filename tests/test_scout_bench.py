"""The scout stops throwing library CVEs away.

Most of what the CVE mirror holds is libraries and local binaries: a fix
commit in a repository, and nothing to deploy. The scout dropped exactly
those, so the lab's bench hunts -- vulnerable build, fixed build, a consumer
app in front of them -- would never have been offered a target. These tests
are about what now reaches the 1-day list, what the list says the hunt will
do with each one, and the thing that would make the whole feature a silent
no-op: ``software_kind.classify`` answers ``service`` when nobody hands it a
model, so a candidate the cheap signals cannot decide has to reach one.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.interface.web import research_scout
from strix.interface.web.cves import CveTracker
from strix.interface.web.research import Store
from strix.interface.web.research_scout import Scout
from strix.interface.web.software_kind import LIBRARY, LOCAL, SERVICE


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


#: Descriptions have to read as server-side, or the scout drops the row before
#: it ever asks what kind of software it is -- that part is not under test.
LIBRARY_BUG = "Heap overflow in the XML parser leads to arbitrary code execution"
LOCAL_BUG = "A setuid helper runs code from an environment variable it trusts"


def _today() -> str:
    return datetime.now(UTC).date().isoformat()


def _row(cve: str, description: str) -> dict[str, Any]:
    """One mirror row, severe and recent enough to be looked at."""
    return {
        "cve": cve,
        "severity": "critical",
        "score": 9.1,
        "kev": 0,
        "epss": {"score": 0.2, "percentile": 0.9},
        "published": _today(),
        "description": description,
    }


def _osv(cve: str, *, ecosystem: str = "", summary: str = "", fix: bool = True) -> dict[str, Any]:
    """OSV's record: the packages a kind is read from, and the fixing commit."""
    return {
        "id": cve,
        "summary": summary,
        "details": "",
        "packages": [{"ecosystem": ecosystem, "name": "lxml"}] if ecosystem else [],
        "fixes": [{"repo": "https://github.com/lxml/lxml", "fix": "a" * 40}] if fix else [],
    }


class _Mirror:
    """The local CVE mirror, and the OSV answers the scout reads beside it.

    Shaped like ``tests/test_research.py``'s ``_StubTracker`` -- rows from a
    search, a 1-day plan per CVE, a vendor answer -- with the two reads a kind
    is decided from: OSV's record and the mirror's own weakness list.
    ``one_day`` derives its plan from that record through the tracker's own
    pure helper, so no test can describe a fix commit OSV does not have.
    """

    def __init__(
        self,
        rows: list[dict[str, Any]],
        *,
        osv: dict[str, dict[str, Any]] | None = None,
        weaknesses: dict[str, list[str]] | None = None,
        vendors: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.rows = rows
        self.records = osv or {}
        self.weaknesses = weaknesses or {}
        self.vendors = vendors or {}
        self.read_osv: list[str] = []
        self.vendor_asks = 0

    def search(self, _wanted: Any, *, start: int = 0, size: int = 50) -> dict[str, Any]:
        return {"total": len(self.rows), "rows": self.rows[: max(size, 1)], "start": start}

    def osv_fresh(self, _cve: str) -> bool:
        return True  # held from an earlier refresh: no lookup is spent here

    def one_day(self, cve: str) -> dict[str, Any]:
        return {"one_day": CveTracker.one_day_plan({"cve": cve, "osv": self.records.get(cve)})}

    def osv(self, cve: str) -> dict[str, Any] | None:
        self.read_osv.append(cve)
        return self.records.get(cve)

    def detail(self, cve: str, *, with_osv: bool = False) -> dict[str, Any]:  # noqa: ARG002
        return {"cve": cve, "weaknesses": list(self.weaknesses.get(cve) or [])}

    def vendor(self, cve: str, *, ask_ai: bool = True) -> dict[str, Any]:
        assert ask_ai is False, "the scout never spends a model call on the vendor lookup"
        self.vendor_asks += 1
        return {"cve": cve, **self.vendors.get(cve, {"product": None})}


class _Model:
    """The one question the cheap signals cannot answer, answered on demand."""

    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.questions: list[str] = []

    def __call__(self, _system: str, question: str) -> str:
        self.questions.append(question)
        return self.answer


def _candidates(tmp_path: Path, mirror: _Mirror, model: _Model) -> list[dict[str, Any]]:
    scout = Scout(tmp_path, mirror, Store(tmp_path), ask=model)  # type: ignore[arg-type]
    found = scout.refresh()["one_day"]
    return [dict(candidate) for candidate in found]


def test_a_library_cve_with_a_fix_commit_is_a_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fix commit and no product at all: the shape of most library CVEs.

    The candidate loop already keeps this one -- what it did not do is say
    what sort of software it is, so every hunt started from the list was
    told to deploy something that cannot be deployed.
    """
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    mirror = _Mirror(
        [_row("CVE-2026-0001", LIBRARY_BUG)],
        osv={"CVE-2026-0001": _osv("CVE-2026-0001", ecosystem="PyPI", summary=LIBRARY_BUG)},
    )
    model = _Model(SERVICE)

    candidates = _candidates(tmp_path, mirror, model)

    assert [c["cve"] for c in candidates] == ["CVE-2026-0001"]
    assert candidates[0]["software"] == LIBRARY
    assert candidates[0]["repo"] == "https://github.com/lxml/lxml"
    assert mirror.vendor_asks == 0, "a repository and a fix commit is enough on its own"
    assert not model.questions, "the ecosystem decided it; a decided case costs no model call"


def test_a_cve_with_neither_a_fix_nor_a_vendor_build_is_still_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    # OSV knows the package but has no fixing commit, and no vendor ships it.
    mirror = _Mirror(
        [_row("CVE-2026-0002", LIBRARY_BUG)],
        osv={"CVE-2026-0002": _osv("CVE-2026-0002", ecosystem="PyPI", fix=False)},
    )

    assert _candidates(tmp_path, mirror, _Model(LIBRARY)) == [], (
        "nothing to diff and nothing to run: there is no hunt to start"
    )
    assert mirror.vendor_asks == 1, "it looked for a product to run before giving up"


def test_a_deployable_product_is_still_a_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    mirror = _Mirror(
        [_row("CVE-2026-0003", LIBRARY_BUG)],
        vendors={
            "CVE-2026-0003": {
                "product": "confluence",
                "image": {"name": "atlassian/confluence"},
                "vulnerable": "8.5.3",
                "fixed": "8.5.4",
            }
        },
    )
    model = _Model(LIBRARY)

    candidates = _candidates(tmp_path, mirror, model)

    assert candidates[0]["software"] == SERVICE
    assert candidates[0]["vendor"] is True
    assert mirror.read_osv == [], "something the lab can deploy needs no advisory read"
    assert not model.questions


def test_a_privilege_weakness_is_a_local_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    mirror = _Mirror(
        [_row("CVE-2026-0004", LOCAL_BUG)],
        osv={"CVE-2026-0004": _osv("CVE-2026-0004", summary=LOCAL_BUG)},
        weaknesses={"CVE-2026-0004": ["CWE-269"]},
    )
    model = _Model(SERVICE)

    candidates = _candidates(tmp_path, mirror, model)

    assert candidates[0]["software"] == LOCAL
    assert not model.questions, "the mirror's own weakness list decided it"


def test_the_testing_note_says_what_a_bench_hunt_will_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    mirror = _Mirror(
        [_row("CVE-2026-0001", LIBRARY_BUG), _row("CVE-2026-0004", LOCAL_BUG)],
        osv={
            "CVE-2026-0001": _osv("CVE-2026-0001", ecosystem="npm", summary=LIBRARY_BUG),
            "CVE-2026-0004": _osv("CVE-2026-0004", summary=LOCAL_BUG),
        },
        weaknesses={"CVE-2026-0004": ["CWE-269"]},
    )

    candidates = _candidates(tmp_path, mirror, _Model(SERVICE))
    how = {c["cve"]: c["testing"]["how"] for c in candidates}

    assert "consumer app" in how["CVE-2026-0001"], "a library is attacked through a real program"
    assert "fixed" in how["CVE-2026-0001"]
    assert "unprivileged user" in how["CVE-2026-0004"], (
        "the agent's own shell has sudo, so a root claim from it proves nothing"
    )
    page = (tmp_path / "research" / "targets" / "candidates.md").read_text(encoding="utf-8")
    assert "consumer app" in page, "the readable list says it too"


def test_an_undecided_candidate_is_put_to_the_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The trap: with no model handed to it, every undecided CVE reads service.

    ``classify(..., ask=None)`` does not fall back to a real model -- it
    answers ``service`` -- so a scout that never passes one would classify a
    library as something to deploy, quietly, with every test still green.
    """
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    mirror = _Mirror(
        [_row("CVE-2026-0005", LOCAL_BUG)],
        # A git fix and an advisory to read, but no ecosystem and no CWE:
        # nothing local decides this one.
        osv={"CVE-2026-0005": _osv("CVE-2026-0005", summary="sudoedit lets a local user win")},
    )
    model = _Model(LOCAL)

    candidates = _candidates(tmp_path, mirror, model)

    assert len(model.questions) == 1, "the scout has to reach the model itself"
    assert "CVE-2026-0005" in model.questions[0]
    assert candidates[0]["software"] == LOCAL, "and take the answer"


def test_model_questions_are_capped_and_a_candidate_survives_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refresh walks a hundred CVEs on a timer; the questions are budgeted."""
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    monkeypatch.setattr(research_scout, "MAX_SOFTWARE_ASKS", 1)
    mirror = _Mirror(
        [_row("CVE-2026-0006", LOCAL_BUG), _row("CVE-2026-0007", LOCAL_BUG)],
        osv={
            "CVE-2026-0006": _osv("CVE-2026-0006", summary="one nobody can place"),
            "CVE-2026-0007": _osv("CVE-2026-0007", summary="another nobody can place"),
        },
    )
    model = _Model(LOCAL)

    candidates = _candidates(tmp_path, mirror, model)

    assert len(model.questions) == 1, "one question to spend, one question asked"
    assert sorted(c["cve"] for c in candidates) == ["CVE-2026-0006", "CVE-2026-0007"], (
        "the one past the cap keeps its place on the list"
    )
    assert sorted(c["software"] for c in candidates) == [LOCAL, SERVICE], (
        "and falls back to the default rather than being dropped"
    )
