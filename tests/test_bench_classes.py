"""The scout recognises the two bug classes bench hunts exist for.

Its vocabulary predated benches: a use-after-free in a library was not a
class it knew at all, and privilege escalation was filed under ``auth``,
which the filter explicitly drops as somebody else's work. Both of those
are now the lab's own work, so both have to survive ``_worth_hunting``.
"""

from __future__ import annotations

from typing import Any

from strix.interface.web.research_pocs import CLASSES, SERVER_SIDE, classify
from strix.interface.web.research_scout import _worth_hunting


def _row(description: str, **extra: Any) -> dict[str, Any]:
    return {"cve": "CVE-2026-0001", "description": description, **extra}


# -- the words --------------------------------------------------------------


def test_memory_safety_is_a_class_of_its_own() -> None:
    for words in (
        "A use-after-free in xmlParseElement allows an attacker to...",
        "heap buffer overflow when parsing a crafted file",
        "out-of-bounds write in the inflate routine",
        "double free in the error path",
        "type confusion when decoding a malformed tag",
    ):
        assert "memory" in classify(words), words


def test_privilege_escalation_is_no_longer_filed_under_auth() -> None:
    classes = classify("A local privilege escalation in sudo allows a user to gain root")
    assert "privesc" in classes
    assert "auth" not in classes, "one bug, one tag: it moved out of auth rather than joining it"


def test_the_other_half_of_auth_is_untouched() -> None:
    assert classify("authentication bypass in the login handler") == ["auth"]
    assert "auth" in classify("an idor exposes other tenants' orders")


def test_a_bug_that_is_somebody_elses_work_is_still_recognised_as_such() -> None:
    assert classify("stored cross-site scripting in the admin page") == ["xss"]


# -- the filter -------------------------------------------------------------


def test_a_library_memory_bug_is_worth_hunting_without_being_famous() -> None:
    """Neither KEV nor high EPSS: before, this was dropped as unrecognised."""
    classes, verdict = _worth_hunting(_row("use-after-free in libxml2 when parsing a document"))
    assert verdict is True
    assert "memory" in classes


def test_a_local_privilege_escalation_is_worth_hunting() -> None:
    classes, verdict = _worth_hunting(_row("local privilege escalation in sudo, gain root"))
    assert verdict is True
    assert "privesc" in classes


def test_the_filter_still_filters() -> None:
    """Widening is not opening: a list that suggests everything suggests nothing."""
    _classes, verdict = _worth_hunting(_row("reflected cross-site scripting in search"))
    assert verdict is False


def test_both_new_classes_count_as_the_lab_s_own_work() -> None:
    assert {"memory", "privesc"} <= SERVER_SIDE
    assert {"memory", "privesc"} <= set(CLASSES)
