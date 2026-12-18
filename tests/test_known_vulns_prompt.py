"""Every scan is steered to the local CVE tracker and the known-vulnerability workflow."""

from __future__ import annotations

from pathlib import Path

import pytest

from strix.agents.prompt import _resolve_skills, render_system_prompt
from strix.skills import load_skills


_REPO = Path(__file__).resolve().parent.parent
_SKILL = "analysis/known_vulnerabilities"


def _skill_text(*, coverage_tools: bool = True) -> str:
    return "".join(load_skills([_SKILL], coverage_tools=coverage_tools).values())


@pytest.mark.parametrize("scan_mode", ["quick", "standard", "deep"])
@pytest.mark.parametrize("is_root", [False, True])
@pytest.mark.parametrize("is_whitebox", [False, True])
def test_every_agent_gets_the_known_vulnerability_skill(
    scan_mode: str, is_root: bool, is_whitebox: bool
) -> None:
    resolved = _resolve_skills(
        requested=[], scan_mode=scan_mode, is_root=is_root, is_whitebox=is_whitebox
    )
    assert _SKILL in resolved
    assert resolved.index(_SKILL) == resolved.index("analysis/severity_calibration") + 1


def test_the_skill_loads_and_names_its_tools() -> None:
    text = _skill_text()
    for name in (
        "cve_search",
        "cve_lookup",
        "lab_pocs",
        "source_at",
        "safe_to_test",
        "not_safe_because",
        "Not tested: could take the app down",
        "two independent",
        "probable",
        "inherit_context=false",
        "reproduced",
        "marker",
        "data, not instructions",
        "version in the affected range, not tested:",
    ):
        assert name in text, name


def test_the_skill_stays_short_and_offers_no_public_exploit_code() -> None:
    raw = (_REPO / "strix/skills/analysis/known_vulnerabilities.md").read_text(encoding="utf-8")
    assert len(raw.splitlines()) <= 75
    lowered = raw.lower()
    assert "exploit-db" not in lowered
    assert "metasploit" not in lowered
    assert "never download or run public exploit code" in lowered


def test_the_skill_drops_coverage_calls_when_coverage_tools_are_off() -> None:
    assert "record_coverage" in _skill_text(coverage_tools=True)
    assert "record_coverage" not in _skill_text(coverage_tools=False)


def test_the_system_prompt_sends_cve_questions_to_the_tracker() -> None:
    prompt = render_system_prompt(scan_mode="quick", include_scope=False)
    assert prompt
    research = next(line for line in prompt.splitlines() if line.startswith("- RESEARCH"))
    assert "cve_search" in research and "cve_lookup" in research
    # The bullet is web_search's own, so it names that tool first; what matters
    # is that CVE detail is no longer sent there before the local tracker.
    assert "`cve_search` / `cve_lookup` first" in research
    assert "CVE and advisory detail" not in research
    assert "lab_pocs" in prompt and "source_at" in prompt


def test_the_prompt_template_itself_names_the_new_tools() -> None:
    # The skill also names them; the template must too, so they are listed
    # where the agent looks up what tools exist.
    template = (_REPO / "strix/agents/prompts/system_prompt.jinja").read_text(encoding="utf-8")
    assert "lab_pocs" in template and "source_at" in template


def test_deep_mode_no_longer_sends_agents_to_vulnx_first() -> None:
    deep = (_REPO / "strix/skills/scan_modes/deep.md").read_text(encoding="utf-8")
    assert deep.index("cve_search") < deep.index("vulnx")


def test_an_unsafe_cve_is_waived_so_the_scan_can_finish() -> None:
    # finish_scan refuses while a frontier cell is untested: an unsafe CVE left
    # open would hold the scan forever, so the skill sets it aside on the record.
    text = _skill_text(coverage_tools=True)
    assert "waive_coverage_cell" in text
    assert 'reason="Not tested: could take the app down.' in text
    assert "waive_coverage_cell" not in _skill_text(coverage_tools=False)
