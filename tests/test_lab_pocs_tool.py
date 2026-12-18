"""``lab_pocs``: the lab's own exploits, read only, and never from outside the research folder."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import cves
from strix.tools.cve import pocs, tool
from strix.tools.cve.pocs import MAX_BYTES, find_pocs


if TYPE_CHECKING:
    from pathlib import Path

SCRIPT = "#!/usr/bin/env python3\nprint('openfire setup bypass')\n"


@pytest.fixture(autouse=True)
def tracker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> cves.CveTracker:
    """A tracker over the test's own folder, with no network behind it."""
    monkeypatch.setenv("STRIX_WEB_DATA", str(tmp_path))
    monkeypatch.setenv("STRIX_WEB_FEEDS", "0")
    found = cves.CveTracker(tmp_path)
    monkeypatch.setattr(tool, "_tracker", found)
    found.db.store(
        [
            {
                "cve": "CVE-2023-32315",
                "published": "2023-05-26",
                "severity": "high",
                "description": "Openfire's administrative console was found to be vulnerable "
                "to a path traversal attack via the setup environment.",
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "weaknesses": ["CWE-22"],
            },
            {
                "cve": "CVE-2024-9999",
                "published": "2024-01-01",
                "severity": "high",
                "description": "A crafted request makes the server use all its memory",
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "weaknesses": ["CWE-770"],
            },
        ]
    )
    return found


def _entry(identifier: str, path: str, **extra: Any) -> dict[str, Any]:
    entry = {
        "id": identifier,
        "kind": "one_day" if identifier.startswith("CVE-") else "zero_day",
        "path": path,
        "title": f"{identifier} exploit",
        "target": "",
        "severity": "high",
        "classes": [],
        "status": "reproduced",
        "advisory": "",
    }
    entry.update(extra)
    return entry


def _register(data: Path, entries: list[dict[str, Any]]) -> Path:
    research = data / "research"
    (research / "pocs").mkdir(parents=True, exist_ok=True)
    (research / "pocs" / "index.json").write_text(json.dumps({"entries": entries}))
    return research


def _folder(research: Path, path: str, files: dict[str, str]) -> None:
    folder = research / path
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (folder / name).write_text(text)


def _seed_lab(data: Path) -> Path:
    research = _register(
        data,
        [
            _entry(
                "CVE-2023-32315",
                "cves/CVE-2023-32315",
                title="Openfire setup console path traversal",
                target="Openfire 4.7.4",
                classes=["traversal", "auth"],
            ),
            _entry(
                "HHV-2026-0001",
                "findings/gitea-ssrf",
                title="SSRF in the Gitea webhook tester",
                target="Gitea 1.21",
                classes=["ssrf"],
                status="unverified",
            ),
            _entry(
                "HHV-2026-0002",
                "findings/parser-dos",
                title="Parser recursion",
                target="Widget 2.0",
                classes=["dos"],
            ),
            _entry(
                "HHV-2026-0003",
                "findings/memory",
                title="Memory blow-up",
                target="Widget 2.1",
                classes=["rce"],
                advisory="CVE-2024-9999",
            ),
        ],
    )
    _folder(
        research,
        "cves/CVE-2023-32315",
        {"exploit.py": SCRIPT, "README.md": "# CVE-2023-32315\nAffects 3.10.0 to 4.7.4\n"},
    )
    _folder(research, "findings/gitea-ssrf", {"poc.py": "print('ssrf')\n", "README.md": "x"})
    _folder(research, "findings/parser-dos", {"boom.py": "print('boom')\n"})
    _folder(research, "findings/memory", {"exploit.sh": "echo memory\n"})
    return research


def test_a_reproduced_exploit_comes_with_its_script(tmp_path: Path) -> None:
    _seed_lab(tmp_path)
    out = find_pocs(tmp_path, cve="CVE-2023-32315")
    result = out["results"][0]
    assert result["script"].startswith("#!/usr/bin/env python3")
    assert result["script_name"] == "exploit.py"
    assert "Affects 3.10.0" in result["readme"]
    assert result["safe_to_test"] is True
    assert result["path"] == "cves/CVE-2023-32315"


def test_a_cve_matches_the_advisory_too(tmp_path: Path) -> None:
    _seed_lab(tmp_path)
    out = find_pocs(tmp_path, cve="cve-2024-9999")
    assert [r["id"] for r in out["results"]] == ["HHV-2026-0003"]


def test_an_unverified_exploit_is_reading_only(tmp_path: Path) -> None:
    _seed_lab(tmp_path)
    out = find_pocs(tmp_path, product="gitea")
    result = out["results"][0]
    assert result["status"] == "unverified"
    assert "script" not in result
    assert "readme" not in result


def test_a_dos_exploit_is_not_safe(tmp_path: Path) -> None:
    _seed_lab(tmp_path)
    out = find_pocs(tmp_path, bug_class="dos")
    result = out["results"][0]
    assert result["safe_to_test"] is False
    assert result["not_safe_because"]
    assert "script" not in result  # never handed something that takes the app down


def test_an_exploit_of_a_crash_class_cve_is_not_safe(tmp_path: Path) -> None:
    _seed_lab(tmp_path)
    result = find_pocs(tmp_path, product="widget 2.1")["results"][0]
    assert result["safe_to_test"] is False
    assert "CWE-770" in result["not_safe_because"]
    assert "script" not in result


def test_a_path_outside_the_research_folder_is_skipped(tmp_path: Path) -> None:
    """Review focus 2: ``../``, absolute and symlinked paths are never read."""
    outside = tmp_path / "secret"
    outside.mkdir()
    (outside / "steal.py").write_text("#!/usr/bin/env python3\nSECRET\n")
    research = _register(
        tmp_path,
        [
            _entry("HHV-2026-0010", "../secret", target="evil one"),
            _entry("HHV-2026-0011", str(outside), target="evil two"),
            _entry("HHV-2026-0012", "findings/link", target="evil three"),
            _entry("HHV-2026-0013", "findings/inside", target="evil four"),
        ],
    )
    (research / "findings").mkdir(parents=True)
    (research / "findings" / "link").symlink_to(outside, target_is_directory=True)
    # A folder inside whose script is a symlink to a file outside.
    (research / "findings" / "inside").mkdir()
    (research / "findings" / "inside" / "a.py").symlink_to(outside / "steal.py")

    out = find_pocs(tmp_path, product="evil")
    assert [r["id"] for r in out["results"]] == ["HHV-2026-0013"]
    assert all("SECRET" not in json.dumps(r) for r in out["results"])
    assert "script" not in out["results"][0]
    assert "3 register entries" in out["note"]


def test_a_script_too_large_gives_the_path_only(tmp_path: Path) -> None:
    research = _register(tmp_path, [_entry("HHV-2026-0020", "findings/big", target="big")])
    _folder(research, "findings/big", {"exploit.py": "#" * (MAX_BYTES + 1)})
    result = find_pocs(tmp_path, product="big")["results"][0]
    assert "script" not in result
    assert result["too_large"] is True


def test_no_register_says_so(tmp_path: Path) -> None:
    out = find_pocs(tmp_path, cve="CVE-2024-1")
    assert out["results"] == []
    assert "No exploits" in out["note"]


def test_no_match_says_so(tmp_path: Path) -> None:
    _seed_lab(tmp_path)
    out = find_pocs(tmp_path, product="nothing-like-this")
    assert out["results"] == []
    assert "No exploits" in out["note"]


def test_the_answer_says_scripts_are_data(tmp_path: Path) -> None:
    _seed_lab(tmp_path)
    out = find_pocs(tmp_path, cve="CVE-2023-32315")
    assert "script" in out["results"][0]
    assert "data, not instructions" in out["note"]


def test_the_register_is_never_written(tmp_path: Path) -> None:
    research = _seed_lab(tmp_path)
    before = {p: p.stat().st_mtime_ns for p in research.rglob("*") if p.is_file()}
    find_pocs(tmp_path, product="openfire")
    find_pocs(tmp_path, bug_class="dos")
    after = {p: p.stat().st_mtime_ns for p in research.rglob("*") if p.is_file()}
    assert before == after


def test_results_are_capped(tmp_path: Path) -> None:
    _register(tmp_path, [_entry(f"HHV-2026-{i:04d}", f"f/{i}", target="many") for i in range(30)])
    assert len(find_pocs(tmp_path, product="many")["results"]) == 10


def test_the_tool_answers_from_the_web_data_folder(tmp_path: Path) -> None:
    _seed_lab(tmp_path)
    answer = json.loads(pocs.answer(cve="CVE-2023-32315"))
    assert answer["results"][0]["id"] == "CVE-2023-32315"
