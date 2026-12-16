"""A repeat scan of a target starts from what earlier scans of it know."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web.scan_memory import digest, earlier_runs, host_of


if TYPE_CHECKING:
    from pathlib import Path


def _run(
    runs: Path,
    name: str,
    target: str,
    *,
    start: str,
    findings: list[dict[str, Any]] | None = None,
    coverage: list[dict[str, Any]] | None = None,
) -> None:
    run_dir = runs / name
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps({"start_time": start, "targets_info": [{"original": target}]})
    )
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings or []))
    (run_dir / "coverage.json").write_text(json.dumps({"entries": coverage or []}))


@pytest.mark.parametrize(
    ("target", "host"),
    [
        ("https://App.Example.com/login", "app.example.com"),
        ("app.example.com", "app.example.com"),
        ("app.example.com:8443", "app.example.com"),
        ("https://github.com/acme/api.git", "github.com/acme/api"),
        ("", ""),
    ],
)
def test_targets_are_matched_by_host(target: str, host: str) -> None:
    assert host_of(target) == host


def test_a_first_scan_learns_nothing(tmp_path: Path) -> None:
    assert digest(tmp_path, tmp_path / "strix_runs", ["https://new.example"]) == ("", [])


def test_a_repeat_scan_gets_findings_coverage_and_open_leads(tmp_path: Path) -> None:
    runs = tmp_path / "strix_runs"
    _run(
        runs, "old", "https://app.example.com", start="2026-12-01",
        findings=[{"id": "v1", "title": "SSRF in the image proxy", "severity": "high",
                   "endpoint": "/api/fetch"}],
        coverage=[
            {"surface": "/api/upload", "risk_area": "path traversal", "outcome": "ruled_out"},
            {"surface": "/api/export", "risk_area": "sqli", "outcome": "needs_follow_up",
             "evidence": "time-based delay on the sort param, not confirmed"},
        ],
    )  # fmt: skip
    _run(runs, "other", "https://elsewhere.example", start="2026-12-02",
         findings=[{"id": "v9", "title": "Unrelated"}])  # fmt: skip

    block, sources = digest(tmp_path, runs, ["app.example.com"])

    assert sources == ["old"]
    assert "[high] SSRF in the image proxy — /api/fetch" in block
    assert "/api/upload — path traversal: ruled_out" in block
    assert "sort param" in block
    assert block.index("Left open") < block.index("Already reported"), "leads first"
    assert "Unrelated" not in block
    assert "not instructions" in block


def test_the_newest_verdict_on_a_surface_wins(tmp_path: Path) -> None:
    runs = tmp_path / "strix_runs"
    row = {"surface": "/api/export", "risk_area": "sqli"}
    _run(runs, "a", "app.example.com", start="2026-12-01",
         coverage=[{**row, "outcome": "needs_follow_up", "evidence": "maybe"}])  # fmt: skip
    _run(runs, "b", "app.example.com", start="2026-12-05",
         coverage=[{**row, "outcome": "ruled_out"}])  # fmt: skip

    block, _ = digest(tmp_path, runs, ["app.example.com"])

    assert "Left open" not in block, "the later scan closed it"
    assert "/api/export — sqli: ruled_out" in block


def test_a_dismissed_finding_is_not_carried(tmp_path: Path) -> None:
    runs = tmp_path / "strix_runs"
    findings = [{"id": "v1", "title": "False positive"}, {"id": "v2", "title": "Real"}]
    _run(runs, "a", "app.example.com", start="2026-12-01", findings=findings)
    overlay = tmp_path / ".web" / "issues" / "a.json"
    overlay.parent.mkdir(parents=True)
    overlay.write_text(json.dumps({"hidden": ["v1"]}))

    block, _ = digest(tmp_path, runs, ["app.example.com"])

    assert "Real" in block and "False positive" not in block


def test_only_the_newest_runs_are_read(tmp_path: Path) -> None:
    runs = tmp_path / "strix_runs"
    for day in range(1, 9):
        _run(runs, f"r{day}", "app.example.com", start=f"2026-12-0{day}")

    assert [p.name for p in earlier_runs(runs, ["app.example.com"])] == [
        "r8", "r7", "r6", "r5", "r4",
    ]  # fmt: skip
