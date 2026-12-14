"""The dashboard's numbers (strix.interface.web.analytics)."""

from __future__ import annotations

from datetime import date

from strix.interface.web import analytics
from strix.interface.web.analytics import overview, run_digest, security_score


def _finding(severity: str, *, status: str = "open", day: str = "2026-12-10") -> dict[str, object]:
    return {"id": severity + status + day, "severity": severity, "status": status,
            "timestamp": f"{day} 12:00:00 UTC"}  # fmt: skip


def test_a_runs_digest_splits_findings_by_severity_and_triage() -> None:
    record = {"start_time": "2026-12-10T08:00:00Z", "status": "completed"}
    findings = [
        _finding("critical"),
        _finding("high", status="fixed"),
        _finding("medium", status="false_positive"),
        _finding("low", status="confirmed"),
        # Unknown severities fold into low, as everywhere else in the UI.
        {"id": "x", "severity": "informational", "timestamp": "2026-12-10 12:00:00 UTC"},
    ]
    digest = run_digest(record, findings)
    assert digest["started"] == "2026-12-10"
    assert digest["total"] == 5
    assert digest["found"] == {"critical": 1, "high": 1, "medium": 1, "low": 2}
    # Fixed and false-positive findings are not standing against you.
    assert digest["open"] == {"critical": 1, "high": 0, "medium": 0, "low": 2}
    assert digest["fixed"] == 1
    assert digest["discounted"] == 1
    assert digest["by_day"]["2026-12-10"]["critical"] == 1


def test_a_finding_with_no_timestamp_lands_on_the_runs_own_day() -> None:
    digest = run_digest(
        {"start_time": "2026-11-02T10:00:00Z"}, [{"id": "a", "severity": "high"}]
    )
    assert digest["by_day"] == {"2026-11-02": {"critical": 0, "high": 1, "medium": 0, "low": 0}}


def test_the_score_falls_with_what_is_still_open() -> None:
    assert security_score({"critical": 0, "high": 0, "medium": 0, "low": 0}) == 100.0
    assert security_score({"critical": 0, "high": 0, "medium": 0, "low": 1}) == 99.0
    assert security_score({"critical": 1, "high": 0, "medium": 0, "low": 0}) == 85.0
    # A critical weighs as much as fifteen lows, and the score never goes under 0.
    assert security_score({"critical": 0, "high": 0, "medium": 0, "low": 15}) == 85.0
    assert security_score({"critical": 99, "high": 0, "medium": 0, "low": 0}) == 0.0


def test_the_overview_counts_the_window_but_scores_everything_open() -> None:
    today = date(2026, 12, 14)
    digests = [
        run_digest({"start_time": "2026-12-12T00:00:00Z"}, [_finding("high", day="2026-12-12")]),
        # Two months old: outside a 30-day window, but its critical is still open.
        run_digest(
            {"start_time": "2026-10-01T00:00:00Z"}, [_finding("critical", day="2026-10-01")]
        ),
    ]
    recent = overview(digests, range_key="30d", today=today)
    assert recent["scans"] == 1, "only the run inside the window is counted"
    assert recent["scans_total"] == 2
    assert recent["issues_found"] == 1
    # The old critical is still standing, so it still costs you.
    assert recent["open_issues"] == 2
    assert recent["open_by_severity"] == {"critical": 1, "high": 1, "medium": 0, "low": 0}
    assert recent["security_score"] == security_score(recent["open_by_severity"])

    everything = overview(digests, range_key="all", today=today)
    assert everything["scans"] == 2
    assert everything["issues_found"] == 2


def test_the_fix_rate_is_a_dash_until_something_is_resolvable() -> None:
    today = date(2026, 12, 14)
    assert overview([], range_key="30d", today=today)["fix_rate"] is None
    nothing_found = [run_digest({"start_time": "2026-12-12T00:00:00Z"}, [])]
    assert overview(nothing_found, range_key="30d", today=today)["fix_rate"] is None

    digests = [
        run_digest(
            {"start_time": "2026-12-12T00:00:00Z"},
            [
                _finding("high", status="fixed", day="2026-12-12"),
                _finding("low", status="fixed", day="2026-12-12"),
                _finding("medium", status="open", day="2026-12-12"),
                # Dismissed findings are neither fixed nor open, so they do not
                # flatter or spoil the rate.
                _finding("critical", status="false_positive", day="2026-12-12"),
            ],
        )
    ]
    assert overview(digests, range_key="30d", today=today)["fix_rate"] == 66.7


def test_the_series_has_a_row_for_every_day_in_the_window() -> None:
    today = date(2026, 12, 14)
    digests = [
        run_digest({"start_time": "2026-12-13T00:00:00Z"}, [_finding("high", day="2026-12-13")])
    ]
    series = overview(digests, range_key="7d", today=today)["series"]
    assert len(series) == 7, "a chart with gaps lies about when nothing happened"
    assert series[0]["date"] == "2026-12-08"
    assert series[-1]["date"] == "2026-12-14"
    assert [row for row in series if row["high"]] == [
        {"date": "2026-12-13", "critical": 0, "high": 1, "medium": 0, "low": 0}
    ]


def test_the_activity_heatmap_covers_a_year_and_counts_scans_per_day() -> None:
    today = date(2026, 12, 14)
    digests = [
        run_digest({"start_time": "2026-12-14T01:00:00Z"}, []),
        run_digest({"start_time": "2026-12-14T09:00:00Z"}, []),
        run_digest({"start_time": "2026-06-01T00:00:00Z"}, []),
        # Older than the window the heatmap draws.
        run_digest({"start_time": "2020-01-01T00:00:00Z"}, []),
    ]
    activity = overview(digests, range_key="30d", today=today)["activity"]
    assert activity["to"] == "2026-12-14"
    assert activity["from"] == "2025-12-15"
    assert activity["max"] == 2
    assert {day["date"]: day["count"] for day in activity["days"]} == {
        "2026-06-01": 1,
        "2026-12-14": 2,
    }


def test_an_unknown_range_falls_back_rather_than_failing() -> None:
    assert analytics.clean_range("nonsense") == analytics.DEFAULT_RANGE
    assert analytics.clean_range(None) == analytics.DEFAULT_RANGE
    assert analytics.clean_range("7d") == "7d"
    assert overview([], range_key="nonsense")["range"] == analytics.DEFAULT_RANGE
