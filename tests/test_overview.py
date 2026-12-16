"""The Overview: what happened while nobody was watching."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import lab_reaper
from strix.interface.web.overview import Overview, Prefs
from strix.interface.web.research import Store
from strix.interface.web.research_pocs import Pocs
from strix.interface.web.spend import Limit


if TYPE_CHECKING:
    from pathlib import Path


class _Jobs:
    def __init__(self, data_dir: Path) -> None:
        self.runs_dir = data_dir / "runs"
        self.jobs_dir = data_dir / ".web" / "jobs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.active: set[str] = set()

    def read_job(self, name: str) -> dict[str, Any] | None:
        try:
            return json.loads((self.jobs_dir / f"{name}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def is_active(self, name: str) -> bool:
        return name in self.active


class _Projects:
    def __init__(self, projects: list[dict[str, Any]] | None = None) -> None:
        self._projects = projects or []

    def all(self) -> list[dict[str, Any]]:
        return self._projects


class _Lab:
    def __init__(self, projects: list[dict[str, Any]] | None = None) -> None:
        self.projects = _Projects(projects)


class _Scout:
    def __init__(self, targets: dict[str, Any] | None = None) -> None:
        self._targets = targets or {"one_day": [], "zero_day": []}

    def read(self) -> dict[str, Any]:
        return self._targets


class _Cves:
    def __init__(self, status: dict[str, Any] | None = None) -> None:
        self._status = status or {"state": "idle", "built": True, "synced_at": None}

    def status(self) -> dict[str, Any]:
        return self._status


class _State:
    """Only the parts of ``WebState`` the Overview reads."""

    def __init__(self, data_dir: Path, **parts: Any) -> None:
        self.data_dir = data_dir
        self.jobs = parts.get("jobs") or _Jobs(data_dir)
        self.lab = parts.get("lab") or _Lab()
        self.scout = parts.get("scout") or _Scout()
        self.cves = parts.get("cves") or _Cves()
        self.research = Store(data_dir)
        self.limit = Limit(data_dir)

    def register(self) -> Pocs:
        return Pocs(self.research)


def _run(
    jobs: _Jobs,
    name: str,
    *,
    started: datetime,
    cost: float = 0.0,
    lab: dict[str, Any] | None = None,
) -> None:
    (jobs.jobs_dir / f"{name}.json").write_text(
        json.dumps({"started_at": started.isoformat(), "request": {"lab": lab} if lab else {}}),
        encoding="utf-8",
    )
    run_dir = jobs.runs_dir / name
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run.json").write_text(json.dumps({"llm_usage": {"cost": cost}}), encoding="utf-8")


@pytest.fixture
def state(tmp_path: Path) -> _State:
    return _State(tmp_path)


def test_the_page_opens_on_a_fresh_instance(state: _State) -> None:
    """Nothing has run, nothing has been set: it must still render."""
    page = Overview(state).build()

    assert page["findings"] == []
    assert page["coming_up"] == []
    assert page["spend"]["limit"] is None
    assert not any(item["kind"] == "limit" for item in page["needs_you"]), (
        "no limit means no limit: there is nothing to ask for"
    )


def test_each_mode_reports_its_own_runs_and_cost(state: _State) -> None:
    now = datetime.now(UTC)
    _run(state.jobs, "scan", started=now, cost=18.4)
    _run(state.jobs, "hunt", started=now, cost=11.3, lab={"kind": "zero_day", "project": "p"})
    _run(state.jobs, "repro", started=now, cost=4.5, lab={"kind": "one_day", "project": "p"})
    state.jobs.active.add("scan")

    modes = Overview(state).build(now=now + timedelta(minutes=1))["modes"]

    assert modes["active"]["cost"] == pytest.approx(18.4)
    assert modes["active"]["running"] == 1
    assert modes["zero_day"]["cost"] == pytest.approx(11.3)
    assert modes["one_day"]["cost"] == pytest.approx(4.5)


def test_a_reopen_counts_for_the_one_lab_and_is_a_new_bug(state: _State) -> None:
    pocs = state.register()
    pocs.record(
        identifier="CVE-2026-110796",
        kind="one_day",
        path="projects/zitadel/findings/a",
        title="Enrolment on an identify-only session",
        status="reproduced",
    )
    pocs.record(
        identifier="HHV-2026-0008",
        kind="zero_day",
        path="projects/zitadel/findings/b",
        title="Authenticator bypass survives the fix",
        bypass_of="CVE-2026-110796",
    )

    page = Overview(state).build()

    assert page["modes"]["one_day"]["reopened"] == 1
    assert page["modes"]["one_day"]["reproduced"] == 1
    bypass = next(f for f in page["findings"] if f["id"] == "HHV-2026-0008")
    assert bypass["bypass_of"] == "CVE-2026-110796"


def test_the_cost_card_answers_in_the_unit_it_is_set_to(tmp_path: Path) -> None:
    jobs = _Jobs(tmp_path)
    now = datetime(2026, 12, 15, tzinfo=UTC)
    (jobs.jobs_dir / "a.json").write_text(
        json.dumps({"started_at": now.isoformat(), "request": {"lab": {"kind": "zero_day"}}}),
        encoding="utf-8",
    )
    (jobs.runs_dir / "a").mkdir(parents=True, exist_ok=True)
    (jobs.runs_dir / "a" / "run.json").write_text(
        json.dumps({"llm_usage": {"cost": 4.0, "total_tokens": 900_000}}), encoding="utf-8"
    )
    state = _State(tmp_path, jobs=jobs)
    overview = Overview(state)

    usd = overview.build(now=now + timedelta(hours=1))["spend"]
    assert usd["unit"] == "usd"
    assert usd["period_total"] == pytest.approx(4.0)

    overview.prefs.update(unit="tokens")
    tokens = overview.build(now=now + timedelta(hours=1))["spend"]
    assert tokens["period_total"] == 900_000
    assert tokens["period_by_mode"]["zero_day"] == 900_000


def test_the_window_governs_the_whole_page(state: _State) -> None:
    """The figures, the findings and the cost all answer for the same time."""
    now = datetime.now(UTC)
    _run(state.jobs, "old", started=now - timedelta(days=20), cost=50.0)
    _run(state.jobs, "new", started=now, cost=5.0)
    overview = Overview(state)

    week = overview.build(now=now)
    assert week["spend"]["period_total"] == pytest.approx(5.0)
    assert week["modes"]["active"]["runs"] == 1

    overview.prefs.update(period="30d")
    month = overview.build(now=now)
    assert month["spend"]["period_total"] == pytest.approx(55.0)
    assert month["modes"]["active"]["runs"] == 2, "the same window, everywhere"


def test_suggestions_waiting_are_the_first_thing_asked_of_you(tmp_path: Path) -> None:
    scout = _Scout(
        {
            "one_day": [{"cve": "CVE-2026-147792"}, {"cve": "CVE-2026-131840"}],
            "zero_day": [{"name": "geoserver", "repo": "geoserver/geoserver"}],
        }
    )
    state = _State(tmp_path, scout=scout)
    state.limit.set(150, "usd")

    items = Overview(state).build()["needs_you"]

    assert items[0]["kind"] == "suggestions"
    assert items[0]["count"] == 3
    assert "CVE-2026-147792" in items[0]["detail"]


def test_a_stale_mirror_is_surfaced(tmp_path: Path) -> None:
    now = datetime(2026, 12, 15, tzinfo=UTC)
    cves = _Cves(
        {"state": "idle", "built": True, "synced_at": (now - timedelta(days=9)).isoformat()}
    )
    state = _State(tmp_path, cves=cves)
    state.limit.set(150, "usd")

    items = Overview(state).build(now=now)["needs_you"]

    assert [i["title"] for i in items] == ["The CVE mirror is 9 days behind"]


def test_a_mirror_synced_today_says_nothing(tmp_path: Path) -> None:
    now = datetime(2026, 12, 15, tzinfo=UTC)
    state = _State(
        tmp_path, cves=_Cves({"state": "idle", "built": True, "synced_at": now.isoformat()})
    )
    state.limit.set(150, "usd")

    assert Overview(state).build(now=now)["needs_you"] == []


def test_a_project_that_will_not_deploy_is_surfaced(tmp_path: Path) -> None:
    lab = _Lab(
        [
            {
                "id": "p1",
                "name": "gitea",
                "state": "ready",
                "deploy": {"failures": 3, "last_error": "container exited before port 3000"},
            }
        ]
    )
    state = _State(tmp_path, lab=lab)
    state.limit.set(150, "usd")

    items = Overview(state).build()["needs_you"]

    assert items[0]["title"] == "gitea won't deploy"
    assert "port 3000" in items[0]["detail"]


def test_coming_up_lists_the_schedules(tmp_path: Path) -> None:
    now = datetime(2026, 12, 15, 12, tzinfo=UTC)
    lab = _Lab(
        [
            {
                "id": "p1",
                "name": "geoserver",
                "state": "ready",
                "watch": {"enabled": True, "interval_hours": 6, "last_checked": now.isoformat()},
                "testing": {"zero_day": {"mode": "timer", "every_days": 14}},
            }
        ]
    )
    state = _State(tmp_path, lab=lab)

    rows = Overview(state).build(now=now)["coming_up"]

    # Soonest first: the campaign has never run, so it is due now; the commit
    # check was made a moment ago and comes round in six hours.
    assert [r["what"] for r in rows] == [
        "Campaign on geoserver",
        "Check geoserver commits",
    ]
    assert rows[0]["every"] == "every 14 day(s)"
    assert rows[0]["at"] == now.isoformat(timespec="seconds")
    assert rows[1]["every"] == "every 6 h"


def test_the_window_is_a_stretch_of_time_not_a_visit(state: _State) -> None:
    """Several people read one instance; a mark that moves hides their work."""
    overview = Overview(state)
    now = datetime(2026, 12, 15, 9, tzinfo=UTC)

    first = overview.build(now=now)
    assert first["since"] == (now - timedelta(days=7)).isoformat(timespec="seconds")

    # Somebody else opens it a minute later and is told exactly the same.
    second = overview.build(now=now + timedelta(minutes=1))
    assert second["since"] == (now + timedelta(minutes=1) - timedelta(days=7)).isoformat(
        timespec="seconds"
    )
    assert "last_visit" not in second


def test_an_active_scans_findings_are_counted_where_they_are_written(state: _State) -> None:
    """They never reach the exploit register, so the run's own file is read."""
    now = datetime.now(UTC)
    _run(state.jobs, "pentest", started=now, cost=1.0)
    (state.jobs.runs_dir / "pentest" / "vulnerabilities.json").write_text(
        json.dumps([{"id": "v1", "severity": "high"}, {"id": "v2", "severity": "low"}]),
        encoding="utf-8",
    )

    assert Overview(state).build(now=now)["modes"]["active"]["findings"] == 2


def test_the_worst_findings_are_read_first(state: _State) -> None:
    pocs = state.register()
    for identifier, severity in (
        ("HHV-2026-0001", "low"),
        ("HHV-2026-0002", "critical"),
        ("HHV-2026-0003", "high"),
    ):
        pocs.record(
            identifier=identifier,
            kind="zero_day",
            path=f"projects/x/findings/{identifier}",
            title=identifier,
            severity=severity,
        )

    findings = Overview(state).build()["findings"]

    assert [f["severity"] for f in findings] == ["critical", "high", "low"]


def test_prefs_refuse_what_they_do_not_understand(tmp_path: Path) -> None:
    prefs = Prefs(tmp_path)

    with pytest.raises(ValueError, match="usd or in tokens"):
        prefs.update(unit="euros")
    with pytest.raises(ValueError, match="1d, 7d or 30d"):
        prefs.update(period="1y")
    assert prefs.read() == {"unit": "usd", "period": "7d"}


# -- active scans' findings, as triaged ------------------------------------------------


def _findings_file(state: _State, run: str, findings: list[dict[str, Any]]) -> None:
    (state.jobs.runs_dir / run / "vulnerabilities.json").write_text(
        json.dumps(findings), encoding="utf-8"
    )


def test_an_active_scans_findings_are_listed_not_just_counted(state: _State) -> None:
    now = datetime.now(UTC)
    _run(state.jobs, "bounty", started=now)
    _findings_file(
        state,
        "bounty",
        [{"id": "v1", "title": "SSRF in the image proxy", "severity": "high"}],
    )

    page = Overview(state).build(now=now + timedelta(minutes=1))

    rows = [f for f in page["findings"] if f["mode"] == "active"]
    assert [r["title"] for r in rows] == ["SSRF in the image proxy"]
    assert rows[0]["run"] == "bounty", "the row knows where to take you"
    assert page["modes"]["active"]["findings"] == 1


def test_a_dismissed_finding_stops_counting(state: _State) -> None:
    """Dismissed as a false positive in the Issues tab; gone here too."""
    now = datetime.now(UTC)
    _run(state.jobs, "bounty", started=now)
    _findings_file(
        state,
        "bounty",
        [
            {"id": "v1", "title": "Real SQL injection", "severity": "critical"},
            {"id": "v2", "title": "Not actually a bug", "severity": "low"},
        ],
    )
    overlay = state.data_dir / ".web" / "issues" / "bounty.json"
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text(json.dumps({"hidden": ["v2"]}), encoding="utf-8")

    page = Overview(state).build(now=now + timedelta(minutes=1))

    assert page["modes"]["active"]["findings"] == 1
    assert [f["title"] for f in page["findings"]] == ["Real SQL injection"]


def test_a_reported_exploit_says_so(state: _State) -> None:
    pocs = state.register()
    pocs.record(
        identifier="HHV-2026-0007",
        kind="zero_day",
        path="projects/geo/findings/ssrf",
        title="SSRF to RCE",
        status="reproduced",
    )
    assert pocs.mark_reported("HHV-2026-0007", ref="H1-123456")

    row = Overview(state).build()["findings"][0]

    assert row["reported"] is True
    assert row["status"] == "reproduced", "reporting it does not unmake the check"


def test_a_reported_mark_survives_the_finding_being_filed_again(state: _State) -> None:
    pocs = state.register()
    for _ in range(2):
        pocs.record(identifier="HHV-2026-0008", kind="zero_day", path="p/a", title="Bypass")
        pocs.mark_reported("HHV-2026-0008", ref="first")
    pocs.record(identifier="HHV-2026-0008", kind="zero_day", path="p/a", title="Bypass")

    entry = next(e for e in pocs.all() if e["id"] == "HHV-2026-0008")
    assert entry["report_ref"] == "first"


def test_what_the_lab_took_down_is_shown(state: _State, tmp_path: Path) -> None:
    log = tmp_path / ".web" / "lab" / "sweeps.json"
    lab_reaper.remember(
        log,
        {
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "taken_down": [
                {"project": "p1", "name": "geoserver", "slot": "target", "reason": "idle 3h"}
            ],
        },
    )
    lab_reaper.remember(log, {"at": "x", "taken_down": []})  # nothing done: nothing logged

    class _Watcher:
        sweep_log = log

    state.watcher = _Watcher()  # type: ignore[attr-defined]

    taken = Overview(state).build()["taken_down"]

    assert [(t["name"], t["reason"]) for t in taken] == [("geoserver", "idle 3h")]
